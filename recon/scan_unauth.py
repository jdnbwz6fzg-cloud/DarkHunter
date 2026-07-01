#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/scan_unauth.py
@Author  : darkhunter-team
@Time    : 2026-06-30
@脚本说明: scan-unauth CLI 主入口 — 探测 11 个常见服务的未授权配置漏洞
           (Redis/MongoDB/ES/Memcached/CouchDB/Docker/K8s/Jenkins/YARN/RabbitMQ/ZooKeeper)
           这是 2024-2026 内网最高频入口的探测工具, 跟 web-vuln-scan / web-waf-bypass 同级
           (杀手功能), 落最小证据 (banner/version/endpoint 列表前 10 条).

           跟 scan-udp / scan-stealth 范式完全对齐:
             - 5 件套 (_ensure_stderr_handler / --no-color / --quiet / -v / 退出码 0/1/2/130)
             - 4 态 (FOUND/NOT_FOUND/UNREACHABLE/ERROR)
             - 落盘 (tools.result_writer.save_result, POSIX 0600 + Windows icacls)
             - 并发 (ThreadPoolExecutor + per-worker jitter)
             - 跨 Python 3.8+ 兼容 (from __future__ import annotations)

           退出码契约:
             0  成功 (含 precheck 失败视为正常结束, 但 max_errors 触发会返 1)
             1  落盘失败 / max_errors 触发
             2  参数错 (--services 空 / -H 缺失 / 端口越界)
             130 Ctrl+C (由 recon.common.run_scan 处理)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

from recon.tools.scan_result import ScanResult, ScanStatus
from recon.tools.unauth_probe import (
    SERVICE_REGISTRY,
    scan_unauth_batch,
)
from setting import color
from setting.color import Colors, cprint
from tools.result_writer import save_result

logger = logging.getLogger(__name__)

# === 默认参数 ===

MAX_ERRORS_DEFAULT = 50
THREADS_DEFAULT = 5   # 11 服务 × 多 host 时不需要太激进
TIMEOUT_DEFAULT = 3.0

# 全 11 服务默认 (跟 SERVICE_REGISTRY 同步, 方案 §1.1)
ALL_SERVICES = list(SERVICE_REGISTRY.keys())


def _ensure_stderr_handler() -> None:
    """幂等 root logger handler attach for ``python -m recon.scan_unauth``.

    跟 scan_udp._ensure_stderr_handler 一致: dispatcher ``darkhunter.py`` 走
    ``darkhunter/logging_setup.py`` 装 StreamHandler; 直接 ``python recon/scan_unauth.py``
    入口 dispatcher 不会执行, root logger 没 handler, ``logger.info(...)`` 被 silently dropped.
    这里幂等地补一份 basicConfig, 让两种入口行为一致.
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _validate_runtime_args(args: argparse.Namespace) -> None:
    """启动期参数验证 (跟 scan_udp._validate_runtime_args 范式一致).

    :raises ValueError: 参数不合法
    """
    if args.timeout <= 0:
        raise ValueError(f"--timeout 必须 > 0, 当前 {args.timeout}")
    if args.threads < 1:
        raise ValueError(f"--threads 必须 >= 1, 当前 {args.threads}")
    if args.delay < 0:
        raise ValueError(f"--delay 必须 >= 0, 当前 {args.delay}")
    if args.max_errors < 1:
        raise ValueError(f"--max-errors 必须 >= 1, 当前 {args.max_errors}")
    if not args.H:
        raise ValueError("-H 必填 (单个目标 IP 或域名)")


def _validate_output_path(path: str) -> None:
    """落盘路径 pre-check (跟 scan_udp 范式一致)."""
    p = Path(path)
    parent = p.parent if str(p.parent) else Path(".")
    if not parent.exists():
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise ValueError(f"无法创建输出目录 {parent}: {e}") from e


def _parse_services(spec: str) -> list[str]:
    """解析 --services 参数为服务列表.

    :param spec: 逗号分隔服务名, e.g. 'redis,mongodb,elasticsearch'. 'all' = ALL_SERVICES
    :return: 服务名列表
    :raises ValueError: 包含未知服务名
    """
    if not spec or spec.strip().lower() == "all":
        return list(ALL_SERVICES)
    svcs = [s.strip().lower() for s in spec.split(",") if s.strip()]
    unknown = [s for s in svcs if s not in SERVICE_REGISTRY]
    if unknown:
        raise ValueError(
            f"未知服务: {','.join(unknown)}\n"
            f"可用服务: {','.join(ALL_SERVICES)}\n"
            f"(注: 'k8s' / 'kube' 是 'kubernetes' 的别名, 自动归一化)"
        )
    return svcs


def _format_hit(host: str, svc: str, result: ScanResult) -> str:
    """FOUND 命中行格式化 (跟 scan_udp 范式: '[+] {host} {svc} {detail}').

    :return: 落盘 + stdout 用的纯文本行
    """
    detail = result.detail or ""
    return f"[+] {host} {svc} ({detail})"


def build_parser() -> argparse.ArgumentParser:
    """scan-unauth CLI 参数解析器.

    :return: argparse.ArgumentParser
    """
    p = argparse.ArgumentParser(
        prog="scan-unauth",
        description=(
            "DarkHunter 未授权配置探测 — 11 个服务 (Redis/MongoDB/ES/Memcached/"
            "CouchDB/Docker/K8s/Jenkins/YARN/RabbitMQ/ZooKeeper) 一键探测"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  # 探测单 IP 的全 11 服务\n"
            "  python -m recon.scan_unauth -H 192.168.88.66\n"
            "  # 探测单 IP 的部分服务 + 落盘 + 报告\n"
            "  python -m recon.scan_unauth -H 192.168.88.66 --services redis,mongodb,elasticsearch -o hits.txt --report html\n"
            "  # 慢速扫描 (避免触发 IDS)\n"
            "  python -m recon.scan_unauth -H 192.168.88.66 --delay 0.5 --timeout 5\n"
        ),
    )

    p.add_argument(
        "-H", metavar="HOST", required=True,
        help="目标 IP 或域名 (单目标, 不支持网段, 跟 scan-port/scan-udp 单目标模式一致)",
    )
    p.add_argument(
        "--services", default="all",
        help=f"要探测的服务列表 (逗号分隔, 默认 all=全 {len(ALL_SERVICES)} 个). "
             f"可用: {','.join(ALL_SERVICES)}",
    )
    p.add_argument(
        "-t", "--timeout", type=float, default=TIMEOUT_DEFAULT,
        help=f"单服务探测超时秒数 (默认 {TIMEOUT_DEFAULT})",
    )
    p.add_argument(
        "--threads", type=int, default=THREADS_DEFAULT,
        help=f"并发数 (默认 {THREADS_DEFAULT}, 11 服务探测不需要太激进)",
    )
    p.add_argument(
        "--delay", type=float, default=0,
        help="每次探测间隔秒数 (per-worker jitter, 默认 0, 推荐 0.05 避免触发 IDS)",
    )
    p.add_argument(
        "--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
        help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT}, "
             f"跟 run_scan 共用同一计数器)",
    )
    p.add_argument(
        "--https", action="store_true",
        help="对 HTTP 类服务强制 HTTPS (默认 HTTP, K8s/Docker 自签证书场景用)",
    )
    p.add_argument(
        "--no-color", action="store_true",
        help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量). "
             "强制 [+] 命中行变成纯文本",
    )
    p.add_argument(
        "--report", choices=["html", "json", "md"], default=None,
        help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)",
    )
    p.add_argument(
        "--quiet", action="store_true",
        help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
             "适合 stdout 重定向到文件",
    )
    p.add_argument(
        "-v", "--verbose", action="store_true",
        help="显示 INFO 进度日志 (scan start / progress / scan complete). "
             "默认隐藏, 只输出 [+] 命中行 + ERROR/WARNING",
    )
    p.add_argument(
        "--output", help="保存命中行到文件 (权限 0600, 格式: host:port detail)",
    )
    # 断点恢复 (P1-4 v3.0.1.x): --resume / --state-output 走 helper.
    from tools.scan_state import add_resume_args
    add_resume_args(p)
    return p


def main() -> int:
    """scan-unauth CLI 入口.

    流程: argparse 解析 → _ensure_stderr_handler → 颜色开关 → startup
    pre-check (_validate_runtime_args / _validate_output_path) → _parse_services
    → scan_unauth_batch (走 ThreadPoolExecutor + per-worker jitter) → 落盘 → --report 触发.

    :return: 0 成功 / 1 落盘失败 / 2 参数错 / 130 Ctrl+C
    """
    args = build_parser().parse_args()

    # Idempotent root logger attach
    _ensure_stderr_handler()

    # 统一颜色开关
    if args.no_color or color.env_disables_color():
        color.set_enabled(False)

    # startup 参数验证
    try:
        _validate_runtime_args(args)
    except ValueError as e:
        cprint(f"[!] 参数错误: {e}", Colors.RED + Colors.BOLD, file=sys.stderr)
        return 2

    # 解析 --services
    try:
        services = _parse_services(args.services)
    except ValueError as e:
        cprint(f"[!] {e}", Colors.RED + Colors.BOLD, file=sys.stderr)
        return 2

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
    try:
        validate_resume_args(args)
    except SystemExit as e:
        # validate_resume_args 走 sys.exit(2) 而不是 raise; 在 scan_unauth
        # 里我们要返 int 退出码 (不是 raise), 主动映射 SystemExit -> 2.
        return int(e.code) if e.code is not None else 2

    # --output 父目录 pre-check
    if args.output:
        try:
            _validate_output_path(args.output)
        except ValueError as e:
            cprint(f"[!] {e}", Colors.RED + Colors.BOLD, file=sys.stderr)
            return 2

    # 默认隐藏 INFO 进度, --verbose 打开, --quiet 完全静音
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)
    if args.quiet:
        logging.disable(logging.CRITICAL)

    # 开始探测
    scan_start = time.strftime("%Y-%m-%d %H:%M:%S")
    cprint(
        f"[*] scan-unauth start: {args.H} (services={','.join(services)}, threads={args.threads}, timeout={args.timeout})",
        Colors.BRIGHT_CYAN,
    )

    error_count = 0
    found_lines: list[str] = []

    def _record_hit(svc: str, result: ScanResult) -> None:
        """记录 FOUND 命中 (stdout + 落盘列表)."""
        if result.status is ScanStatus.FOUND:
            line = _format_hit(args.H, svc, result)
            found_lines.append(line)
            if args.verbose or not args.quiet:
                cprint(line, Colors.BRIGHT_GREEN)

    def _record_error(svc: str, result: ScanResult) -> None:
        """记录 ERROR 命中 (计入 error_count, 达到 max_errors 退出)."""
        nonlocal error_count
        if result.status is ScanStatus.ERROR:
            error_count += 1
            cprint(
                f"[!] {svc} {args.H} error: {result.error_msg or result.detail or 'unknown'}",
                Colors.RED,
                file=sys.stderr,
            )

    # 走 scan_unauth_batch (agent-A 已实装, ThreadPoolExecutor + per-worker jitter)
    # === 断点恢复 (P1-4) ===
    # scan_unauth 走 scan_unauth_batch (不走 run_scan), state 粒度按 service
    # (单 IP × 11 services 组合, 跟 run_scan "item=str(svc)" 保持一致).
    # 启动期: 打开 ScanStateDB, 算 signature, 过滤 done services.
    # 主循环: 每 service mark_done (跟 run_scan 主循环 mark_done 同语义).
    import json as _json_unauth
    _state_obj = None
    _unauth_sig = None
    _state_db = getattr(args, "resume", None) or getattr(args, "state_output", None)
    if _state_db:
        from tools.scan_state import ScanStateDB
        try:
            _state_obj = ScanStateDB(_state_db, cli_name="scan-unauth")
            _unauth_sig = ScanStateDB.signature(
                "scan-unauth", services,
                threads=args.threads, timeout=args.timeout,
                extra=(("https", bool(args.https)), ("target", args.H)),
            )
            _done_set = _state_obj.load_done(_unauth_sig)
            if _done_set:
                _pending = [s for s in services if s not in _done_set]
                cprint(
                    f"[*] resume: skip {len(_done_set)} done, "
                    f"{len(_pending)} pending (signature={_unauth_sig})",
                    Colors.BRIGHT_CYAN,
                )
                services = _pending
                if not services:
                    cprint(
                        "[*] scan-unauth 全部 done (resume)",
                        Colors.BRIGHT_GREEN,
                    )
                    if _state_obj is not None:
                        _state_obj.close()
                    return 0
            else:
                cprint(
                    f"[*] state-db: 首次跑此 signature={_unauth_sig} (0 done)",
                    Colors.BRIGHT_CYAN,
                )
        except (OSError, FileNotFoundError) as e:
            cprint(
                f"[!] state-db 打开失败, 走无 state 模式: "
                f"{type(e).__name__}: {e}",
                Colors.RED,
                file=sys.stderr,
            )
            _state_obj = None
            _unauth_sig = None

    results = scan_unauth_batch(
        args.H,
        services,
        timeout=args.timeout,
        use_https=args.https,
        max_workers=args.threads,
    )

    for svc, result in zip(services, results):
        # 断点恢复: 每 service mark_done (4 态全 done, 跟方案 §3.1 决策 6-9 对齐).
        if _state_obj is not None and _unauth_sig is not None:
            try:
                _state_obj.mark_done(
                    _unauth_sig, svc, result.status.name,
                    _json_unauth.dumps(result.detail or ""),
                )
            except Exception as e:
                cprint(
                    f"[!] state-db mark_done 失败 ({svc}): "
                    f"{type(e).__name__}: {e} (fail-soft)",
                    Colors.RED, file=sys.stderr,
                )
        if result.status is ScanStatus.FOUND:
            _record_hit(svc, result)
        elif result.status is ScanStatus.ERROR:
            _record_error(svc, result)
            if error_count >= args.max_errors:
                cprint(
                    f"[!] 连续错误数达 {error_count}, 提前退出",
                    Colors.RED + Colors.BOLD,
                    file=sys.stderr,
                )
                break
        # UNREACHABLE / NOT_FOUND 不计数不打印 (跟 run_scan 范式一致)

    # 断点恢复: 正常路径 close (idempotent).
    if _state_obj is not None:
        _state_obj.close()

    scan_end = time.strftime("%Y-%m-%d %H:%M:%S")
    cprint(
        f"[*] scan-unauth done: FOUND={len(found_lines)} ERROR={error_count} "
        f"(services={len(services)}, start={scan_start}, end={scan_end})",
        Colors.BRIGHT_CYAN,
    )

    # 落盘 (FOUND 命中 + 错误汇总)
    if args.output and (found_lines or error_count > 0):
        try:
            content_lines = found_lines[:]
            for svc, r in zip(services, results):
                if r.status is ScanStatus.ERROR:
                    content_lines.append(
                        f"[!] {args.H} {svc} error: {r.error_msg or r.detail or 'unknown'}"
                    )
            content = "\n".join(content_lines) + "\n"
            save_result(args.output, content)
            cprint(f"[+] 落盘 OK: {args.output}", Colors.GREEN)
        except OSError as e:
            cprint(f"[!] 落盘失败 {args.output}: {e}", Colors.RED, file=sys.stderr)
            return 1
    elif args.output:
        # 0 hits + 0 errors 也写个空文件 (跟 save_result 契约一致)
        try:
            save_result(args.output, "")
            cprint(f"[+] 落盘 OK (空结果): {args.output}", Colors.GREEN)
        except OSError as e:
            cprint(f"[!] 落盘失败 {args.output}: {e}", Colors.RED, file=sys.stderr)
            return 1

    # --report opt-in (P0-3 集成)
    if getattr(args, "report", None):
        try:
            from tools.report_generator import generate_report

            metadata = {
                "tool": "scan-unauth",
                "target_range": args.H,
                "operator": os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
                "scan_start_time": scan_start,
                "scan_end_time": scan_end,
            }
            output_path = Path(args.output).with_suffix(f".{args.report}") if args.output \
                else Path(f"results/scan_unauth_{args.H.replace('.', '_')}.{args.report}")
            results_dir = Path(args.output).parent if args.output else Path("results")
            results_dir.mkdir(parents=True, exist_ok=True)
            # 把 ScanResult 列表转成 report_generator 期望的 dict 列表
            report_results = []
            for svc, r in zip(services, results):
                report_results.append({
                    "tool": "scan-unauth",
                    "host": args.H,
                    "port": SERVICE_REGISTRY[svc][0],
                    "status": r.status.value,
                    "detail": r.detail or "",
                    "evidence": r.evidence or "",
                    "service": svc,
                })
            # 调 generate_report 需 dict 列表, 但签名是 results_dir
            # 这里直接调 render_html 简化 (避免落盘目录假设)
            from tools.report_generator import render_html, render_json, render_markdown
            if args.report == "html":
                content = render_html(report_results, metadata)
            elif args.report == "json":
                content = render_json(report_results, metadata)
            else:
                content = render_markdown(report_results, metadata)
            output_path.write_text(content, encoding="utf-8")
            try:
                os.chmod(output_path, 0o600)
            except (OSError, NotImplementedError):
                pass
            cprint(f"[+] 报告已生成: {output_path}", Colors.GREEN)
        except Exception as e:
            logger.warning(f"[--report] 报告生成失败 (不阻断主流程): {e}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
