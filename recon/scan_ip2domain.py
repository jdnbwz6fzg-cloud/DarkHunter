#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""IP -> domain reverse lookup (PTR + multi-source, no API key required).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 默认 (ptr + shodan InternetDB, 都是无 key)
  python scan_ip2domain.py -H 39.106.36.206
  # → [+] 39.106.36.206 -> xzgl.shuoyuansoft.com,www.xzgl.shuoyuansoft.com [shodan]

  # 单 IP PTR 查询 (退到老行为)
  python scan_ip2domain.py -H 8.8.8.8 --source ptr

  # 多 IP 段 + 落盘
  python scan_ip2domain.py -H 192.168.88.0/24 -t 100 --output found.txt

  # 文件列表 + crt.sh 增强 + 落盘 (-c 兼容 flag, 等价于 --source 追加 crt)
  python scan_ip2domain.py -F ips.txt -c --output result.txt

  # 全源 (ptr + shodan + crt + hackertarget-neighbor)
  python scan_ip2domain.py -H 39.106.36.206 --source ptr,shodan,crt,hackertarget-neighbor

  # 带延迟 (规避 shodan/crt/hackertarget 频率限制, 启用网络源时建议 0.3+)
  python scan_ip2domain.py -H 8.8.8.8 --delay 0.5

  # 逗号分隔多 IP
  python scan_ip2domain.py -H 8.8.8.8,1.1.1.1,192.168.3.1

  # 范围 + 落盘
  python scan_ip2domain.py -H 10.0.0.1-10.0.0.50 -t 50 --output found.txt

走 setting/color 统一颜色开关; --no-color 与 NO_COLOR 环境变量生效。

数据源 (2026-06-27 补强, 全部无 key):
  ptr                  系统 PTR (socket.gethostbyaddr)
  shodan               Shodan InternetDB (https://internetdb.shodan.io/<ip>)
                       返 IP 的 hostnames + 端口 + CPE + CVE (本次救命源)
  crt                  crt.sh 证书透明度日志 (--crt / -c, 默认不启用)
  hackertarget-neighbor  HackerTarget reverseiplookup (邻居 IP 反查, ⚠️ 数据脏,
                       必须独立 source 标签, 不能跟 PTR 混为一谈)

输出策略 (2026-06-27 改, 跟 scan-host / scan-subdomain / scan-port / scan-dir 对齐):
  默认       只输出 [+] 命中行 + WARNING/ERROR, INFO 进度日志
             (scan start / progress / scan complete) 静音.
  -v/--verbose  显示 INFO 进度日志 (大 IP 数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打 (适合重定向到文件).
  ERROR/WARNING 永远可见 (除非 --quiet).

退出码契约 (2026-06-27 改, 跟其它 scan_* 工具对齐):
  0  成功 (含扫描 + 落盘)
  1  落盘失败 (--output 写盘时 OSError)
  2  参数错 (argparse / _validate_runtime_args / _validate_output_path /
            _resolve_targets 校验失败)
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from recon.common import run_scan
from setting import color
from tools.address_tool import parse
from tools.ip2domain_scanner import VALID_SOURCES, try_ip2domain
from tools.result_writer import save_result

logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 50   # crt.sh 频率敏感, 默认 50; 纯 PTR 可提到 200
CRT_TIMEOUT_DEFAULT = 10.0


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_ip2domain``.

    Dispatcher (``darkhunter.py``) 走 ``darkhunter/logging_setup.py`` 装
    StreamHandler, ``-v`` / 默认 INFO 日志能到 stderr. 直接 ``py -3.12 -m
    recon.scan_ip2domain`` 走子工具入口时 dispatcher 不会被执行, root
    logger 没 handler, ``logger.info(...)`` 被 silently dropped. 这里幂等
    地补一份 basicConfig, 让两种入口行为一致.

    Why idempotent: 重复调用会重复装 handler, 同一条日志打两遍. 检查
    ``handlers`` 已存在就跳过, 跟 dispatcher 行为兼容 (它也走同样幂等
    逻辑).
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _resolve_targets(args) -> list[str]:
    """汇总 -H / -F 输入为 IP 列表, 失败 sys.exit(2)

    - -H: 单 IP / CIDR / 范围 / 逗号分隔 (走 address_tool.parse)
    - -F: 文本文件, 每行一个 IP/CIDR/范围 (空行 / # 开头 跳过)
    - 至少二选一

    :return: 去重后的 IP 列表
    """
    targets: list[str] = []
    skipped_lines: int = 0  # R-022: 跳过行计数 (空行 / # / 解析失败)
    if args.host:
        try:
            targets.extend(parse(args.host))
        except ValueError as e:
            logger.error(f"IP/网段解析失败: {e}")
            sys.exit(2)
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            logger.error(f"IP 列表文件不存在: {args.file}")
            sys.exit(2)
        for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                skipped_lines += 1  # R-022: 空行 / 注释行计入跳过
                continue
            try:
                targets.extend(parse(line))
            except ValueError as e:
                logger.warning(f"跳过无法解析的行: {line!r} ({e})")
                skipped_lines += 1  # R-022: 解析失败行计入跳过
    # R-022: summary 报告跳过行 (修复 "跳过行无 summary" 问题)
    if args.file and skipped_lines > 0:
        logger.info(f"[-] 输入文件: {skipped_lines} 行跳过 (空行 / # 注释 / 解析失败)")
    if not targets:
        logger.error("至少需要 -H 或 -F 之一提供 IP 输入")
        sys.exit(2)
    # 去重, 保持顺序
    seen: set[str] = set()
    unique: list[str] = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            unique.append(t)
    # R-022: 解析后去重也报告 (用户可能输入了重复 IP, 给个提示)
    if len(targets) != len(unique):
        logger.info(f"[-] 去重: {len(targets)} → {len(unique)} (剔除 {len(targets) - len(unique)} 重复)")
    return unique


def _format_hit(ip: str, result) -> str:
    """Format a FOUND ip2domain line as "ip -> domains".

    :param ip: the input IP that produced PTR / crt.sh hits
    :param result: the ScanResult returned by try_ip2domain
    :return: formatted hit line including the resolved domains from detail
    """
    return f"[+] {ip} -> {result.detail}"


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int/float accepts
    negatives and zero) but that produce silent nonsense at runtime:
      - -t 0 / -t -5  -> ThreadPoolExecutor(max_workers<=0) crashes with
        ValueError deep inside the loop, exit 1 + traceback.
      - --timeout 0 / -1 -> crt.sh urlopen timeout=0 (probe instantly
        "times out", user sees misleading UNREACHABLE everywhere; PTR via
        gethostbyaddr has no native timeout but logs reference --timeout
        value, so still want to validate).
      - --delay -1 -> silent no-op (guarded by `if delay > 0` in common.py),
        or worse if guard is removed in future.
      - --max-errors 0 / -1 -> first ERROR (or any ERROR) immediately triggers
        abort, producing spurious "consecutive protocol errors" stops.

    :param args: argparse Namespace (must have threads/timeout/delay/max_errors)
    :raises SystemExit: exit(2) with a clean error message on bad input
    """
    if args.threads < 1:
        logger.error(
            f"--threads 必须 >= 1 (传入: {args.threads}, "
            f"ThreadPoolExecutor 不允许 0/负线程)"
        )
        sys.exit(2)
    if args.timeout <= 0:
        logger.error(
            f"--timeout 必须 > 0 秒 (传入: {args.timeout}, "
            f"0/负数会让所有探测瞬间超时, 没意义)"
        )
        sys.exit(2)
    if args.delay < 0:
        logger.error(
            f"--delay 必须 >= 0 (传入: {args.delay}, "
            f"负数会被 if delay > 0 守卫静默忽略)"
        )
        sys.exit(2)
    if args.max_errors < 1:
        logger.error(
            f"--max-errors 必须 >= 1 (传入: {args.max_errors}, "
            f"0/负数会让首次 ERROR 立即停止扫描)"
        )
        sys.exit(2)


def _validate_output_path(path: str) -> None:
    """Pre-flight check for --output path; fails fast before scan runs.

    save_result() (in tools/result_writer.py) swallows FileNotFoundError /
    PermissionError and just logs an ERROR — without re-raising — so a bad
    --output produces a misleading "results saved" INFO line and exit 0.
    Check parent dir existence here so user gets a clean error before doing
    any scan work.

    :param path: --output value (user-supplied file path)
    :raises SystemExit: exit(2) with a clean error if parent dir missing
                        or not writable
    """
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        logger.error(
            f"--output 父目录不存在: {parent} (传入: {path!r})"
        )
        sys.exit(2)
    if parent and not os.access(parent, os.W_OK):
        logger.error(
            f"--output 父目录不可写: {parent} (传入: {path!r})"
        )
        sys.exit(2)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="IP 反查域名 (ptr + shodan / crt / hackertarget-neighbor, 仅限授权测试)",
        epilog="示例: python scan_ip2domain.py -H 8.8.8.8 -c -t 50 --output result.txt",
    )
    p.add_argument("-H", "--host", default=None,
                   help="目标 IP / CIDR / 范围 / 逗号列表 "
                        "(例: 8.8.8.8 / 192.168.88.0/24 / "
                        "10.0.0.1-10.0.0.50 / 8.8.8.8,1.1.1.1)")
    p.add_argument("-F", "--file", default=None, type=os.path.expanduser,
                   help="IP 列表文件 (每行一个 IP/CIDR/范围, "
                        "空行和 # 开头跳过, 支持 ~ 展开)")
    p.add_argument("-c", "--crt", action="store_true",
                   help="[兼容 flag] 启用 crt.sh 证书透明度日志 "
                        "(等价于 --source 追加 crt; 需外网)")
    p.add_argument("--source", default="ptr,shodan",
                   help="数据源, 逗号分隔, 可选: "
                        "ptr / shodan / crt / hackertarget-neighbor "
                        "(默认 'ptr,shodan', 都是无 key); "
                        "-c 自动追加 crt 到列表. "
                        "hackertarget-neighbor 是邻居 IP 反查, 数据脏, "
                        "必须独立使用判断")
    p.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                   help=f"并发线程数 (默认 {THREADS_DEFAULT}, "
                        f"纯 PTR 可加到 200)")
    p.add_argument("--timeout", type=float, default=CRT_TIMEOUT_DEFAULT,
                   help=f"crt.sh 请求超时秒数 "
                        f"(默认 {CRT_TIMEOUT_DEFAULT}, "
                        f"gethostbyaddr 无原生超时)")
    p.add_argument("--delay", type=float, default=0,
                   help="每次尝试间隔秒数 (per-worker jitter, "
                        "默认 0, 启用 -c 时建议 0.3 规避 rate limit)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT}, "
                        f"跟 run_scan 共用同一计数器)")
    p.add_argument("--output", type=os.path.expanduser,
                   help="保存命中结果到文件 (权限 0600, "
                        "格式: ip -> domains, 支持 ~ 展开)")
    p.add_argument("--no-color", action="store_true",
                   help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量). "
                        "强制绿色 [+] 命中行变成纯文本, 适合管道 / 日志归档")
    p.add_argument("--report", choices=['html', 'json', 'md'], default=None,
                   help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)')
    p.add_argument("--quiet", action="store_true",
                   help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
                        "适合 stdout 重定向到文件时使用")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="显示 INFO 进度日志 (scan start / progress / scan complete). "
                        "默认隐藏, 只显示 [+] 命中行 + ERROR/WARNING")
    # 断点恢复 (P1-4 v3.0.1.x): --resume / --state-output 走 helper.
    from tools.scan_state import add_resume_args
    add_resume_args(p)
    return p


def main():
    """scan-ip2domain CLI 入口.

    流程: argparse 解析 → 颜色开关 → 数值参数 startup validate →
    --output 父目录 pre-check → --quiet 静默 + 默认 INFO 隐藏 →
    _resolve_targets (退出码 2 规范化) → 自适应 progress 频率 →
    run_scan → 落盘 (若指定, 失败 exit 1).

    :return: 0 成功 / 1 落盘失败 / 2 参数错.
    """
    args = build_parser().parse_args()

    # Idempotent root logger handler attach (直接 ``-m recon.scan_ip2domain``
    # 入口没有 dispatcher 的 logging_setup, logger.info 会被 silently dropped).
    _ensure_stderr_handler()

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
    validate_resume_args(args)

    # 统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭
    if args.no_color or color.env_disables_color():
        color.set_enabled(False)

    # 数值参数 startup validate (修 Bug A/B/C/E, 见 _validate_runtime_args
    # docstring).
    _validate_runtime_args(args)

    # --output 父目录 pre-check (修 Bug F, save_result 内部 swallow 路径错误
    # 导致 exit 0, 见 _validate_output_path docstring).
    if args.output:
        _validate_output_path(args.output)

    # --quiet: 静音所有 logger 输出 (not just progress). 不静默的话用户
    # 重定向 stdout 到文件时会看到 stderr 上的 "scan start ..." / "scan
    # complete ..." / "results saved ..." 噪声, 跟 --quiet 的语义不符.
    if args.quiet:
        logging.disable(logging.CRITICAL)

    # 默认隐藏 INFO 进度日志 (scan start / progress / scan complete), 只输出
    # [+] 命中行 + WARNING/ERROR. 用户主动加 -v/--verbose 打开 INFO 旧行为,
    # 大 IP 数排查时有用. --quiet 完全静音 (logging.disable 已在上面调过).
    # 用 root logger setLevel (不是 "recon"), 因为 ``python -m recon.scan_ip2domain``
    # 入口下当前 __name__ == "__main__", getLogger("recon") 限不到.
    # root 设 WARNING 不会影响 urllib3 等第三方 — 它们默认 WARNING.
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    ips = _resolve_targets(args)

    # 解析 --source (逗号分隔) + 兼容 -c/--crt (自动追加 crt)
    # 大小写不敏感 (PTR -> ptr, SHODAN -> shodan) 修 Bug L13: 旧实现严格
    # 区分大小写, "PTR" 不在 sources 元组里直接 0 hits. 这里先 lower() 再校验.
    raw_sources: tuple = tuple(
        s.strip().lower() for s in (args.source or "").split(",") if s.strip()
    )
    if args.crt and "crt" not in raw_sources:
        raw_sources = raw_sources + ("crt",)
    # 修 Bug M10 / L14: --source 没在校验, 拼错 ("shodamn") / 大小写错
    # ("PTR" 旧版) / 全空 / 全逗号 (",,,") 都静默 0 hits. 现在按 VALID_SOURCES
    # (从 ip2domain_scanner 导入, 单一来源真相) 白名单校验, 错就 fail-fast
    # exit 2, 不浪费一次扫描.
    unknown: tuple = tuple(s for s in raw_sources if s not in VALID_SOURCES)
    if unknown or not raw_sources:
        bad = ",".join(unknown) if unknown else "(empty)"
        logger.error(
            f"--source 包含未知 / 空值: {bad}; "
            f"可选: {','.join(VALID_SOURCES)}"
        )
        sys.exit(2)
    sources: tuple = raw_sources
    logger.info(
        f"using sources: {','.join(sources) if sources else '(empty)'}"
    )

    def probe(ip, timeout):
        """Worker probe for run_scan: delegate to try_ip2domain.

        :param ip: candidate IP to reverse-lookup
        :param timeout: per-source HTTP timeout seconds (仅 shodan/crt/
                        hackertarget-neighbor 生效; PTR 走系统 resolver 无超时)
        :return: ScanResult (FOUND=PTR/crt/shodan hit / NOT_FOUND=no hit /
                 UNREACHABLE / ERROR)
        """
        return try_ip2domain(ip, timeout=timeout, sources=sources)

    # 自适应 progress 频率 (跟 scan-host/scan-port/scan-dir 对齐):
    # ≤50 不打, 50-500 每 50, 500-5000 每 500, ≥5000 每 2000.
    n_ips = len(ips)
    if args.quiet:
        progress_every = 0
    elif n_ips <= 50:
        progress_every = 0
    elif n_ips <= 500:
        progress_every = 50
    elif n_ips <= 5000:
        progress_every = 500
    else:
        progress_every = 2000

    hits = run_scan(
        ips,
        probe,
        scan_name=f"{len(ips)} IPs (sources={','.join(sources)})",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=_format_hit,
        color_hits=not args.no_color,
        progress_every=progress_every,
        # 断点恢复 (P1-4): 外网 API 调用, 慢且可能限流, resume 价值高.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-ip2domain",
        state_extra=(("source", args.source),),
    )
    # 落盘: 写格式化命中行, 每行一条 (与 scan-host / scan-port / scan-dir 对齐).
    # 修 Bug R 配套: save_result 内部 swallow OSError / PermissionError 仅打
    # logger.error, 不抛异常. 之前落盘失败 exit 0, 看起来成功实际没写.
    # 现外层 try/except 兜住 → 退出码 1, 让 shell 脚本能感知落盘失败.
    if hits and args.output:
        try:
            for _ip, line in hits:
                save_result(args.output, line)
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
        logger.info(f"results saved to {args.output} ({len(hits)} entries)")

    # === --report opt-in: 落盘后生成报告 (P0-3) ===
    if getattr(args, 'report', None):
        try:
            from tools.report_generator import generate_report
            from pathlib import Path
            import time as _time
            _end_time = _time.strftime('%Y-%m-%d %H:%M:%S')
            _target = (
                getattr(args, 'host', None) or
                getattr(args, 'H', None) or
                getattr(args, 'hosts', None) or
                str(args)
            )
            _metadata = {
                'tool': 'scan-ip2domain',
                'target_range': str(_target),
                'operator': os.environ.get('USERNAME') or os.environ.get('USER') or 'unknown',
                'scan_start_time': getattr(args, '_start_time', _end_time),
                'scan_end_time': _end_time,
            }
            _output_path = Path(args.output).with_suffix(f'.{args.report}')
            generate_report(
                results_dir=Path(args.output).parent,
                output_path=_output_path,
                fmt=args.report,
                metadata=_metadata,
            )
            print(f"[+] 报告已生成: {_output_path}")
        except Exception as e:
            logger.warning(f"[--report] 报告生成失败 (不阻断主流程): {e}")

    # 修 Bug M12: 当全部目标都 UNREACHABLE (rate-limited / no PTR / 代理挂),
    # hits 为空且默认 log level WARNING 会把 "scan complete" 进度日志都静
    # 默, 用户看到 exit 0 却不知道发生了什么. 在末尾显式打 warning, 不计入
    # error_count (error_count 语义在 run_scan 内部管, 这里只发日志), 退出
    # 码 0 保持 — 0 hits 不是落盘失败, 是 "跑完了只是没中".
    if not hits:
        logger.warning(
            "0 hits; all targets may be UNREACHABLE "
            "(rate-limited / no PTR / proxy down)"
        )


if __name__ == "__main__":
    main()