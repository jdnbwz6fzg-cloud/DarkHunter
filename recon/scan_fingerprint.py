#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Web application fingerprint scanner (CMS / framework / version + CVE).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 单个目标 (默认 port=80)
  python scan_fingerprint.py -H target.com

  # 单目标 + 自定义端口
  python scan_fingerprint.py -H 192.168.88.66 --port 8080

  # 单目标 + HTTPS
  python scan_fingerprint.py -H target.com --scheme https --port 443

  # 批量 (文件, 每行 host[:port])
  python scan_fingerprint.py -F hosts.txt -t 50

  # 命中后查 CVE (走 tools.cve_match 静态规则)
  python scan_fingerprint.py -H target.com --cve

  # 落盘 (格式: host:port CMS: framework version: X)
  python scan_fingerprint.py -H target.com --output cms.txt

输出策略 (2026-06-28 跟 scan-port / scan-dir 对齐):
  默认       只输出 [+] 命中行 + WARNING/ERROR, INFO 进度日志
             (scan start / progress / scan complete) 静音.
  -v/--verbose  显示 INFO 进度日志 (老行为, 大目标数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打.
  ERROR/WARNING 永远可见 (除非 --quiet).

退出码契约:
  0  成功 (含 precheck 失败视为正常结束)
  1  落盘失败 (--output 写盘时 OSError)
  2  参数错 (argparse / --port 非法 / 主机列表为空)
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import List, Optional

from recon.common import run_scan
from setting import color
from tools.cve_match import lookup as cve_lookup
from tools.result_writer import save_result

logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 50  # urllib 串行发包, 默认 50 线程防被 ban
TIMEOUT_DEFAULT = 5.0


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_fingerprint``.

    同 scan_dir / scan_subdomain 的同款守卫: 走 darkhunter dispatcher 时 handler
    已被 logging_setup 装上; 走直接 ``-m recon.scan_fingerprint`` 时这里补一份.
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _resolve_targets(args) -> List[str]:
    """CLI 主机参数 -> list[str] (host[:port] 格式).

    优先级:
        1. ``-F/--host-file`` 每行一个 host[:port] (支持 # 注释 + 空行跳过)
        2. ``-H/--host`` 单值 (CIDR / 范围 / 单 IP / 域名) + ``--port`` 拼成 host:port

    :param args: argparse 解析后的 Namespace (含 host / host_file / port)
    :return: 去重保序的 target 列表, 每项形如 ``"host:port"`` 或 ``"host"``
    """
    targets: List[str] = []
    if args.host_file:
        try:
            with open(args.host_file, "r", encoding="utf-8-sig", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    targets.append(line)
        except OSError as e:
            logger.error(f"--host-file 读取失败: {e}")
            sys.exit(2)

    if args.host:
        # 单主机支持 4 种格式:
        #   - 单 IP / CIDR / 范围 -> 走 address_tool.parse (含逗号可多段)
        #   - 单域名 (含字母 / - / .) -> 直接当字符串, 不走 parse
        # 区分: 域名至少含 1 个字母; IP/CIDR 全部由数字+./:/-/组成.
        # 不引第三方 IDN/URL 解析, ASCII 域名直接走, 国际化域名 (中文.测试)
        # 留 P1.
        from recon.tools.address_tool import parse
        host_str = args.host.strip()
        if not host_str:
            logger.error("--host 不能为空")
            sys.exit(2)
        # 域名启发式: 至少含 1 个字母
        looks_like_domain = any(c.isalpha() for c in host_str)
        if looks_like_domain:
            # 域名走直通 (跟 scan_dir / scan_subdomain 一致, 不解析成 IP)
            hosts = [host_str]
        else:
            # IP / CIDR / 范围走 address_tool.parse
            try:
                hosts = parse(host_str)
            except ValueError as e:
                logger.error(f"--host 解析失败: {e}")
                sys.exit(2)
        port = args.port or 0
        for h in hosts:
            targets.append(f"{h}:{port}" if port else h)

    if not targets:
        logger.error("主机列表为空 (-H 或 -F 必传一个)")
        sys.exit(2)

    # 去重保序
    seen: set = set()
    out: List[str] = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _split_target(target: str, default_port: int = 80) -> tuple:
    """Split "host:port" -> (host, port). host:port 缺省时 port=default_port.

    :param target: 形如 ``"192.168.88.66:8080"`` 或 ``"example.com"``
    :param default_port: 无 :port 时使用的默认
    :return: (host, port) tuple. port 解析失败时 fallback default.
    """
    if ":" in target:
        host, _, port_str = target.rpartition(":")
        try:
            return host, int(port_str)
        except ValueError:
            return host, default_port
    return target, default_port


def _format_hit(target: str, result, cve_lookup_enabled: bool, cve_lines: list) -> str:
    """Format a FOUND fingerprint line.

    :param target: "host:port" 字符串
    :param result: ScanResult from try_fingerprint
    :param cve_lookup_enabled: 是否已查 CVE (caller 在 probe 后查)
    :param cve_lines: caller 预先查好的 CVE 描述行 list (例: ["[!] CVE: ... HIGH ..."])
    :return: formatted hit line for stdout (含 [+] 命中 + 可选 [!] CVE 行)
    """
    host, port = _split_target(target, default_port=80)
    detail = result.detail or ""
    base = f"[+] {host}:{port}  hit ({detail})"
    if cve_lookup_enabled and cve_lines:
        return base + "\n" + "\n".join(cve_lines)
    return base


def _format_cve_lines(host: str, port: int, service: str, version: str) -> List[str]:
    """查 CVE, 返回格式化后的 [!] 行 list (空 list 表示无 CVE 或 --cve off)."""
    if not version:
        return []
    hits = cve_lookup(service, version)
    if not hits:
        return []
    lines: List[str] = []
    # 只取前 3 条最高严重度 (HIGH 优先), 避免日志噪声
    severity_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    hits_sorted = sorted(
        hits, key=lambda m: severity_rank.get(m.severity, 0), reverse=True,
    )
    for h in hits_sorted[:3]:
        lines.append(f"[!] {host}:{port}  CVE: {h.cve} ({h.severity}) {h.desc}")
    return lines


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args (跟 scan-port 对齐)."""
    if args.threads < 1:
        logger.error(f"--threads 必须 >= 1 (传入: {args.threads})")
        sys.exit(2)
    if args.timeout <= 0:
        logger.error(f"--timeout 必须 > 0 秒 (传入: {args.timeout})")
        sys.exit(2)
    if args.delay < 0:
        logger.error(f"--delay 必须 >= 0 (传入: {args.delay})")
        sys.exit(2)
    if args.max_errors < 1:
        logger.error(f"--max-errors 必须 >= 1 (传入: {args.max_errors})")
        sys.exit(2)
    if args.port is not None and not (0 <= args.port <= 65535):
        logger.error(f"--port 非法: {args.port} (必须 0=auto 或 1-65535)")
        sys.exit(2)


def _validate_output_path(path: str) -> None:
    """Pre-flight check for --output path (跟 scan-port 一致)."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        logger.error(f"--output 父目录不存在: {parent} (传入: {path!r})")
        sys.exit(2)
    if parent and not os.access(parent, os.W_OK):
        logger.error(f"--output 父目录不可写: {parent} (传入: {path!r})")
        sys.exit(2)


def _parse_service_version_from_detail(detail: str) -> tuple:
    """从 ScanResult.detail 解析出 (service, version).

    :param detail: 形如 ``"CMS: RuoYi version: 4.7.4"`` / ``"CMS: WordPress"``.
    :return: (service_name, version_str). 任一缺失时返空字符串.
    """
    if not detail:
        return ("", "")
    # 形如 "CMS: RuoYi version: 4.7.4" / "CMS: WordPress version: 6.2" / "CMS: SpringBoot"
    txt = detail
    if txt.startswith("CMS: "):
        txt = txt[len("CMS: "):]
    # 拆 version
    parts = txt.split(" version: ")
    service = parts[0].strip()
    version = parts[1].strip() if len(parts) > 1 else ""
    return (service, version)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Web 应用指纹识别 (CMS / 框架 / 版本 + CVE 匹配, 仅限授权测试)",
        epilog="示例: python scan_fingerprint.py -H 192.168.88.66 --port 8080 --cve",
    )
    p.add_argument("-H", "--host", default=None,
                   help="目标主机 (IP / 域名 / CIDR / 范围)")
    p.add_argument("--port", type=int, default=80,
                   help="目标端口 (默认 80, --host-file 内 host:port 优先)")
    p.add_argument("--scheme", choices=["http", "https"], default="http",
                   help="URL scheme (默认 http)")
    p.add_argument("-F", "--host-file", default=None,
                   help="主机列表文件 (每行一个 host[:port], "
                        "空行和 # 开头跳过)")
    p.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                   help=f"并发线程数 (默认 {THREADS_DEFAULT}, urllib 串行发包)")
    p.add_argument("--timeout", type=float, default=TIMEOUT_DEFAULT,
                   help=f"单次 HTTP 超时秒 (默认 {TIMEOUT_DEFAULT})")
    p.add_argument("--delay", type=float, default=0,
                   help="每次尝试间隔秒数 (per-worker jitter, 默认 0)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"连续 ERROR 上限 (默认 {MAX_ERRORS_DEFAULT})")
    p.add_argument("--ua", default=None,
                   help="自定义 User-Agent (默认从 wordlists/useragents.dict "
                        "随机选 1 个, 失败回退内置 UA)")
    p.add_argument("--cve", action="store_true",
                   help="命中 CMS 框架后查 CVE (走 tools.cve_match 静态规则)")
    p.add_argument("--output",
                   help="保存命中到文件 (权限 0600, 格式: host:port CMS: framework version: X)")
    p.add_argument("--no-color", action="store_true",
                   help="关闭 ANSI 颜色输出 (NO_COLOR=1 环境变量也生效)")
    p.add_argument("--quiet", action="store_true",
                   help="完全静音所有 logger (连 ERROR 都不打)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="显示 INFO 进度日志 (默认隐藏, 只显示 [+] 命中 + WARNING/ERROR)")
    return p


def main():
    """scan-fingerprint CLI 入口.

    流程: argparse 解析 -> 颜色开关 -> 数值参数 startup validate ->
    --output 父目录 pre-check -> --quiet 静默 logger -> 默认隐藏 INFO ->
    _resolve_targets 主机列表 -> 自适应 progress 频率 -> run_scan (调
    try_fingerprint) -> 可选 CVE 查表 -> 落盘 (若指定, 失败 exit 1).

    :return: 0 成功 / 1 落盘失败 / 2 参数错.
    """
    parser = build_parser()
    args = parser.parse_args()

    # Idempotent root logger handler attach (跟 scan_dir / scan_subdomain 同款).
    _ensure_stderr_handler()

    # 颜色开关
    if args.no_color or os.environ.get("NO_COLOR") is not None:
        color.set_enabled(False)

    # 数值参数 startup validate (跟 scan-port 对齐)
    _validate_runtime_args(args)

    # --output 父目录 pre-check (跟 scan-port 对齐)
    if args.output:
        _validate_output_path(args.output)

    # 默认隐藏 INFO, -v opt-in, --quiet 全静音
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif args.quiet:
        logging.getLogger().setLevel(logging.CRITICAL)
        logging.disable(logging.CRITICAL)
    else:
        logging.getLogger().setLevel(logging.WARNING)

    targets = _resolve_targets(args)

    # 准备 UA (一次性选好, 复用全部 probe)
    from recon.tools.fingerprint_scanner import pick_random_ua
    ua = args.ua or pick_random_ua()

    # 每个 target 是 "host[:port]" 字符串, run_scan 把它当 item 传给 probe
    # 但 probe 实际需要 (host, port, scheme, timeout, ua). 这里包一层 closure.
    def probe(target, timeout):
        """Worker probe for run_scan: delegate to try_fingerprint.

        :param target: "host" or "host:port"
        :param timeout: per-request timeout in seconds
        :return: ScanResult (FOUND=hit CMS / NOT_FOUND / UNREACHABLE / ERROR)
        """
        host, port = _split_target(target, default_port=args.port or 80)
        from recon.tools.fingerprint_scanner import try_fingerprint
        return try_fingerprint(
            host=host, port=port, scheme=args.scheme,
            timeout=timeout, ua=ua,
        )

    n_targets = len(targets)
    if args.quiet:
        progress_every = 0
    elif n_targets <= 20:
        progress_every = 0
    elif n_targets <= 200:
        progress_every = 20
    else:
        progress_every = 100

    # 闭包: format_hit 需要 --cve 信息, 但 run_scan 内部只用 FOUND 那一步.
    # 我们用 lambda 包住 cve_lookup_enabled 和 host/port 解析.
    cve_enabled = bool(args.cve)

    def _fmt(item, result):
        host, port = _split_target(item, default_port=args.port or 80)
        cve_lines: List[str] = []
        if cve_enabled and result.status.name == "FOUND":
            svc, ver = _parse_service_version_from_detail(result.detail or "")
            cve_lines = _format_cve_lines(host, port, svc, ver)
        return _format_hit(item, result, cve_enabled, cve_lines)

    hits = run_scan(
        targets,
        probe,
        scan_name=f"fingerprint:{args.scheme}",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=_fmt,
        color_hits=not args.no_color,
        progress_every=progress_every,
    )

    # 落盘 (若指定, 失败 exit 1)
    if hits and args.output:
        try:
            for _target, _line in hits:
                save_result(args.output, _line)
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
        logger.info(f"results saved to {args.output} ({len(hits)} entries)")


if __name__ == "__main__":
    main()