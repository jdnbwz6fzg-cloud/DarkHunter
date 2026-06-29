#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""LAN host aliveness scanner (multi-probe, cross-platform).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 默认 ICMP 扫 /24
  darkhunter recon scan-host -H 192.168.1.0/24

  # ICMP 被防火墙挡时改 TCP
  darkhunter recon scan-host -H 192.168.1.0/24 --probe tcp

  # ICMP 优先 + 失败回退 TCP
  darkhunter recon scan-host -H 10.0.0.1 --probe auto

  # 单主机 TCP 探测 + 落盘
  darkhunter recon scan-host -H 8.8.8.8 --probe tcp --output alive.txt

Probes (--probe):
  icmp  default, system ping. Cross-platform.
  tcp   connect to common ports. Use when ICMP blocked by firewall.
  auto  ICMP first, fall back to TCP on UNREACHABLE.
  arp   stub (requires Npcap + scapy).

走 setting/color 统一颜色开关; --no-color 与 NO_COLOR 环境变量生效。

输出策略 (2026-06-27 改):
  默认       只输出 [+] 命中行, INFO 进度日志 (scan start / progress / scan
             complete) 静音. 适合"我只想看哪些主机活着"的标准用法.
  -v/--verbose  显示 INFO 进度日志 (老行为, 大目标数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打 (适合重定向到文件).
  ERROR/WARNING 永远可见 (除非 --quiet), 异常 / 关键错误不会静默.
"""
from __future__ import annotations
import argparse
import logging
import os
import sys

from recon.common import run_scan
from setting import color
from tools.address_tool import parse
from tools.host_scanner import try_host_alive
from tools.result_writer import save_result

logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 100


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_host``.

    Dispatcher (``darkhunter.py``) 走 ``darkhunter/logging_setup.py`` 装
    StreamHandler, ``-v`` / 默认 INFO 日志能到 stderr. 直接 ``py -3.12 -m
    recon.scan_host`` 走子工具入口时 dispatcher 不会被执行, root logger 没
    handler, ``logger.info(...)`` 被 silently dropped. 这里幂等地补一份
    basicConfig, 让两种入口行为一致.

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


def _resolve_hosts(segment: str) -> list:
    """Parse CIDR / range / single IP / comma-list via tools.address_tool.parse."""
    try:
        hosts = parse(segment)
    except ValueError as e:
        logger.error("CIDR parse failed: " + str(e))
        sys.exit(1)
    if not hosts:
        logger.error("CIDR parsed empty: " + segment)
        sys.exit(1)
    return hosts




def _validate_probe_mode(mode):
    """Validate --probe at startup so we fail fast with a single clear error.

    'arp' is a stub (would 100%% fail for every host); 'icmp' needs the
    system `ping` binary on PATH. 'tcp' and 'auto' have no extra deps.

    :param mode: the --probe argument ("icmp" / "tcp" / "auto" / "arp")
    :return: (ok, error_msg) — (True, None) when the mode is runnable,
             (False, "reason") when it cannot run
    """
    # arp is a stub (would 100%% fail for every host).
    # Validate at startup -> single clear error, exit immediately.
    if mode == "arp":
        try:
            import scapy
        except ImportError:
            return (False, "ARP probe requires Npcap (Windows) or root (Linux) + scapy; not implemented. Use --probe tcp or --probe auto instead.")
    if mode == "icmp":
        import shutil
        if shutil.which("ping") is None:
            return (False, "ping command not found")
    return (True, None)
def _format_hit(host: str, result) -> str:
    """Format a FOUND host line.

    :param host: the alive host that was probed
    :param result: the ScanResult returned by try_host_alive
    :return: formatted hit line, optionally with detail suffix
    """
    detail = f" ({result.detail})" if result.detail else ""
    return f"[+] {host} alive{detail}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="LAN 主机存活扫描 (多探测方式, 跨平台, 仅限授权测试)",
        epilog="示例: scan-host -H 192.168.1.0/24 | scan-host -H 10.0.0.1 --probe auto | scan-host -H 8.8.8.8 --probe tcp",
    )
    parser.add_argument("-H", "--host", required=True,
                        help="目标 CIDR / 范围 / 单 IP / 逗号列表 "
                             "(例: 192.168.1.0/24, 192.168.1.1-192.168.1.254, "
                             "8.8.8.8, 192.168.1.1,192.168.1.2)")
    parser.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                        help="并发线程数 (默认 " + str(THREADS_DEFAULT) + ")")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="单次探测超时秒数 (默认 2)")
    parser.add_argument("--delay", type=float, default=0,
                        help="每次尝试间隔秒数, per-worker jitter "
                             "(默认 0, 推荐 0.05 用于隐蔽扫描)")
    parser.add_argument("--probe", choices=("icmp", "tcp", "auto", "arp"), default="icmp",
                        help="探测方式: icmp (默认) | tcp (无需 ICMP) "
                             "| auto (icmp + 失败回退 tcp) | arp (stub)")
    parser.add_argument("--tcp-ports", default="80,443,22,3389,8080,8443,21,25,3306",
                        help="tcp / auto 模式下的端口列表 "
                             "(默认常用 web + ssh + db)")
    parser.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                        help="连续 ERROR 上限, 达到后停止扫描 "
                             "(默认 " + str(MAX_ERRORS_DEFAULT) + ")")
    parser.add_argument("--output",
                        help="保存存活主机命中行到文件 "
                             "(每行一条, 文件权限 0600/icacls)")
    parser.add_argument("--no-color", action="store_true",
                        help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量)")
    parser.add_argument("--quiet", action="store_true",
                        help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
                             "适合 stdout 重定向到文件时使用")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="显示 INFO 进度日志 (scan start / progress / scan complete). "
                             "默认隐藏, 只显示 [+] 命中行 + ERROR/WARNING")
    return parser


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int/float accepts
    negatives and zero) but that produce silent nonsense at runtime:
      - -t 0 / -t -5  -> ThreadPoolExecutor(max_workers<=0) crashes with
        ValueError deep inside the loop, exit 1 + traceback.
      - --timeout 0 / -1 -> ping / connect get clamped to 0 (probe always
        "times out" instantly), user sees misleading UNREACHABLE everywhere.
      - --delay -1 -> silent no-op (guarded by `if delay > 0`), or worse if
        guard is removed in future.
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


def main():
    """scan-host CLI 入口.

    流程: argparse 解析 → startup validate (-t / --timeout / --delay /
    --max-errors 数值边界) → color/quiet 开关 → 解析 -H → 校验 --probe
    → 解析 --tcp-ports → 自适应 progress 频率 → run_scan → 落盘 (若指定).

    :return: 0 成功 / 1 落盘失败 / 2 参数错.
    """
    parser = build_parser()
    args = parser.parse_args()

    # Idempotent root logger handler attach (直接 ``-m recon.scan_host`` 入口
    # 没有 dispatcher 的 logging_setup, logger.info 会被 silently dropped).
    _ensure_stderr_handler()

    # 统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭
    if args.no_color or os.environ.get("NO_COLOR") is not None:
        color.set_enabled(False)

    # 数值参数 startup validate (修 -t / --timeout / --delay / --max-errors
    # 边界静默接受问题, 见 _validate_runtime_args docstring).
    _validate_runtime_args(args)

    # --output 父目录 pre-check (save_result 内部 swallow 路径错误导致 exit 0,
    # 见 _validate_output_path docstring).
    if args.output:
        _validate_output_path(args.output)

    # --quiet: 静音所有 logger 输出 (not just progress). 不静默的话用户
    # 重定向 stdout 到文件时会看到 stderr 上的 "scan start ..." / "scan
    # complete ..." 噪声, 跟 --quiet 的语义不符.
    if args.quiet:
        logging.disable(logging.CRITICAL)

    # 默认隐藏 INFO 进度日志 (scan start / progress / scan complete), 只输出
    # [+] 命中行 + WARNING/ERROR. 用户主动加 -v/--verbose 打开 INFO 旧行为,
    # 大目标数排查时有用. --quiet 完全静音 (logging.disable 已在上面调过).
    # 用 root logger setLevel (不是 "recon"), 因为 ``python -m recon.scan_host``
    # 入口下当前 __name__ == "__main__", getLogger("recon") 限不到.
    # root 设 WARNING 不会影响 urllib3 / paramiko 等第三方 — 它们默认 WARNING.
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    hosts = _resolve_hosts(args.host)
    # Validate probe mode BEFORE any scan work.
    # arp is a stub when scapy 缺失, 但已装则能跑 (跟"stub"文档不一致,
    # 这是历史遗留: arp 路径实际可用, 文档写 stub 是早期未实现时的描述,
    # 见 _validate_probe_mode 内部 scapy 检查).
    _ok, _err = _validate_probe_mode(args.probe)
    if not _ok:
        print("[!] " + _err, file=sys.stderr)
        sys.exit(2)

    # 解析 --tcp-ports, 失败给清晰错误 (而不是 ValueError traceback)
    # 之前没有 try/except, 用户传 "abc,80" 会抛 uncaught ValueError, 体验差.
    try:
        tcp_ports = tuple(
            int(p.strip())
            for p in args.tcp_ports.split(",")
            if p.strip()
        )
    except ValueError as e:
        logger.error(
            f"--tcp-ports 解析失败: {e} "
            f"(传入: {args.tcp_ports!r}, 期望逗号分隔的整数端口, 例 '80,443,22')"
        )
        sys.exit(2)
    if not tcp_ports:
        logger.error("--tcp-ports 解析为空 (至少需要 1 个端口)")
        sys.exit(2)
    if not all(1 <= p <= 65535 for p in tcp_ports):
        logger.error(
            f"--tcp-ports 含非法端口 (必须在 1-65535): "
            f"{[p for p in tcp_ports if not (1 <= p <= 65535)]}"
        )
        sys.exit(2)

    def probe(host, timeout):
        """Worker probe for run_scan: delegate to try_host_alive.

        :param host: candidate host IP / domain
        :param timeout: per-attempt timeout in seconds
        :return: ScanResult (FOUND / NOT_FOUND / UNREACHABLE / ERROR)
        """
        return try_host_alive(host, timeout=timeout, mode=args.probe, tcp_ports=tcp_ports)

    # 自适应 progress 频率 (跟 scan-port 对齐): 大目标数时降日志噪声,
    # 避免 100+ 行 progress 把少数 [+] 命中淹没.
    # 阈值: ≤50 不打, 50-500 每 50, 500-5000 每 500, ≥5000 (含 /16) 每 2000.
    n_hosts = len(hosts)
    if args.quiet:
        progress_every = 0
    elif n_hosts <= 50:
        progress_every = 0
    elif n_hosts <= 500:
        progress_every = 50
    elif n_hosts <= 5000:
        progress_every = 500
    else:
        progress_every = 2000

    hits = run_scan(
        hosts,
        probe,
        scan_name=f"{args.host} ({len(hosts)} hosts)",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=_format_hit,
        color_hits=not args.no_color,
        progress_every=progress_every,
    )

    # 落盘: 写格式化命中行, 每行一条 (与其它 4 个 scan_* 工具对齐;
    # 此前 scan_host 只写裸 IP, 现统一为 formatted line).
    #
    # save_result 内部已经 logger.error 路径无效, 但仍返回成功 (不会抛异常).
    # 用户期望: 落盘失败时整个 CLI 退出码 != 0, 让 shell 脚本能感知.
    # 修 Bug F (2026-06-27): 之前落盘失败 exit 0, 看起来成功实际没写.
    if args.output and hits:
        try:
            for _host, line in hits:
                save_result(args.output, line)
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
        logger.info(f"results saved to {args.output} ({len(hits)} entries)")


if __name__ == "__main__":
    main()