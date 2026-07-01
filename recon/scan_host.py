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
  arp   scapy ARP broadcast, LAN only (L2 不跨路由器, 跨 /24 自动退化).
        Windows 需 Npcap + 管理员, Linux/macOS 需 root. /24 一次性批量
        (<2s 出 5 hits, 串行单包 ~30s, 15x 加速).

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
from tools.scan_state import add_resume_args, validate_resume_args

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
        sys.exit(2)
    if not hosts:
        logger.error("CIDR parsed empty: " + segment)
        sys.exit(2)
    return hosts




def _validate_probe_mode(mode):
    """Validate --probe at startup so we fail fast with a single clear error.

    'arp' needs scapy (深层能力 Npcap / root 由 ``scapy_compat.check_runtime``
    在 ``_validate_runtime_args`` 之后, 启动期 pre-check 统一兜底).
    'icmp' needs the system `ping` binary on PATH. 'tcp' / 'auto' 无额外依赖.

    :param mode: the --probe argument ("icmp" / "tcp" / "auto" / "arp")
    :return: (ok, error_msg) — (True, None) when the mode is runnable,
             (False, "reason") when it cannot run
    """
    # arp 走 scapy; 包缺失时给清晰错误让用户去装, 避免运行时 NameError.
    if mode == "arp":
        try:
            import scapy  # noqa: F401
        except ImportError:
            return (False, "ARP 探测需要 scapy 包 (pip install scapy>=2.5). "
                           "Windows 还需 Npcap (https://npcap.com/), Linux/macOS 需 root. "
                           "未装 scapy 时改用 --probe icmp / --probe tcp.")
    # 'auto' 也会走 ICMP 优先路径 (失败回退 TCP), 因此同样需要 ping 可用.
    # 'tcp' 模式不依赖 ICMP, 跳过 ping 检查.
    if mode in ("icmp", "auto"):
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
                             "| auto (icmp + 失败回退 tcp) | arp (LAN only, 需 Npcap)")
    parser.add_argument("--iface",
                        help="arp 模式显式指定 NPF GUID (Windows) / interface 名 (Linux/macOS). "
                             "不传则按目标 IP 路由表自动选 (避免多网卡选错). "
                             "例: --iface \"\\Device\\NPF_{5CBA9DC2-3A95-4876-91D0-6C60EA605FA4}\"")
    parser.add_argument("--tcp-ports", default="80,443,22,3389,8080,8443,21,25,3306",
                        help="tcp / auto 模式下的端口列表 "
                             "(默认常用 web + ssh + db)")
    parser.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                        help="ERROR 累计上限, 达到后停止扫描 "
                             "(默认 " + str(MAX_ERRORS_DEFAULT) + ", 跟 run_scan "
                             "共用同一计数器, 不区分连续 / 间隔)")
    parser.add_argument("--output",
                        help="保存存活主机命中行到文件 "
                             "(每行一条, 文件权限 0600/icacls, "
                             "追加写入, 重跑会累积)")
    parser.add_argument("--no-color", action="store_true",
                        help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量)")
    parser.add_argument("--no-confirm", action="store_true",
                        help="关闭 ICMP 二次确认 (用户验收批次 1 加, 默认开). "
                             "首次 ping exit 0 标 FOUND 后, 默认会再 ping "
                             "一次确认存活, 抗 ARP / NAT / RST 假阳性. "
                             "需要最大吞吐 (e.g. 大段 /16 已知无假阳性环境) "
                             "时加此旁路.")
    parser.add_argument("--report", choices=['html', 'json', 'md'], default=None,
                        help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)')
    parser.add_argument("--quiet", action="store_true",
                        help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
                             "适合 stdout 重定向到文件时使用")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="显示 INFO 进度日志 (scan start / progress / scan complete). "
                             "默认隐藏, 只显示 [+] 命中行 + ERROR/WARNING")
    # 断点恢复 (P1-4 v3.0.1.x): --resume / --state-output 走 helper.
    add_resume_args(parser)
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
    if args.delay > 3600:
        logger.error(
            f"--delay 必须 <= 3600 秒 (传入: {args.delay}, "
            f"过大的 delay 会让单次扫描跑几小时, 没意义)"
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

    save_result() (in tools/result_writer.py) 现在落盘失败时会 re-raise
    OSError (2026-06-29 H1/X1 修), 末尾 ``except OSError: sys.exit(1)`` 据此
    返回 "1=落盘失败"。本启动期检查是 fail-fast 兜底: 在真正开扫前就拦下
    父目录不存在 / 不可写的坏路径 (arg error, exit 2), 让用户少等一整轮扫描。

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

    # Bug #24 修 (2026-07-01): line-buffer reconfigure 在 ``recon/__init__.py``
    # 模块顶部 import 期执行 (console_script ``from recon.scan_host import main``
    # 会触发 recon 包 import, 顺带 reconfigure 子进程 stdout/stderr). 此处不
    # 重复, 保持 main 启动期 idempotent.

    # Idempotent root logger handler attach (直接 ``-m recon.scan_host`` 入口
    # 没有 dispatcher 的 logging_setup, logger.info 会被 silently dropped).
    _ensure_stderr_handler()

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    # state_db 默认 None, 走原 4 态路径 (向下兼容, 0 行为变化).
    validate_resume_args(args)

    # 统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭
    if args.no_color or color.env_disables_color():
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
    # Validate probe mode BEFORE any scan work. arp 走 scapy_compat.check_runtime
    # 在 pre-check 链路 (admin / Npcap / scapy) 统一兜底, 不需要在本函数重复.
    _ok, _err = _validate_probe_mode(args.probe)
    if not _ok:
        print("[!] " + _err, file=sys.stderr)
        sys.exit(2)

    # arp 模式的深层能力 (admin / Npcap) 走 scapy_compat.check_runtime.
    # 非 arp 模式不调, 避免给 icmp/tcp 用户报无关的 Npcap 错.
    if args.probe == "arp":
        from tools.scapy_compat import check_runtime  # 本地 import 避免 icmp/tcp 路径加载 scapy
        _ok2, _err2 = check_runtime(require_l2=True)
        if not _ok2:
            print("[!] ARP 探测前置条件未满足: " + _err2, file=sys.stderr)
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
        return try_host_alive(
            host, timeout=timeout, mode=args.probe, tcp_ports=tcp_ports,
            iface=getattr(args, "iface", None),
            confirm=not args.no_confirm,
        )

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
        # 断点恢复 (P1-4): 启动时校验过互斥, 这里 resume/state_output 二选一.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-host",
        state_extra=(("probe", args.probe), ("tcp_ports", ",".join(str(p) for p in tcp_ports))),
    )

    # 落盘: 写格式化命中行, 每行一条 (与其它 4 个 scan_* 工具对齐;
    # 此前 scan_host 只写裸 IP, 现统一为 formatted line).
    #
    # save_result 内部已经 logger.error 路径无效, 但仍返回成功 (不会抛异常).
    # 用户期望: 落盘失败时整个 CLI 退出码 != 0, 让 shell 脚本能感知.
    # 修 Bug F (2026-06-27): 之前落盘失败 exit 0, 看起来成功实际没写.
    #
    # Bug #21 修 (2026-07-01): 100 线程并发扫描 /24 时, hits 列表按 future
    # 完成时间乱序 (.1, .2, .3, .7, .36, .10 ...). 落盘前按 IP 数值序排好,
    # 用户阅读/工具导入都顺手. key 走 ipaddress.IPv4Address (整数比较),
    # 不是 sorted(str) (str 字典序会让 '10' < '2' 因为 '1' < '2', 导致
    # .1, .10, .100, .125, .2 乱, 必须用数值序). host 非 IPv4 串 (e.g.
    # 子网扫描时未来加入主机名探测) 走 try/except fallback str 字典序.
    import ipaddress as _ipaddr
    def _ip_sort_key(hl):
        # tuple (is_name, ip_int_or_str): 数字 IP 排前, host 名 fallback
        # 排后. is_name=0 时 int 可比, is_name=1 时 str 可比, 不会冲突.
        host = str(hl[0])
        try:
            return (0, _ipaddr.IPv4Address(host)._ip)
        except (ValueError, TypeError):
            return (1, host)
    if args.output and hits:
        hits_sorted = sorted(hits, key=_ip_sort_key)
        try:
            for _host, line in hits_sorted:
                save_result(args.output, line)
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
        logger.info(f"results saved to {args.output} ({len(hits_sorted)} entries, sorted by IP)")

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
                'tool': 'scan-host',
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


if __name__ == "__main__":
    main()