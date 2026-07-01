#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""UDP port scanner CLI (scapy IP/UDP sr1, with optional SNMP community probe).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 默认 14 个常见 UDP 端口 (53/123/137/138/161/162/500/514/520/.../11211)
  python scan_udp.py -H 192.168.88.66 -t 30

  # 自定义端口列表
  python scan_udp.py -H 192.168.88.66 -p 53,123,161 -t 20 --timeout 3

  # SNMP community probe (在 161 端口额外跑 public/private/manager/...)
  python scan_udp.py -H 192.168.88.66 -p 161 --snmp --timeout 3

  # 落盘命中到文件 (host:port 每行一条)
  python scan_udp.py -H 192.168.88.66 -p 53,161 --output udp_hits.txt

输出策略 (跟 scan-port / scan-subdomain 对齐 5 件套):
  默认       只输出 [+] 命中行 + WARNING/ERROR, INFO 进度日志静音.
  -v/--verbose  显示 INFO 进度日志 (大端口数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打 (适合重定向到文件).
  ERROR/WARNING 永远可见 (除非 --quiet).

退出码契约:
  0  成功 (含 precheck 失败视为正常结束)
  1  落盘失败 (--output 写盘 OSError)
  2  参数错 / scapy 能力缺失 (argparse / _validate_runtime_args /
            scapy_compat.check_runtime / 端口号越界)
  130 由 recon/common.run_scan 处理 (Ctrl+C)

设计要点:
  - 启动期 scapy pre-check 走 ``scapy_compat.check_runtime()`` (跟
    scan_host._validate_probe_mode 行为对齐); 失败 sys.exit(2) 给清晰
    错误, 不浪费一次完整扫描才发现环境不行.
  - 主循环走 ``recon.common.run_scan`` (5 件套已对齐: ThreadPoolExecutor /
    Ctrl+C 干净退出 / 自适应 progress / 颜色 / ERROR 计数).
  - 输出走 ``tools.result_writer.save_result`` (POSIX 0600 + Windows ACL
    收紧 + 凭据遮蔽).
  - 跨 Python 3.8+ 兼容: ``from __future__ import annotations`` +
    ``Optional`` / ``List`` / ``Tuple``, 不用 PEP 604 / 不可用 match/case.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

from recon.common import run_scan
from recon.tools.scan_result import ScanStatus
from recon.tools.snmp_probe import (
    SNMP_COMMUNITY_DEFAULTS,
    try_snmp_community,
)
from recon.tools.udp_scanner import (
    UDP_SERVICE_SIGNATURES,
    try_udp_port,
)
from setting import color
from tools.result_writer import save_result
from tools.scapy_compat import check_runtime

logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 30  # UDP 比 TCP 慢, 30 线程够用, 默认不开太高
TIMEOUT_DEFAULT = 2.0

# 默认 UDP 端口列表 (14 条, 覆盖主流内网探测场景).
# 选 SQL: 走 service_detect / nmap top UDP 端口交集, 加 NTP/TFTP/SNMP/
# NETBIOS/ISAKMP/SYSLOG/RIP/L2TP/RADIUS/SSDP/SIP/MEMCACHED.
# 不需要查文件: UDP 服务列表相对小且稳定, 内置更省事.
DEFAULT_UDP_PORTS: list = [
    53,    # dns
    123,   # ntp
    137,   # netbios-ns
    138,   # netbios-dgm
    161,   # snmp
    162,   # snmp-trap
    500,   # isakmp (IKE)
    514,   # syslog
    520,   # rip
    1701,  # l2tp
    1812,  # radius
    1900,  # ssdp
    5060,  # sip
    11211, # memcached
]


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_udp``.

    跟 scan_subdomain._ensure_stderr_handler 一致: dispatcher
    ``darkhunter.py`` 走 ``darkhunter/logging_setup.py`` 装 StreamHandler;
    直接 ``python recon/scan_udp.py`` 入口 dispatcher 不会执行, root logger
    没 handler, ``logger.info(...)`` 被 silently dropped. 这里幂等地补一份
    basicConfig, 让两种入口行为一致.
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _parse_port_spec(spec: str) -> list:
    """解析 -p/--port 参数为端口列表 (去重保序, 1-65535).

    支持 4 种格式:
        - 单端口:   ``80``
        - 范围:     ``1-1024``
        - 列表:     ``22,80,443``
        - 全部:     ``all``  (= ``1-65535``)

    跟 scan_port._parse_port_spec 行为对齐 (代理复用, 不重复实现).

    :param spec: 用户传入的 -p 字符串
    :return: 去重保序的合法端口列表
    :raises ValueError: 端口格式非法 / 端口号越界 / 范围起始 > 结束
    """
    spec = spec.strip()
    if spec.lower() == "all":
        return list(range(1, 65536))
    if "-" in spec and "," not in spec:
        a, b = spec.split("-", 1)
        start, end = int(a), int(b)
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            raise ValueError("端口范围非法: " + spec)
        return list(range(start, end + 1))
    if "," in spec:
        ports = [int(p) for p in spec.split(",") if p.strip()]
    else:
        ports = [int(spec)]
    if not all(1 <= p <= 65535 for p in ports):
        raise ValueError("端口必须在 1-65535: " + spec)
    return list(dict.fromkeys(ports))


def _resolve_ports(args) -> list:
    """CLI 端口参数 → list[int]; 优先级: -p/--port > 默认字典.

    :param args: argparse 解析后的 Namespace
    :return: 去重保序的端口列表
    :raises ValueError: -p 格式非法
    """
    if args.port is not None:
        return _parse_port_spec(args.port)
    return list(DEFAULT_UDP_PORTS)


def _format_hit(port: int, result, host: str) -> str:
    """Format a FOUND port line.

    默认:           ``[+] {host}:{port} udp:{svc}``
    --snmp 命中时:   同样用 result.detail (snmp:community:sysdescr[:60])
                     直接拼在 host 后面.

    :param port: the open port number
    :param result: ScanResult from try_udp_port (or try_snmp_community)
    :param host: target host
    :return: formatted hit line
    """
    detail = (result.detail or "").strip()
    if detail:
        return f"[+] {host}:{port} {detail}"
    return f"[+] {host}:{port} udp"


def _format_snmp_hit(community: str, result, host: str) -> str:
    """Format a FOUND snmp probe line (separate line type from _format_hit).

    :param community: the community string that succeeded
    :param result: ScanResult from try_snmp_community
    :param host: target host
    :return: formatted snmp hit line, e.g. ``[+] host:161 snmp:public:Linux Router ...``
    """
    detail = (result.detail or "").strip()
    if detail:
        return f"[+] {host}:161 {detail}"
    return f"[+] {host}:161 snmp:{community}"


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args (跟 scan-port 对齐).

    :param args: argparse Namespace (must have threads/timeout/delay/max_errors)
    :raises SystemExit: exit(2) with a clean error message on bad input
    """
    if args.threads < 1:
        logger.error(
            "--threads 必须 >= 1 (传入: %d, "
            "ThreadPoolExecutor 不允许 0/负线程)" % args.threads
        )
        sys.exit(2)
    if args.timeout <= 0:
        logger.error(
            "--timeout 必须 > 0 秒 (传入: %f, "
            "0/负数会让所有 UDP 探测瞬间超时, 没意义)" % args.timeout
        )
        sys.exit(2)
    if args.delay < 0:
        logger.error(
            "--delay 必须 >= 0 (传入: %f, "
            "负数会被 if delay > 0 守卫静默忽略)" % args.delay
        )
        sys.exit(2)
    if args.max_errors < 1:
        logger.error(
            "--max-errors 必须 >= 1 (传入: %d, "
            "0/负数会让首次 ERROR 立即停止扫描)" % args.max_errors
        )
        sys.exit(2)
    # --snmp 强制要求 -p 包含 161 (不在 161 上跑 community probe 没意义).
    # 但 --port all 时隐含包含 161, 这里不强拒, 只在 main() 里 probe 阶段
    # 提示: 161 不在内不发起 SNMP probe.


def _validate_output_path(path: str) -> None:
    """Pre-flight check for --output path; fails fast before scan runs.

    跟 scan-port._validate_output_path 完全一致: save_result swallow
    OSError 导致 exit 0, 这里前置父目录检查给用户清晰错误.

    :param path: --output value (user-supplied file path)
    :raises SystemExit: exit(2) with a clean error if parent dir missing
                        or not writable
    """
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        logger.error("--output 父目录不存在: %s (传入: %r)" % (parent, path))
        sys.exit(2)
    if parent and not os.access(parent, os.W_OK):
        logger.error("--output 父目录不可写: %s (传入: %r)" % (parent, path))
        sys.exit(2)


def build_parser() -> argparse.ArgumentParser:
    """Build argparse parser (跟 scan-port 风格一致).

    :return: parser instance. 让 main() 单独 parse_args() 方便测试和文档生成.
    """
    p = argparse.ArgumentParser(
        description=(
            "UDP 端口扫描 (scapy sr1, 内置 14 个常见 UDP 服务端口, "
            "可选 SNMP community probe, 仅限授权测试)"
        ),
        epilog="示例: python scan_udp.py -H 192.168.88.66 -p 53,123,161 -t 30 --snmp",
    )
    p.add_argument("-H", "--host", required=True, help="目标 IP")
    p.add_argument(
        "-p", "--port", default=None,
        help="端口规格: 单端口 80 | 范围 1-1024 | 列表 22,80,443 | 全部 all. "
             "省略时走内置 14 条常见 UDP 端口 (DEFAULT_UDP_PORTS).",
    )
    p.add_argument(
        "--top", type=int, choices=[14], default=None,
        help="保留 hook 给未来 'top UDP 端口' (目前等价于省略 -p, "
             "用内置 DEFAULT_UDP_PORTS 的 14 条)",
    )
    p.add_argument(
        "-t", "--threads", type=int, default=THREADS_DEFAULT,
        help=f"并发线程数 (默认 {THREADS_DEFAULT}, UDP 比 TCP 慢, "
             "不需要高并发)",
    )
    p.add_argument(
        "--timeout", type=float, default=TIMEOUT_DEFAULT,
        help=f"单次 sr1 超时秒数 (默认 {TIMEOUT_DEFAULT}, UDP 静默需等)",
    )
    p.add_argument(
        "--snmp", action="store_true",
        help="启用 SNMP community probe (对 161 端口额外跑 public/private/"
                 "manager/admin/cisco/monitor, 默认 off)",
    )
    p.add_argument(
        "--snmp-communities", default=None,
        help="覆盖默认 community 列表 (逗号分隔, e.g. 'public,private'). "
             "隐含启用 --snmp.",
    )
    p.add_argument(
        "--delay", type=float, default=0,
        help="每次尝试间隔秒数 (per-worker jitter, 默认 0, 推荐 0.05)",
    )
    p.add_argument(
        "--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
        help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT}, "
             f"跟 run_scan 共用同一计数器)",
    )
    p.add_argument(
        "--no-color", action="store_true",
        help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量). "
             "强制绿色 [+] 命中行变成纯文本",
    )
    p.add_argument(
        "--report", choices=['html', 'json', 'md'], default=None,
        help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)',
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


def main():
    """scan-udp CLI 入口.

    流程: argparse 解析 → _ensure_stderr_handler → 颜色开关 → startup
    pre-check (scapy_compat.check_runtime 走 -p/snmp 启用时) →
    _validate_runtime_args (-t / --timeout / --delay / --max-errors) →
    _resolve_ports → run_scan → --snmp 时额外跑 community probe →
    落盘 (若指定).

    :return: 0 成功 / 1 落盘失败 / 2 参数错 / 130 Ctrl+C.
    """
    args = build_parser().parse_args()

    # Idempotent root logger attach (直接 ``python recon/scan_udp.py`` 入口
    # 不会有 dispatcher 的 logging_setup, logger.info 会被 silently dropped).
    _ensure_stderr_handler()

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
    validate_resume_args(args)

    # 统一颜色开关: --no-color 或 NO_COLOR=1 → 关闭
    if args.no_color or color.env_disables_color():
        color.set_enabled(False)

    # 数值参数 startup validate (跟 scan-port/scan-subdomain 同款)
    _validate_runtime_args(args)

    # --output 父目录 pre-check (save_result swallow path 错必须前置).
    if args.output:
        _validate_output_path(args.output)

    # 解析端口
    try:
        ports = _resolve_ports(args)
    except ValueError as e:
        logger.error("端口参数错误: %s" % e)
        sys.exit(2)
    if not ports:
        logger.error("端口列表为空")
        sys.exit(2)

    # scapy 启动期 pre-check (跟 scan_host._validate_probe_mode 对齐).
    # UDP L3 不需要 L2 ARP, 所以 require_l2=False.
    ok, err = check_runtime(require_l2=False)
    if not ok:
        print("[!] " + err, file=sys.stderr)
        sys.exit(2)

    # 默认隐藏 INFO 进度, --verbose 打开, --quiet 完全静音.
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)
    if args.quiet:
        logging.disable(logging.CRITICAL)

    def probe(port, timeout):
        """Worker probe for run_scan: delegate to try_udp_port.

        :param port: candidate UDP port number
        :param timeout: per-sr1 timeout in seconds
        :return: ScanResult (FOUND=open / NOT_FOUND=closed / UNREACHABLE / ERROR)
        """
        return try_udp_port(args.host, port, timeout)

    # 自适应 progress_every 阈值跟 scan-host/scan-port/scan-subdomain
    # 大致对齐: ≤50 不打, 50-500 每 50, 500-5000 每 500, ≥5000 每 2000.
    # UDP 端口数一般较小 (14/几百), 默认 进 50-500 段.
    n_ports = len(ports)
    if args.quiet:
        progress_every = 0
    elif n_ports <= 50:
        progress_every = 0
    elif n_ports <= 500:
        progress_every = 50
    elif n_ports <= 5000:
        progress_every = 500
    else:
        progress_every = 2000

    hits = run_scan(
        ports,
        probe,
        scan_name=f"{args.host} (udp)",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=lambda p, r: _format_hit(p, r, args.host),
        color_hits=not args.no_color,
        progress_every=progress_every,
        # 断点恢复 (P1-4): UDP 探测慢, resume 价值高.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-udp",
        state_extra=(("snmp", bool(args.snmp)),),
    )

    # --snmp / --snmp-communities: 对 161 端口额外跑 community probe.
    # 早退: 第一个 FOUND 之后不再跑, 节省时间.
    snmp_hits = []
    want_snmp = bool(args.snmp or args.snmp_communities)
    if want_snmp:
        # 解析 community 列表
        if args.snmp_communities:
            comm_list = [c.strip() for c in args.snmp_communities.split(",") if c.strip()]
        else:
            comm_list = list(SNMP_COMMUNITY_DEFAULTS)
        logger.info(
            "[snmp] probing %s community=%d (%s)",
            args.host, len(comm_list), ",".join(comm_list[:3]) + ("..." if len(comm_list) > 3 else ""),
        )
        for comm in comm_list:
            r = try_snmp_community(args.host, community=comm, timeout=args.timeout)
            snmp_hits.append((comm, r))
            if r.status is ScanStatus.FOUND:
                # 早退
                line = _format_snmp_hit(comm, r, args.host)
                if color.enabled and not args.no_color:
                    from setting.color import Colors
                    print(f"{Colors.BRIGHT_GREEN}{line}{Colors.RESET}")
                else:
                    print(line)
                break
        else:
            # 全部试完没 FOUND, 给一条 INFO 提示
            logger.info(
                "[snmp] %s no community matched (tried %d)",
                args.host, len(comm_list),
            )

    # 落盘: UDP hits 写 "host:port detail"; SNMP 命中行 (若有) 单独走.
    # save_result 内部 swallow OSError, 外层 try/except 兜住 → 退出码 1.
    # 跟 scan-port 完全对齐, 落盘格式 "host:port detail" 一行一条.
    if args.output and (hits or snmp_hits):
        try:
            for port, line in hits:
                # line 是 _format_hit 渲染结果 (已带 "[+] " 前缀),
                # 落盘时去掉前缀, 只保留 "host:port detail".
                file_line = line
                if file_line.startswith("[+] "):
                    file_line = file_line[4:]
                save_result(args.output, file_line)
            for comm, r in snmp_hits:
                if r.status is ScanStatus.FOUND:
                    snmp_line = _format_snmp_hit(comm, r, args.host)
                    if snmp_line.startswith("[+] "):
                        snmp_line = snmp_line[4:]
                    save_result(args.output, snmp_line)
                    break  # 只落盘第一个 found 的 community
        except OSError as e:
            logger.error("--output 落盘失败: %s" % e)
            sys.exit(1)
        total_hits = len(hits) + sum(
            1 for _c, r in snmp_hits if r.status is ScanStatus.FOUND
        )
        logger.info(
            "results saved to %s (%d entries)" % (args.output, total_hits)
        )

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
                'tool': 'scan-udp',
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
