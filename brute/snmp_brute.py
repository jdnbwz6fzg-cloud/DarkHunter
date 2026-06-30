#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File : brute/snmp_brute.py
@Author : 星澄河阮
@Time : 2026/6/29
@脚本说明 :
SNMP community 爆破 (SNMPv2c, UDP 161)

【设计要点】
1. UDP 协议 — 跳过 TCP precheck_port, 走 socket.sendto/recvfrom
2. 不暴露 --users flag (SNMP 协议无 user 概念)
3. --communities 主名, --passwords 保留作 deprecated alias (向后兼容)
4. 不挂 --waf-mode (UDP 不适用 WAF 探测)
5. 4 件套:落盘 save_result + mask_credential / -v opt-in / --quiet / --no-color

【典型使用】
  python snmp_brute.py -H 192.168.88.130 -C wordlists/snmp_default_creds.txt
  python snmp_brute.py -H 192.168.88.130 --communities wordlists/snmp_default_creds.txt -v
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from tools.dict_loader import load_lines
from tools.brute_runner import run_brute
from tools.result_writer import mask_credential, save_result
from tools.login_result import LoginStatus
from setting.color import env_disables_color
from brute.tools.snmp_utils import try_snmp_login

# L3:日志配置走顶层入口(dispatch + 直接运行都幂等)
from darkhunter.logging_setup import configure_root_logger
configure_root_logger()
logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100  # 与 mysql/redis/ssh 对齐


# 优先级 community (10 条 — 公开弱口令惯例, 高频厂商默认)
PRIORITY_COMMUNITY = (
    'public',      # RFC 1157 默认
    'private',     # 写权限默认
    'manager',
    'admin',
    'monitor',
    'mrtg',
    'cisco',
    'snmp',
    'test',
    'guest',
)


def _ensure_stderr_handler() -> None:
    """idempotent basicConfig — 直接运行 + dispatch 模式都不挂重复 handler"""
    root = logging.getLogger()
    if not any(isinstance(h, logging.StreamHandler) and getattr(h, 'stream', None) is sys.stderr
               for h in root.handlers):
        logging.basicConfig(
            level=logging.INFO,
            format="%(message)s",
            stream=sys.stderr,
        )


def _set_log_level(args) -> None:
    """按 --verbose / --quiet / 默认 三档调 root logger level
    - --quiet: CRITICAL (logging.disable)
    - --verbose: INFO
    - 默认: WARNING (只命中 + WARNING/ERROR)
    """
    if args.quiet:
        logging.disable(logging.CRITICAL)
    elif args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    else:
        logging.getLogger().setLevel(logging.WARNING)


def _validate_runtime_args(args):
    """startup 参数校验 (与 scan/redis 对齐, 防止参数静默接受跑出假结果)

    :raises SystemExit(2): 任一参数非法
    """
    if args.threads < 1:
        logger.error(f"--threads 必须 >= 1, 实际 {args.threads}")
        sys.exit(2)
    if args.timeout <= 0:
        logger.error(f"--timeout 必须 > 0, 实际 {args.timeout}")
        sys.exit(2)
    if args.delay < 0:
        logger.error(f"--delay 必须 >= 0, 实际 {args.delay}")
        sys.exit(2)
    if args.max_errors < 1:
        logger.error(f"--max-errors 必须 >= 1, 实际 {args.max_errors}")
        sys.exit(2)
    if not (1 <= args.port <= 65535):
        logger.error(f"--port 必须在 1-65535 之间, 实际 {args.port}")
        sys.exit(2)


def _validate_output_path(path):
    """--output 父目录 pre-check (Round 2 与 redis_brute 对齐)"""
    if path is None:
        return
    parent = Path(path).parent
    if str(parent) and not parent.is_dir():
        logger.error(f"--output 父目录不存在: {parent}")
        sys.exit(2)


def scan_target(host, port, communities, threads=10, timeout=3, delay=0,
                max_errors=MAX_ERRORS_DEFAULT, quiet=False):
    """多线程 SNMP community 爆破, 返 [(host, port, community), ...]

    与 TCP brute 不同:
    - 跳过 precheck_port (UDP 无 connect, precheck_port 是 TCP)
    - community 不是 user, 不暴露 --users
    - delay 节流下放到 worker 入口 (与 mysql 一致)
    """
    # UDP 不预检 (precheck_port 是 TCP), 直接爆破
    ordered = list(dict.fromkeys([*PRIORITY_COMMUNITY, *communities]))

    # task tuple: (host, port, community, timeout, delay) — 5 元 (无 user)
    tasks = [(host, port, comm, timeout, delay) for comm in ordered]

    ret = run_brute(
        try_login=try_snmp_login,
        tasks=tasks,
        threads=threads, max_errors=max_errors,
        host_port_label=f"{host}:{port}/UDP",
        suppress_print=quiet,
    )
    # found 元素是 (host, port, community, timeout, delay), 提取 (host, port, community)
    return [(t[0], t[1], t[2]) for t in ret["found"]]


def build_parser() -> argparse.ArgumentParser:
    """构建 argparse parser (供 darkhunter dispatcher 复用)"""
    epilog = """\
典型使用示例:
  1) 默认内网:  python snmp_brute.py -H 192.168.88.130
  2) 自定义字典: python snmp_brute.py -H 192.168.88.130 -C my_comms.txt
  3) 隐蔽慢速:  python snmp_brute.py -H 192.168.88.130 -t 5 --delay 0.2
  4) 落盘:      python snmp_brute.py -H 192.168.88.130 --output found.txt

注意: SNMP 走 UDP, 命中语义是 community 正确且能读到 sysDescr.0,
不是爆用户密码。空 community 也尝试 (部分 snmpd 允许无认证读)。
"""
    parser = argparse.ArgumentParser(
        description="SNMP community 爆破 (SNMPv2c, UDP, 纯 stdlib)",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-H", "--host", required=True, help="目标 IP")
    parser.add_argument("-p", "--port", type=int, default=161,
                        help="UDP 端口 (默认 161)")
    parser.add_argument("-C", "--communities", default="wordlists/snmp_default_creds.txt",
                        help="community 字典文件 (每行一条, 默认 wordlists/snmp_default_creds.txt)")
    # deprecated alias, 保留兼容 mysql/redis_brute 习惯调用方
    parser.add_argument("--passwords", default=None,
                        help=argparse.SUPPRESS)  # 不暴露, 内部走 -C
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="线程数 (默认 10)")
    parser.add_argument("--timeout", type=int, default=3,
                        help="UDP recv 超时秒数 (默认 3)")
    parser.add_argument("--delay", type=float, default=0,
                        help="每次尝试间隔秒数 (默认 0)")
    parser.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                        help="连续协议错误上限(默认 100)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="显示 INFO 进度日志")
    parser.add_argument("--quiet", action="store_true",
                        help="完全静音")
    parser.add_argument("--no-color", action="store_true",
                        help="禁用 ANSI 颜色")
    parser.add_argument("--output", help="结果输出文件")
    parser.add_argument("--report", choices=["html", "json", "md"], default=None,
                        help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)")
    return parser


def main():
    _ensure_stderr_handler()
    parser = build_parser()
    args = parser.parse_args()

    _set_log_level(args)
    if args.no_color or env_disables_color():
        try:
            from setting.color import set_enabled
            set_enabled(False)
        except ImportError:
            pass

    _validate_runtime_args(args)
    _validate_output_path(args.output)

    # --passwords deprecated alias 兼容
    communities_path = args.passwords if args.passwords else args.communities
    if not Path(communities_path).is_file():
        logger.error(f"community 字典文件不存在: {communities_path}")
        sys.exit(2)

    communities = load_lines(communities_path)
    if not communities:
        logger.error("community 字典为空")
        sys.exit(2)

    found = scan_target(
        args.host, args.port, communities,
        threads=args.threads, timeout=args.timeout,
        delay=args.delay, max_errors=args.max_errors,
        quiet=args.quiet,
    )

    if not found:
        return

    if args.output:
        try:
            for h, p, c in found:
                save_result(args.output, f"{h}:{p}/UDP community:{c}")
            logger.info(f"结果已保存至 {args.output}")
        except OSError as e:
            logger.error(f"落盘失败: {e}")
            sys.exit(1)

    # === --report opt-in: 落盘后生成报告 (P0-3) ===
    if getattr(args, 'report', None):
        try:
            from tools.report_generator import generate_report
            import time as _time  # Path 走文件顶部 from pathlib import Path (P1-3 v2.2.0 修 UnboundLocalError)
            _end_time = _time.strftime('%Y-%m-%d %H:%M:%S')
            _target = getattr(args, 'host', None) or str(args)
            _metadata = {
                'tool': 'snmp-brute',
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