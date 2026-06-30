#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/mongodb_brute.py
@Author  : 星澄河阮
@Time    : 2026/6/29
@脚本说明 :
MongoDB 弱口令爆破工具(自写 OP_MSG 协议 + SCRAM-SHA-1, 仅限授权测试)。

【Phase 1 — 2026-06-29 内网爆破协议补全】
1. 协议层: brute/tools/mongodb_utils.try_mongodb_login (自写 OP_MSG + SCRAM-SHA-1)
2. 字典格式: TSV user<TAB>pass
3. WAF opt-in 分片: P0 Mongo 协议层尚未实现分片, 只做探测
4. 4 件套: 落盘 save_result / -v / --quiet / --no-color

【典型使用】
  python mongodb_brute.py -H 192.168.88.66 -C wordlists/mongodb_default_creds.txt -t 10
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path
from typing import Iterable

from tools.net_utils import precheck_port
from tools.brute_runner import run_brute
from tools.result_writer import mask_credential, save_result
from setting.color import env_disables_color

from brute.tools.mongodb_utils import try_mongodb_login
from brute.tools.login_result import LoginStatus
from brute.tools.waf_detect import WafMode, probe_waf, prompt_user_waf_mode

# L3:日志配置走顶层入口
from darkhunter.logging_setup import configure_root_logger
configure_root_logger()
logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100

PRIORITY_USERS = (
    'admin',           # MongoDB 默认 root (admin 库)
    'root',            # 通用管理员
    'test',            # 测试
    'mongo',           # 简化
    'mongodb',         # 简化
    'user',            # 通用
    'guest',           # 访客
    'backup',          # 备份
)
PRIORITY_PASSES = (
    '',                # 空密码
    'admin',           # 同名
    'root',
    '123456',
    'password',
    'test',
    '12345678',
    'qwerty',
    'abc123',
    '654321',
    'mongo',           # 厂商默认
    'mongo123',        # 弱化默认
)


def _load_user_pass_tsv(path: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    p = Path(path)
    if not p.is_file():
        logger.error(f"凭据字典不存在: {path}")
        return out
    try:
        raw = p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as e:
        logger.error(f"读取凭据字典失败: {e}")
        return out
    for line in raw.splitlines():
        line = line.rstrip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        user, pwd = parts[0].strip(), parts[1].strip()
        if user and pwd is not None:
            out.append((user, pwd))
    return out


def _expand_creds(creds: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    creds_list = list(creds)
    ordered = []
    seen = set()
    for u in PRIORITY_USERS:
        for p in PRIORITY_PASSES:
            ordered.append((u, p))
            seen.add((u, p))
    for u, p in creds_list:
        if (u, p) not in seen:
            ordered.append((u, p))
            seen.add((u, p))
    return ordered


def _validate_runtime_args(args):
    if args.threads < 1:
        logger.error(f"--threads 必须 ≥ 1, 实际 {args.threads}")
        sys.exit(2)
    if args.timeout <= 0:
        logger.error(f"--timeout 必须 > 0, 实际 {args.timeout}")
        sys.exit(2)
    if args.delay < 0:
        logger.error(f"--delay 必须 ≥ 0, 实际 {args.delay}")
        sys.exit(2)
    if args.max_errors < 1:
        logger.error(f"--max-errors 必须 ≥ 1, 实际 {args.max_errors}")
        sys.exit(2)


def _validate_output_path(path):
    if path is None:
        return
    parent = Path(path).parent
    if str(parent) and not parent.is_dir():
        logger.error(f"--output 父目录不存在: {parent}")
        sys.exit(2)


def _ensure_stderr_handler():
    root = logging.getLogger()
    if not any(isinstance(h, logging.StreamHandler) and getattr(h, 'stream', None) is sys.stderr
               for h in root.handlers):
        logging.basicConfig(
            level=logging.INFO,
            format="%(message)s",
            stream=sys.stderr,
        )


def _set_log_level(args):
    if args.quiet:
        logging.disable(logging.CRITICAL)
    elif args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    else:
        logging.getLogger().setLevel(logging.WARNING)


def _resolve_waf_mode(args, host, port, timeout):
    if args.no_split_handshake:
        logger.info("[] --no-split-handshake (alias) 强制禁用 TCP 分片")
        return False
    if args.waf_mode == "off":
        logger.info("[] --waf-mode off 禁用 TCP 分片")
        return False
    if args.waf_mode == "on":
        logger.info("[+] --waf-mode on 强制启用 TCP 分片 (Mongo P0 分片尚未实现)")
        return True
    logger.info("[*] --waf-mode auto, 开始 WAF 探测...")
    try:
        result = probe_waf(host, port, protocol="mongo", timeout=timeout)
    except Exception as e:
        logger.warning(f"[!] WAF 探测失败: {type(e).__name__}: {e}, 默认禁用分片")
        return False
    if result.detected is True:
        logger.info(f"[+] WAF 探测命中: {result.reason}, 启用 TCP 分片 (Mongo P0 分片尚未实现)")
        return True
    if result.detected is False:
        logger.info(f"[] WAF 探测未命中: {result.reason}, 禁用 TCP 分片")
        return False
    logger.warning(f"[!] {result.reason}")
    user_mode = prompt_user_waf_mode(result)
    if user_mode == WafMode.ON:
        return True
    return False


def scan_target(host, port, creds, threads=10, timeout=3, delay=0,
                max_errors=MAX_ERRORS_DEFAULT, quiet=False):
    if not precheck_port(host, port, timeout=timeout):
        logger.error(f"[-] {host}:{port} 端口不可达或未开放")
        return []
    ordered = _expand_creds(creds)
    tasks = [(host, port, user, pwd, timeout, delay) for user, pwd in ordered]
    ret = run_brute(
        try_login=try_mongodb_login,
        tasks=tasks,
        threads=threads, max_errors=max_errors,
        host_port_label=f"{host}:{port}",
        suppress_print=quiet,
    )
    return [(t[2], t[3]) for t in ret["found"]]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="MongoDB 弱口令爆破工具 (自写 OP_MSG + SCRAM-SHA-1, 仅限授权测试)",
        epilog=(
            "示例:\n"
            "  1) 默认:           python mongodb_brute.py -H 192.168.88.66 -C wordlists/mongodb_default_creds.txt -t 10\n"
            "  2) 内网高速:        python mongodb_brute.py -H 192.168.88.66 -C wordlists/mongodb_default_creds.txt -t 20 --no-split-handshake\n"
            "  3) 生产隐蔽:        python mongodb_brute.py -H target.com -C wordlists/mongodb_default_creds.txt -t 5 --delay 0.2\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-H", "--host", required=True, help="目标 IP")
    parser.add_argument("-p", "--port", type=int, default=27017, help="MongoDB 端口 (默认 27017)")
    parser.add_argument("-C", "--creds", default="wordlists/mongodb_default_creds.txt",
                        help="TSV 凭据字典 (user<TAB>pass, 默认 wordlists/mongodb_default_creds.txt)")
    parser.add_argument("-t", "--threads", type=int, default=10, help="并发线程数 (默认 10)")
    parser.add_argument("--timeout", type=int, default=3, help="连接超时秒数 (默认 3)")
    parser.add_argument("--delay", type=float, default=0, help="每次尝试间隔秒数 (默认 0)")
    parser.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                        help=f"连续协议错误上限(默认 {MAX_ERRORS_DEFAULT})")
    parser.add_argument("--no-split-handshake", action="store_true",
                        help="handshake 阶段不分片 (WAF Round alias, 强制 off)")
    parser.add_argument("--waf-mode", choices=["auto", "on", "off"], default="auto",
                        help="WAF 探测模式 (auto/on/off, 默认 auto)")
    parser.add_argument("--output", help="保存发现的弱口令到文件 (权限 0600)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="显示 INFO 进度日志 (默认隐藏)")
    parser.add_argument("--quiet", action="store_true",
                        help="完全静音 (logging.disable CRITICAL)")
    parser.add_argument("--no-color", action="store_true",
                        help="关闭 ANSI 颜色 (也可通过 NO_COLOR=1 环境变量)")
    parser.add_argument("--report", choices=["html", "json", "md"], default=None,
                        help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)")
    return parser


def main():
    _ensure_stderr_handler()
    parser = build_parser()
    args = parser.parse_args()

    _set_log_level(args)
    if args.no_color or env_disables_color():
        from setting.color import set_enabled
        set_enabled(False)

    _validate_runtime_args(args)
    _validate_output_path(args.output)

    if not Path(args.creds).is_file():
        logger.error(f"凭据字典文件不存在: {args.creds}")
        sys.exit(2)

    creds = _load_user_pass_tsv(args.creds)
    if not creds:
        logger.error("凭据字典为空或无有效行 (要求 user<TAB>pass)")
        sys.exit(2)

    _resolve_waf_mode(args, args.host, args.port, args.timeout)

    found = scan_target(
        args.host, args.port, creds,
        threads=args.threads, timeout=args.timeout,
        delay=args.delay, max_errors=args.max_errors,
        quiet=args.quiet,
    )

    if not found:
        logger.info("未发现弱口令")
        return

    if args.output:
        try:
            for u, p in found:
                save_result(args.output, f"{args.host}:{args.port} 用户名:{u} 密码:{mask_credential(p)}")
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
                'tool': 'mongodb-brute',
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
