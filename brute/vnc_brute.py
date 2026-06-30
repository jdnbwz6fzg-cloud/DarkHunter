#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File : vnc_brute.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 :
============================================================================
VNC 弱口令爆破工具 (自写 RFB 3.8 协议, 纯 stdlib, DES challenge)
仅限授权测试使用 — 未经授权对系统进行攻击属违法行为。
============================================================================

【环境要求】
  Python 3.8+
  第三方依赖: pycryptodome (DES; pip install pycryptodome, VNC 协议层用)
  P0 不引外部协议库, RFB 3.8 自写。

【核心特性】
  - 走 RFB 3.8 协议: TCP connect + 版本协商 + VNC Auth (DES challenge)
  - 纯 stdlib (socket + struct), 加上 pycryptodome 的 DES
  - **不挂 WAF 探测** — 短连接握手, TCP 分片无意义
  - **无 --users flag** — VNC 是单 password 模式
  - 4 件套: --output / -v / --quiet / --no-color (与 smb/rdp_brute 一致)

【典型使用】
  1) 默认:           python vnc_brute.py -H 192.168.88.66 -PASS pass.txt
  2) 自定义端口:      python vnc_brute.py -H 88.66 -p 5901 -PASS pass.txt
  3) 慢网:            python vnc_brute.py -H target -t 5 --timeout 10 --delay 0.1
  4) 自动化落盘:      python vnc_brute.py -H 88.66 -PASS pass.txt --output hit.txt
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from tools.dict_loader import load_lines
from tools.net_utils import precheck_port
from tools.brute_runner import run_brute
from tools.result_writer import mask_credential, save_result
from setting.color import env_disables_color

# L3:日志配置走顶层入口 (dispatch + 直接运行都幂等)
from darkhunter.logging_setup import configure_root_logger

configure_root_logger()
logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100

# === 字典优先级 (VNC 是单 password 模式, 无 user) ===
# 实战依据: VNC 服务器厂商默认 (RealVNC/TightVNC/TigerVNC) + 公开弱口令
# 部分 VNC 服务启空密码 (None auth), 我们的 P0 不走 (留 P1 提示)
PRIORITY_PASSES = (
    'password',         # Top 弱口令
    '123456',           # Top 1
    'vnc',              # VNC 厂商默认
    'admin',            # 通用管理员
    '12345',            # Top 数字
    '1234',             # 4 位
    'qwerty',           # 键盘序列
    '12345678',         # 8 位数字
)


def _check_pycryptodome_available() -> None:
    """main() 启动期硬性检查 pycryptodome (DES); 缺失则 sys.exit(2) 提示安装."""
    try:
        from Crypto.Cipher import DES  # noqa: F401
    except ImportError:
        logger.error(
            "VNC 协议层需要 pycryptodome (DES 实现), 当前环境未安装。"
            "请运行: pip install pycryptodome"
        )
        sys.exit(2)


def _validate_runtime_args(args) -> None:
    """startup 参数校验 (与 smb/rdp_brute 对齐)."""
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


def _validate_output_path(path) -> None:
    """--output 父目录 pre-check."""
    if path is None:
        return
    parent = Path(path).parent
    if str(parent) and not parent.is_dir():
        logger.error(f"--output 父目录不存在: {parent}")
        sys.exit(2)


def _ensure_stderr_handler() -> None:
    """idempotent basicConfig — 直接运行 + dispatch 模式都不挂重复 handler."""
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    for stream in (sys.stderr, sys.stdout):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception as e:
            logger.debug(f"stream reconfigure utf-8 failed (codepage stays default): {type(e).__name__}: {e}")
    root = logging.getLogger()
    if not any(isinstance(h, logging.StreamHandler) and getattr(h, 'stream', None) is sys.stderr
               for h in root.handlers):
        logging.basicConfig(
            level=logging.INFO,
            format="%(message)s",
            stream=sys.stderr,
        )


def _set_log_level(args) -> None:
    """按 --verbose / --quiet / 默认 三档调 root logger level."""
    if args.quiet:
        logging.disable(logging.CRITICAL)
    elif args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    else:
        logging.getLogger().setLevel(logging.WARNING)


def _try_vnc_with_delay(host, port, password, timeout, delay):
    """try_vnc_login 的薄包装, VNC 无 user 参数."""
    from brute.tools.vnc_utils import try_vnc_login
    # VNC 是单 password, user 参数填占位 (协议层会忽略)
    return try_vnc_login(host, port, "n/a", password, timeout=timeout, delay=delay)


def scan_target(host, port, passwords, threads=10, timeout=5, delay=0,
                max_errors=MAX_ERRORS_DEFAULT, quiet=False):
    """多线程爆破单个目标, 返回 [(host, port, password), ...] (走通用 run_brute).

    VNC 是单 password 模式, 无 user 维度; task tuple = (host, port, pwd, timeout, delay) 5 元
    (跟 redis_brute 一致; run_brute 接受任意 tuple 形状, 透传给 try_login 即可).
    """
    if not precheck_port(host, port, timeout=timeout):
        logger.error(f"[-] {host}:{port} 端口不可达或未开放")
        return []

    ordered = list(PRIORITY_PASSES) + [p for p in passwords if p not in PRIORITY_PASSES]

    # task tuple: (host, port, pwd, timeout, delay) — 5 元 (VNC 无 user)
    tasks = [(host, port, pwd, timeout, delay) for pwd in ordered]

    def _submit_login(h, p, pw, t, d):
        return _try_vnc_with_delay(h, p, pw, t, d)

    ret = run_brute(
        try_login=_submit_login,
        tasks=tasks,
        threads=threads, max_errors=max_errors,
        host_port_label=f"{host}:{port}",
        suppress_print=quiet,
    )
    # found 元素是 (host, port, pwd, timeout, delay), 提取 (host, port, pwd)
    return [(t[0], t[1], t[2]) for t in ret["found"]]


def build_parser() -> argparse.ArgumentParser:
    """构建 argparse parser (供 darkhunter dispatcher 复用, --help 自动彩色渲染).

    注意: vnc-brute **不暴露 --waf-mode / --no-split-handshake** (短连接, WAF 探测无意义)
          且 **不暴露 --users** (VNC 单 password 模式, 没有 username).
    """
    parser = argparse.ArgumentParser(
        prog="vnc-brute",
        description="VNC 弱口令爆破工具 (自写 RFB 3.8 协议 + DES challenge, 仅限授权测试)",
        epilog=(
            "示例 (推荐配置):\n"
            "  1) 默认:           python vnc_brute.py -H 192.168.88.66 -PASS pass.txt\n"
            "  2) 自定义端口:      python vnc_brute.py -H 88.66 -p 5901 -PASS pass.txt\n"
            "  3) 慢网:            python vnc_brute.py -H target -t 5 --timeout 10 --delay 0.1\n"
            "  4) 自动化落盘:      python vnc_brute.py -H 88.66 -PASS pass.txt --output hit.txt"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-H", "--host", required=True, help="目标 IP")
    parser.add_argument("-p", "--port", type=int, default=5900,
                        help="VNC 端口 (默认 5900; 多个 VNC 客户端常用 5900/5901/5902)")
    parser.add_argument("-PASS", "--passwords", default="passwd.txt",
                        help="密码字典文件 (VNC 是单 password 模式, 无 --users)")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="并发线程数 (默认 10; 内网 20 推荐, 短连接)")
    parser.add_argument("--timeout", type=int, default=5,
                        help="连接超时秒数 (默认 5; VNC 短握手 1-3s 足够)")
    parser.add_argument("--delay", type=float, default=0,
                        help="每次尝试间隔秒数 (默认 0; 推荐 0.1 防 fail2ban)")
    parser.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                        help=f"连续协议错误上限 (默认 {MAX_ERRORS_DEFAULT})")
    # 注意: 不暴露 --waf-mode / --no-split-handshake (短连接握手, WAF 探测无意义)
    # 注意: 不暴露 --users (VNC 单 password, 没有 user 概念)
    parser.add_argument("--output", help="保存发现的弱口令到文件 (POSIX 0600 / Windows icacls)")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示 INFO 进度日志")
    parser.add_argument("--quiet", action="store_true", help="完全静音 (logging.disable CRITICAL)")
    parser.add_argument("--no-color", action="store_true",
                        help="关闭 ANSI 颜色 (也可通过 NO_COLOR=1 环境变量)")
    parser.add_argument("--report", choices=["html", "json", "md"], default=None,
                        help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)")
    return parser


def main() -> int:
    """CLI 入口.

    :return: 退出码 (0 成功/无命中, 1 落盘错, 2 参数错/缺依赖).
    """
    _ensure_stderr_handler()
    parser = build_parser()
    args = parser.parse_args()

    if args.no_color or env_disables_color():
        try:
            from setting.color import set_enabled
            set_enabled(False)
        except Exception as e:
            logger.debug(f"setting.color.set_enabled(False) failed (color stays default): {type(e).__name__}: {e}")

    _set_log_level(args)
    _validate_runtime_args(args)
    _validate_output_path(args.output)

    # pycryptodome 启动期硬性检查 (DES 必需)
    _check_pycryptodome_available()

    if not Path(args.passwords).is_file():
        logger.error(f"密码字典文件不存在: {args.passwords}")
        sys.exit(2)

    passwords = load_lines(args.passwords)
    if not passwords:
        logger.error("密码字典为空或不存在")
        sys.exit(2)

    found = scan_target(
        args.host, args.port, passwords,
        threads=args.threads, timeout=args.timeout,
        delay=args.delay, max_errors=args.max_errors,
        quiet=args.quiet,
    )

    if found and args.output:
        try:
            for h, p, pwd in found:
                save_result(args.output, f"{h}:{p} 密码: {mask_credential(pwd)}")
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
                'tool': 'vnc-brute',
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

    return 0


if __name__ == "__main__":
    sys.exit(main())
