#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/web_vuln_scan.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明:
Web 应用漏洞扫描工具 (12 大类, Vulinbox preset 验证目标).

【特性】
- VulnResult 4 态 (FOUND/SUSPECTED/SAFE/ERROR) - 见 brute/tools/vuln_result.py
- 12 个协议层 utils 在 brute/tools/, 本脚本只做 CLI + 主循环 + 落盘
- 黑盒 fuzz (用户给 URL + 参数) + Vulinbox preset 验证脚本独立 (verify_web_vuln_vulinbox.py)
- 跟 web-brute 完全对齐 4 件套 (落盘 / -v / Ctrl+C / 4 态)
- WAF opt-in (--probe-rate-limit / --waf-mode)
- 退出码 0 (完成) / 1 (落盘失败) / 2 (参数错), 与所有现有 brute 对齐

【典型使用】
  # 黑盒扫描: SQL 注入
  python web_vuln_scan.py -T http://target.com \\
      --path /user/id --method GET --param id --vuln-type sql -t 5

  # 批量漏洞类型
  python web_vuln_scan.py -T http://target.com \\
      --vuln-type sql,xss,ssrf -t 3 --delay 0.1

  # dry-run (只打印 payload, 不实际发请求, 用于自检)
  python web_vuln_scan.py -T http://127.0.0.1:9909 --vuln-type sql --dry-run

【12 个 utils 懒加载】
- sqli/xss/ssrf/cmdi/ssti/deser/shiro/jwt/upload/authbypass/crypto/sensitive
- 实际 scan 时才 import (--dry-run 不需要), 缺 utils 时打 warning 仍能跑 -h
"""
from __future__ import annotations

import argparse
import logging
import os
import random
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

from tools.result_writer import save_result
from setting.color import env_disables_color  # codereview M1: NO_COLOR 走 baseline 统一接口


def _parse_target_url(target: str) -> dict:
    """解析 target URL 为 dict (P3 B-017 fix: urlparse 重复 5 次抽 helper + scheme 检测统一).

    :param target: 形如 "http://host:port/path" 的 URL
    :return: {"scheme": "http|https", "hostname": "...", "port": int, "path": "..."}
    :raises ValueError: scheme 不是 http/https 时
    """
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"target 必须是 http:// 或 https:// ({target})")
    default_port = 443 if parsed.scheme == "https" else 80
    return {
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "port": parsed.port or default_port,
        "path": parsed.path,
    }
from tools.dict_loader import (
    PATH_SQLI_PAYLOADS, PATH_XSS_PAYLOADS, PATH_SSRF_TARGETS,
    PATH_CMDI_PAYLOADS, PATH_SSTI_PAYLOADS, PATH_DESER_PAYLOADS,
    PATH_DESER_EXPLOITS, PATH_SHIRO_KEYS, PATH_UPLOAD_PAYLOADS,
    PATH_CRYPTO_JS_LIBS, load_payload_list,
)

# === 关键: 先 import brute.tools 触发 _LOCAL 双注册 ===
# 否则 `from tools.vuln_result import ...` 会走 sys.path 找 brute/tools/vuln_result.py
# 创建独立 module 对象, 跟 subagent 写的 utils 用 `from .vuln_result import` 解析到的
# 不是同一个 module, isinstance 检查会失败.
import brute.tools  # noqa: F401
from tools.vuln_result import VulnStatus, VulnResult

# L3:日志配置走顶层入口 (dispatch + 直接运行都幂等)
from darkhunter.logging_setup import configure_root_logger
configure_root_logger()
logger = logging.getLogger(__name__)


def _ensure_stderr_handler() -> None:
    """强制 UTF-8 stderr/stdout (Windows 11 CN PowerShell GBK 兜底).

    Round 5 抽函数: 跟 web-brute _ensure_stderr_handler 对齐, 便于测试和复用。
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        # Python 3.7 之前无 reconfigure, 或 sys 已关闭
        pass


# ============================================================
# WAF Round 6: 探测 (主动 OPTIONS) + opt-in 收敛
# ============================================================
def _probe_rate_limit(host: str, port: int, target: str, timeout: float = 3.0) -> float:
    """主动探测 WAF / rate-limit (发 OPTIONS 请求, 识别 HTTP 429).

    :param host: 目标主机
    :param port: 目标端口
    :param target: 完整 URL (用于组装 OPTIONS 请求)
    :param timeout: 单次探测超时秒数
    :return: 建议的 delay 秒数 (0 = 未探测到限速)
    :raises Exception: 探测失败 (网络 / DNS / 协议), 留给调用方 fallback

    【Round 6 决策依据】
    web 漏洞扫描 (跟 web-brute 一样): WAF 在 HTTP 层 (CloudFlare/AWS WAF),
    不在 TCP 层. socket_split 不适用; 改用 OPTIONS 探测 rate limit.
    默认 opt-out (--probe-rate-limit flag 显式开), 因为:
    - 漏洞扫描单次 payload 数较少 (12 utils × 30-50 payload = 360-600)
    - 探测本身增加 5 次请求 + 引入编码错风险
    - 用户通常已知目标 WAF 状态
    """
    import urllib3
    http = urllib3.PoolManager(timeout=timeout)
    rate_limited_count = 0
    for i in range(RATE_LIMIT_PROBE_COUNT):
        try:
            r = http.request("OPTIONS", target)
            if r.status == 429:
                rate_limited_count += 1
            elif r.status >= 500:
                # 5xx 可能是 WAF 拦截前的过渡态, 视为限速信号
                rate_limited_count += 1
        except Exception as e:
            # 单次失败不中断, 让 5 次探测跑完
            logger.debug(f"rate-limit probe single fail: {type(e).__name__}: {e}")
            continue
    if rate_limited_count >= 3:
        # 5 次中 >= 3 次限速 → 探测到 rate limit
        return RATE_LIMIT_DEFAULT_DELAY
    return 0.0


def _resolve_delay(args_delay: float, opt_in: bool, probe_result: float) -> float:
    """解析最终 delay: 用户显式 > opt-in skip > 探测结果.

    :param args_delay: 用户 --delay 值
    :param opt_in: --probe-rate-limit 是否开
    :param probe_result: _probe_rate_limit 返回值
    :return: 最终 delay 秒数
    """
    if args_delay > 0:
        # 用户显式 --delay, 最高优先级
        return args_delay
    if not opt_in:
        # 用户未 opt-in 探测, 跳过
        return 0.0
    # opt-in + 探测结果
    return probe_result


# 顶层调用 (跟 web-brute 一致)
_ensure_stderr_handler()

MAX_ERRORS_DEFAULT = 100

# === WAF Round 6: 探测常量 (跟 web-brute 完全对齐) ===
RATE_LIMIT_PROBE_COUNT = 5
RATE_LIMIT_DEFAULT_DELAY = 1.0

# === 12 个漏洞类型 + 默认 payload 字典映射 ===
SUPPORTED_VULN_TYPES = (
    "sql", "xss", "ssrf", "cmdi", "ssti", "deser",
    "shiro", "jwt", "upload", "authbypass", "crypto", "sensitive",
)

VULN_TYPE_TO_PAYLOAD_PATH = {
    # 需要 payload 文件的 (其余用内置列表)
    "sql":      PATH_SQLI_PAYLOADS,
    "xss":      PATH_XSS_PAYLOADS,
    "ssrf":     PATH_SSRF_TARGETS,
    "cmdi":     PATH_CMDI_PAYLOADS,
    "ssti":     PATH_SSTI_PAYLOADS,
    # deser: 默认走 marker (PATH_DESER_PAYLOADS), --exploit on 才切到 exploit 字典
    # 实际选择由 load_payloads(根据 args.exploit)决定
    "deser":    None,  # placeholder, 由 load_payloads 解析
    "shiro":    PATH_SHIRO_KEYS,
    "upload":   PATH_UPLOAD_PAYLOADS,
    "crypto":   PATH_CRYPTO_JS_LIBS,
    # jwt / authbypass / sensitive 用内置逻辑 (jwt: 内置弱密钥列表;
    # authbypass: 路径枚举; sensitive: 跟 scan-dir 复用)
}

# 12 个 detect 函数名 (subagent 实现, lazy import 用)
# 注意: module 字段必须跟实际文件名一致 (sqli vs sql, auth_bypass vs authbypass)
_DETECT_FUNCTIONS = {
    "sql":         ("sqli_utils",        "detect_sqli"),
    "xss":         ("xss_utils",         "detect_xss"),
    "ssrf":        ("ssrf_utils",        "detect_ssrf"),
    "cmdi":        ("cmdi_utils",        "detect_cmdi"),
    "ssti":        ("ssti_utils",        "detect_ssti"),
    "deser":       ("deser_utils",       "detect_deser"),
    "shiro":       ("shiro_utils",       "detect_shiro"),
    "jwt":         ("jwt_utils",         "detect_jwt"),
    "upload":      ("upload_utils",      "detect_upload"),
    "authbypass":  ("auth_bypass_utils", "detect_auth_bypass"),
    "crypto":      ("crypto_utils",      "detect_crypto_form"),
    "sensitive":   ("sensitive_utils",   "detect_sensitive"),
}


# ============================================================
# argparse (与 web-brute 对齐的 4 件套)
# ============================================================
def build_parser() -> argparse.ArgumentParser:
    """构造 argparse (--target / --vuln-type / --threads / -v / --quiet / --no-color 等)."""
    p = argparse.ArgumentParser(
        prog="web-vuln-scan",
        description="Web 应用漏洞扫描 (12 类型: SQL/XSS/SSRF/CMDi/SSTI/deser/Shiro/JWT/upload/auth-bypass/crypto/sensitive)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""典型用例:
  # SQL 注入 (单类型, 直连基线)
  %(prog)s -T http://target.com --path /user/id --method GET --param id --vuln-type sql -t 5
  # 多类型 (sql + xss + ssrf, 内网高速)
  %(prog)s -T http://target.com --vuln-type sql,xss,ssrf -t 10 --delay 0
  # 全类型扫描 (生产隐蔽, 低速 + 随机 jitter)
  %(prog)s -T http://target.com --vuln-type all -t 2 --delay 0.5
  # WAF 探测 (先 OPTIONS 探测 rate-limit, 再扫)
  %(prog)s -T http://target.com --vuln-type sql --probe-rate-limit --waf-mode auto -t 3
  # dry-run (只打印 payload 不发请求, 自检用)
  %(prog)s -T http://127.0.0.1:9909 --vuln-type sql --dry-run

并发与节流场景:
  场景 1 (直连基线)     : -t 5  --delay 0    (内网/已确认无 WAF, 单次 49 payload ≈ 2-3s)
  场景 2 (内网高速)     : -t 10 --delay 0    (内网高吞吐, 易被服务端 vcode/error 限速)
  场景 3 (生产隐蔽)     : -t 2  --delay 0.5  (公网低速, 随机 jitter 防模式识别)
  场景 4 (WAF 探测)     : --probe-rate-limit --waf-mode auto (启动 OPTIONS 探测 HTTP 429)
""",
    )
    # === 必填 ===
    p.add_argument("-T", "--target", required=True,
                   help="目标 URL (例: http://127.0.0.1:9909)")

    # === 漏洞扫描核心 ===
    p.add_argument("--path", default="/",
                   help="起始路径 (默认 /)")
    p.add_argument("--method", default="GET",
                   choices=["GET", "POST", "PUT", "DELETE"],
                   help="HTTP 方法 (默认 GET)")
    p.add_argument("--param", default=None,
                   help="参数名 (多个用 , 分隔, 例: id,name)")
    p.add_argument("--vuln-type", default="all",
                   help="漏洞类型 (sql/xss/ssrf/cmdi/ssti/deser/shiro/jwt/upload/authbypass/crypto/sensitive/all), 多个用 , 分隔")
    p.add_argument("--payload-file", default=None,
                   help="自定义 payload 字典 (单列, 覆盖内置)")
    p.add_argument("--cookie", default="",
                   help="Cookie (例: session=xxx)")

    # === 并发 + 节流 ===
    p.add_argument("-t", "--threads", type=int, default=5,
                   help="并发线程数 (默认 5, WAF 场景降到 1-3)")
    p.add_argument("--delay", type=float, default=0.0,
                   help="每次请求间隔 (秒, 默认 0.0 = 不节流)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"错误上限, 达停 (默认 {MAX_ERRORS_DEFAULT})")

    # === WAF ===
    p.add_argument("--probe-rate-limit", action="store_true",
                   help="启动时 OPTIONS 探测 WAF/rate-limit")
    p.add_argument("--waf-mode", choices=["off", "auto", "probe"], default="off",
                   help="WAF 处理模式 (off=不处理, auto=自动探测, probe=强制探测)")

    # === 反序列化武器化开关 (H2 修复, 2026-06-29 brute-codereview) ===
    p.add_argument("--exploit", choices=["off", "on"], default="off",
                   help="exploit payload 开关 (off=无害 marker 默认 / on=真实 ysoserial RCE, 内网慎用)")

    # === 4 件套: 落盘 / -v / Ctrl+C / 颜色 ===
    p.add_argument("-o", "--output", default=None,
                   help="结果落盘路径 (默认 web_vuln_<host>_<ts>.txt)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="INFO 级日志 (默认 WARNING)")
    p.add_argument("--quiet", action="store_true",
                   help="只打命中 + 摘要")
    p.add_argument("--no-color", action="store_true",
                   default=env_disables_color() or os.environ.get("DARKHUNTER_NO_COLOR") is not None,
                   help="关闭 ANSI 颜色 (默认 NO_COLOR / DARKHUNTER_NO_COLOR 环境变量已设时自动开)")
    p.add_argument("--dry-run", action="store_true",
                   help="只打印 payload, 不实际发请求 (自检用)")
    p.add_argument("--report", choices=["html", "json", "md"], default=None,
                   help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)")

    return p


def parse_args(argv=None) -> argparse.Namespace:
    """封装 parser.parse_args, 失败 sys.exit(2)."""
    return build_parser().parse_args(argv)


# ============================================================
# 参数校验 (与 web-brute _validate_args 对齐, 失败 sys.exit(2))
# ============================================================
def validate_args(args) -> list:
    """校验 args, 返回规范化后的 vuln_types 列表.

    :raises SystemExit: 2 (参数错)
    :return: 漏洞类型列表 (--vuln-type all 展开为 12 个)
    """
    # 1) vuln-type
    if args.vuln_type == "all":
        types = list(SUPPORTED_VULN_TYPES)
    else:
        types = []
        for t in args.vuln_type.split(","):
            t = t.strip().lower()
            if not t:
                continue
            if t not in SUPPORTED_VULN_TYPES:
                sys.stderr.write(
                    f"[ERR] 不支持的漏洞类型: '{t}' "
                    f"(支持: {','.join(SUPPORTED_VULN_TYPES)})\n"
                )
                sys.exit(2)
            if t not in types:
                types.append(t)

    # 2) target URL (P3 B-017 fix: 抽 _parse_target_url helper, 跟 line 575/768 一致)
    try:
        target_info = _parse_target_url(args.target)
    except ValueError as e:
        sys.stderr.write(f"[ERR] {e}\n")
        sys.exit(2)
    if not target_info["hostname"]:
        sys.stderr.write(f"[ERR] target 缺 host: {args.target}\n")
        sys.exit(2)

    # 3) threads 范围
    if args.threads < 1 or args.threads > 100:
        sys.stderr.write(f"[ERR] threads 必须在 1-100 (当前 {args.threads})\n")
        sys.exit(2)

    # 4) delay 范围
    if args.delay < 0 or args.delay > 60:
        sys.stderr.write(f"[ERR] delay 必须在 0-60 秒 (当前 {args.delay})\n")
        sys.exit(2)

    # 5) max-errors 范围
    if args.max_errors < 1:
        sys.stderr.write(f"[ERR] max-errors 必须 >= 1 (当前 {args.max_errors})\n")
        sys.exit(2)

    # 6) payload-file 存在性
    if args.payload_file:
        if not Path(args.payload_file).is_file():
            sys.stderr.write(f"[ERR] payload 文件不存在: {args.payload_file}\n")
            sys.exit(2)

    # 7) --output 父目录 pre-check (避免落盘时 OSError, 跟 web-brute Round 2 一致)
    if args.output:
        out_path = Path(args.output)
        if not out_path.parent.is_dir():
            sys.stderr.write(
                f"[ERR] --output 父目录不存在: {out_path.parent} "
                f"({args.output})\n"
            )
            sys.exit(2)

    return types


# ============================================================
# 日志级别 (与 web-brute _set_log_level 对齐)
# ============================================================
def set_log_level(verbose: bool, quiet: bool) -> None:
    """根据 -v / --quiet 设置 root logger 级别.

    - quiet=True    → CRITICAL (只致命错误)
    - verbose=True  → INFO
    - 默认          → WARNING
    """
    root = logging.getLogger()
    if quiet:
        root.setLevel(logging.CRITICAL)
    elif verbose:
        root.setLevel(logging.INFO)
    else:
        root.setLevel(logging.WARNING)


# ============================================================
# lazy import 12 个 utils (subagent 实现的 utils 不阻塞 CLI 启动)
# ============================================================
def load_detect_fn(vuln_type: str):
    """懒加载 detect 函数, 失败返回 None + 打 warning.

    :param vuln_type: 漏洞类型 (sql/xss/...)
    :return: detect 函数或 None (utils 未实现)
    """
    entry = _DETECT_FUNCTIONS.get(vuln_type)
    if not entry:
        return None
    module_name, fn_name = entry
    try:
        # 先触发 brute.tools 包加载, 让 sys.modules['tools.<name>'] 注册
        import brute.tools  # noqa: F401
        mod = __import__(f"tools.{module_name}", fromlist=[fn_name])
        return getattr(mod, fn_name, None)
    except ImportError as e:
        logger.warning(f"[{vuln_type}] utils 尚未实现 ({module_name}: {e})")
        return None
    except AttributeError as e:
        logger.warning(f"[{vuln_type}] utils 缺函数 {fn_name}: {e}")
        return None


# ============================================================
# 端口预检 (与 web-brute / mysql 统一走 net_utils.precheck_port)
# ============================================================
def precheck_target(target: str, skip_connect: bool = False) -> tuple:
    """预检 target 是否可达, 返回 (host, port).

    ``--dry-run`` 只打印 payload, 不应真的发网络请求; 该模式下允许跳过 connect
    precheck, 仅保留 URL 解析.

    :param target: 目标 URL.
    :param skip_connect: True 时只解析 host/port, 不做 connect 预检.
    :raises SystemExit: 1 (端口不通)

    【Round 4 修复】precheck_port 返回 False (不抛错), 需显式判定返回值
    """
    parsed = urlparse(target)  # P3 B-017: 走 _parse_target_url 重构 (暂保留 urlparse 兼容)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if skip_connect:
        logger.info(f"[+] dry-run 跳过端口预检 {host}:{port}")
        return host, port
    try:
        # 复用 mysql/ssh/redis/web_brute 的 precheck_port
        from tools.net_utils import precheck_port
        ok = precheck_port(host, port, timeout=3.0)
    except Exception as e:
        # precheck_port 内部 OSError 等未捕获 (例如 socket.gaierror)
        sys.stderr.write(f"[ERR] 端口预检异常 {host}:{port}: {e}\n")
        sys.exit(1)
    if not ok:
        sys.stderr.write(f"[ERR] 端口预检失败 {host}:{port} (不可达 / 超时 / DNS 失败)\n")
        sys.exit(1)
    logger.info(f"[+] 端口预检通过 {host}:{port}")
    return host, port


# ============================================================
# Payload 加载
# ============================================================
def _resolve_deser_path(exploit: str):
    """解析 deser 字典路径 (--exploit on/off 切换 marker / exploit).

    H2 修复 (2026-06-29 brute-codereview): 默认 --exploit off 走 marker
    (无害探测, 不出站); --exploit on 才切到真实 ysoserial RCE 字典.
    """
    if exploit == "on":
        return PATH_DESER_EXPLOITS
    return PATH_DESER_PAYLOADS


def load_payloads(vuln_types: list, custom_file: str = None,
                  exploit: str = "off") -> dict:
    """按 vuln_types 加载 payload 字典, 返回 {vuln_type: [payload, ...]}.

    自定义 payload-file 覆盖所有 vuln_type 的内置字典.
    exploit: --exploit 取值, 仅 deser 实际使用 (其他 vuln-type 忽略).
    """
    out = {}
    if custom_file:
        custom_payloads = load_payload_list(custom_file)
        logger.info(f"[+] 自定义 payload 加载 {len(custom_payloads)} 条 from {custom_file}")
        for vt in vuln_types:
            if vt in VULN_TYPE_TO_PAYLOAD_PATH:
                out[vt] = custom_payloads
        return out

    for vt in vuln_types:
        # deser: 根据 --exploit 切换路径
        if vt == "deser":
            path = _resolve_deser_path(exploit)
        else:
            path = VULN_TYPE_TO_PAYLOAD_PATH.get(vt)
        if path is None:
            # P3 B-020: 内置 (jwt/authbypass/sensitive) - 无 payload 文件
            # 占位 [""] 让 run_scan 主循环有 1 个任务入口, 实际探测逻辑由 utils 内部 hardcode 处理
            # (vuln-type utils 看到 payload=="" 时走内置 hardcode 探测, 不发实际 payload)
            # 真实场景: --dry-run 输出会显示 "空 payload 1 条", 这是约定, 不算 bug
            out[vt] = [""]
            continue
        if not path.is_file():
            logger.warning(f"[{vt}] payload 文件不存在: {path}")
            out[vt] = []
            continue
        try:
            payloads = load_payload_list(path)
            out[vt] = payloads
            logger.info(f"[+] [{vt}] 加载 {len(payloads)} 条 payload from {path.name}")
        except Exception as e:
            logger.error(f"[{vt}] 加载失败: {e}")
            out[vt] = []
    return out


# ============================================================
# 主循环 (ThreadPoolExecutor + as_completed + 进度日志)
# ============================================================
def run_scan(args, vuln_types: list) -> list:
    """主循环: 调 utils.detect_xxx → 收集 VulnResult.

    :return: VulnResult 列表
    """
    host, port = precheck_target(args.target, skip_connect=args.dry_run)

    # H2 修复: --exploit on 时打印 WARNING banner (防 argparse 自动 help 时 user 漏看)
    if args.exploit == "on":
        # 走 cprint 而非 sys.stdout.write: banner 含 emoji (⚠️), GBK PowerShell 会 UnicodeEncodeError
        from setting.color import cprint
        cprint(
            "[!] ⚠️ --exploit on: 真实 ysoserial RCE payload, 将触发 JNDI 反连 / "
            "命令执行, 内网安全维护慎用"
        )

    # 加载 payload
    payload_pool = load_payloads(vuln_types, args.payload_file,
                                 exploit=args.exploit)
    total_tasks = sum(len(p) for p in payload_pool.values())
    logger.info(f"[+] 总任务数: {total_tasks} (vuln_types={len(vuln_types)})")

    if total_tasks == 0:
        sys.stderr.write("[ERR] payload 全部加载失败, 无任务可跑\n")
        sys.exit(2)

    # 懒加载所有需要的 detect 函数
    detect_fns = {}
    missing = []
    for vt in vuln_types:
        fn = load_detect_fn(vt)
        if fn is None:
            missing.append(vt)
        else:
            detect_fns[vt] = fn
    if missing:
        sys.stderr.write(
            f"[ERR] 以下 vuln-type 的 utils 尚未实现: {','.join(missing)}\n"
            "      subagent 完成后重试. 当前可跑类型: "
            f"{','.join(detect_fns.keys()) or '(无)'}\n"
        )
        sys.exit(2)

    # dry-run: 只打印任务清单
    if args.dry_run:
        sys.stdout.write(f"[dry-run] 共 {total_tasks} 个任务:\n")
        shown = 0
        for vt, payloads in payload_pool.items():
            for payload in payloads:
                sys.stdout.write(f"  {vt:12} | {payload[:80]}\n")
                shown += 1
                if shown >= 30:
                    sys.stdout.write(f"  ... (省略 {total_tasks - shown} 条)\n")
                    break
            if shown >= 30:
                break
        sys.stdout.write("[dry-run] 完成, 未实际发请求\n")
        return []

    # 构造 (vt, payload) 任务列表
    tasks = []
    for vt, payloads in payload_pool.items():
        for payload in payloads:
            tasks.append((vt, payload))

    # 主循环
    results: list = []
    error_count = 0
    completed = 0

    # Round 6 WAF: 解析最终 delay (用户 > opt-in skip > 探测结果)
    probe_result = 0.0
    if args.probe_rate_limit:
        try:
            # P3 B-017 fix: 用 _parse_target_url helper, 避免 urlparse 重复 + scheme startswith 不一致
            target_info = _parse_target_url(args.target)
            host_for_probe = target_info["hostname"]
            port_for_probe = target_info["port"]
            probe_result = _probe_rate_limit(host_for_probe, port_for_probe, args.target)
            if probe_result > 0:
                logger.warning(
                    f"[WAF] 探测到 rate limit (>= {3}/{RATE_LIMIT_PROBE_COUNT} 限速响应), "
                    f"建议 delay={probe_result}s"
                )
            else:
                logger.info(f"[WAF] 探测未发现 rate limit ({RATE_LIMIT_PROBE_COUNT} 次全过)")
        except Exception as e:
            # auto-detect 失败 → 单次 warning + 明确告知 fallback
            logger.warning(
                f"[WAF auto-detect] 探测失败, fallback 到默认: {type(e).__name__}: {e}"
            )
            probe_result = 0.0
    delay = _resolve_delay(args.delay, args.probe_rate_limit, probe_result)

    logger.info(f"[+] 开始扫描: threads={args.threads}, delay={delay}s")
    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = {}
            # v2.3.0 codereview B-019: 之前 sleep 在主循环 submit 前, 30 线程 + delay=0.5
            # 实际并发压成 ~2 QPS (每个 task 前串行 sleep)。改为 per-worker 闭包,
            # sleep 真正在 worker 入口 (本项目 §2.3 并发模型要求)。
            def _worker(vt, payload, _fn, _delay=delay):
                if _delay > 0:
                    time.sleep(random.uniform(0, _delay))
                return _fn(args.target, args.path, args.method,
                           args.param or "", payload, args.cookie)
            for vt, payload in tasks:
                fn = detect_fns[vt]
                future = pool.submit(_worker, vt, payload, fn)
                futures[future] = (vt, payload)

            for future in as_completed(futures):
                vt, payload = futures[future]
                completed += 1
                try:
                    r = future.result()
                    # 防御性: 用 duck typing 代替 isinstance (避免 import 路径分裂
                    # 导致两个不同的 VulnResult class, isinstance 永远 False)
                    if not (hasattr(r, "status") and hasattr(r, "is_vuln")
                            and hasattr(r, "is_continuable")):
                        r = VulnResult(
                            status=VulnStatus.ERROR,
                            vuln_type=vt,
                            error_msg=f"utils 返回非 VulnResult: {type(r).__name__}",
                        )
                    # 同样用 duck typing 判定 is_continuable (避免 enum 路径分裂)
                    if hasattr(r, "is_continuable") and r.is_continuable:
                        error_count += 1
                    results.append(r)
                    # 进度日志
                    if completed % 50 == 0 or completed == total_tasks:
                        vuln_count = sum(1 for x in results if x.is_vuln)
                        logger.info(
                            f"  progress: {completed}/{total_tasks} "
                            f"({100*completed//total_tasks}%) "
                            f"found/suspect={vuln_count} errors={error_count}"
                        )
                    # 错误上限
                    if error_count >= args.max_errors:
                        logger.warning(f"[!] 错误达上限 {args.max_errors}, 停")
                        break
                except KeyboardInterrupt:
                    logger.warning("[!] Ctrl+C, 干净退出")
                    pool.shutdown(wait=False, cancel_futures=True)
                    break
                except Exception as e:
                    logger.error(f"[{vt}] 主循环异常: {type(e).__name__}: {e}")
                    error_count += 1
                    if error_count >= args.max_errors:
                        logger.warning(f"[!] 错误达上限 {args.max_errors}, 停")
                        break
    except KeyboardInterrupt:
        logger.warning("[!] Ctrl+C, 干净退出")
        sys.exit(130)

    return results


# ============================================================
# 落盘 (与 web-brute save_result 模式对齐, mask_credential 不适用)
# ============================================================
def save_results(results: list, output: str, vuln_types: list) -> None:
    """落盘 VulnResult → [VULN-HIT]/[VULN-SUSPECT]/[SAFE]/[ERROR] 文本格式.

    :raises SystemExit: 1 (落盘失败 → 退出码 1)
    """
    # M5 修复 (brute-codereview 2026-06-29): 落盘前对 payload / evidence / error_msg
    # 走 mask_credential 防 sessionid/token/password 等键值明文落盘
    # (与本项目规范 §2.4 一致, 全局约束 §6.1)
    from tools.result_writer import mask_credential

    lines = []
    # header
    lines.append(f"# DarkHunter web-vuln-scan 结果")
    lines.append(f"# target: {results[0].url if results else '(empty)'}")
    lines.append(f"# vuln_types: {','.join(vuln_types)}")
    lines.append(f"# total: {len(results)}")
    lines.append("")

    for r in results:
        # 用 .value 字符串比较代替 is 判断 (避免 import 路径分裂导致两个 VulnStatus enum)
        status_val = r.status.value if hasattr(r.status, "value") else str(r.status)
        if status_val == "found":
            lines.append(
                f"[VULN-HIT]     type={r.vuln_type} url={r.url} "
                f"payload={mask_credential(r.payload[:80])} "
                f"evidence={mask_credential(r.evidence)} "
                f"status={r.response_status}"
            )
        elif status_val == "suspected":
            lines.append(
                f"[VULN-SUSPECT] type={r.vuln_type} url={r.url} "
                f"payload={mask_credential(r.payload[:80])} "
                f"evidence={mask_credential(r.evidence)} "
                f"status={r.response_status}"
            )
        elif status_val == "safe":
            lines.append(
                f"[SAFE]         type={r.vuln_type} url={r.url}"
            )
        else:
            lines.append(
                f"[ERROR]        type={r.vuln_type} url={r.url} "
                f"reason={mask_credential(r.error_msg or 'unknown')}"
            )

    try:
        save_result(output, "\n".join(lines))
        sys.stdout.write(f"[+] 结果已落盘: {output}\n")
    except OSError as e:
        sys.stderr.write(f"[ERR] 落盘失败: {e}\n")
        sys.exit(1)


# ============================================================
# 摘要打印
# ============================================================
def print_summary(results: list, total: int, vuln_types: list) -> None:
    """打印摘要 (FOUND/SUSPECTED/SAFE/ERROR 统计).

    用 .value 字符串比较代替 is 判断 (避免 import 路径分裂导致两个 VulnStatus enum).
    """
    def _status_val(r):
        return r.status.value if hasattr(r.status, "value") else str(r.status)
    found = sum(1 for r in results if _status_val(r) == "found")
    suspected = sum(1 for r in results if _status_val(r) == "suspected")
    safe = sum(1 for r in results if _status_val(r) == "safe")
    err = sum(1 for r in results if _status_val(r) == "error")
    sys.stdout.write("\n=== 扫描摘要 ===\n")
    sys.stdout.write(f"  vuln_types:   {','.join(vuln_types)}\n")
    sys.stdout.write(f"  总任务:       {total}\n")
    sys.stdout.write(f"  已完成:       {len(results)}\n")
    sys.stdout.write(f"  FOUND:        {found}\n")
    sys.stdout.write(f"  SUSPECTED:    {suspected}\n")
    sys.stdout.write(f"  SAFE:         {safe}\n")
    sys.stdout.write(f"  ERROR:        {err}\n")


# ============================================================
# main
# ============================================================
def main(argv=None) -> int:
    """CLI 入口. 返回 0/1/2 (与 web-brute / mysql / ssh 完全对齐)."""
    args = parse_args(argv)
    set_log_level(args.verbose, args.quiet)
    vuln_types = validate_args(args)

    # 无 --quiet 时打 banner
    if not args.quiet:
        sys.stdout.write("=" * 60 + "\n")
        sys.stdout.write(f"[DarkHunter web-vuln-scan] target={args.target} types={','.join(vuln_types)}\n")
        sys.stdout.write("=" * 60 + "\n")

    results = run_scan(args, vuln_types)

    # dry-run 时不落盘
    if args.dry_run:
        return 0

    if not results:
        sys.stderr.write("[!] 扫描未产生结果 (utils 未实现?)\n")
        return 0

    # 落盘 (默认走 ./results/, 防 CWD 默认 ACL 把 headers/body/sessionid/token 暴露给
    # BUILTIN\Users:(R) — Windows 内网维护场景事故风险)
    if args.output:
        output = args.output
    else:
        os.makedirs("./results", exist_ok=True)
        output = (
            f"./results/web_vuln_{_parse_target_url(args.target)['hostname']}_"
            f"{int(time.time())}.jsonl"
        )
    save_results(results, output, vuln_types)

    # 摘要
    print_summary(results, total=len(results), vuln_types=vuln_types)

    # === --report opt-in: 落盘后生成报告 (P0-3) ===
    if getattr(args, 'report', None):
        try:
            from tools.report_generator import generate_report
            import time as _time  # Path 走文件顶部 from pathlib import Path (P1-3 v2.2.0 修 UnboundLocalError)
            _end_time = _time.strftime('%Y-%m-%d %H:%M:%S')
            _target = getattr(args, 'target', None) or str(args)
            _metadata = {
                'tool': 'web-vuln-scan',
                'target_range': str(_target),
                'operator': os.environ.get('USERNAME') or os.environ.get('USER') or 'unknown',
                'scan_start_time': getattr(args, '_start_time', _end_time),
                'scan_end_time': _end_time,
            }
            _output_path = Path(output).with_suffix(f'.{args.report}')
            generate_report(
                results_dir=Path(output).parent,
                output_path=_output_path,
                fmt=args.report,
                metadata=_metadata,
            )
            sys.stdout.write(f"[+] 报告已生成: {_output_path}\n")
        except Exception as e:
            logger.warning(f"[--report] 报告生成失败 (不阻断主流程): {type(e).__name__}: {e}")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] Ctrl+C, 退出 (exit 130)\n")
        sys.exit(130)
