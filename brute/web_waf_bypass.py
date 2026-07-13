#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : brute/web_waf_bypass.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.3.0 新增 web-waf-bypass)
@脚本说明:
web-waf-bypass — HTTP WAF 绕过 payload 变形 + 测试工具 (独立子工具, 跟 web-vuln-scan 平级)

【特性】
1. 6 维度变形: HeaderPool (UA / Accept-Language / Trust-IP 头) + MethodSwapper + ContentTypeNegotiator + PathMutator + URLEncoder + BypassEngine
2. 双模式: generate-only (纯生成, 不发请求) / test (实际发请求, 对比 baseline vs 变形后状态)
3. 4 件套 + 退出码契约 0/1/2/130 + WAF opt-in (--probe-rate-limit + --waf-mode off/auto/probe)

【典型用法】
  python brute/web_waf_bypass.py -T http://target.com -P "/user" -p "id=1" --mode basic
  python brute/web_waf_bypass.py -T http://target.com -P "/admin" --mode aggressive --generate-only
  python brute/web_waf_bypass.py -T http://target.com -P "/api" --probe-rate-limit --waf-mode auto

【依赖】
- tools.bypass_mutator: 6 维度变形函数 (另一个文件)
- tools.net_utils: precheck_port (返回 bool)
- tools.result_writer: save_result (POSIX 0600 + Win icacls)

【并发】
- ThreadPoolExecutor + as_completed
- 双层 KeyboardInterrupt: run_scan 内 + __main__
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlparse

import urllib3

# === 关键: 先 from tools.X 触发 brute/tools/__init__.py 加载 (注册 brute 到 sys.modules) ===
# === 然后再 import brute.tools (顺序敏感 — 跟 web_vuln_scan.py 对齐) ===
# 这是 brute/tools 双注册机制的隐式约束:
#   1) sys.path[0] = brute/ (脚本所在目录) 时, import brute.tools 会失败
#      (找 brute 父包 = brute/brute/ 子目录 = 不存在)
#   2) 但 from tools.X 触发加载 brute/tools/__init__.py 后, 该 __init__.py
#      line 54-58 主动把 brute 注册到 sys.modules, 之后 import brute.tools 即可
# 所以顺序必须是: from tools.X (FIRST) → import brute.tools (SECOND)
from tools.bypass_mutator import (
    CONTENT_TYPES,
    METHOD_CYCLE,
    HeaderPool,
    encode_hex_payload,
    encode_mixed,
    encode_unicode_payload,
    encode_url_payload,
    generate_variants,
    mutate_path,
    negotiate_content_type,
    swap_method,
)
from tools.result_writer import save_result
from setting.color import env_disables_color  # codereview M1: NO_COLOR 走 baseline 统一接口

# === 触发 _LOCAL 双注册 (现在 sys.modules["brute"] 已注册, 顺序 OK) ===
import brute.tools  # noqa: F401

# L3:日志配置走顶层入口 (dispatch + 直接运行都幂等)
from darkhunter.logging_setup import configure_root_logger

configure_root_logger()
logger = logging.getLogger(__name__)


def _ensure_stderr_handler() -> None:
    """强制 UTF-8 stderr/stdout (Windows 11 CN PowerShell GBK 兜底).

    Round 5 抽函数: 跟 web_vuln_scan._ensure_stderr_handler 对齐, 便于测试和复用。
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        # Python 3.7 之前无 reconfigure, 或 sys 已关闭
        pass


# ============================================================
# WAF Round 6 复用: 探测 (主动 OPTIONS) + opt-in 收敛
# ============================================================
def _probe_rate_limit(host: str, port: int, target: str, timeout: float = 3.0) -> float:
    """主动探测 WAF / rate-limit (发 OPTIONS 请求, 识别 HTTP 429 / 5xx).

    :param host: 目标主机
    :param port: 目标端口
    :param target: 完整 URL (用于组装 OPTIONS 请求)
    :param timeout: 单次探测超时秒数
    :return: 建议的 delay 秒数 (0 = 未探测到限速)
    :raises Exception: 探测失败 (网络 / DNS / 协议), 留给调用方 fallback

    【Round 6 复用】与 web_vuln_scan 共享同一探测范式. web 工具 WAF 在 HTTP 层
    (CloudFlare/AWS WAF), 不在 TCP 层. socket_split 不适用; 改用 OPTIONS 探测
    rate limit. 默认 opt-out (--probe-rate-limit flag 显式开), 因为:
    - WAF bypass 单次变体数较多 (basic=~40, aggressive=~100+)
    - 探测本身增加 5 次请求 + 引入编码错风险
    - 用户通常已知目标 WAF 状态
    """
    http = urllib3.PoolManager(timeout=timeout)
    rate_limited_count = 0
    for _ in range(RATE_LIMIT_PROBE_COUNT):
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


# 顶层调用 (跟 web_vuln_scan.py 一致)
_ensure_stderr_handler()

MAX_ERRORS_DEFAULT = 100

# === WAF Round 6: 探测常量 (跟 web_vuln_scan 完全对齐) ===
RATE_LIMIT_PROBE_COUNT = 5
RATE_LIMIT_DEFAULT_DELAY = 1.0

# === 5 态结果标识 (Bypass Outcome) ===
# P3 B-016 fix: 新增 OUTCOME_DENIED 区分 4xx/5xx (访问到了但服务端拒) 跟真 ERROR (timeout/refused).
# 5 态语义 (按本项目 §2.5 状态机):
#   WAF_BLOCKED   - WAF 拦截 (403/406/429/503)
#   BYPASSED      - baseline WAF 拦截但变体 200 (绕过成功)
#   BASELINE_OK   - baseline + 变体都 200/3xx (正常通畅)
#   DENIED        - 4xx/5xx 非 WAF (401/403/404/500, 访问到但拒; **不计 error_count**)
#   ERROR         - 网络/协议错 (timeout/refused/协议异常; **计入 error_count 触发 --max-errors**)
OUTCOME_WAF_BLOCKED = "WAF_BLOCKED"
OUTCOME_BYPASSED = "BYPASSED"
OUTCOME_BASELINE_OK = "BASELINE_OK"
OUTCOME_DENIED = "DENIED"  # P3 B-016 新增
OUTCOME_ERROR = "ERROR"

# 视为 WAF 拦截的 HTTP 状态码集合
WAF_BLOCK_STATUSES = frozenset({403, 406, 429, 503})

# 6 维度变形模式 (跟 bypass_mutator.generate_variants 协议对齐)
VALID_MODES = ("basic", "medium", "aggressive")


# ============================================================
# argparse (与 web_vuln_scan 对齐的 4 件套)
# ============================================================
def build_parser() -> argparse.ArgumentParser:
    """构造 argparse (--target / --path / --mode / --threads / -v / --quiet / --no-color 等)."""
    p = argparse.ArgumentParser(
        prog="web-waf-bypass",
        description="HTTP WAF 绕过 payload 变形 + 测试 (6 维度: UA / Trust-IP / Method / Content-Type / Path / Encoder)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""典型用例:
  %(prog)s -T http://target.com -P "/user" -p "id=1" --mode basic
  %(prog)s -T http://target.com -P "/admin" -p "user=admin" --mode aggressive -t 5
  %(prog)s -T http://target.com -P "/api" --generate-only  # 不实际发请求

并发与节流场景:
  场景 1 (直连基线)     : -t 5  --delay 0
  场景 2 (内网高速)     : -t 10 --delay 0
  场景 3 (生产隐蔽)     : -t 2  --delay 0.5
  场景 4 (WAF 探测)     : --probe-rate-limit --waf-mode auto
""",
    )
    # === 必填 ===
    p.add_argument("-T", "--target", required=True,
                   help="目标 URL (例: http://127.0.0.1:9909)")
    p.add_argument("-P", "--path", required=True,
                   help="目标路径 (例: /user)")

    # === 核心 ===
    p.add_argument("-p", "--params", default="",
                   help="请求参数 k1=v1&k2=v2 (GET 拼 query / POST 拼 body, 默认空)")
    p.add_argument("-m", "--method", default="GET",
                   choices=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
                   help="HTTP 方法 (默认 GET)")

    # === 模式 (二选一) ===
    p.add_argument("--mode", default="basic",
                   choices=list(VALID_MODES),
                   help="6 维度变形强度 (basic=~40, medium=~80, aggressive=~150+ 个变体, 默认 basic)")
    p.add_argument("--generate-only", action="store_true",
                   help="只生成变体不实际发请求 (用于自检 / 离线分析)")

    # === 4 件套: 落盘 / -v / Ctrl+C / 颜色 ===
    p.add_argument("-o", "--output", default=None,
                   help="结果落盘路径 (默认 web_waf_bypass_<host>_<ts>.txt)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="INFO 级日志 (默认 WARNING)")
    p.add_argument("--quiet", action="store_true",
                   help="只打命中 + 摘要")
    p.add_argument("--no-color", action="store_true",
                   default=env_disables_color()
                   or os.environ.get("DARKHUNTER_NO_COLOR") is not None,
                   help="关闭 ANSI 颜色 (默认 NO_COLOR / DARKHUNTER_NO_COLOR 环境变量已设时自动开)")

    # === 并发 + 节流 ===
    p.add_argument("-t", "--threads", type=int, default=5,
                   help="并发线程数 (默认 5, WAF 场景降到 1-3)")
    p.add_argument("--delay", type=float, default=0.0,
                   help="每次请求间隔 (秒, 默认 0.0 = 不节流)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"错误上限, 达停 (默认 {MAX_ERRORS_DEFAULT})")

    # === WAF opt-in (跟 web_vuln_scan 互补) ===
    p.add_argument("--probe-rate-limit", action="store_true",
                   help="启动时 OPTIONS 探测 WAF/rate-limit (opt-in)")
    p.add_argument("--waf-mode", choices=["off", "auto", "probe"], default="off",
                   help="WAF 处理模式 (off=不处理, auto=自动探测, probe=强制探测)")

    # === Trust-IP 注入 (6 维度变形) ===
    p.add_argument("--trust-ip", default=None,
                   help="伪装信任 IP 头 (X-Forwarded-For / X-Real-IP 注入, 例: 127.0.0.1)")
    p.add_argument("--report", choices=["html", "json", "md"], default=None,
                   help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)")

    return p


def parse_args(argv=None) -> argparse.Namespace:
    """封装 parser.parse_args, 失败 sys.exit(2)."""
    return build_parser().parse_args(argv)


# ============================================================
# 参数校验 (8 项, 失败 sys.exit(2))
# ============================================================
def validate_args(args) -> None:
    """校验 args, 任何一项失败 sys.exit(2).

    8 项校验:
    1. --target 合法 URL (含 scheme://host)
    2. --path 以 / 开头
    3. --mode 在 [basic, medium, aggressive]
    4. --threads > 0
    5. --delay >= 0
    6. --max-errors >= 0
    7. --waf-mode 在 [off, auto, probe]
    8. --output 父目录存在 (若指定)

    :raises SystemExit: 2 (参数错)
    """
    # 1) target 合法 URL
    parsed = urlparse(args.target)
    if parsed.scheme not in ("http", "https"):
        sys.stderr.write(f"[ERR] target 必须是 http:// 或 https:// ({args.target})\n")
        sys.exit(2)
    if not parsed.hostname:
        sys.stderr.write(f"[ERR] target 缺 host: {args.target}\n")
        sys.exit(2)

    # 2) path 以 / 开头
    if not args.path or not args.path.startswith("/"):
        sys.stderr.write(f"[ERR] --path 必须以 / 开头 (当前 '{args.path}')\n")
        sys.exit(2)

    # 3) mode 在合法集 (argparse choices 已校验, 此处冗余防御)
    if args.mode not in VALID_MODES:
        sys.stderr.write(
            f"[ERR] --mode 必须在 {VALID_MODES} (当前 {args.mode})\n"
        )
        sys.exit(2)

    # 4) threads > 0
    if args.threads < 1 or args.threads > 100:
        sys.stderr.write(f"[ERR] threads 必须在 1-100 (当前 {args.threads})\n")
        sys.exit(2)

    # 5) delay >= 0
    if args.delay < 0 or args.delay > 60:
        sys.stderr.write(f"[ERR] delay 必须在 0-60 秒 (当前 {args.delay})\n")
        sys.exit(2)

    # 6) max-errors >= 0
    if args.max_errors < 0:
        sys.stderr.write(f"[ERR] max-errors 必须 >= 0 (当前 {args.max_errors})\n")
        sys.exit(2)

    # 7) waf-mode 在合法集 (argparse choices 已校验, 此处冗余防御)
    if args.waf_mode not in ("off", "auto", "probe"):
        sys.stderr.write(
            f"[ERR] --waf-mode 必须在 [off, auto, probe] (当前 {args.waf_mode})\n"
        )
        sys.exit(2)

    # 8) output 父目录存在
    if args.output:
        out_path = Path(args.output)
        if not out_path.parent.is_dir():
            sys.stderr.write(
                f"[ERR] --output 父目录不存在: {out_path.parent} "
                f"({args.output})\n"
            )
            sys.exit(2)


# ============================================================
# 日志级别 (与 web_vuln_scan _set_log_level 对齐)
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
# 端口预检 (与 web_vuln_scan.precheck_target 完全对齐)
# ============================================================
def precheck_target(target: str, skip_connect: bool = False) -> tuple:
    """预检 target 是否可达, 返回 (host, port).

    ``--generate-only`` 只生成变体, 不应真的发网络请求; 该模式下允许跳过
    connect precheck, 仅保留 URL 解析.

    :param target: 目标 URL.
    :param skip_connect: True 时只解析 host/port, 不做 connect 预检.
    :raises SystemExit: 1 (端口不通)
    """
    parsed = urlparse(target)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if skip_connect:
        logger.info(f"[+] generate-only 跳过端口预检 {host}:{port}")
        return host, port
    try:
        from tools.net_utils import precheck_port
        ok = precheck_port(host, port, timeout=3.0)
    except Exception as e:
        sys.stderr.write(f"[ERR] 端口预检异常 {host}:{port}: {e}\n")
        sys.exit(1)
    if not ok:
        sys.stderr.write(
            f"[ERR] 端口预检失败 {host}:{port} (不可达 / 超时 / DNS 失败)\n"
        )
        sys.exit(1)
    logger.info(f"[+] 端口预检通过 {host}:{port}")
    return host, port


# ============================================================
# 工具函数: 解析 params 字符串 → [(k, v), ...]
# ============================================================
def _parse_params(params: str) -> list:
    """解析 'k1=v1&k2=v2' → [(k1, v1), (k2, v2)].

    :param params: URL-encoded params 字符串
    :return: [(key, value), ...] 列表
    """
    if not params:
        return []
    out = []
    for chunk in params.split("&"):
        if not chunk:
            continue
        if "=" in chunk:
            k, _, v = chunk.partition("=")
        else:
            k, v = chunk, ""
        out.append((k, v))
    return out


def _build_full_url(target: str, path: str, params: str) -> str:
    """拼接完整 URL (含 query string).

    :param target: 基础 URL (例: http://example.com)
    :param path: 路径 (例: /user)
    :param params: 参数字符串 (例: id=1&name=foo)
    :return: 完整 URL
    """
    base = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
    if params:
        sep = "&" if "?" in base else "?"
        return f"{base}{sep}{params}"
    return base


def _classify_outcome(status: int, baseline_status: int) -> str:
    """根据状态码分类变体结果 (4 态).

    :param status: 变体响应状态码
    :param baseline_status: 基线响应状态码
    :return: WAF_BLOCKED / BYPASSED / BASELINE_OK / ERROR 中的一个

    P3 B-016 fix: 区分 4xx/5xx 跟真 ERROR (timeout/refused).
    原版 4xx/5xx 全归 ERROR 会误导用户决策 — 401/403/404 是服务端拒绝访问
    (网络层 OK), 不应跟 timeout/refused 同样计入 error_count 触发 --max-errors 停.
    """
    if status in WAF_BLOCK_STATUSES:
        return OUTCOME_WAF_BLOCKED
    # 200-399 → 通畅 (按 baseline 是否 WAF 区分 BYPASSED / BASELINE_OK)
    if 200 <= status < 400:
        if baseline_status in WAF_BLOCK_STATUSES:
            return OUTCOME_BYPASSED
        return OUTCOME_BASELINE_OK
    # 4xx/5xx → 算访问到了但服务端拒绝 (不算 ERROR, 不计入 error_count)
    # 4xx: 客户端错 (401/403/404 等, 访问路径正确但服务端拒)
    # 5xx: 服务端错 (服务器处理失败, 但 TCP/TLS 握手成功)
    if 400 <= status < 600:
        return OUTCOME_DENIED  # 新增: 4xx/5xx 归类为拒绝访问, 非 ERROR
    # 其他异常状态码 (< 200 或 >= 600) → 视为协议错
    return OUTCOME_ERROR


# ============================================================
# 变体执行 (单变体发请求 + 状态收集)
# ============================================================
# v3.0 codereview B-015 fix: 模块级 PoolManager 单例 (避免每次 _execute_variant 都新建)
# 简单并发 (-t 5-10 规模) 单例够用, 大并发 (>20) 走 ThreadPoolExecutor 内部 PoolManager 自动建
# 单例在模块加载时建, 跟 4 件套退出 (Windows icacls) 一致
_WAF_POOL_MANAGER = urllib3.PoolManager()


def _execute_variant(variant: dict, timeout: float = 5.0) -> dict:
    """发请求执行单个变体, 返回 {status, size, error}.

    :param variant: generate_variants 返回的单个变体 {"url", "method", "headers", "body"}
    :param timeout: 单次请求超时秒数
    :return: {"status": int|None, "size": int, "error": str|None, "variant": variant}
    """
    method = (variant.get("method") or "GET").upper()
    url = variant.get("url") or ""
    headers = dict(variant.get("headers") or {})
    body = variant.get("body") or ""

    # B-015 fix: 复用 module-level PoolManager 单例 (v3.0)
    try:
        r = _WAF_POOL_MANAGER.request(
            method, url, body=body, headers=headers, redirect=False, timeout=timeout,
        )
        return {
            "status": r.status,
            "size": len(r.data) if r.data else 0,
            "error": None,
            "variant": variant,
        }
    except urllib3.exceptions.HTTPError as e:
        # urllib3 协议层错误 (重置/超时)
        return {
            "status": None,
            "size": 0,
            "error": f"urllib3.{type(e).__name__}: {e}",
            "variant": variant,
        }
    except Exception as e:
        return {
            "status": None,
            "size": 0,
            "error": f"{type(e).__name__}: {e}",
            "variant": variant,
        }


# ============================================================
# 主循环 (generate-only / test 双模式)
# ============================================================
def run_scan(args, delay: float) -> list:
    """主循环: 生成变体 → (可选) 实际发请求 → 收集 4 态结果.

    :param args: argparse Namespace
    :param delay: 每个变体间的延迟秒数 (来自 _resolve_delay)
    :return: 变体结果列表 [{"variant", "status", "size", "error", "outcome"}]
    """
    # 1) 拼 full_url
    full_url = _build_full_url(args.target, args.path, args.params)
    logger.info(f"[+] full_url: {full_url}")

    # 2) 解析 params (用于 build_variants_input)
    params_list = _parse_params(args.params)

    # 3) 调 generate_variants 拿变体
    # 构造 base headers (从 default HeaderPool 拿一组)
    base_headers = HeaderPool.random_headers(trust_ip=args.trust_ip)
    # body: GET 时为空, POST 时把 params 当 form
    if args.method.upper() == "GET":
        body_for_gen = ""
    else:
        body_for_gen = args.params

    try:
        variants = generate_variants(
            target_url=full_url,
            method=args.method.upper(),
            headers=base_headers,
            body=body_for_gen,
            mode=args.mode,
            trust_ip=args.trust_ip,
        )
    except Exception as e:
        sys.stderr.write(f"[ERR] generate_variants 失败: {type(e).__name__}: {e}\n")
        sys.exit(1)

    if not variants:
        sys.stderr.write("[ERR] generate_variants 返回 0 变体, 无任务可跑\n")
        sys.exit(2)

    logger.info(f"[+] 生成 {len(variants)} 个变体 (mode={args.mode})")

    # 4) generate-only 模式: 不发请求, 直接返回占位
    if args.generate_only:
        logger.info("[+] --generate-only: 不实际发请求")
        results = []
        for i, v in enumerate(variants):
            results.append({
                "variant": v,
                "status": None,
                "size": 0,
                "error": "generate-only",
                "outcome": OUTCOME_BASELINE_OK,
            })
            # 进度日志 (generate-only 模式偶尔打)
            if (i + 1) % 20 == 0:
                logger.info(f"  [generate-only] {i + 1}/{len(variants)}")
        return results

    # 5) test 模式: 实际发请求
    # 5.1) 先发 baseline (不形变的原始请求) → baseline_status
    baseline_variant = {
        "url": full_url,
        "method": args.method.upper(),
        "headers": {},
        "body": "" if args.method.upper() == "GET" else args.params,
    }
    baseline_resp = _execute_variant(baseline_variant)
    baseline_status = baseline_resp["status"] or 0
    logger.info(
        f"[+] baseline: status={baseline_status} "
        f"size={baseline_resp['size']} error={baseline_resp['error']}"
    )

    # v3.0 codereview B-014 fix: 之前 run_scan._baseline_status = ... 函数对象属性污染
    # (违反 §5 命名 / 职责 — 函数属性不应作为模块状态传递)
    # 改为: results 列表里塞一个 baseline_dict 占位 (idx=0 之前插), main() 通过 results[0] 读
    # 这样: 函数返回值结构清晰, 状态在 return 值里走, 不污染函数对象

    # 5.2) 并发发所有变体
    results: list = []
    error_count = 0
    completed = 0
    total = len(variants)

    logger.info(f"[+] 开始扫描: threads={args.threads}, delay={delay}s, baseline_status={baseline_status}")

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = {}
            for v in variants:
                # per-worker jitter (delay 在 worker 入口, 主循环不 sleep)
                if delay > 0:
                    time.sleep(random.uniform(0, delay))
                future = pool.submit(_execute_variant, v)
                futures[future] = v

            for future in as_completed(futures):
                v = futures[future]
                completed += 1
                try:
                    resp = future.result()
                    status = resp["status"]
                    if status is None:
                        # 网络/协议错误 → ERROR
                        outcome = OUTCOME_ERROR
                        error_count += 1
                    else:
                        outcome = _classify_outcome(status, baseline_status)
                    results.append({
                        "variant": v,
                        "status": status,
                        "size": resp["size"],
                        "error": resp["error"],
                        "outcome": outcome,
                    })
                    # 进度日志
                    if completed % 20 == 0 or completed == total:
                        counts = _count_outcomes(results)
                        logger.info(
                            f"  progress: {completed}/{total} "
                            f"({100 * completed // total}%) "
                            f"BYPASSED={counts[OUTCOME_BYPASSED]} "
                            f"WAF_BLOCKED={counts[OUTCOME_WAF_BLOCKED]} "
                            f"DENIED={counts[OUTCOME_DENIED]} "
                            f"errors={error_count}"
                        )
                    # 错误上限
                    if error_count >= args.max_errors:
                        logger.warning(
                            f"[!] 错误达上限 {args.max_errors}, 停"
                        )
                        break
                except KeyboardInterrupt:
                    logger.warning("[!] Ctrl+C, 干净退出")
                    pool.shutdown(wait=False, cancel_futures=True)
                    break
                except Exception as e:
                    logger.error(
                        f"[main] 变体执行异常: {type(e).__name__}: {e}"
                    )
                    error_count += 1
                    if error_count >= args.max_errors:
                        logger.warning(
                            f"[!] 错误达上限 {args.max_errors}, 停"
                        )
                        break
    except KeyboardInterrupt:
        logger.warning("[!] Ctrl+C, 干净退出")
        sys.exit(130)

    # v3.0 B-014 fix: 把 baseline_status 嵌入 results[0] (约定首位 = baseline 元数据)
    # 避免函数对象属性污染 (run_scan._baseline_status); main() 走 results[0]["baseline_status"]
    if results:
        results[0]["baseline_status"] = baseline_status
    else:
        # 空 results 兜底 (罕见: 所有 variant 都提前 cancel)
        results.append({"variant": {}, "status": baseline_status, "size": 0,
                        "error": None, "outcome": OUTCOME_BASELINE_OK,
                        "baseline_status": baseline_status})

    return results


def _count_outcomes(results: list) -> dict:
    """统计 5 态计数 (内部 helper, 含 P3 B-016 新增 OUTCOME_DENIED)."""
    counts = {OUTCOME_WAF_BLOCKED: 0, OUTCOME_BYPASSED: 0,
              OUTCOME_BASELINE_OK: 0, OUTCOME_DENIED: 0, OUTCOME_ERROR: 0}
    for r in results:
        outcome = r.get("outcome")
        if outcome in counts:
            counts[outcome] += 1
    return counts


# ============================================================
# 落盘 (与 web_vuln_scan.save_results 模式对齐)
# ============================================================
def save_results(results: list, output: str, mode: str, baseline_status: int) -> None:
    """落盘变体结果 (JSON Lines 格式: 1 个变体 1 行).

    :param results: run_scan 返回的结果列表
    :param output: 落盘路径
    :param mode: 变形模式 (basic/medium/aggressive)
    :param baseline_status: 基线状态码
    :raises SystemExit: 1 (落盘失败 → 退出码 1)
    """
    if not output:
        return

    # M5 修复 (brute-codereview 2026-06-29): 落盘前对 headers/body 走 mask_credential
    # 防 X-Forwarded-For / 攻击者 IP / sessionid / token / --params / --path 等
    # 敏感键值明文落盘 (本项目规范 §2.4, 全局约束 §6.1)
    from tools.result_writer import mask_credential

    def _mask_headers(headers):
        """headers dict 每个值走 mask_credential (键名不含敏感信息, 不遮)."""
        if not isinstance(headers, dict):
            return headers
        return {k: mask_credential(str(v)) for k, v in headers.items()}

    def _mask_body(body):
        """body str 走 mask_credential."""
        if not body:
            return body
        return mask_credential(str(body))

    # header (人眼可读注释)
    header_lines = [
        f"# DarkHunter web-waf-bypass 结果",
        f"# mode: {mode}",
        f"# baseline_status: {baseline_status}",
        f"# total: {len(results)}",
        "",
    ]

    # jsonl: 每行 1 个变体 (headers/body 已 mask)
    jsonl_lines = []
    for r in results:
        v = r["variant"]
        record = {
            "url": v.get("url"),
            "method": v.get("method"),
            "headers": _mask_headers(v.get("headers")),
            "body": _mask_body(v.get("body", "")),
            "status": r["status"],
            "size": r["size"],
            "outcome": r["outcome"],
            "error": r["error"],
        }
        jsonl_lines.append(json.dumps(record, ensure_ascii=False))

    content = "\n".join(header_lines) + "\n".join(jsonl_lines) + "\n"

    try:
        save_result(output, content)
        sys.stdout.write(f"[+] 结果已落盘: {output}\n")
    except OSError as e:
        sys.stderr.write(f"[ERR] 落盘失败: {e}\n")
        sys.exit(1)


# ============================================================
# 摘要打印 (4 态统计)
# ============================================================
def _summarize(results: list) -> str:
    """汇总 4 态统计 (返回字符串供 main 打印).

    :param results: run_scan 返回的结果列表
    :return: 汇总字符串, 例: "120 variants: WAF_BLOCKED=45, BYPASSED=8, BASELINE_OK=65, ERROR=2"
    """
    counts = _count_outcomes(results)
    return (
        f"{len(results)} variants: "
        f"WAF_BLOCKED={counts[OUTCOME_WAF_BLOCKED]}, "
        f"BYPASSED={counts[OUTCOME_BYPASSED]}, "
        f"BASELINE_OK={counts[OUTCOME_BASELINE_OK]}, "
        f"DENIED={counts[OUTCOME_DENIED]}, "
        f"ERROR={counts[OUTCOME_ERROR]}"
    )


def print_summary(results: list, mode: str, baseline_status: int) -> None:
    """打印详细摘要 (4 态 + 详情).

    :param results: run_scan 返回的结果列表
    :param mode: 变形模式
    :param baseline_status: 基线状态码
    """
    counts = _count_outcomes(results)
    sys.stdout.write("\n=== 扫描摘要 ===\n")
    sys.stdout.write(f"  mode:           {mode}\n")
    sys.stdout.write(f"  baseline:       {baseline_status}\n")
    sys.stdout.write(f"  总变体:         {len(results)}\n")
    sys.stdout.write(f"  WAF_BLOCKED:    {counts[OUTCOME_WAF_BLOCKED]}\n")
    sys.stdout.write(f"  BYPASSED:       {counts[OUTCOME_BYPASSED]}\n")
    sys.stdout.write(f"  BASELINE_OK:    {counts[OUTCOME_BASELINE_OK]}\n")
    sys.stdout.write(f"  ERROR:          {counts[OUTCOME_ERROR]}\n")

    # 打印 BYPASSED 详情 (前 10 条)
    bypassed = [r for r in results if r["outcome"] == OUTCOME_BYPASSED]
    if bypassed:
        sys.stdout.write(f"\n--- BYPASSED 详情 (前 10 条) ---\n")
        for i, r in enumerate(bypassed[:10]):
            v = r["variant"]
            sys.stdout.write(
                f"  {i + 1:2}. [{r['status']}] {v.get('method')} {v.get('url')}\n"
            )


# ============================================================
# main
# ============================================================
def main(argv=None) -> int:
    """CLI 入口. 返回 0/1/2 (与 web_vuln_scan 完全对齐)."""
    args = parse_args(argv)
    set_log_level(args.verbose, args.quiet)
    validate_args(args)

    # 端口预检 (失败 sys.exit(1))
    host, port = precheck_target(args.target, skip_connect=args.generate_only)

    # WAF opt-in 探测 (延迟)
    probe_result = 0.0
    if (not args.generate_only) and (args.probe_rate_limit or args.waf_mode in ("auto", "probe")):
        target_full = _build_full_url(args.target, args.path, args.params)
        try:
            probe_result = _probe_rate_limit(host, port, target_full)
        except Exception as e:
            logger.warning(
                f"[WAF auto-detect] 探测失败, fallback 到默认: "
                f"{type(e).__name__}: {e}"
            )
            probe_result = 0.0

    delay = _resolve_delay(args.delay, args.probe_rate_limit, probe_result)
    if probe_result > 0:
        logger.warning(
            f"[WAF] 探测到 rate limit, 建议 delay={delay}s"
        )
    elif (not args.generate_only) and args.waf_mode in ("auto", "probe"):
        logger.info(f"[WAF] auto-detect 未发现 rate limit (fallback 无延迟)")

    # Banner (跟 web_vuln_scan 对齐) — M5: 走 cprint 防 GBK PowerShell UnicodeEncodeError
    if not args.quiet:
        from setting.color import cprint
        cprint("=" * 60)
        cprint(
            f"[DarkHunter web-waf-bypass] target={args.target} "
            f"path={args.path} mode={args.mode} "
            f"trust_ip={args.trust_ip or '(none)'} "
            f"delay={delay}s"
        )
        cprint("=" * 60)

    # 主循环 (双层 KeyboardInterrupt)
    try:
        results = run_scan(args, delay)
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] Ctrl+C, 退出 (exit 130)\n")
        sys.exit(130)

    if not results:
        sys.stderr.write("[!] 扫描未产生结果\n")
        return 0

    # v3.0 B-014 fix: 从 results[0] 读 baseline_status (不再走函数属性污染)
    baseline_status = results[0].get("baseline_status", 0) if results else 0

    # 落盘 (默认走 ./results/, 防 CWD 默认 ACL 把 headers/body/sessionid/token 暴露给
    # BUILTIN\Users:(R) — Windows 内网维护场景事故风险, M5 修复)
    if args.output:
        output = args.output
    else:
        os.makedirs("./results", exist_ok=True)
        output = (
            f"./results/web_waf_bypass_{host}_{int(time.time())}.jsonl"
        )
    save_results(results, output, args.mode, baseline_status)

    # 摘要
    summary = _summarize(results)
    sys.stdout.write(f"\n=== {summary} ===\n")
    print_summary(results, args.mode, baseline_status)

    # === --report opt-in: 落盘后生成报告 (P0-3) ===
    if getattr(args, 'report', None):
        try:
            from tools.report_generator import generate_report
            import time as _time  # Path 走文件顶部 from pathlib import Path (P1-3 v2.2.0 修 UnboundLocalError)
            _end_time = _time.strftime('%Y-%m-%d %H:%M:%S')
            _target = getattr(args, 'target', None) or str(args)
            _metadata = {
                'tool': 'web-waf-bypass',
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
