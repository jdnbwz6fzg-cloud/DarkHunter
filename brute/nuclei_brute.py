#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : brute/nuclei_brute.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 新增 nuclei 集成; v2.3.1 codereview 修 14 项)
@脚本说明:
nuclei 集成子工具 — 把 ProjectDiscovery nuclei v3.x 包成 DarkHunter 标准 CLI

【子工具契约 — 跟 web-vuln-scan / web-waf-bypass 完全对齐】
- 16 个 flag (-u / --severity / --tags / --exclude-tags / -t / --nuclei-path / --timeout /
  --max-errors / --threads / --delay / --rate-limit / --bulk-size / --proxy-type / --proxy-host / --proxy-port /
  --no-update-templates / --no-color / --report / -v / --quiet / --output)
- 4 件套: 落盘 / -v INFO / --quiet 全静音 / --no-color 关 ANSI
- 5 件套: 4 件套 + configure_root_logger() + _ensure_stderr_handler (Windows GBK)
- 4 态: FOUND / NOT_FOUND / UNREACHABLE / ERROR (复用 web-vuln-scan 同名)
- 退出码: 0 完成 / 1 落盘或 ERROR 过多 / 2 参数错 / 130 Ctrl+C

【与 web-vuln-scan 的差异】
1. nuclei 不分 HTTP/TCP 全协议统一调 (HTTP / DNS / SSL / TCP / file 等)
2. 不需要端口预检 (nuclei 内置协议层探测 + 重试)
3. 主循环维度是"目标 URL"而不是"payload × utils" (nuclei 自己跑模板)
4. --template 可指本地 POC 仓库 (12w+ yaml), 不传走 nuclei 默认模板
5. -duc = disable-update-check (默认开启, 跳过 30s 模板更新)
6. 【v2.3.1】add per-worker jitter in worker closure (跟 web-vuln-scan B-019 同款修复)

【典型用法】
  # 默认 POC 仓库 (12w+ yaml) + 5 档全跑
  python brute/nuclei_brute.py -u https://target.com

  # 仅 high+critical + output 落盘
  python brute/nuclei_brute.py -u https://target.com --severity critical high -o results/nuclei_hits.txt

  # 自定模板目录 (e.g. 单跑 CVE 目录)
  python brute/nuclei_brute.py -u https://target.com -t "D:\\Tools\\Attack\\Nuclei-Poc-12w+\\cve"

  # 节流 + 限速 (透传 nuclei 原生 flag)
  python brute/nuclei_brute.py -u https://target.com --rate-limit 30 --bulk-size 5 --exclude-tags intrusive

  # 生成报告
  python brute/nuclei_brute.py -u https://target.com --report html
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

# === 关键: 先 from tools.X 触发 brute/tools/__init__.py 加载 (顺序敏感 — 跟 web_vuln_scan 完全对齐)
# 这是 brute/tools 双注册机制的隐式约束:
#   1) sys.path[0] = brute/ (脚本所在目录) 时, import brute.tools 会失败
#      (找 brute 父包 = brute/brute/ 子目录 = 不存在)
#   2) 但 from tools.X 触发加载 brute/tools/__init__.py 后, 该 __init__.py
#      line 54-58 主动把 brute 注册到 sys.modules, 之后 import brute.tools 即可
# 所以顺序必须是: from tools.X (FIRST) → import brute.tools (SECOND)
import sys as _sys
# 把项目根注入 sys.path (跟 brute/tools/__init__.py line 47-48 一致, 兜底直接运行)
_PROJECT_ROOT = str(Path(_sys.argv[0]).resolve().parents[1]) if _sys.argv else ""
if _PROJECT_ROOT and _PROJECT_ROOT not in _sys.path:
    _sys.path.insert(0, _PROJECT_ROOT)
del _sys

import brute.tools  # noqa: F401
from tools.nuclei_utils import (
    DEFAULT_SEVERITY,
    NUCLEI_BIN,
    classify_4_state,
    default_poc_dir,
    extract_matched_url,
    extract_severity,
    extract_template_id,
    find_nuclei,
    parse_nuclei_output,
    run_nuclei,
)
from tools.result_writer import save_result
from tools.dict_loader import load_lines, PATH_NUCLEI_SEVERITY  # noqa: F401
from setting.color import cprint, env_disables_color

# L3:日志配置走顶层入口 (dispatch + 直接运行都幂等)
from darkhunter.logging_setup import configure_root_logger

configure_root_logger()
logger = logging.getLogger(__name__)


# ============================================================
# 5 件套 helper (Windows 11 CN GBK 兜底)
# ============================================================
def _ensure_stderr_handler() -> None:
    """强制 UTF-8 stdout/stderr (跟 web-vuln-scan / web-waf-bypass 完全对齐).

    Windows 11 PowerShell 默认 codepage 是 GBK, 跑 nuclei 把 hit 写到屏幕
    含 emoji / 中文会 UnicodeEncodeError. 这里 reconfigure 到 utf-8 + 兜
    AttributeError (Python 3.7 之前无 reconfigure).
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        # Python 3.7 之前无 reconfigure, 或 sys 已关闭
        pass


# 顶层调用一次 (dispatch + 直接运行都生效)
_ensure_stderr_handler()


# Nuclei-#6 fix: Windows GBK 兜底 (cprint 含 emoji / 中文 GBK 降级)
def _safe_print(text: str, **kwargs) -> None:
    """cprint UnicodeEncodeError 兜底 — Windows GBK codepage 安全打印.

    :param text: 原文本
    :param kwargs: 透传给 cprint
    """
    try:
        cprint(text, **kwargs)
    except UnicodeEncodeError:
        # GBK 不能编码的字符 (e.g. emoji / 全角特殊符号) 替换为 '?'
        sys.stdout.write(text.encode("utf-8", errors="replace").decode("utf-8", errors="replace") + "\n")


# ============================================================
# 常量
# ============================================================
MAX_ERRORS_DEFAULT = 100  # 跟所有现有 brute 对齐 (D1)
SAVE_EVERY = 100          # Nuclei-#5 fix: 每 100 命中 partial save (防 OSError 丢全部命中)
SUPPORTED_PROXY_TYPES = ("socks4", "socks5", "socks5h", "http")  # Nuclei-#9 fix: nuclei proxy whitelist


# ============================================================
# argparse (16 个 flag, 跟 web-vuln-scan 完全对齐)
# ============================================================
def build_parser() -> argparse.ArgumentParser:
    """构造 argparse.

    :return: parser 实例
    """
    p = argparse.ArgumentParser(
        prog="nuclei-brute",
        description=(
            "nuclei 集成子工具 — ProjectDiscovery nuclei v3.x 包装, "
            "5 档严重度 + tags + 自定义模板 + JSON 输出 + 落盘 + 透传 nuclei flag"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""典型用例:
  %(prog)s -u https://target.com                         # 默认模板 + 全 5 档 severity
  %(prog)s -u https://target.com --severity critical high
  %(prog)s -u https://target.com -t D:/Tools/Attack/Nuclei-Poc-12w+/cve
  %(prog)s -u https://t1.com https://t2.com -t 5 --output results/nuclei_hits.txt
  %(prog)s -u https://target.com --tags cve rce --report html
  %(prog)s -u https://target.com --rate-limit 30 --bulk-size 5 --exclude-tags intrusive

并发与节流场景:
  场景 1 (直连基线)     : -u 1 个目标 --threads 5
  场景 2 (多目标并发)   : -u t1 t2 t3 --threads 5
  场景 3 (公网低速)     : -u https://target.com --threads 2 --delay 0.5 --rate-limit 20
  场景 4 (POC 仓库本地) : -u http://127.0.0.1:9909 -t D:/Tools/Attack/Nuclei-Poc-12w+
""",
    )
    # === 必填: 目标 URL 列表 ===
    p.add_argument("-u", "--url", nargs="+", required=True,
                   help="目标 URL 列表 (例: https://target.com 或 http://127.0.0.1:8080)")

    # === 过滤 ===
    p.add_argument("--severity", nargs="+", default=None,
                   choices=list(DEFAULT_SEVERITY),
                   help=f"严重度过滤 ({'/'.join(DEFAULT_SEVERITY)}, 默认全部)")
    p.add_argument("--tags", nargs="+", default=None,
                   help="模板标签过滤 (nuclei -tags, e.g. cve rce sqli)")
    # Nuclei-#11 fix: --exclude-tags (nuclei -etags) — 排除指定标签模板
    p.add_argument("--exclude-tags", nargs="+", default=None,
                   help="排除指定标签模板 (nuclei -etags, e.g. intrusive dos)")

    # === 模板 / binary ===
    p.add_argument("-t", "--template", default=None,
                   help="单个模板文件 / 模板目录 / URL (默认走 nuclei 内置模板 + 本机 POC 仓库)")
    p.add_argument("--nuclei-path", default=None,
                   help=f"nuclei 可执行文件路径 (默认: env DARKHUNTER_NUCLEI_BIN / {NUCLEI_BIN})")

    # === 并发 + 节流 + 错误预算 ===
    p.add_argument("--timeout", type=int, default=600,
                   help="单次 nuclei 调用超时 (秒, 默认 600 = 10 分钟)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"错误上限, 达停 (默认 {MAX_ERRORS_DEFAULT})")
    p.add_argument("--threads", type=int, default=5,
                   help="并发目标数 (nuclei 内部并发另走 nuclei -c, 跟本 flag 不冲突, 默认 5)")
    p.add_argument("--delay", type=float, default=0.0,
                   help="每个目标间延迟 (秒, 默认 0.0 = 不节流)")

    # Nuclei-#10 fix: 透传 nuclei 原生 flag (rate-limit / bulk-size)
    p.add_argument("--rate-limit", type=int, default=None,
                   help="每秒最大请求数 (透传 nuclei -rl, e.g. 30 给公网低速, 默认 nuclei 自带 150)")
    p.add_argument("--bulk-size", type=int, default=None,
                   help="每模板并发 host 数 (透传 nuclei -bs, 默认 nuclei 自带 25)")

    # Nuclei-#9 fix: --proxy-type/--proxy-host/--proxy-port (跨模块 nuclei + proxy_chain 联动)
    p.add_argument("--proxy-type", choices=SUPPORTED_PROXY_TYPES, default=None,
                   help="代理类型 (socks4/socks5/socks5h/http, nuclei 仅 http 真正生效, 其他仅警告+直连)")
    p.add_argument("--proxy-host", default=None,
                   help="代理主机 IP (--proxy-type 不为空时必填)")
    p.add_argument("--proxy-port", type=int, default=None,
                   help="代理端口 (--proxy-type 不为空时必填, 1-65535)")

    # === nuclei 行为开关 ===
    p.add_argument("--no-update-templates", action="store_true", default=True,
                   help="跳过 nuclei 模板更新检查 (默认 True, 本机 POC 仓库已就绪)")
    p.add_argument("--update-templates", dest="no_update_templates",
                   action="store_false",
                   help="强制 nuclei 检查/更新模板 (跟 --no-update-templates 反义)")

    # === 4 件套 ===
    p.add_argument("-o", "--output", default=None,
                   help="结果落盘路径 (默认 results/nuclei_<host>_<ts>.jsonl)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="INFO 级日志 (默认 WARNING)")
    p.add_argument("--quiet", action="store_true",
                   help="只打命中 + 摘要")
    p.add_argument("--no-color", action="store_true",
                   default=env_disables_color()
                   or os.environ.get("DARKHUNTER_NO_COLOR") is not None,
                   help="关闭 ANSI 颜色 (默认 NO_COLOR / DARKHUNTER_NO_COLOR 环境变量已设时自动开)")
    p.add_argument("--report", choices=["html", "json", "md"], default=None,
                   help="扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)")

    return p


def parse_args(argv=None) -> argparse.Namespace:
    """封装 parser.parse_args, 失败 sys.exit(2)."""
    return build_parser().parse_args(argv)


# ============================================================
# 参数校验 (跟 web-vuln-scan.validate_args 完全对齐)
# ============================================================
def validate_args(args) -> List[str]:
    """校验 args, 任何一项失败 sys.exit(2).

    校验项:
    1. -u (URL 列表) scheme 合法 (http/https)
    2. --threads 1-100
    3. --delay 0-60
    4. --max-errors >= 1
    5. --timeout >= 1
    6. --output 父目录存在 (若指定)
    7. --template 路径存在 (若指定)
    8. --nuclei-path 路径存在 (若指定)
    9. --proxy-host/port (若 --proxy-type 不空必须同时设)

    :raises SystemExit: 2 (参数错)
    :return: 规范化后的 targets list (URL 字符串列表)
    """
    targets: List[str] = []
    # 1) URL scheme 校验
    for u in args.url:
        parsed = urlparse(u)
        if parsed.scheme not in ("http", "https"):
            sys.stderr.write(f"[ERR] url 必须是 http:// 或 https:// ({u})\n")
            sys.exit(2)
        if not parsed.hostname:
            sys.stderr.write(f"[ERR] url 缺 host: {u}\n")
            sys.exit(2)
        targets.append(u)

    # 2) threads 范围
    if args.threads < 1 or args.threads > 100:
        sys.stderr.write(
            f"[ERR] threads 必须在 1-100 (当前 {args.threads})\n"
        )
        sys.exit(2)

    # 3) delay 范围
    if args.delay < 0 or args.delay > 60:
        sys.stderr.write(
            f"[ERR] delay 必须在 0-60 秒 (当前 {args.delay})\n"
        )
        sys.exit(2)

    # 4) max-errors
    if args.max_errors < 1:
        sys.stderr.write(
            f"[ERR] max-errors 必须 >= 1 (当前 {args.max_errors})\n"
        )
        sys.exit(2)

    # 5) timeout
    if args.timeout < 1:
        sys.stderr.write(
            f"[ERR] timeout 必须 >= 1 秒 (当前 {args.timeout})\n"
        )
        sys.exit(2)

    # 6) --output 父目录 pre-check
    if args.output:
        out_path = Path(args.output)
        if not out_path.parent.is_dir():
            sys.stderr.write(
                f"[ERR] --output 父目录不存在: {out_path.parent} "
                f"({args.output})\n"
            )
            sys.exit(2)

    # 7) --template 存在性
    if args.template:
        tp = Path(args.template)
        # URL 形式 (http:// / https://) 跳过本地存在性检查
        if not (tp.exists() or tp.is_dir() or tp.is_file()):
            if not str(args.template).startswith(("http://", "https://")):
                sys.stderr.write(
                    f"[ERR] --template 路径不存在: {args.template}\n"
                )
                sys.exit(2)

    # 8) --nuclei-path 存在性
    if args.nuclei_path and not Path(args.nuclei_path).is_file():
        sys.stderr.write(
            f"[ERR] --nuclei-path 不存在或非文件: {args.nuclei_path}\n"
        )
        sys.exit(2)

    # 9) --proxy-* 三者同时设 (Nuclei-#9 fix)
    pt = getattr(args, "proxy_type", None)
    ph = getattr(args, "proxy_host", None)
    pp = getattr(args, "proxy_port", None)
    if pt or ph or pp:
        if not (pt and ph and pp):
            sys.stderr.write(
                "[ERR] --proxy-type / --proxy-host / --proxy-port 三者必须同时传\n"
            )
            sys.exit(2)
        if not (1 <= pp <= 65535):
            sys.stderr.write(
                f"[ERR] --proxy-port 必须在 1-65535 (当前 {pp})\n"
            )
            sys.exit(2)

    return targets


# ============================================================
# 日志级别 (与 web-vuln_scan 完全对齐)
# ============================================================
def set_log_level(verbose: bool, quiet: bool) -> None:
    """-v / --quiet 互斥优先级.

    :param verbose: -v (INFO)
    :param quiet: --quiet (CRITICAL)
    """
    root = logging.getLogger()
    if quiet:
        root.setLevel(logging.CRITICAL)
    elif verbose:
        root.setLevel(logging.INFO)
    else:
        root.setLevel(logging.WARNING)


# ============================================================
# nuclei 二进制预检 (找到才走主循环, 找不到 sys.exit(1))
# ============================================================
def precheck_nuclei(custom_path=None) -> str:
    """预检 nuclei 二进制是否存在, 找不到 sys.exit(1).

    :param custom_path: 用户 --nuclei-path
    :return: nuclei 可执行路径
    :raises SystemExit: 1
    """
    try:
        path = find_nuclei(custom_path)
    except FileNotFoundError as e:
        sys.stderr.write(f"[ERR] {e}\n")
        sys.exit(1)
    return path


# ============================================================
# 4 态结果 dataclass-like (跟 web-vuln-scan VulnResult 简化对齐)
# ============================================================
def _make_hit_record(target: str, hit: Dict) -> Dict:
    """从 nuclei hit dict 抽摘要 → 落盘行 dict.

    :param target: 用户传的 -u 目标 URL
    :param hit: parse_nuclei_output 返回的 hit dict
    :return: 摘要 dict (含 template_id / severity / matched / info.name / info.tags)
    """
    info = hit.get("info") or {}
    return {
        "target": target,
        "template_id": extract_template_id(hit),
        "severity": extract_severity(hit),
        "matched": extract_matched_url(hit),
        "name": info.get("name") or "",
        "tags": ",".join(info.get("tags") or []),
        "type": hit.get("type") or "",
        "timestamp": hit.get("timestamp") or "",
    }


def _build_extra(args) -> List[str]:
    """组装透传给 nuclei 的原生 flag list (Nuclei-#10/#11 fix).

    :param args: argparse Namespace
    :return: 透传 flag list (e.g. ['-rl', '30', '-bs', '5', '-etags', 'intrusive,dos'])
    """
    extra: List[str] = []
    if getattr(args, "rate_limit", None):
        extra += ["-rl", str(args.rate_limit)]
    if getattr(args, "bulk_size", None):
        extra += ["-bs", str(args.bulk_size)]
    if getattr(args, "exclude_tags", None):
        # nuclei -etags 接受逗号字符串
        extra += ["-etags", ",".join(t.strip() for t in args.exclude_tags if t.strip())]
    return extra


# ============================================================
# 单目标 nuclei 调用 (worker)
# ============================================================
def run_nuclei_one(
    target: str,
    severity: Set[str],
    tags: Optional[List[str]],
    exclude_tags: Optional[List[str]],
    template: Optional[str],
    timeout: int,
    max_errors: int,  # noqa: ARG001
    nuclei_path: Optional[str],
    no_update: bool,
    proxy_type: str,
    proxy_host: str,
    proxy_port: int,
    extra: Optional[List[str]],
) -> Tuple[str, int, List[Dict]]:
    """单目标 nuclei 调用 — 返回 (4 态, 退出码, hits)."""
    # Nuclei-#11 fix: 合并 tags + exclude_tags 走 extra (nuclei -tags/-etags 原生支持)
    run_extra = list(extra) if extra else []
    # 注意: exclude_tags 在 _build_extra 已合并到 extra
    try:
        ret, hits = run_nuclei(
            targets=[target],
            severity=severity,
            tags=tags,
            template=template,
            timeout=timeout,
            max_errors=max_errors,
            nuclei_path=nuclei_path,
            no_update=no_update,
            extra=run_extra,
            proxy_type=proxy_type,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
        )
        state = classify_4_state(ret, hits)
        return state, ret, hits
    except subprocess.TimeoutExpired:
        # nuclei 单目标超时 → ERROR (跟 web-vuln-scan.run_scan 同行为对齐)
        logger.warning(f"[{target}] nuclei 超时 ({timeout}s) → ERROR")
        return "ERROR", -1, []
    except FileNotFoundError as e:
        # nuclei 二进制丢了 (理论上 precheck_nuclei 已挡, 兜底)
        logger.error(f"[{target}] nuclei 二进制找不到: {e}")
        return "ERROR", -1, []
    except Exception as e:
        # 其他 (JSON 解析失败 / 子进程崩 / OSError) → ERROR
        logger.error(
            f"[{target}] nuclei worker 异常: {type(e).__name__}: {e}"
        )
        return "ERROR", -1, []


# ============================================================
# 主循环 (ThreadPoolExecutor + as_completed + progress log)
# ============================================================
def run_nuclei_brute(args) -> List[Dict]:
    """主循环: 多目标并发调 nuclei, 收集 4 态 + hits.

    :param args: argparse Namespace (已 validate)
    :return: 命中记录列表 (dict 格式, 每条对应一个 hit)
    """
    targets: List[str] = list(args.url)
    # severity 规范化
    severity = set()
    if args.severity:
        for s in args.severity:
            severity.add(s.lower())
    else:
        severity = set(DEFAULT_SEVERITY)
    tags_list: Optional[List[str]] = list(args.tags) if args.tags else None
    template_path: Optional[str] = args.template
    # --template 缺省处理: 不自动指全 POC 仓库 (124,750 yaml 在 Windows 触发
    # Go 10000-thread 上限崩溃, 实测 nuclei runtime panic)
    # 让 nuclei 自己走 -duc 跳过更新, 用内置 templates (cve / default / detect)
    if not template_path:
        template_path = None
        logger.info(
            "[+] --template 未指定, 走 nuclei 内置 templates (默认 cve/default/detech 等)"
        )

    # Nuclei-#9 fix: 解析 proxy_* 3 参数
    proxy_type = getattr(args, "proxy_type", "") or ""
    proxy_host = getattr(args, "proxy_host", "") or ""
    proxy_port = int(getattr(args, "proxy_port", 0) or 0)
    if proxy_type:
        logger.info(
            f"[+] --proxy-* 指定: {proxy_type}://{proxy_host}:{proxy_port} "
            f"(socks 在 nuclei v3.3.4 仅警告占位, http 走 -proxy-url 真生效)"
        )

    # Nuclei-#10/#11 fix: 透传 extra (rate-limit / bulk-size / exclude-tags)
    extra = _build_extra(args)

    logger.info(
        f"[+] nuclei-brute 启动: targets={len(targets)} "
        f"severity={sorted(severity)} tags={tags_list or '(none)'} "
        f"exclude_tags={getattr(args, 'exclude_tags', None) or '(none)'} "
        f"template={template_path or '(nuclei default)'} "
        f"threads={args.threads} delay={args.delay}s "
        f"timeout={args.timeout}s "
        f"extra={extra or '(none)'}"
    )

    if not args.quiet:
        _safe_print("=" * 60)
        _safe_print(
            f"[DarkHunter nuclei-brute] targets={len(targets)} "
            f"severity={','.join(sorted(severity))} "
            f"template={'POC仓库' if not args.template else args.template}"
        )
        _safe_print("=" * 60)

    # === 进度统计 ===
    state_counts = {"FOUND": 0, "NOT_FOUND": 0, "UNREACHABLE": 0, "ERROR": 0}
    all_hits: List[Dict] = []
    error_count = 0
    completed = 0
    total = len(targets)
    output_path: Optional[str] = getattr(args, "output", None)  # Nuclei-#5 fix: 预解析

    # Nuclei-#27 fix: per-worker jitter 移进 worker 闭包 (跟 web-vuln-scan B-019 同款)
    # 原因: 主循环 sleep 会阻塞 submit 队列填充,30 thread + 0.5s delay 压成 2 QPS
    def _submit_one(target: str):
        """单 worker 入口 — delay jitter 在闭包内执行, 不阻塞主循环 submit."""
        if args.delay > 0:
            time.sleep(random.uniform(0, args.delay))
        return run_nuclei_one(
            target=target,
            severity=severity,
            tags=tags_list,
            exclude_tags=getattr(args, "exclude_tags", None),
            template=template_path,
            timeout=args.timeout,
            max_errors=args.max_errors,
            nuclei_path=args.nuclei_path,
            no_update=args.no_update_templates,
            proxy_type=proxy_type,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            extra=extra,
        )

    # Nuclei-#5 fix: periodic save callback (默认 SAVE_EVERY=100 hits)
    def _maybe_partial_save() -> None:
        if not output_path:
            return
        if len(all_hits) > 0 and len(all_hits) % SAVE_EVERY == 0:
            try:
                save_results(all_hits, output_path, partial=True)
            except OSError as e:
                # 落盘失败只 log, 不阻断主循环
                logger.warning(
                    f"[partial save] 落盘失败 (不影响主循环): "
                    f"{type(e).__name__}: {e}"
                )

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = {}
            for target in targets:
                future = pool.submit(_submit_one, target)
                futures[future] = target

            for future in as_completed(futures):
                target = futures[future]
                completed += 1
                try:
                    state, ret, hits = future.result()
                except KeyboardInterrupt:
                    logger.warning("[!] Ctrl+C, 干净退出")
                    pool.shutdown(wait=False, cancel_futures=True)
                    break
                except Exception as e:
                    logger.error(
                        f"[{target}] 主循环异常: {type(e).__name__}: {e}"
                    )
                    error_count += 1
                    if error_count >= args.max_errors:
                        logger.warning(
                            f"[!] 错误达上限 {args.max_errors}, 停"
                        )
                        break
                    continue

                state_counts[state] = state_counts.get(state, 0) + 1
                # ERROR 计入 error_count (UNREACHABLE 不计, 跟 §2.5 对齐)
                if state == "ERROR":
                    error_count += 1
                # 命中 → 落盘前 harvest hits
                if hits:
                    for h in hits:
                        all_hits.append(_make_hit_record(target, h))
                    # Nuclei-#6 fix: 走 _safe_print 防 GBK 报错
                    if not args.quiet:
                        _safe_print(
                            f"  [HITS] {target} -> {len(hits)} 个命中 "
                            f"(severity={[extract_severity(h) for h in hits]})",
                            color="green",
                        )
                    # Nuclei-#5 fix: partial save (防大数量 hit 一次性落盘失败全丢)
                    _maybe_partial_save()
                # 进度日志 (跟 web-vuln-scan 对齐: % 50 或完成)
                if completed % 5 == 0 or completed == total:
                    logger.info(
                        f"  progress: {completed}/{total} "
                        f"({100 * completed // total}%) "
                        f"FOUND={state_counts['FOUND']} "
                        f"NOT_FOUND={state_counts['NOT_FOUND']} "
                        f"UNREACHABLE={state_counts['UNREACHABLE']} "
                        f"ERROR={state_counts['ERROR']} "
                        f"hits={len(all_hits)}"
                    )
                # 错误上限
                if error_count >= args.max_errors:
                    logger.warning(
                        f"[!] 错误达上限 {args.max_errors}, 停"
                    )
                    break
    except KeyboardInterrupt:
        logger.warning("[!] Ctrl+C, 干净退出")
        sys.exit(130)

    # === 4 态统计 (Nuclei-#32 fix: 加 UNREACHABLE + top severity + hits) ===
    top_severities = ""
    if all_hits:
        try:
            sev_counter = Counter(h.get("severity", "info") for h in all_hits)
            top3 = sev_counter.most_common(3)
            top_severities = " top_severity=" + ",".join(
                f"{s}:{n}" for s, n in top3
            )
        except Exception:
            pass

    logger.info(
        f"[+] 完成: targets={total} FOUND={state_counts['FOUND']} "
        f"NOT_FOUND={state_counts['NOT_FOUND']} "
        f"UNREACHABLE={state_counts['UNREACHABLE']} "
        f"ERROR={state_counts['ERROR']} "
        f"hits={len(all_hits)}"
        f"{top_severities}"
    )
    if not args.quiet:
        _safe_print("\n=== nuclei 扫描摘要 ===")
        _safe_print(f"  总目标:       {total}")
        _safe_print(f"  已完成:       {completed}")
        _safe_print(f"  FOUND:        {state_counts['FOUND']}")
        _safe_print(f"  NOT_FOUND:    {state_counts['NOT_FOUND']}")
        _safe_print(f"  UNREACHABLE:  {state_counts['UNREACHABLE']}")
        _safe_print(f"  ERROR:        {state_counts['ERROR']}")
        _safe_print(f"  命中数:       {len(all_hits)}")
        if top_severities:
            _safe_print(f"  Top severity: {top_severities}")

    return all_hits


# ============================================================
# 落盘 (跟 web-vuln-scan.save_results 对齐, JSON Lines)
# ============================================================
def save_results(hits: List[Dict], output: str, partial: bool = False) -> None:
    """落盘命中 → JSONL 格式 + header.

    Nuclei-#5 fix: 部分保存模式 (partial=True) — OSError 只 logger.warning, 不 sys.exit(1),
    让主循环继续;只有终态 final save 失败才 sys.exit(1)。

    :param hits: 命中记录 list (dict)
    :param output: 输出文件路径
    :param partial: 是否部分保存 (True=OSSafe warning, False=final exit 1)
    :raises SystemExit: 1 (final save 失败)
    """
    # M5 修复 (brute-codereview 2026-06-29): 落盘前 payload/evidence/host 字段
    # 不走 mask_credential (这些是公开信息, mask 不需要); template_id/name/tags 也
    # 公开; 仅 on_hit 调用方传用户凭证时遮蔽 (跟本项目 web-vuln-scan 对齐)
    header_lines = [
        "# DarkHunter nuclei-brute 结果",
        f"# total: {len(hits)}",
        "# mode: partial" if partial else "# mode: final",
        "",
    ]
    jsonl_lines = []
    for h in hits:
        jsonl_lines.append(json.dumps(h, ensure_ascii=False))
    content = "\n".join(header_lines) + "\n".join(jsonl_lines) + "\n"
    try:
        save_result(output, content)
        if partial:
            logger.info(f"[partial save] {output} ({len(hits)} hits)")
        else:
            sys.stdout.write(f"[+] 结果已落盘: {output}\n")
    except OSError as e:
        # Nuclei-#5 fix: partial 与 final 区分
        sys.stderr.write(f"[ERR] 落盘失败: {e}\n")
        if partial:
            logger.warning(
                f"[partial save] 落盘失败 (继续): {type(e).__name__}: {e}"
            )
            return
        # final 落盘失败才 exit 1
        sys.exit(1)


# ============================================================
# main
# ============================================================
def main(argv=None) -> int:
    """CLI 入口. 返回 0/1/2/130.

    :param argv: 命令行参数 (None=sys.argv[1:])
    :return: 退出码
    """
    args = parse_args(argv)
    set_log_level(args.verbose, args.quiet)
    targets = validate_args(args)

    # nuclei 二进制预检 (失败 sys.exit(1))
    precheck_nuclei(args.nuclei_path)

    # 走主循环
    try:
        hits = run_nuclei_brute(args)
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] Ctrl+C, 退出 (exit 130)\n")
        sys.exit(130)

    # dry-run 等价: --quiet + 0 hits → 不落盘 (跟 web-vuln-scan --dry-run 区分;
    # 本工具没 --dry-run, 但 --quiet 时跳过落盘避免无声写盘)
    if args.quiet:
        # --quiet 只打命中 + 摘要, 不落盘 (落盘由 --output opt-in)
        if not args.output:
            return 0

    # 默认落盘 (走 ./results/, 防 CWD 默认 ACL 把命中行暴露给 BUILTIN\Users:(R))
    if args.output:
        output = args.output
    else:
        os.makedirs("./results", exist_ok=True)
        host_part = urlparse(targets[0]).hostname or "nuclei"
        output = f"./results/nuclei_{host_part}_{int(time.time())}.jsonl"

    # 0 hits → 仍落一个空 header, 用户能看到"跑了 0 命中"
    save_results(hits, output)

    # === --report opt-in: 落盘后生成报告 (P0-3 集成) ===
    if getattr(args, "report", None):
        try:
            from tools.report_generator import generate_report
            from pathlib import Path as _Path
            _end_time = time.strftime("%Y-%m-%d %H:%M:%S")
            _metadata = {
                "tool": "nuclei-brute",
                "target_range": ",".join(targets),
                "operator": os.environ.get("USERNAME")
                or os.environ.get("USER") or "unknown",
                "scan_start_time": getattr(args, "_start_time", _end_time),
                "scan_end_time": _end_time,
            }
            _output_path = _Path(output).with_suffix(f".{args.report}")
            generate_report(
                results_dir=_Path(output).parent,
                output_path=_output_path,
                fmt=args.report,
                metadata=_metadata,
            )
            sys.stdout.write(f"[+] 报告已生成: {_output_path}\n")
        except Exception as e:
            logger.warning(
                f"[--report] 报告生成失败 (不阻断主流程): "
                f"{type(e).__name__}: {e}"
            )

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] Ctrl+C, 退出 (exit 130)\n")
        sys.exit(130)
