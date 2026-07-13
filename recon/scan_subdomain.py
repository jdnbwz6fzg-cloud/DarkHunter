#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Subdomain DNS resolution scanner (stdlib gethostbyname, zero deps).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 默认 (--tier wydomain3000): 3000 条字典, 国内业务命名覆盖
  python scan_subdomain.py -H target.com -t 100

  # 精简档 (200 条常见前缀, 快速预扫)
  python scan_subdomain.py -H target.com --tier top200

  # 自带字典 + 慢速 (覆盖 --tier)
  python scan_subdomain.py -H target.com --wordlist subs.txt -t 50 --delay 0.05

  # 落盘
  python scan_subdomain.py -H target.com -t 100 --output subs.txt
"""
from __future__ import annotations
import argparse
import ipaddress
import logging
import os
import sys
from typing import Dict, List, Optional, Tuple

from recon.common import run_scan
from setting import color
from tools.dict_loader import (
    PATH_SUBDOMAINS_TOP200,
    PATH_SUBDOMAINS_WYDOMAIN_3000,
    load_lines,
    load_subdomains,
)
from tools.result_writer import save_result
from tools.subdomain_scanner import try_subdomain_resolve

logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 100  # DNS resolver 本地缓存命中 < 1ms, 100 并发足够


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_subdomain``.

    Dispatcher (``darkhunter.py``) 走 ``darkhunter/logging_setup.py`` 装
    StreamHandler, ``-v`` / 默认 INFO 日志能到 stderr. 直接 ``py -3.12 -m
    recon.scan_subdomain`` 走子工具入口时 dispatcher 不会被执行, root logger
    没 handler, ``logger.info(...)`` 被 silently dropped. 这里幂等地补一份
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

# --tier presets: maps tier name -> wordlist path. Missing file falls back
# to BUILTIN_PREFIXES with a warning. Default = wydomain3000 (15x coverage
# vs the previous top200; 国内广泛使用的子域名字典, 覆盖国内业务命名).
TIER_PATHS: Dict[str, object] = {
    "top200": PATH_SUBDOMAINS_TOP200,
    "wydomain3000": PATH_SUBDOMAINS_WYDOMAIN_3000,
}
TIER_DEFAULT = "wydomain3000"

# Built-in common subdomain prefixes (covers business, ops, test, mail, CDN).
# All entries are ASCII; deduplicated via dict.fromkeys at module load.
_BUILTIN_PREFIXES_RAW: List[str] = [
    # 业务
    "www", "mail", "email", "webmail", "smtp", "pop", "pop3", "imap",
    "ftp", "sftp", "ssh", "vpn", "remote", "rdp",
    # 业务系统
    "admin", "manage", "manager", "console", "dashboard", "panel",
    "portal", "cms", "blog", "forum", "wiki", "oa", "erp", "crm",
    "shop", "store", "pay", "payment", "order", "trade", "api",
    "app", "mobile", "m", "h5", "wechat", "wx",
    # 内部/测试
    "dev", "develop", "development", "test", "testing", "qa", "staging",
    "stage", "pre", "preview", "beta", "alpha", "demo", "sandbox",
    "internal", "intra", "intranet", "lan", "local", "localhost",
    # 运维/监控
    "monitor", "monitoring", "zabbix", "nagios", "prometheus", "grafana",
    "kibana", "log", "logs", "elk", "sentry", "status", "health",
    "metrics", "alert", "alarm",
    # 数据库/中间件
    "mysql", "redis", "mongo", "mongodb", "postgres", "postgresql",
    "mssql", "oracle", "db", "database", "phpmyadmin", "pma", "adminer",
    "kafka", "rabbitmq", "activemq", "rocketmq", "zookeeper",
    # 容器/编排
    "docker", "k8s", "kubernetes", "rancher", "swarm", "mesos",
    "registry", "harbor",
    # 文档/代码
    "git", "gitlab", "github", "gitea", "svn", "bitbucket",
    "docs", "doc", "confluence", "jira",
    # 静态资源
    "static", "assets", "img", "image", "images", "pic", "pics",
    "cdn", "cdn1", "cdn2", "media", "video", "vod", "live",
    # 文件/备份
    "backup", "bak", "old", "temp", "tmp", "cache", "download",
    "downloads", "files", "upload", "uploads",
    # 杂
    "www1", "www2", "web1", "web2", "app1", "api1", "test1",
    "v1", "v2", "v3", "new", "legacy",
    "mfa", "sso", "auth", "oauth", "cas", "ldap", "ad",
    "share", "shared", "public", "private",
    "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
    "mx", "mx1", "mx2", "smtp1", "smtp2",
    "ftp1", "ftp2",
]

# Dedup preserve-order once at import time so the fallback list is clean.
# (load_lines / load_subdomains already dedupe via _clean_lines, but the raw
# fallback list lives outside dict_loader and would otherwise carry dupes like
# the historical 'wiki' duplicate.)
BUILTIN_PREFIXES: List[str] = list(dict.fromkeys(_BUILTIN_PREFIXES_RAW))


def _load_prefixes(args) -> List[str]:
    """加载子域名前缀列表
    优先级: --wordlist > --tier 字典 > BUILTIN_PREFIXES fallback
    """
    if args.wordlist:
        prefixes = load_lines(args.wordlist)
        if not prefixes:
            logger.error(f"字典为空或加载失败: {args.wordlist}")
            sys.exit(2)
        logger.info(
            f"using --wordlist {args.wordlist} -> {len(prefixes)} prefixes "
            f"(overrides --tier)"
        )
        return prefixes

    path = TIER_PATHS.get(args.tier)
    try:
        prefixes = load_subdomains(path)
        logger.info(
            f"using --tier {args.tier} ({path.name}) "
            f"-> {len(prefixes)} prefixes"
        )
    except FileNotFoundError:
        logger.warning(
            f"字典 {path.name} 未找到, 回退到手写 BUILTIN_PREFIXES"
        )
        prefixes = list(BUILTIN_PREFIXES)

    if not prefixes:
        logger.error("子域名前缀列表为空")
        sys.exit(2)
    return prefixes


def _normalize_host(host: str) -> Tuple[Optional[str], str]:
    """规范化 + 校验主域;非法返 (None, reason)

    Returns:
        (normalized, "")              OK
        (None, reason_str)            非法, reason 解释原因

    Rules: strip / lowercase / drop trailing dot; reject empty, whitespace
    (space/tab/newline), single-label names (no '.'), pure IP literals
    (子域扫描必须基于域名, 不接受 IP 字面量), and empty dot-labels
    (e.g. ``foo..bar`` 因 '.split(".")' 产生空段).
    """
    if not isinstance(host, str):
        return None, f"必须是字符串, 收到 {type(host).__name__}"
    h = host.strip().lower().rstrip(".")
    if not h:
        return None, "不能为空"
    if " " in h or "\t" in h or "\n" in h or "\r" in h:
        return None, "含空白字符 (空格/Tab/换行)"
    if h.count(".") < 1:
        return None, "无顶级域 (子域扫描需要形如 example.com 的域名, 'localhost' / 'host' 不支持)"
    # 拒绝纯 IP 字面量: 子域扫描必须以域名为基础, 传 IP 没意义 (反之请用 scan-host).
    # 用 ipaddress.ip_address 兜 IPv4 + IPv6 (含压缩写法 ::1, fe80::1 等).
    try:
        ipaddress.ip_address(h)
        return None, "子域扫描需要域名, 不接受 IP 字面量"
    except ValueError:
        pass
    # 拒绝空 label (foo..bar / .example.com / example..com 等): 拆段后
    # 任意一段为 '' 即视为格式错误, 避免后续 gethostbyname 抛 ambiguous 错.
    if any(label == "" for label in h.split(".")):
        return None, "含空标签 (连续 '.' 或首尾 '.', 例: foo..bar / .example.com)"
    return h, ""


def _build_subdomains(host: str, prefixes: List[str]) -> List[str]:
    """拼接 prefix.host 候选并去重。

    _normalize_host 是 host 校验的单一入口;之前版本在两处做 strip/validate
    且规则不一致 (一处漏了 \\t 检查), 统一到此处。
    """
    h, reason = _normalize_host(host)
    if not h:
        logger.error(f"主域非法: {host!r} ({reason})")
        sys.exit(2)
    candidates = (f"{p}.{h}" for p in prefixes if p)
    # 去重保序;load_lines 已 dedup, BUILTIN_PREFIXES fallback 在 import 时已
    # dedup, 此处是 defense-in-depth。
    return list(dict.fromkeys(candidates))


def _format_hit(sub: str, result) -> str:
    """Format a FOUND subdomain line as "sub -> ip".

    :param sub: the resolved subdomain (prefix.host)
    :param result: the ScanResult returned by try_subdomain_resolve
    :return: formatted hit line including the resolved IP from detail
    """
    return f"[+] {sub} -> {result.detail}"


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int/float accepts
    negatives and zero) but that produce silent nonsense at runtime:
      - -t 0 / -t -5  -> ThreadPoolExecutor(max_workers<=0) crashes with
        ValueError deep inside the loop, exit 1 + traceback.
      - --timeout 0 / -1 -> gethostbyname / connect get clamped to 0 (probe
        always "times out" instantly), user sees misleading NOT_FOUND
        everywhere.
      - --delay -1 -> silent no-op (guarded by `if delay > 0` in common.py),
        or worse if guard is removed in future.
      - --max-errors 0 / -1 -> first ERROR (or any ERROR) immediately
        triggers abort, producing spurious "consecutive protocol errors"
        stops.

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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="子域名 DNS 解析扫描 "
                    "(gethostbyname + 多线程, 仅限授权测试)",
        epilog="示例: python scan_subdomain.py -H target.com -t 100 --output subs.txt",
    )
    p.add_argument("-H", "--host", required=True,
                   help="主域名 (形如 target.com)")
    p.add_argument("--tier", choices=sorted(TIER_PATHS.keys()),
                   default=TIER_DEFAULT,
                   help=f"字典档位 (默认 {TIER_DEFAULT}, ~3000 条国内业务命名覆盖); "
                        f"top200=精简 200 条 | wydomain3000=wydomain 3000 条")
    p.add_argument("--wordlist", default=None,
                   help="子域名前缀字典 (每行一个前缀, "
                        "指定后覆盖 --tier)")
    p.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                   help=f"并发线程数 (默认 {THREADS_DEFAULT}, "
                        f"DNS resolver 本地缓存命中 < 1ms)")
    p.add_argument("--timeout", type=float, default=2.0,
                   help="软超时秒数 (参考值, "
                        "gethostbyname 无原生超时, 默认 2)")
    p.add_argument("--delay", type=float, default=0,
                   help="每次尝试间隔秒数 (per-worker jitter, "
                        "默认 0, 推荐 0.05 防本地 resolver 限速)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT})")
    p.add_argument("--output",
                   help="保存命中的子域到文件 (权限 0600, "
                        "格式: sub -> ip)")
    p.add_argument("--no-color", action="store_true",
                   help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量). "
                        "强制绿色 [+] 命中行变成纯文本, 适合管道 / 日志归档")
    p.add_argument("--report", choices=['html', 'json', 'md'], default=None,
                   help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)')
    p.add_argument("--quiet", action="store_true",
                   help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
                        "适合 stdout 重定向到文件时使用")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="显示 INFO 进度日志 (scan start / progress / scan complete). "
                        "默认隐藏, 只显示 [+] 命中行 + ERROR/WARNING")
    # 断点恢复 (P1-4 v3.0.1.x): --resume / --state-output 走 helper.
    from tools.scan_state import add_resume_args
    add_resume_args(p)
    return p


def main():
    """scan-subdomain CLI 入口.

    流程: argparse 解析 → startup validate (-t / --timeout / --delay /
    --max-errors 数值边界) → color/quiet 开关 → 加载字典 → 规范化主域 →
    自适应 progress 频率 → run_scan → 落盘 (若指定).

    :return: 0 成功 / 1 落盘失败 / 2 参数错.
    """
    parser = build_parser()
    args = parser.parse_args()

    # Idempotent root logger handler attach (直接 ``-m recon.scan_subdomain`` 入口
    # 没有 dispatcher 的 logging_setup, logger.info 会被 silently dropped).
    _ensure_stderr_handler()

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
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
    # 大字典数排查时有用. --quiet 完全静音 (logging.disable 已在上面调过).
    # 用 root logger setLevel (不是 "recon"), 因为 ``python -m recon.scan_subdomain``
    # 入口下当前 __name__ == "__main__", getLogger("recon") 限不到.
    # root 设 WARNING 不会影响 urllib3 / paramiko 等第三方 — 它们默认 WARNING.
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    prefixes = _load_prefixes(args)
    subdomains = _build_subdomains(args.host, prefixes)
    if not subdomains:
        logger.error("无可用候选子域")
        sys.exit(2)

    def probe(sub, timeout):
        """Worker probe for run_scan: delegate to try_subdomain_resolve.

        :param sub: candidate fully-qualified subdomain
        :param timeout: soft timeout in seconds (gethostbyname has no native
                        timeout; this is a reference value)
        :return: ScanResult (FOUND=resolved / NOT_FOUND=nxdomain /
                 UNREACHABLE / ERROR)
        """
        return try_subdomain_resolve(sub, timeout)

    # 自适应 progress 频率 (跟 scan-host/scan-port 对齐):
    # ≤50 不打, 50-500 每 50, 500-5000 每 500, ≥5000 每 2000.
    n_subs = len(subdomains)
    if args.quiet:
        progress_every = 0
    elif n_subs <= 50:
        progress_every = 0
    elif n_subs <= 500:
        progress_every = 50
    elif n_subs <= 5000:
        progress_every = 500
    else:
        progress_every = 2000

    hits = run_scan(
        subdomains,
        probe,
        scan_name=f"{args.host} ({len(subdomains)} subs)",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=_format_hit,
        color_hits=not args.no_color,
        progress_every=progress_every,
        # 断点恢复 (P1-4): 子域名字典大 (3000+), resume 价值高.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-subdomain",
        state_extra=(("tier", args.tier),),
    )
    # 落盘: 写格式化命中行, 每行一条 (与其它 scan_* 工具对齐;
    # 此前 scan-subdomain 也走 save_result 但没显式 try/except, 跟
    # scan-host 修前同款问题: save_result 静默吞 OSError 导致 exit 0).
    if args.output and hits:
        try:
            for _sub, line in hits:
                save_result(args.output, line)
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
        logger.info(f"results saved to {args.output} ({len(hits)} entries)")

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
                'tool': 'scan-subdomain',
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
