#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""HTTP directory / path scanner (urllib stdlib, zero deps).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 默认 (--profile all): dirs_1000 + dirs_api + dirs_springboot_actuator 合并
  python scan_dir.py -H 192.168.88.66 --port 8080

  # 仅 Spring Boot Actuator 扫 (高危未授权: /actuator/env, /heapdump ...)
  python scan_dir.py -H target.com --profile springboot

  # 仅 API 端点
  python scan_dir.py -H target.com --profile api

  # 仅通用 web 后台
  python scan_dir.py -H target.com --profile web

  # 自带字典 (覆盖 --profile)
  python scan_dir.py -H target.com --wordlist paths.txt

  # 慢速 + 落盘
  python scan_dir.py -H 192.168.88.66 --delay 0.1 --output found.txt

走 setting/color 统一颜色开关; --no-color 与 NO_COLOR 环境变量生效。

输出策略 (2026-06-27 改):
  默认       只输出 [+] 命中行, INFO 进度日志 (scan start / progress /
             scan complete) 静音. 适合 "我只想看哪些路径存在" 的标准用法.
  -v/--verbose  显示 INFO 进度日志 (老行为, 大字典数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打 (适合重定向到文件).
  ERROR/WARNING 永远可见 (除非 --quiet).

默认超时 (2026-07-01 Bug #7 改): --timeout 5s→1.5s, --max-errors 100→50.
  单 IP / 网关无 HTTP 服务场景下, 50 次连续 UNREACHABLE 触发 run_scan
  提前 abort, 避免线程全卡住跑 11 分钟. 目录扫描对 1.5s 容忍合理.

默认 wall-clock 上限 (2026-07-01 Bug #7 二轮改): 加 --max-runtime
  (秒, 默认 None 不启用) 兜底. 单 IP / 死 IP 场景下, max-errors=50
  理论上 50*1.5/threads=1.5s 就该 abort, 但 executor 调度 + callback
  累计延迟 + state_db 初始化, 实际可能跑 90s+ 还卡住. --max-runtime
  强制 wall-clock 上限, 到点 set stop_flag, 主循环下次 as_completed
  触发时 cancel pending futures, 已飞 probe 跑完 (最坏等 --timeout).
  旧调用方 0 行为变化 (默认 None).
"""
from __future__ import annotations
import argparse
import ipaddress
import logging
import os
import sys
import urllib.parse
from typing import Dict, List, Optional, Set

from recon.common import run_scan
from setting import color
from tools.dict_loader import (
    PATH_DIRS_1000,
    PATH_DIRS_API,
    PATH_DIRS_SPRINGBOOT,
    load_dirs,
    load_lines,
)
from tools.dir_scanner import DEFAULT_UA, try_dir_exists
from tools.result_writer import save_result

logger = logging.getLogger(__name__)


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_dir``.

    Dispatcher (``darkhunter.py``) 走 ``darkhunter/logging_setup.py`` 装
    StreamHandler, ``-v`` / 默认 INFO 日志能到 stderr. 直接 ``py -3.12 -m
    recon.scan_dir`` 走子工具入口时 dispatcher 不会被执行, root logger 没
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

MAX_ERRORS_DEFAULT = 50  # Bug #7 修复 (2026-07-01): 100→50, 50 UNREACHABLE 提前 abort,
                          # 单 IP / 死 IP / 网关无 HTTP 服务场景避免线程全卡住超时
THREADS_DEFAULT = 50  # urllib 串行发包, 默认 50 线程防被 ban

# --profile presets: each maps a profile name to a list of wordlist files
# to merge. Missing files are skipped with a warning (graceful degradation).
# --profile all = full coverage (~1700 unique paths in current wordlists/).
PROFILE_PATHS: Dict[str, List[object]] = {
    "web": [PATH_DIRS_1000],
    "api": [PATH_DIRS_API],
    "springboot": [PATH_DIRS_SPRINGBOOT],
    "all": [PATH_DIRS_1000, PATH_DIRS_API, PATH_DIRS_SPRINGBOOT],
}
PROFILE_DEFAULT = "all"

# 内置常见后台/敏感路径(每行带前导 /, 与用户字典格式对齐)
# 仅在所有字典文件全部缺失时作为最后 fallback 使用。
BUILTIN_PATHS: List[str] = [
    "/admin/", "/administrator/", "/login/", "/login.php", "/admin.php",
    "/wp-admin/", "/wp-login.php", "/manager/", "/manage/", "/console/",
    "/phpmyadmin/", "/pma/", "/mysql/", "/adminer.php", "/adminer/",
    "/api/", "/api/v1/", "/swagger/", "/swagger-ui/", "/docs/",
    "/.git/", "/.git/HEAD", "/.svn/", "/.env", "/.htaccess", "/.htpasswd",
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/phpinfo.php",
    "/test.php", "/info.php", "/server-status", "/server-info",
    "/backup/", "/backups/", "/old/", "/temp/", "/tmp/",
    "/uploads/", "/upload/", "/files/", "/static/", "/assets/",
    "/config/", "/conf/", "/configuration/", "/settings/",
    "/wp-config.php.bak", "/config.php.bak", "/database.php.bak",
    "/index.php.bak", "/web.config", "/WEB-INF/web.xml",
    "/cgi-bin/", "/cgi-bin/test", "/shell.php", "/cmd.php",
    "/actuator/", "/actuator/env", "/actuator/health",
]


def _resolve_port(port: int, scheme: str) -> int:
    """Resolve the actual TCP port from --port / --scheme.

    :param port: explicit port from CLI; 0 / falsy means "auto"
    :param scheme: resolved URL scheme ("http" / "https")
    :return: 443 when scheme is https (auto path); 80 when http;
             otherwise the explicit port value
    """
    if port and port > 0:
        return port
    return 443 if scheme == "https" else 80


def _resolve_scheme(scheme: Optional[str], port: int) -> str:
    """Resolve the URL scheme from --scheme / --port.

    :param scheme: explicit scheme from CLI; None means "auto"
    :param port: explicit port (used to infer scheme when None)
    :return: "https" when port==443 or scheme=="https"; otherwise "http"
    """
    if scheme:
        return scheme
    return "https" if port == 443 else "http"


def _load_profile(profile: str) -> List[str]:
    """Load and merge all wordlists for a given profile.

    Each file is loaded independently; missing files are warned and skipped.
    Final list is dedup preserve-order (load_dirs already dedupes, but cross-
    file merging needs an extra pass).
    """
    paths_to_load = PROFILE_PATHS.get(profile, [])
    merged: List[str] = []
    seen: Set[str] = set()
    loaded_files: List[str] = []
    skipped_files: List[str] = []
    for p in paths_to_load:
        try:
            chunk = load_dirs(p)
        except FileNotFoundError:
            skipped_files.append(p.name)
            continue
        loaded_files.append(f"{p.name}({len(chunk)})")
        for path in chunk:
            if path not in seen:
                seen.add(path)
                merged.append(path)
    if loaded_files:
        logger.info(
            f"profile={profile} merged {len(loaded_files)} file(s) "
            f"{loaded_files} -> {len(merged)} unique paths"
            + (f"; skipped: {skipped_files}" if skipped_files else "")
        )
    return merged


def _load_paths(args) -> List[str]:
    """加载路径列表
    优先级: --wordlist > --profile 字典合并 > BUILTIN_PATHS fallback
    """
    if args.wordlist:
        # load_lines 与 load_dirs 区别: load_lines 不补 / 前缀(每行原样),
        # 此处用户字典可能是任意格式(可能没 / 开头), 故下面手动补
        paths = load_lines(args.wordlist)
        if not paths:
            logger.error(f"字典为空或加载失败: {args.wordlist}")
            sys.exit(2)
        paths = [p if p.startswith("/") else f"/{p}" for p in paths]
        logger.info(
            f"using --wordlist {args.wordlist} -> {len(paths)} paths "
            f"(overrides --profile)"
        )
        return paths

    paths = _load_profile(args.profile)
    if not paths:
        logger.warning(
            f"--profile {args.profile} 字典全部缺失, 回退到手写 BUILTIN_PATHS"
        )
        paths = list(BUILTIN_PATHS)

    if not paths:
        logger.error("路径列表为空")
        sys.exit(2)
    return paths


def _validate_path(path: str) -> bool:
    """防 SSRF / open-redirect 滥用: 拒绝非常规 / 绝对 URL 形态的字典条目.

    Reject rules:
      - 不以 "/" 开头 (相对路径会让 urljoin 相对 base_url 解析, 行为不可预期).
      - 含 "://" (显式 scheme → 完整 URL, 拼接后会变成新 origin).
      - 以 "//" 开头 (protocol-relative URL, urljoin 会用 base scheme 拼接,
        改写到外部 host → SSRF).
      - 含 ".." 路径段 (split on "/" 后任一段为 ".."), 防止目录穿越 /
        绕过 base_url 拼接.
      - **R-018 二次确认 (2026-06-30 v3.0 codereview)**: URL-encoded ".." / 空白
        (e.g. ``%2e%2e`` / ``%20`` / ``%09``) 不会被 ``urllib.parse.urljoin``
        自动解码, 但服务端通常会解码后当真实路径解析 → 目录穿越绕过. 这里先
        ``urllib.parse.unquote`` 再走同一套检查, 防 wordlist 含编码片段绕过.
        unquote 失败 (含非法 %xx) 视作非法路径拒.

    :param path: 候选路径 (来自 wordlist / profile 字典)
    :return: True 当 path 是合法的 server-relative 路径
    """
    if not path.startswith("/"):
        return False
    if path.startswith("//"):
        # protocol-relative URL: urljoin 会用 base scheme 改写到外部 host
        return False
    if "://" in path:
        return False
    # R-018: 先 unquote 再查 .. 段, 防 %2e%2e 等编码绕过. unquote 不抛,
    # 含非法 %xx 时保留原样.
    try:
        decoded = urllib.parse.unquote(path)
    except (ValueError, UnicodeDecodeError):
        return False
    if ".." in decoded.split("/"):
        return False
    # 原始字符串也得查一遍 (覆盖 unquote 没动的部分, 如双写 %2e%2e)
    if ".." in path.split("/"):
        return False
    return True


def _format_hit(url: str, result) -> str:
    """Format a FOUND path line as "url exists (detail)".

    :param url: the full probed URL (scheme://host:port/path)
    :param result: the ScanResult returned by try_dir_exists
    :return: formatted hit line including the result detail
    """
    return f"[+] {url} exists ({result.detail})"


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int/float accepts
    negatives and zero) but that produce silent nonsense at runtime:
      - -t 0 / -t -5  -> ThreadPoolExecutor(max_workers<=0) crashes with
        ValueError deep inside the loop, exit 1 + traceback.
      - --timeout 0 / -1 -> urllib urlopen timeout=0 (effectively no timeout
        / instant timeout depending on urllib version), user sees misleading
        UNREACHABLE everywhere.
      - --delay -1 -> silent no-op (guarded by `if delay > 0` in common.py),
        or worse if guard is removed in future.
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
    if args.max_runtime is not None and args.max_runtime <= 0:
        logger.error(
            f"--max-runtime 必须 > 0 秒 (传入: {args.max_runtime})"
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
    # NOTE: os.access(W_OK) 在 Windows 上只看只读属性 (DOS flag), 不解析
    # ACL — 受限 ACL 目录 (e.g. SYSTEM-only 写入) 会假阳过, 实际 save_result
    # 会以 PermissionError 失败 (内部 swallow). 接受这个 false-positive,
    # 不在这里加重试 / 试写; 落盘失败的退路是 save_result 内 OSError 会被
    # main() 的 try/except 接住并 exit(1), 不静默吞.
    if parent and not os.access(parent, os.W_OK):
        logger.error(
            f"--output 父目录不可写: {parent} (传入: {path!r})"
        )
        sys.exit(2)


def _validate_host(host: str) -> None:
    """Startup check for --host; prevents base_url 拼接出错.

    Rejects: empty / non-str / 含空白 / 含 :// (避免用户传 "http://x" 让
    base_url 变成 "http://http://x:80") / 含 @ (URL credentials, "user:pass@host"
    会让 urllib 把前半段当 userinfo 发出去, 凭据泄露; port 走 --port 显式给).
    IPv6 literal: 接受裸地址 (e.g. "::1") 跟 bracketed (e.g. "[::1]"), 内部
    都规范化; 若是 IPv6 literal, 禁止 host 中已带 ":port" (裸 IPv6 也含 :,
    跟 port 冲突).

    :param host: --host argument
    :raises SystemExit: exit(2) with clean message if invalid
    """
    if not host or not isinstance(host, str):
        logger.error(f"--host 不能为空")
        sys.exit(2)
    if any(c in host for c in (" ", "\t", "\n", "\r")):
        logger.error(f"--host 含空白字符: {host!r}")
        sys.exit(2)
    if "://" in host:
        logger.error(
            f"--host 不应含 :// (scheme 走 --scheme / --port 自动推断): {host!r}"
        )
        sys.exit(2)
    if "@" in host:
        # URL credentials (user:pass@host) — urllib 会把 @ 前半段当 userinfo
        # 发出, 凭据泄露. 端口走 --port 显式指定, 不需要 host 里带 :port.
        logger.error(
            f"--host 不应含 @ (凭据走 --user/--pass 之类 flag, "
            f"不要塞进 --host): {host!r}"
        )
        sys.exit(2)
    # IPv6 检测: 去掉 [ ] 包裹后用 ipaddress 解析. 是 IPv6 literal 时,
    # host 字符串里出现 ":" 是合法的, 但再多一个 ":" 之后跟端口就歧义;
    # 加上 IPv6 literal 已在 [] 内/外已经隐含:port 行为, 所以禁止 IPv6
    # host 含 ":port" 形式.
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    is_ipv6 = False
    try:
        ipaddress.ip_address(bare)
        is_ipv6 = ":" in bare
    except ValueError:
        is_ipv6 = False
    if is_ipv6 and bare.count(":") > 1 and host.count(":") > bare.count(":"):
        # bracketed form 不会让 host.count(":") > bare.count(":")
        logger.error(
            f"--host 是 IPv6 literal 时不应再带 :port "
            f"(端口走 --port): {host!r}"
        )
        sys.exit(2)


def _validate_port(port: int) -> None:
    """Startup check for --port.

    0 / None 走 _resolve_port 自动推断 (80/443), 视为合法.
    1-65535 视为合法. 其它 (负数 / > 65535) exit(2).

    之前 main() 里的 `if not (1 <= port <= 65535)` 用 sys.exit(1), 与其它
    scan_* 工具 startup validate 的 exit(2) 不一致. 提到 startup 改 exit(2).

    :param port: --port argument (int from argparse; 0 means "auto")
    :raises SystemExit: exit(2) with clean message if invalid
    """
    if port and not (1 <= port <= 65535):
        logger.error(
            f"--port 非法: {port} (必须 0=auto 或 1-65535)"
        )
        sys.exit(2)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="HTTP 目录/路径扫描 "
                    "(urllib, 真实 GET, 仅限授权测试)",
        epilog=(
            "示例: "
            "python scan_dir.py -H target.com --profile springboot "
            "| python scan_dir.py -H 192.168.88.66 --wordlist paths.txt"
        ),
    )
    p.add_argument("-H", "--host", required=True,
                   help="目标主机 (IP 或域名)")
    p.add_argument("-p", "--port", type=int, default=0,
                   help="目标端口 (默认 0: 按 --scheme 自动推断)")
    p.add_argument("--scheme", choices=["http", "https"], default=None,
                   help="URL scheme (默认按端口推断: 443→https, 其它→http)")
    p.add_argument("--profile", choices=sorted(PROFILE_PATHS.keys()),
                   default=PROFILE_DEFAULT,
                   help=f"字典场景预设 (默认 {PROFILE_DEFAULT}, "
                        f"~1700 条 web+api+springboot 合并去重); "
                        f"web=dirs_1000 | api=dirs_api | "
                        f"springboot=dirs_springboot_actuator | "
                        f"all=合并以上三种")
    p.add_argument("--wordlist", default=None,
                   help="路径字典文件 (每行一个 /path, "
                        "指定后覆盖 --profile)")
    p.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                   help=f"并发线程数 (默认 {THREADS_DEFAULT})")
    p.add_argument("--timeout", type=float, default=1.5,
                   help="单次请求超时秒数 (默认 1.5; Bug #7 修复 5→1.5, "
                        "单 IP / 死 IP 场景避免线程全卡住)")
    p.add_argument("--delay", type=float, default=0,
                   help="每次尝试间隔秒数 (per-worker jitter, "
                        "默认 0, 推荐 0.1 防封)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT}, "
                        f"跟 run_scan 共用同一计数器)")
    p.add_argument("--max-runtime", type=float, default=None,
                   help="总 wall-clock 上限秒数 (Bug #7 二轮: 到点强制 abort, "
                        "单 IP / 死 IP 场景避免线程卡住跑超时)")
    p.add_argument("--ua", default=DEFAULT_UA, help="自定义 User-Agent")
    p.add_argument("--no-401-as-found", action="store_true",
                   help="401/403 不当 FOUND (降噪, "
                        "默认行为: 401/403 算资源存在)")
    p.add_argument("--output",
                   help="保存命中的 URL 到文件 (权限 0600)")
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
    """scan-dir CLI 入口.

    流程: argparse 解析 → 颜色开关 → 数值参数 startup validate → host /
    port 校验 → --output 父目录 pre-check → --quiet 静默 logger → 默认
    隐藏 INFO + -v opt-in → 字典加载 → 自适应 progress 频率 → run_scan →
    落盘 (若指定).

    :return: 0 成功 / 1 落盘失败 / 2 参数错.
    """
    parser = build_parser()
    args = parser.parse_args()

    # Idempotent root logger handler attach (直接 ``-m recon.scan_dir`` 入口
    # 没有 dispatcher 的 logging_setup, logger.info 会被 silently dropped).
    _ensure_stderr_handler()

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
    validate_resume_args(args)

    # 统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭
    if args.no_color or color.env_disables_color():
        color.set_enabled(False)

    # 数值参数 startup validate (修 Bug A/B/C/D, 见 _validate_runtime_args
    # docstring).
    _validate_runtime_args(args)

    # host / port 启动期校验 (修 Bug I/J, 之前 main 内 if not (1<=port<=65535)
    # 用 sys.exit(1), 跟其它 scan_* 的 exit(2) 不一致; host 未校验, 含空白
    # / :// 的 base_url 会导致 urllib 不可预测行为).
    _validate_host(args.host)
    _validate_port(args.port or 0)

    # --output 父目录 pre-check (修 Bug E, save_result 内部 swallow 路径错误
    # 导致 exit 0, 见 _validate_output_path docstring).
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
    # 用 root logger setLevel (不是 "recon"), 因为 ``python -m recon.scan_dir``
    # 入口下当前 __name__ == "__main__", getLogger("recon") 限不到.
    # root 设 WARNING 不会影响 urllib3 / paramiko 等第三方 — 它们默认 WARNING.
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    scheme = _resolve_scheme(args.scheme, args.port or 0)
    port = _resolve_port(args.port or 0, scheme)
    # IPv6 literal 必须在 URL 中用 [] 包裹 (RFC 3986): "http://[::1]:80" 而
    # 不是 "http://::1:80" (后者多出来的 ":" 会让端口解析错乱). 这里用
    # ipaddress 识别裸 IPv6 输入并自动加 []; 已带 [] 的跳过.
    host_for_url = args.host
    if not (host_for_url.startswith("[") and host_for_url.endswith("]")):
        try:
            ipaddress.ip_address(host_for_url)
            is_ipv6_literal = ":" in host_for_url
        except ValueError:
            is_ipv6_literal = False
        if is_ipv6_literal:
            host_for_url = f"[{host_for_url}]"
    base_url = f"{scheme}://{host_for_url}:{port}"
    paths = _load_paths(args)
    # 过滤非法路径(防 SSRF)
    valid_paths = [p for p in paths if _validate_path(p)]
    if len(valid_paths) < len(paths):
        logger.warning(
            f"已过滤 {len(paths) - len(valid_paths)} 条非法路径 "
            f"(非 / 开头 / 含 :// / 以 // 开头 / 含 .. 路径段)"
        )

    treat_auth_as_found = not args.no_401_as_found

    def probe(path, timeout):
        """Worker probe for run_scan: delegate to try_dir_exists.

        :param path: candidate URL path (must start with "/")
        :param timeout: per-request timeout in seconds
        :return: ScanResult (FOUND=exists / NOT_FOUND=missing /
                 UNREACHABLE / ERROR)
        """
        return try_dir_exists(
            base_url, path, timeout=timeout, ua=args.ua,
            treat_auth_as_found=treat_auth_as_found,
        )

    # 自适应 progress 频率 (跟 scan-host/scan-port 对齐):
    # ≤50 不打, 50-500 每 50, 500-5000 每 500, ≥5000 每 2000.
    n_paths = len(valid_paths)
    if args.quiet:
        progress_every = 0
    elif n_paths <= 50:
        progress_every = 0
    elif n_paths <= 500:
        progress_every = 50
    elif n_paths <= 5000:
        progress_every = 500
    else:
        progress_every = 2000

    hits = run_scan(
        valid_paths,
        probe,
        scan_name=f"{base_url}",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=_format_hit,
        color_hits=not args.no_color,
        progress_every=progress_every,
        # 断点恢复 (P1-4): 目录扫描慢, 走数千路径时 resume 价值高.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-dir",
        state_extra=(("profile", args.profile), ("no_401_as_found", bool(args.no_401_as_found))),
        max_runtime=args.max_runtime,  # Bug #7 二轮: 总时间上限
    )
    # 落盘: 写格式化命中行, 每行一条 (与 scan-host/scan-subdomain 对齐).
    # 修 Bug E 配套: save_result 内部 swallow OSError 静默 exit 0, 加
    # try/except 让落盘失败时整个 CLI 退出码 != 0, shell 脚本能感知.
    if hits and args.output:
        try:
            for _path, line in hits:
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
                'tool': 'scan-dir',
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
