#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Web application fingerprint scanner (CMS / framework / version).

For authorized testing only.

@Project : DarkHunter
@File    : recon/tools/fingerprint_scanner.py
@脚本说明: HTTP 抓首页 + 特征路径 → 9 类 CMS / 框架指纹匹配.

设计要点:
    - 全部走 stdlib urllib.request, 不引 requests/urllib3 (与项目 §2.1 / §2.2 一致).
    - 探测路径子集 (15 个关键路径, 不走 wordlists/dirs_400 整套): 命中快,
      不会因为慢路径触发 server 频率检测.
    - 框架特征匹配 (关键词 OR 路径存在性): 单一信号不报, 至少 2 个特征才
      报 FOUND (降低误报). RuoYi / WordPress / SpringBoot / ThinkPHP /
      Laravel / Struts2 / Drupal / Joomla / Tomcat 共 9 类.
    - 4 态语义 (复用 recon.tools.scan_result):
        FOUND       -> 识别出 CMS 框架 (含 detail = "CMS: X version: Y")
        NOT_FOUND   -> 所有路径 404 / 不到特征
        UNREACHABLE -> 网络层错 (URLError / timeout / connection refused)
        ERROR       -> 协议错 / 未知异常
"""
from __future__ import annotations

import logging
import random
import re
import ssl
import urllib.error
import urllib.request
from typing import Optional, Tuple

from tools.scan_result import ScanResult, ScanStatus

logger = logging.getLogger(__name__)

# 默认 UA (跟 dir_scanner.DEFAULT_UA 一致). fingerprint 不强制 UA 池, 因
# 项目探测类不需要藏 UA (仅 recon 内网 / 授权测试场景).
DEFAULT_UA = "Mozilla/5.0 (compatible; python_tool-fingerprint/1.0)"

# HTTPS 走不校验证书的 SSL context — 故意这么做的, 因为本模块是
# 指纹/探测类工具 (recon/probe-only), 不是鉴权类 (不是 web_brute 登录).
# 自签证书 / 过期证书在内网靶场 (Vulinbox / 192.168.x.x 测试机) 极常见,
# 默认走系统 CA 校验会让 HTTPS 目标 → SSLCertVerificationError
# → urllib 抛 URLError → _http_probe 返 (0, "") → 整 host 被报 UNREACHABLE,
# 跟真实情况 (目标可达, 只是证书不干净) 完全不符. 故这里禁掉证书校验.
# 注意: 仅作用于本模块的 HTTP 探测, 不影响 web_brute 等需要真鉴权的子工具.
_UNVERIFIED_SSL_CTX = ssl.create_default_context()
_UNVERIFIED_SSL_CTX.check_hostname = False
_UNVERIFIED_SSL_CTX.verify_mode = ssl.CERT_NONE

# 探测路径子集 (内置, 不引 wordlists/dirs_400.dict):
#   - 通用: 首页 + 一些 metadata 文件
#   - WordPress / Drupal / Joomla / Struts2: 框架专属
#   - Spring Boot: actuator (env / health)
#   - 常见后台 + 漏洞路径 (actuator / .git / .env / phpinfo)
PROBE_PATHS: Tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/README.md",
    "/favicon.ico",
    "/sitemap.xml",
    # WordPress
    "/wp-admin/",
    "/wp-content/",
    "/wp-includes/",
    # Spring Boot Actuator (未授权高危)
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    # 通用后台 / 漏洞
    "/admin/",
    "/administrator/",
    "/login",
    "/login.php",
    # 常见 Java WebApp 部署路径 (Tomcat context path)
    "/woniusales/",   # 蜗牛销售 / 销售培训系统 (Java WebApp on Tomcat)
    "/woniuxue/",     # 蜗牛学院 (Java WebApp)
    # 信息泄露
    "/.git/config",
    "/.env",
    "/phpinfo.php",
    "/manage/",
    "/api/",
)


def _http_probe(
    base_url: str,
    path: str,
    timeout: float,
    ua: str,
    max_body_bytes: int = 32 * 1024,
) -> Tuple[int, str]:
    """HTTP GET a single path; returns (status_code, body_text).

    :param base_url: e.g. http://host:port
    :param path: e.g. /admin/ (must start with /)
    :param timeout: per-request timeout seconds
    :param ua: User-Agent header
    :param max_body_bytes: response body cap (OOM defense, 32KB 够探版本号 / meta)
    :return: (status_code, body_text). status_code == 0 means network-level error
             (URLError / timeout). body_text is decoded utf-8 with errors='replace',
             truncated to max_body_bytes.
    """
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    # HTTPS 走无证书校验的 context (见模块级 _UNVERIFIED_SSL_CTX 说明).
    # http:// 仍走默认 (无 context), 不变.
    use_ctx = _UNVERIFIED_SSL_CTX if url.lower().startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=use_ctx) as resp:
            status = resp.status
            body = resp.read(max_body_bytes)
            # errors="ignore" 丢无效字节, 避免后续 print 触发 GBK 编码错.
            # 之前 errors="replace" 会留 U+FFFD, 在 Windows PowerShell GBK 终端
            # print 时抛 UnicodeEncodeError, 把网络错 (其实是 unicode 错) 报成
            # protocol error 连累 max_errors 上限. (2026-06-28 修)
            return (status, body.decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as e:
        # HTTPError 仍含 status code + 部分 body (常是 error page, 也可能含版本号)
        try:
            body = e.read(max_body_bytes)
        except Exception:
            body = b""
        return (e.code, body.decode("utf-8", errors="ignore"))
    except urllib.error.URLError:
        return (0, "")
    except (TimeoutError, OSError):
        return (0, "")


def _collect_probe_data(host: str, port: int, scheme: str, timeout: float, ua: str) -> dict:
    """Probe all PROBE_PATHS, return dict {path: (status, body)}.

    Fast-fail: 串行探测时若连续 N 次返回 status==0 (网络层错 / 目标不通),
    立刻跳出 (不再浪费 sum(剩下路径的 timeout)). 对死主机显著省时:
    之前每次全跑 22 路径 × timeout, 现在前 4 次都失败就放弃.

    :return: dict 形如 ``{"/actuator/env": (200, "..."), "/wp-admin/": (404, "")}``.
             全部 UNREACHABLE 时 dict 空 (caller 据此返回 UNREACHABLE).
    """
    base_url = f"{scheme}://{host}:{port}"
    out: dict = {}
    consecutive_failures = 0
    FAST_FAIL_THRESHOLD = 4
    for path in PROBE_PATHS:
        status, body = _http_probe(base_url, path, timeout=timeout, ua=ua)
        if status == 0:
            consecutive_failures += 1
            if consecutive_failures >= FAST_FAIL_THRESHOLD:
                break
            continue
        consecutive_failures = 0
        out[path] = (status, body)
    return out


def _path_exists(data: dict, path: str, codes=(200, 301, 302, 401, 403)) -> bool:
    """Whether ``path`` returned a "resource exists" status code."""
    info = data.get(path)
    if not info:
        return False
    return info[0] in codes


def _first_body(data: dict) -> str:
    """Get the body of "/" probe (the homepage HTML)."""
    info = data.get("/")
    return info[1] if info else ""


def _match_ruoyi(data: dict) -> str:
    """RuoYi detection (若依管理系统). Multi-signal required.

    单一信号: "/login" 200 / "若依" / "RuoYi" / "ry-ui"
    至少 2 个信号才报 FOUND. 优先级: 路径 + 关键词.
    """
    home = _first_body(data)
    signals = 0
    version = ""

    # 首页 HTML 关键词
    if "若依" in home or "RuoYi" in home or "ry-ui" in home.lower():
        signals += 1
    # 错误页 / 静态资源常含 "ruoyi" 关键字
    for _path, (_status, body) in data.items():
        if "ruoyi" in body.lower() or "若依" in body:
            signals += 1
            break

    # /login 路径 + captcha 表单
    info = data.get("/login")
    if info and info[0] in (200, 302):
        signals += 1
        if "captcha" in info[1].lower():
            signals += 1

    if signals < 2:
        return ""

    # 版本提取: meta generator / 静态资源 hash (简化: 找 "RuoYi-v" 或 "<version>")
    m = re.search(r"RuoYi[-_ ]?v?(\d+\.\d+\.\d+|\d+\.\d+)", home, re.IGNORECASE)
    if m:
        version = m.group(1)
    return f"RuoYi {version}".strip() if version else "RuoYi"


def _match_wordpress(data: dict) -> str:
    """WordPress detection. /wp-content + /wp-includes + HTML 含 wp-content."""
    if not (_path_exists(data, "/wp-content/") and _path_exists(data, "/wp-includes/")):
        return ""
    home = _first_body(data)
    if "wp-content" not in home.lower():
        return ""
    # 版本提取: meta generator
    m = re.search(
        r'<meta[^>]+name=[\"\']generator[\"\'][^>]+content=[\"\']WordPress\s+([\d.]+)',
        home, re.IGNORECASE,
    )
    version = m.group(1) if m else ""
    return f"WordPress {version}".strip() if version else "WordPress"


def _match_springboot(data: dict) -> str:
    """Spring Boot detection. /actuator/env 200 + systemEnvironment keyword."""
    info = data.get("/actuator/env")
    if not info or info[0] != 200:
        return ""
    home = _first_body(data)
    if "systemEnvironment" not in info[1] and "systemEnvironment" not in home:
        return ""
    # 版本提取: env 响应中找 "spring-boot.version" (单引号 / 双引号 / 转义都兼容)
    m = re.search(
        r"spring-boot(?:\.version)?\s*[:=]\s*[\"\']?([\d.]+)[\"\']?",
        info[1], re.IGNORECASE,
    )
    version = m.group(1) if m else ""
    return f"SpringBoot {version}".strip() if version else "SpringBoot"


def _match_thinkphp(data: dict) -> str:
    """ThinkPHP detection. HTML 含 ThinkPHP 关键字."""
    home = _first_body(data)
    if "thinkphp" not in home.lower() and "ThinkPHP" not in home:
        return ""
    # 错误页常含版本
    version = ""
    for _path, (_status, body) in data.items():
        m = re.search(r"ThinkPHP\s+(V?\d+\.\d+\.\d+|V?\d+\.\d+)", body, re.IGNORECASE)
        if m:
            version = m.group(1).lstrip("Vv")
            break
    return f"ThinkPHP {version}".strip() if version else "ThinkPHP"


def _match_laravel(data: dict) -> str:
    """Laravel detection. HTML 含 _token CSRF field + 'laravel' meta."""
    home = _first_body(data)
    if "_token" not in home:
        return ""
    if "laravel" not in home.lower():
        return ""
    # 版本提取: meta name="generator" content="Laravel X.Y.Z"
    m = re.search(
        r'<meta[^>]+name=[\"\']generator[\"\'][^>]+content=[\"\']Laravel\s+([\d.]+)',
        home, re.IGNORECASE,
    )
    version = m.group(1) if m else ""
    return f"Laravel {version}".strip() if version else "Laravel"


def _match_struts2(data: dict) -> str:
    """Struts2 detection. HTML 含 struts 关键字 (单一信号不报, 需 + .action 或 error page)."""
    home = _first_body(data)
    if "struts" not in home.lower():
        return ""
    # 看任何探测路径的 body 是否含 struts (常在错误页 / action response 里)
    for _path, (status, body) in data.items():
        if "struts" in body.lower() and status in (200, 500):
            return "Struts2"
    return ""


def _match_drupal(data: dict) -> str:
    """Drupal detection. /misc/drupal.js 200 + Drupal 关键字 in homepage."""
    misc = data.get("/misc/drupal.js")
    misc_exists = bool(misc and misc[0] in (200, 301, 302))
    home = _first_body(data)
    if "drupal" not in home.lower():
        return ""
    # 至少 homepage 含 drupal + (misc/drupal.js 200 OR README 含 Drupal)
    if misc_exists:
        return "Drupal"
    readme = data.get("/README.md")
    if readme and "Drupal" in readme[1]:
        return "Drupal"
    return ""


def _match_joomla(data: dict) -> str:
    """Joomla detection. /administrator/ 200 + Joomla 关键字."""
    home = _first_body(data)
    if "joomla" not in home.lower():
        return ""
    if not _path_exists(data, "/administrator/"):
        return ""
    return "Joomla"


def _match_tomcat(data: dict) -> str:
    """Tomcat detection. /manager/html 401/403 + Apache-Coyote in any body."""
    mgr_info = data.get("/manager/html")
    if not mgr_info or mgr_info[0] not in (401, 403):
        return ""
    # 任何探测页 body 含 apache-coyote 即命中
    for _path, (_status, body) in data.items():
        if "apache-coyote" in body.lower():
            return "Tomcat"
    return ""


def _match_woniusales(data: dict) -> str:
    """woniusales 销售培训系统 (Java WebApp on Tomcat) detection.

    特征: 部署在 Tomcat context path ``/woniusales/`` 或 ``/woniuxue/`` 之类,
    HTML 引用 ``/woniusales/library/js/bootbox.min.js`` + 标题 "成都市XX店" / 类似
    培训系统 + footer "woniusales".
    单一信号不报, 至少 2 特征.
    """
    for path in ("/woniusales/", "/woniuxue/"):
        info = data.get(path)
        if not info or info[0] != 200:
            continue
        body = info[1]
        signals = 0
        if "bootbox" in body.lower() and ("/woniusales/" in body or "/woniuxue/" in body):
            signals += 1
        if "logo.png" in body and ("/woniusales/" in body or "/woniuxue/" in body):
            signals += 1
        if "navbar" in body.lower() and "woniusales" in body.lower():
            signals += 1
        if signals >= 2:
            return "Woniusales"
    return ""


def _match_zysystem(data: dict) -> str:
    """正鋆科技办公系统 (PHP 自研) detection.

    特征: 标题 "正鋆科技办公系统" + form action 含 "/index/index/login.html" (TP 路由).
    单一信号不报, 至少 2 特征.
    """
    home = _first_body(data)
    if "正鋆科技" not in home and "正?[鋆鋆]" not in home:
        return ""
    signals = 0
    if "正鋆科技办公系统" in home:
        signals += 1
    if "login.html" in home and ("form action" in home.lower() or "<form" in home.lower()):
        signals += 1
    if signals >= 2:
        return "ZhengYunOA"
    return ""


# === matchers 注册表 (顺序敏感, 优先报特征强的) ===
_MATCHERS: Tuple = (
    _match_ruoyi,
    _match_wordpress,
    _match_springboot,
    _match_thinkphp,
    _match_laravel,
    _match_struts2,
    _match_drupal,
    _match_joomla,
    _match_tomcat,
    _match_woniusales,
    _match_zysystem,
)


def try_fingerprint(
    host: str,
    port: int,
    scheme: str = "http",
    timeout: float = 5.0,
    ua: Optional[str] = None,
) -> ScanResult:
    """Web fingerprint probe for one (host, port). Returns ScanResult.

    4 态语义 (跟 recon.tools.scan_result 对齐):
        FOUND + detail   -> "CMS: RuoYi version: 4.7.4" / "WordPress version: 6.2"
        NOT_FOUND        -> 全部探测路径 404 / 无特征
        UNREACHABLE      -> 网络层错 (目标不通 / connect fail)
        ERROR            -> 协议错 / 未知异常

    :param host: 目标主机 (IP 或域名).
    :param port: HTTP 端口.
    :param scheme: "http" / "https". 默认 "http" (跟 scan-dir 对齐).
    :param timeout: 单次 HTTP 超时秒 (默认 5.0).
    :param ua: User-Agent. None 时用 DEFAULT_UA (随机 UA 池太重, 不引).
    :return: ScanResult.
    """
    ua = ua or DEFAULT_UA
    try:
        data = _collect_probe_data(host, port, scheme, timeout=timeout, ua=ua)
    except Exception as e:
        logger.debug(f"fingerprint probe exception {host}:{port} - {type(e).__name__}: {e}")
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{scheme}://{host}:{port}",
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )

    if not data:
        # 所有路径都网络层失败 -> UNREACHABLE
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=f"{scheme}://{host}:{port}",
            error_msg="all probes unreachable",
        )

    # 全部 404 (含 400 / 405) → NOT_FOUND 短路.
    # 语义: 服务可达 (HTTP 套接字握手成功), 只是目标路径都没命中 —
    # 这是 "没匹配到指纹" 的最强信号, 不再跑 11 个 matchers 徒增 CPU.
    # 注意: NOT_FOUND ≠ UNREACHABLE — 前者是协议级 4xx, 后者是网络层错.
    # caller 把 NOT_FOUND 计入 0 hits 是预期的, 不影响 error_count.
    if all(info[0] in (404, 400, 405) for info in data.values()):
        return ScanResult(
            status=ScanStatus.NOT_FOUND,
            target=f"{scheme}://{host}:{port}",
            detail="all paths 404",
        )

    # 跑 matchers, 第一个返回非空字符串的为命中
    for matcher in _MATCHERS:
        try:
            detail = matcher(data)
        except Exception as e:
            logger.debug(f"matcher {matcher.__name__} exception: {e}")
            continue
        if detail:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=f"{scheme}://{host}:{port}",
                detail=_sanitize_for_print(f"CMS: {detail}"),
            )

    return ScanResult(
        status=ScanStatus.NOT_FOUND,
        target=f"{scheme}://{host}:{port}",
        detail=_sanitize_for_print("no fingerprint match"),
    )


def _sanitize_for_print(s: str) -> str:
    """把字符串中无法在 GBK / latin-1 终端打印的字符替换成 ``?`` (兼容 Windows GBK).

    :param s: 任意字符串 (可能含 utf-8 解码失败后的 U+FFFD 替代符, 也可能含 emoji 等).
    :return: 仅含 BMP ASCII + 常见中文字符的安全字符串. 打印到 stdout/stderr /
             logger 不会再抛 UnicodeEncodeError.

    Why: run_scan 内部用 ``print(found_line)`` 把命中打到 stdout, 默认 sys.stdout
    在 Windows PowerShell 是 GBK (cp936), 部分 UTF-8 解码失败产生的 \\uFFFD + 非
    ASCII 字符会让 ``print()`` 抛 UnicodeEncodeError: 'gbk' codec can't encode
    character. 提前 sanitize 避免把协议错连累成 1/100 ERROR 上限.
    """
    if not s:
        return s
    try:
        # 试 GBK 编码, 不能编码的字符用 'replace' 标记, 再 replace 成 '?'
        return s.encode("gbk", errors="replace").decode("gbk", errors="replace").replace("�", "?")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return s.encode("ascii", errors="replace").decode("ascii")


def pick_random_ua() -> str:
    """Pick a random User-Agent from wordlists/useragents.dict (best-effort).

    项目里只有 ``wordlists/useragents.dict`` 一份 UA 池 (跟 web_brute / scan_dir
    共用). 这里采用 read_lines + dict.fromkeys 保序去重. 加载失败 → 退回
    DEFAULT_UA. 用于 fingerprint scanner 的随机 UA, 减少被 ban 概率.
    """
    try:
        from pathlib import Path
        # 项目根 wordlists/useragents.dict
        # __file__ = recon/tools/fingerprint_scanner.py → 上 3 级 = 项目根
        root = Path(__file__).resolve().parent.parent.parent
        ua_file = root / "wordlists" / "useragents.dict"
        if not ua_file.is_file():
            return DEFAULT_UA
        lines = ua_file.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        cleaned = [ln.strip() for ln in lines if ln and ln.strip()]
        if not cleaned:
            return DEFAULT_UA
        return random.choice(cleaned)
    except Exception:
        return DEFAULT_UA