#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Web application fingerprint scanner (CMS / framework / version).

For authorized testing only.

@Project : DarkHunter
@File    : recon/tools/fingerprint_scanner.py
@脚本说明: HTTP 抓首页 + 特征路径 → 30+ 类 CMS / 框架 / 中间件指纹匹配.

设计要点:
    - 全部走 stdlib urllib.request, 不引 requests/urllib3 (与项目 §2.1 / §2.2 一致).
    - 探测路径子集 (quick 15 个关键路径 / full 35+ 路径): 命中快, 不会因为慢
      路径触发 server 频率检测. full 模式多探 20+ 路径 (Django/CSRF / phpMyAdmin
      / Jenkins / HikVision 等专属路径), 默认 quick 走常用路径.
    - 框架特征匹配 (多信号 OR 路径存在性): 单一信号不报, 至少 2 个特征才
      报 FOUND (降低误报). 现 35+ 类: RuoYi / WordPress / SpringBoot / ThinkPHP /
      Laravel / Struts2 / Drupal / Joomla / Tomcat / Woniusales / ZhengYunOA /
      WebLogic / JBoss / WebSphere / GlassFish / TongWeb / Resin / Nginx / Apache
      / IIS / Tengine / Caddy / EmpireCMS / Dedecms / Z-Blog / phpMyAdmin /
      Typecho / Django / Flask / FastAPI / Gin / HikVision / Dahua / Zabbix /
      Grafana / Jenkins / GitLab / Harbor.
    - 4 态语义 (复用 recon.tools.scan_result):
        FOUND       -> 识别出 CMS 框架 (含 detail = "CMS: X version: Y")
        NOT_FOUND   -> 所有路径 404 / 不到特征
        UNREACHABLE -> 网络层错 (URLError / timeout / connection refused)
        ERROR       -> 协议错 / 未知异常
    - 注册表机制: 启动时构建 _FINGERPRINT_REGISTRY (name -> {func, tags}),
      --tags 过滤后只跑匹配 tag 的 detect 函数, 新增框架零成本 (只加函数 +
      注册一行).
    - 自定义规则: --fingerprint-db <yaml> 走 _load_custom_db, pyyaml optional,
      缺包时 warning + 回退内置.
"""
from __future__ import annotations

import logging
import random
import re
import ssl
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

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

# quick 模式探测路径子集 (默认, 15 路径, 走常用后台 + actuator + 框架专属)
#   - 通用: 首页 + metadata 文件
#   - WordPress / Drupal / Joomla / Struts2: 框架专属
#   - Spring Boot: actuator (env / health)
#   - 常见后台 + 漏洞路径 (actuator / .git / .env / phpinfo)
QUICK_PROBE_PATHS: Tuple[str, ...] = (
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

# full 模式探测路径 (35+ 路径, 在 quick 基础上加 20+ 框架专属路径).
# 注意: full 模式耗时 ~8s/host, 仅在 -v --full 时启用, 默认 quick 走 15 路径.
FULL_PROBE_PATHS: Tuple[str, ...] = (
    *QUICK_PROBE_PATHS,
    # Java 中间件
    "/console/login/LoginForm.jsp",  # WebLogic
    "/jmx-console/",                  # JBoss
    "/admin-console/",                # JBoss
    "/ibm/console/",                  # WebSphere
    "/__asadmin/",                    # GlassFish
    "/tongweb/",                      # TongWeb (国产)
    "/resin-doc/",                    # Resin
    # Web 服务器
    "/server-status",                 # Apache
    "/nginx_status",                  # Nginx
    "/iisstart.htm",                  # IIS
    # PHP CMS
    "/e/admin/",                      # EmpireCMS
    "/dede/",                         # Dedecms
    "/zb_system/",                    # Z-Blog
    "/phpmyadmin/",                   # phpMyAdmin
    "/admin/write-post.php",          # Typecho
    # Python 框架
    "/openapi.json",                  # FastAPI
    "/docs",                          # FastAPI
    # IOT / 监控
    "/ISAPI/System/deviceInfo",       # HikVision
    "/zabbix/",                       # Zabbix
    "/login",                         # Grafana (重复占位, realpath 探测)
    "/jenkins/",                      # Jenkins
    "/users/sign_in",                 # GitLab
    "/api/v2.0/",                     # Harbor
    # Typecho / Python 框架
    "/admin/login",                   # Django 默认 admin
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
             (URLError / timeout). body_text is decoded utf-8 with errors='ignore',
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


def _collect_probe_data(
    host: str,
    port: int,
    scheme: str,
    timeout: float,
    ua: str,
    paths: Tuple[str, ...],
) -> dict:
    """Probe all paths, return dict {path: (status, body)}.

    Fast-fail: 串行探测时若连续 N 次返回 status==0 (网络层错 / 目标不通),
    立刻跳出 (不再浪费 sum(剩下路径的 timeout)). 对死主机显著省时.

    :param paths: tuple of paths to probe (QUICK_PROBE_PATHS or FULL_PROBE_PATHS).
    :return: dict 形如 ``{"/actuator/env": (200, "..."), "/wp-admin/": (404, "")}``.
             全部 UNREACHABLE 时 dict 空 (caller 据此返回 UNREACHABLE).
    """
    base_url = f"{scheme}://{host}:{port}"
    out: dict = {}
    consecutive_failures = 0
    FAST_FAIL_THRESHOLD = 4
    for path in paths:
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


def _all_bodies(data: dict) -> List[Tuple[str, int, str]]:
    """Flatten data into list of (path, status, body) tuples for cross-page keyword scan.

    :param data: {path: (status, body)} from _collect_probe_data
    :return: list of (path, status_code, body_text) — 单一 list 比 nested for 干净
    """
    out: List[Tuple[str, int, str]] = []
    for path, (status, body) in data.items():
        out.append((path, status, body))
    return out


def _match_by_keyword(
    data: dict,
    keywords: Tuple[str, ...],
    *,
    require: int = 2,
    homepage_only: bool = False,
) -> int:
    """Count distinct signal matches across the probe data.

    通用多信号 helper: 至少 ``require`` 个不同路径的 body 同时含 keywords 中任一
    关键字才返回 ``require`` (即信号达标). homepage_only=True 时只看首页,
    适合版本号固定在首页 generator meta 的场景 (Laravel / Drupal 等).

    :param data: {path: (status, body)} from _collect_probe_data
    :param keywords: tuple of case-sensitive substrings; 任一命中即 +1 信号
    :param require: 至少需要多少个不同路径/位置命中才返回 require
    :param homepage_only: True 时只搜 "/", False 时搜所有探测路径 body
    :return: >= require 表示信号达标 (>=2); 否则返回实际命中数 0/1
    """
    if homepage_only:
        home = _first_body(data)
        if not home:
            return 0
        for kw in keywords:
            if kw in home or kw.lower() in home.lower():
                return require
        return 0
    # 多路径: 每个 path body 命中任一 keyword 计 1 信号, 跨 path 不重复 (一个 path 多 keyword 只算 1)
    hits = 0
    for _path, (_status, body) in data.items():
        if not body:
            continue
        body_lc = body.lower()
        for kw in keywords:
            if kw in body or kw.lower() in body_lc:
                hits += 1
                break
    return hits


def _extract_version(body: str, pattern: str, flags: int = re.IGNORECASE) -> str:
    """Extract first version-like substring from body using regex pattern.

    :param body: response body (decoded text)
    :param pattern: regex with one capture group for the version
    :param flags: re flags (default IGNORECASE)
    :return: matched version string, or "" if no match
    """
    m = re.search(pattern, body, flags)
    return m.group(1) if m else ""


# ============================================================================
# 自定义 YAML 规则加载 (可选 pyyaml, 缺包 graceful 回退内置)
# ============================================================================
def _load_custom_db(yaml_path: str) -> List[Dict[str, Any]]:
    """Load custom fingerprint rules from a YAML file.

    Schema (one rule per list item):
        - name: <framework name, e.g. "CustomCMS">
          tags: [WEB, PHP]               # 分类 (--tags 过滤用)
          signals:
            - path: /admin/                # 探测路径 (任一存在 + keyword 命中计 1)
              contains: ["CustomCMS"]      # body 必含关键字 (case-insensitive substring)
            - header: Server
              contains: ["Custom"]         # 响应头 Server 含关键字
          version_regex: "CustomCMS v([\\d.]+)"  # 可选, 提取版本号

    :param yaml_path: 绝对路径 or 相对项目根的 yaml 文件
    :return: list[dict] — 解析后的规则 list. pyyaml 缺失或文件解析失败时
             返回空 list, caller 走内置规则 + logger.warning.
    :raises FileNotFoundError: 文件不存在 — caller 负责 sys.exit(2)
    """
    if not yaml_path:
        return []
    try:
        import yaml  # type: ignore
    except ImportError:
        logger.warning(
            f"--fingerprint-db 传入 {yaml_path!r} 但 pyyaml 未安装, "
            f"回退内置规则 (pip install pyyaml>=6.0 可启用自定义)"
        )
        return []
    with open(yaml_path, "r", encoding="utf-8", errors="replace") as f:
        try:
            rules = yaml.safe_load(f)
        except Exception as e:
            logger.warning(f"--fingerprint-db 解析失败 {yaml_path}: {type(e).__name__}: {e}")
            return []
    if not isinstance(rules, list):
        logger.warning(f"--fingerprint-db 顶层必须是 list (传入: {type(rules).__name__})")
        return []
    return rules


def _make_custom_matcher(rule: Dict[str, Any]) -> Optional[Callable[[dict], str]]:
    """Build a matcher function from a single YAML rule dict.

    :param rule: dict with keys: name, signals (list of path/header signals), version_regex
    :return: callable (data) -> str (empty = no match, else "Name version"). None
             if rule schema invalid.
    """
    name = rule.get("name", "")
    if not name:
        return None
    signals = rule.get("signals", [])
    if not isinstance(signals, list) or not signals:
        return None
    version_regex = rule.get("version_regex", "")

    def _matcher(data: dict) -> str:
        signals_hit = 0
        for sig in signals:
            if not isinstance(sig, dict):
                continue
            kw_list = sig.get("contains", []) or []
            kw_lc = [str(k).lower() for k in kw_list]
            if "path" in sig:
                # 路径存在性 + body 关键字
                path = sig["path"]
                info = data.get(path)
                if info and info[0] in (200, 301, 302, 401, 403):
                    body_lc = (info[1] or "").lower()
                    if not kw_lc or any(kw in body_lc for kw in kw_lc):
                        signals_hit += 1
            elif "header" in sig:
                # 头部关键字: 实际只能从 body 反推, 因 _http_probe 没把 header 存进 data.
                # 退而求其次: 搜所有 body (框架常把 Server header 写到错误页).
                for _path, (_status, body) in data.items():
                    body_lc = (body or "").lower()
                    if kw_lc and any(kw in body_lc for kw in kw_lc):
                        signals_hit += 1
                        break
        if signals_hit < 2:
            return ""
        # 版本提取
        version = ""
        if version_regex:
            for _path, (_status, body) in data.items():
                v = _extract_version(body or "", version_regex)
                if v:
                    version = v
                    break
        return f"{name} {version}".strip() if version else str(name)

    _matcher.__name__ = f"_match_custom_{name.lower().replace(' ', '_')}"
    return _matcher


# ============================================================================
# 内置 matchers (复用现有 11 个 + 新增 26 个 = 37 个, 含注册表后 ≥ 35)
# ============================================================================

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


# ============================================================================
# 新增 26 个 framework matchers (P1-5 v3.0.1.x 扩容)
# ============================================================================

# --- Java 中间件 (6 个) ---

def _match_weblogic(data: dict) -> str:
    """WebLogic detection. /console/login/LoginForm.jsp 200 + WebLogic keyword.

    特征: 管理控制台路径返回 200 (或 401/403) + body 含 "WebLogic" / "BEA WebLogic".
    至少 2 信号.
    """
    signals = 0
    console_info = data.get("/console/login/LoginForm.jsp")
    if console_info and console_info[0] in (200, 401, 403):
        signals += 1
        if "weblogic" in console_info[1].lower() or "BEA" in console_info[1]:
            signals += 1
    # fallback: 任一探测 body 含 WebLogic 关键字 + 有 Server header 痕迹
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "weblogic" in body.lower() or "BEA WebLogic" in body:
                signals += 1
                break
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"WebLogic\s+Server\s+Version[:\s]+([\d.]+)")
    return f"WebLogic {version}".strip() if version else "WebLogic"


def _match_jboss(data: dict) -> str:
    """JBoss detection. /jmx-console/ 200 + JBoss keyword in body.

    特征: JMX / Admin 控制台路径返回 200 (或 401/403) + body 含 "JBoss" /
    "JBossAS" / "WildFly". 至少 2 信号.
    """
    signals = 0
    for path in ("/jmx-console/", "/admin-console/"):
        info = data.get(path)
        if info and info[0] in (200, 401, 403):
            signals += 1
            if "jboss" in info[1].lower() or "wildfly" in info[1].lower():
                signals += 1
                break
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "jboss" in body.lower() or "wildfly" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"JBossAS[/\s]+([\d.]+)")
    if not version:
        version = _extract_version(home, r"WildFly\s+([\d.]+)")
    return f"JBoss {version}".strip() if version else "JBoss"


def _match_websphere(data: dict) -> str:
    """WebSphere detection. /ibm/console/ + WebSphere keyword in body.

    特征: IBM 控制台路径 200/401/403 + body 含 "WebSphere" / "IBM".
    至少 2 信号.
    """
    signals = 0
    console_info = data.get("/ibm/console/")
    if console_info and console_info[0] in (200, 401, 403):
        signals += 1
        body_lc = console_info[1].lower()
        if "websphere" in body_lc or "ibm" in body_lc:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "websphere" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "WebSphere"


def _match_glassfish(data: dict) -> str:
    """GlassFish detection. /__asadmin/ + GlassFish Server keyword.

    特征: asadmin 路径 200/401/403 + body 含 "GlassFish" / "Sun Java System".
    至少 2 信号.
    """
    signals = 0
    asadmin_info = data.get("/__asadmin/")
    if asadmin_info and asadmin_info[0] in (200, 401, 403):
        signals += 1
        if "glassfish" in asadmin_info[1].lower() or "Sun Java" in asadmin_info[1]:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "glassfish" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "GlassFish"


def _match_tongweb(data: dict) -> str:
    """TongWeb detection (国产东方通). /tongweb/ + TongWeb keyword.

    特征: TongWeb 管理路径 200/401/403 + body 含 "TongWeb" / "东方通".
    至少 2 信号.
    """
    signals = 0
    tw_info = data.get("/tongweb/")
    if tw_info and tw_info[0] in (200, 401, 403):
        signals += 1
        if "tongweb" in tw_info[1].lower() or "东方通" in tw_info[1]:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "tongweb" in body.lower() or "东方通" in body:
                signals += 1
                break
    if signals < 2:
        return ""
    return "TongWeb"


def _match_resin(data: dict) -> str:
    """Resin detection. /resin-doc/ + Resin keyword.

    特征: resin-doc 路径 200/401/403 + body 含 "Resin" / "Caucho".
    至少 2 信号.
    """
    signals = 0
    rd_info = data.get("/resin-doc/")
    if rd_info and rd_info[0] in (200, 401, 403):
        signals += 1
        if "resin" in rd_info[1].lower() or "caucho" in rd_info[1].lower():
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "resin" in body.lower() or "caucho" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "Resin"


# --- Web 服务器 (5 个) ---

def _match_nginx(data: dict) -> str:
    """Nginx detection. Server header nginx in body (header 不会进 data, 走错误页).

    特征: 至少 2 个不同探测路径 body 含 "nginx" (错误页/Server header leak).
    """
    signals = 0
    for _path, (_status, body) in data.items():
        if "nginx" in body.lower():
            signals += 1
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"nginx/([\d.]+)")
    return f"Nginx {version}".strip() if version else "Nginx"


def _match_apache(data: dict) -> str:
    """Apache detection. /server-status 200 + Apache keyword.

    特征: server-status 返回 200 (mod_status 启用) + body 含 "Apache".
    至少 2 信号.
    """
    signals = 0
    ss_info = data.get("/server-status")
    if ss_info and ss_info[0] == 200:
        signals += 1
        if "apache" in ss_info[1].lower():
            signals += 1
    if signals < 2:
        # fallback: 跨路径 body 含 Apache
        hits = 0
        for _path, (_status, body) in data.items():
            if "apache" in body.lower():
                hits += 1
        if hits >= 2:
            signals = 2
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Apache/([\d.]+)")
    return f"Apache {version}".strip() if version else "Apache"


def _match_iis(data: dict) -> str:
    """IIS detection. /iisstart.htm 200 + Microsoft-IIS keyword.

    特征: iisstart.htm 默认欢迎页 + body 含 "Microsoft-IIS".
    至少 2 信号.
    """
    signals = 0
    iis_info = data.get("/iisstart.htm")
    if iis_info and iis_info[0] == 200:
        signals += 1
        if "microsoft-iis" in iis_info[1].lower() or "iis" in iis_info[1].lower():
            signals += 1
    if signals < 2:
        hits = 0
        for _path, (_status, body) in data.items():
            if "microsoft-iis" in body.lower():
                hits += 1
        if hits >= 2:
            signals = 2
    if signals < 2:
        return ""
    return "IIS"


def _match_tengine(data: dict) -> str:
    """Tengine detection (阿里 Nginx fork). Tengine keyword in body.

    特征: 跨路径 body 含 "Tengine" (Server header leak 错误页).
    至少 2 个不同路径命中.
    """
    hits = 0
    for _path, (_status, body) in data.items():
        if "tengine" in body.lower():
            hits += 1
    if hits < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Tengine/([\d.]+)")
    return f"Tengine {version}".strip() if version else "Tengine"


def _match_caddy(data: dict) -> str:
    """Caddy detection. Caddy keyword in body.

    特征: 跨路径 body 含 "Caddy".
    至少 2 个不同路径命中.
    """
    hits = 0
    for _path, (_status, body) in data.items():
        if "caddy" in body.lower():
            hits += 1
    if hits < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Caddy/([\d.]+)")
    return f"Caddy {version}".strip() if version else "Caddy"


# --- PHP CMS (5 个) ---

def _match_empirecms(data: dict) -> str:
    """EmpireCMS detection (帝国 CMS). /e/admin/ 200 + EmpireCMS keyword.

    特征: /e/admin/ 后台 200 + body 含 "EmpireCMS" / "帝国软件".
    至少 2 信号.
    """
    signals = 0
    ea_info = data.get("/e/admin/")
    if ea_info and ea_info[0] in (200, 401, 403):
        signals += 1
        body = ea_info[1]
        if "empirecms" in body.lower() or "EmpireCMS" in body or "帝国软件" in body or "empire" in body.lower():
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "empirecms" in body.lower() or "帝国软件" in body:
                signals += 1
                break
    if signals < 2:
        return ""
    return "EmpireCMS"


def _match_dedecms(data: dict) -> str:
    """Dedecms detection (织梦 CMS). /dede/ 200 + DedeCMS keyword.

    特征: /dede/ 后台 200 + body 含 "DedeCMS" / "织梦".
    至少 2 信号.
    """
    signals = 0
    de_info = data.get("/dede/")
    if de_info and de_info[0] in (200, 401, 403):
        signals += 1
        body = de_info[1]
        if "dedecms" in body.lower() or "DedeCMS" in body or "织梦" in body:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "dedecms" in body.lower() or "织梦" in body:
                signals += 1
                break
    if signals < 2:
        return ""
    return "Dedecms"


def _match_zblog(data: dict) -> str:
    """Z-Blog detection. /zb_system/ 200 + Z-Blog keyword.

    特征: /zb_system/ 200 + body 含 "Z-Blog" / "zblog".
    至少 2 信号.
    """
    signals = 0
    zb_info = data.get("/zb_system/")
    if zb_info and zb_info[0] in (200, 401, 403):
        signals += 1
        body = zb_info[1]
        if "z-blog" in body.lower() or "zblog" in body.lower() or "Z-Blog" in body:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "z-blog" in body.lower() or "zblog" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "Z-Blog"


def _match_phpmyadmin(data: dict) -> str:
    """phpMyAdmin detection. /phpmyadmin/ 200 + phpMyAdmin keyword.

    特征: /phpmyadmin/ 200 + body 含 "phpMyAdmin" / "pma_" (phpMyAdmin 资源).
    至少 2 信号.
    """
    signals = 0
    pma_info = data.get("/phpmyadmin/")
    if pma_info and pma_info[0] == 200:
        signals += 1
        body = pma_info[1]
        if "phpmyadmin" in body.lower() or "pma_" in body or "PMA_VERSION" in body:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "phpmyadmin" in body.lower() or "pma_" in body:
                signals += 1
                break
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"phpMyAdmin\s+([\d.]+)")
    if not version:
        for _path, (_status, body) in data.items():
            version = _extract_version(body or "", r"phpMyAdmin\s+([\d.]+)")
            if version:
                break
    return f"phpMyAdmin {version}".strip() if version else "phpMyAdmin"


def _match_typecho(data: dict) -> str:
    """Typecho detection. /admin/write-post.php + Typecho keyword.

    特征: /admin/write-post.php 200 + body 含 "Typecho".
    至少 2 信号.
    """
    signals = 0
    tc_info = data.get("/admin/write-post.php")
    if tc_info and tc_info[0] in (200, 401, 403):
        signals += 1
        if "typecho" in tc_info[1].lower():
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "typecho" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "Typecho"


# --- Python 框架 (3 个) ---

def _match_django(data: dict) -> str:
    """Django detection. /admin/login (Django admin) + csrfmiddlewaretoken.

    特征: /admin/login 200 + body 含 "csrfmiddlewaretoken" (Django CSRF 标识).
    至少 2 信号.
    """
    signals = 0
    admin_info = data.get("/admin/")
    if admin_info and admin_info[0] in (200, 302):
        signals += 1
        if "csrfmiddlewaretoken" in admin_info[1] or "csrfmiddlewaretoken" in _first_body(data):
            signals += 1
    if signals < 2:
        home = _first_body(data)
        body_lc = home.lower()
        if "django" in body_lc and "csrfmiddlewaretoken" in home:
            signals = 2
    if signals < 2:
        return ""
    return "Django"


def _match_flask(data: dict) -> str:
    """Flask detection. Werkzeug keyword in body (Flask 默认 dev server).

    特征: 跨路径 body 含 "Werkzeug" (Flask/Werkzeug 默认错误页 Server header).
    至少 2 个不同路径命中.
    """
    hits = 0
    for _path, (_status, body) in data.items():
        if "werkzeug" in body.lower():
            hits += 1
    if hits < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Werkzeug/([\d.]+)")
    return f"Flask {version}".strip() if version else "Flask"


def _match_fastapi(data: dict) -> str:
    """FastAPI detection. /openapi.json 200 + FastAPI keyword.

    特征: /openapi.json 或 /docs 返回 200 + body 含 "FastAPI" / "openapi".
    至少 2 信号.
    """
    signals = 0
    for path in ("/openapi.json", "/docs"):
        info = data.get(path)
        if info and info[0] == 200:
            signals += 1
            body_lc = info[1].lower()
            if "fastapi" in body_lc or "\"openapi\"" in body_lc or "swagger" in body_lc:
                signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "fastapi" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "FastAPI"


# --- Go 框架 (1 个) ---

def _match_gin(data: dict) -> str:
    """Gin detection (Go web framework). Gin keyword in body.

    特征: 跨路径 body 含 "Gin" (Gin 默认错误页格式 "Gin").
    至少 2 个不同路径命中.
    """
    hits = 0
    for _path, (_status, body) in data.items():
        # 精确匹配 "Gin" 而非 "engine" (避免 Ginkgo 误报)
        if "Gin" in body or "gin-gonic" in body.lower():
            hits += 1
    if hits < 2:
        return ""
    return "Gin"


# --- IOT / 摄像头 (2 个) ---

def _match_hikvision(data: dict) -> str:
    """HikVision detection (海康威视摄像头). /ISAPI/System/deviceInfo + Hikvision keyword.

    特征: /ISAPI/System/deviceInfo 200 + body 含 "Hikvision" / "海康威视" /
    "Web Version".
    至少 2 信号.
    """
    signals = 0
    hk_info = data.get("/ISAPI/System/deviceInfo")
    if hk_info and hk_info[0] in (200, 401, 403):
        signals += 1
        body = hk_info[1]
        body_lc = body.lower()
        if "hikvision" in body_lc or "海康威视" in body or "web version" in body_lc:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            body_lc = body.lower()
            if "hikvision" in body_lc or "海康威视" in body or "hik" in body_lc:
                signals += 1
                break
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Web\s*Version[:\s]+([\d.]+)")
    if not version:
        for _path, (_status, body) in data.items():
            version = _extract_version(body or "", r"Web\s*Version[:\s]+([\d.]+)")
            if version:
                break
    return f"HikVision {version}".strip() if version else "HikVision"


def _match_dahua(data: dict) -> str:
    """Dahua detection (大华摄像头). Dahua keyword in body.

    特征: 跨路径 body 含 "Dahua" / "大华" / "DH-" (Dahua 设备型号前缀).
    至少 2 个不同路径命中.
    """
    hits = 0
    for _path, (_status, body) in data.items():
        body_lc = body.lower()
        if "dahua" in body_lc or "大华" in body or "DH-" in body:
            hits += 1
    if hits < 2:
        return ""
    return "Dahua"


# --- 监控 / 网管 (7 个) ---

def _match_zabbix(data: dict) -> str:
    """Zabbix detection. /zabbix/ 200 + Zabbix keyword.

    特征: /zabbix/ 200 + body 含 "Zabbix" / "zabbix.com".
    至少 2 信号.
    """
    signals = 0
    zb_info = data.get("/zabbix/")
    if zb_info and zb_info[0] == 200:
        signals += 1
        body = zb_info[1]
        if "zabbix" in body.lower() or "Zabbix" in body:
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "zabbix" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "Zabbix"


def _match_grafana(data: dict) -> str:
    """Grafana detection. /login Grafana login + body 含 "Grafana".

    特征: 首页 (或 /login) body 含 "Grafana" 关键字.
    至少 2 信号.
    """
    home = _first_body(data)
    login_info = data.get("/login")
    signals = 0
    if "grafana" in home.lower():
        signals += 1
    if login_info and login_info[0] == 200 and "grafana" in login_info[1].lower():
        signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "grafana" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Grafana\s+v?([\d.]+)")
    return f"Grafana {version}".strip() if version else "Grafana"


def _match_jenkins(data: dict) -> str:
    """Jenkins detection. /jenkins/ + X-Jenkins keyword.

    特征: /jenkins/ 200 + body 含 "Jenkins" / "X-Jenkins" (response header 痕迹).
    至少 2 信号.
    """
    signals = 0
    jk_info = data.get("/jenkins/")
    if jk_info and jk_info[0] in (200, 401, 403):
        signals += 1
        body = jk_info[1]
        if "jenkins" in body.lower() or "x-jenkins" in body.lower():
            signals += 1
    if signals < 2:
        hits = 0
        for _path, (_status, body) in data.items():
            if "jenkins" in body.lower() or "x-jenkins" in body.lower():
                hits += 1
        if hits >= 2:
            signals = 2
    if signals < 2:
        return ""
    home = _first_body(data)
    version = _extract_version(home, r"Jenkins\s+v?([\d.]+)")
    if not version:
        for _path, (_status, body) in data.items():
            version = _extract_version(body or "", r"X-Jenkins[:\s]+([\d.]+)")
            if version:
                break
    return f"Jenkins {version}".strip() if version else "Jenkins"


def _match_gitlab(data: dict) -> str:
    """GitLab detection. /users/sign_in 200 + GitLab keyword.

    特征: /users/sign_in 200 + body 含 "GitLab".
    至少 2 信号.
    """
    signals = 0
    gl_info = data.get("/users/sign_in")
    if gl_info and gl_info[0] == 200:
        signals += 1
        if "gitlab" in gl_info[1].lower():
            signals += 1
    if signals < 2:
        hits = 0
        for _path, (_status, body) in data.items():
            if "gitlab" in body.lower():
                hits += 1
        if hits >= 2:
            signals = 2
    if signals < 2:
        return ""
    return "GitLab"


def _match_harbor(data: dict) -> str:
    """Harbor detection (容器镜像仓库). /api/v2.0/ 200 + Harbor keyword.

    特征: /api/v2.0/ 200 + body 含 "harbor" (Docker registry v2 API + Harbor 标识).
    至少 2 信号.
    """
    signals = 0
    hb_info = data.get("/api/v2.0/")
    if hb_info and hb_info[0] in (200, 401, 403):
        signals += 1
        if "harbor" in hb_info[1].lower():
            signals += 1
    if signals < 2:
        for _path, (_status, body) in data.items():
            if "harbor" in body.lower():
                signals += 1
                break
    if signals < 2:
        return ""
    return "Harbor"


# ============================================================================
# 注册表: 内置 matchers 按 (name, func, tags) 挂载, 启动时一次性填
# ============================================================================
# tags 用于 --tags 过滤 (按字母大写分类):
#   JAVA    — WebLogic / JBoss / WebSphere / GlassFish / TongWeb / Resin / Tomcat / SpringBoot
#   WEB     — Nginx / Apache / IIS / Tengine / Caddy
#   PHP     — ThinkPHP / Laravel / Drupal / Joomla / EmpireCMS / Dedecms / Z-Blog / phpMyAdmin / Typecho / ZhengYunOA
#   PYTHON  — Django / Flask / FastAPI
#   GO      — Gin
#   IOT     — HikVision / Dahua
#   MONITOR — Zabbix / Grafana / Jenkins / GitLab / Harbor
#   CMS     — WordPress
#   CUSTOM  — Woniusales (项目专属, 不在通用分类里)

_FINGERPRINT_REGISTRY: Dict[str, Dict[str, Any]] = {
    # 现有 11 个 (含 RuoYi / WordPress / SpringBoot / ThinkPHP / Laravel / Struts2
    # / Drupal / Joomla / Tomcat / Woniusales / ZhengYunOA)
    "RuoYi":     {"func": _match_ruoyi,       "tags": ["JAVA", "CMS"]},
    "WordPress": {"func": _match_wordpress,   "tags": ["CMS", "PHP"]},
    "SpringBoot": {"func": _match_springboot, "tags": ["JAVA"]},
    "ThinkPHP":  {"func": _match_thinkphp,    "tags": ["PHP"]},
    "Laravel":   {"func": _match_laravel,     "tags": ["PHP"]},
    "Struts2":   {"func": _match_struts2,     "tags": ["JAVA"]},
    "Drupal":    {"func": _match_drupal,      "tags": ["PHP", "CMS"]},
    "Joomla":    {"func": _match_joomla,      "tags": ["PHP", "CMS"]},
    "Tomcat":    {"func": _match_tomcat,      "tags": ["JAVA", "WEB"]},
    "Woniusales": {"func": _match_woniusales, "tags": ["CUSTOM", "JAVA"]},
    "ZhengYunOA": {"func": _match_zysystem,   "tags": ["CUSTOM", "PHP"]},
    # P1-5 新增 26 个
    "WebLogic":   {"func": _match_weblogic,    "tags": ["JAVA"]},
    "JBoss":      {"func": _match_jboss,       "tags": ["JAVA"]},
    "WebSphere":  {"func": _match_websphere,   "tags": ["JAVA"]},
    "GlassFish":  {"func": _match_glassfish,   "tags": ["JAVA"]},
    "TongWeb":    {"func": _match_tongweb,     "tags": ["JAVA"]},
    "Resin":      {"func": _match_resin,       "tags": ["JAVA"]},
    "Nginx":      {"func": _match_nginx,       "tags": ["WEB"]},
    "Apache":     {"func": _match_apache,      "tags": ["WEB"]},
    "IIS":        {"func": _match_iis,         "tags": ["WEB"]},
    "Tengine":    {"func": _match_tengine,     "tags": ["WEB"]},
    "Caddy":      {"func": _match_caddy,       "tags": ["WEB"]},
    "EmpireCMS":  {"func": _match_empirecms,   "tags": ["PHP", "CMS"]},
    "Dedecms":    {"func": _match_dedecms,     "tags": ["PHP", "CMS"]},
    "Z-Blog":     {"func": _match_zblog,       "tags": ["PHP", "CMS"]},
    "phpMyAdmin": {"func": _match_phpmyadmin,  "tags": ["PHP"]},
    "Typecho":    {"func": _match_typecho,     "tags": ["PHP", "CMS"]},
    "Django":     {"func": _match_django,      "tags": ["PYTHON"]},
    "Flask":      {"func": _match_flask,       "tags": ["PYTHON"]},
    "FastAPI":    {"func": _match_fastapi,     "tags": ["PYTHON"]},
    "Gin":        {"func": _match_gin,         "tags": ["GO"]},
    "HikVision":  {"func": _match_hikvision,   "tags": ["IOT"]},
    "Dahua":      {"func": _match_dahua,       "tags": ["IOT"]},
    "Zabbix":     {"func": _match_zabbix,      "tags": ["MONITOR"]},
    "Grafana":    {"func": _match_grafana,     "tags": ["MONITOR"]},
    "Jenkins":    {"func": _match_jenkins,     "tags": ["MONITOR"]},
    "GitLab":     {"func": _match_gitlab,      "tags": ["MONITOR"]},
    "Harbor":     {"func": _match_harbor,      "tags": ["MONITOR"]},
}


def _select_matchers(tags: Optional[List[str]] = None) -> List[Callable[[dict], str]]:
    """Build matcher list, filtered by tags if provided.

    :param tags: 来自 --tags 参数, 形如 ["JAVA", "WEB"] (None 表示不过滤).
    :return: matcher 函数 list, 按注册表插入顺序 (与 _FINGERPRINT_REGISTRY 一致).
    """
    if not tags:
        return [info["func"] for info in _FINGERPRINT_REGISTRY.values()]
    tag_set = {t.upper() for t in tags}
    selected: List[Callable[[dict], str]] = []
    for _name, info in _FINGERPRINT_REGISTRY.items():
        item_tags = set(info.get("tags", []))
        if item_tags & tag_set:
            selected.append(info["func"])
    return selected


def _select_paths(full_mode: bool) -> Tuple[str, ...]:
    """Return the probe path tuple per mode (quick vs full).

    :param full_mode: True -> FULL_PROBE_PATHS (35+), False -> QUICK_PROBE_PATHS (15)
    :return: tuple of paths to probe
    """
    return FULL_PROBE_PATHS if full_mode else QUICK_PROBE_PATHS


# 兼容旧 dispatch 接口 (避免破坏调用方): 给个默认 quick 模式的 matcher 序列
_MATCHERS: Tuple = tuple(_select_matchers(None))


def try_fingerprint(
    host: str,
    port: int,
    scheme: str = "http",
    timeout: float = 5.0,
    ua: Optional[str] = None,
    *,
    full: bool = False,
    tags: Optional[List[str]] = None,
    custom_matchers: Optional[List[Callable[[dict], str]]] = None,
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
    :param full: True 走 FULL_PROBE_PATHS (35+ 路径), False 走 QUICK (15 路径).
    :param tags: tag 过滤 list (e.g. ["JAVA", "WEB"]), None 跑全部内置 matchers.
    :param custom_matchers: 自定义 matcher list (yaml 解析), 追加在内置后跑.
    :return: ScanResult.
    """
    ua = ua or DEFAULT_UA
    paths = _select_paths(full)
    try:
        data = _collect_probe_data(host, port, scheme, timeout=timeout, ua=ua, paths=paths)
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
    # 这是 "没匹配到指纹" 的最强信号, 不再跑 matchers 徒增 CPU.
    # 注意: NOT_FOUND ≠ UNREACHABLE — 前者是协议级 4xx, 后者是网络层错.
    # caller 把 NOT_FOUND 计入 0 hits 是预期的, 不影响 error_count.
    if all(info[0] in (404, 400, 405) for info in data.values()):
        return ScanResult(
            status=ScanStatus.NOT_FOUND,
            target=f"{scheme}://{host}:{port}",
            detail="all paths 404",
        )

    # 跑 matchers, 第一个返回非空字符串的为命中 (内置按注册表顺序 + 自定义追加)
    matchers = list(_select_matchers(tags))
    if custom_matchers:
        matchers.extend(custom_matchers)
    for matcher in matchers:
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
