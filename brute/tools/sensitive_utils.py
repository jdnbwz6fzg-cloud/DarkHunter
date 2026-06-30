#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/sensitive_utils.py
@Author  : 星澄河阮 (agent-misc)
@Time    : 2026/6/29
@脚本说明:
v1.2.0 web-vuln-scan / sensitive_utils.py — 敏感信息泄漏检测 (VulnResult 4 态)。

走单次 GET, 内置 ~17 条敏感路径, 检测:
1. Swagger / OpenAPI (swagger.json / openapi.json / api-docs)
2. Git Repository (.git/HEAD / .git/config)
3. SVN (.svn/entries)
4. 配置文件泄漏 (.env / phpinfo.php / server-status)
5. 数据库备份 (backup.sql / dump.sql)

命中规则:
- 200 OK + body 含 swagger / openapi / "info" 段 → FOUND
- 200 OK + body 含 "ref:" / "[core]" / "repositoryformatversion" → FOUND (Git 泄漏)
- 200 OK + body 含 "DB_PASSWORD" / "PHP Version" → FOUND
- 302 重定向到 login/auth → SUSPECTED (存在但要求登录)
- 401/403 → 跳过该条, 继续试 (这条路径 SAFE)
- 404 / 5xx → 跳过, 继续试

Vulinbox 验证:
- /sensitive/v1/swagger.json → FOUND
- /sensitive/v2/swagger.json → FOUND
- /swagger/v1/swagger.json → FOUND
"""
from __future__ import annotations

import logging
import re
from typing import Optional

import urllib3
from urllib3.exceptions import HTTPError, MaxRetryError, ProxyError
from urllib3.exceptions import TimeoutError as U3Timeout
from urllib3.exceptions import (
    NewConnectionError, ConnectTimeoutError, ReadTimeoutError,
    SSLError, LocationValueError, LocationParseError,
)
from urllib3.util.retry import Retry

from .vuln_result import VulnResult, VulnStatus

logger = logging.getLogger(__name__)

__all__ = ["detect_sensitive"]


# === 内置敏感路径列表 (按优先级 — Swagger/OpenAPI 最常见) ===
_SENSITIVE_PATHS: tuple[str, ...] = (
    # Swagger / OpenAPI (Spring Boot / ASP.NET / Flask 都会自动暴露)
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/swagger/v2/swagger.json",
    "/openapi.json",
    "/openapi/v1.json",
    "/api-docs",
    "/api-docs/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    # Git / SVN 仓库泄漏 (开发者配置失误, .git 目录暴露)
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    # 配置文件 / 备份泄漏
    "/.env",
    "/backup.sql",
    "/dump.sql",
    "/phpinfo.php",
    "/server-status",
)


# === 命中关键字分组 (避免对单个 body 重复扫描, 用 dict-of-tuples 一次性分类) ===
_SWAGGER_KEYWORDS: tuple[str, ...] = (
    '"swagger":',          # Swagger 2.0
    '"openapi":',          # OpenAPI 3.0
    '"info":',             # Swagger/OpenAPI 必有 info 段
    '"paths":',            # Swagger/OpenAPI 必有 paths 段
    '"definitions":',      # Swagger 2.0
    '"components":',       # OpenAPI 3.0
)

_GIT_LEAK_KEYWORDS: tuple[str, ...] = (
    "ref: refs/heads/",      # .git/HEAD 必有
    "[core]",                # .git/config 必有
    "repositoryformatversion", # 早期 Git
    "gitdir:",               # worktree 描述
)

_SVN_LEAK_KEYWORDS: tuple[str, ...] = (
    "svn:wc:ra_dav:version-url",
    "svn:entry:",
)

_ENV_KEYWORDS: tuple[str, ...] = (
    "DB_PASSWORD",
    "SECRET_KEY",
    "APP_KEY",
    "MYSQL_ROOT_PASSWORD",
)

_PHPINFO_KEYWORDS: tuple[str, ...] = (
    "PHP Version",
    "phpinfo()",
    "Configuration File (php.ini) Path",
    "Loaded Configuration File",
)


def _classify_http_exception(exc: BaseException, phase: str) -> VulnResult:
    """urllib3 异常 → VulnResult (ERROR), 跟 web_client 对齐.

    :param exc: urllib3 异常
    :param phase: 调用上下文, 用于错误消息
    :return: VulnResult(status=ERROR, error_msg=...)
    """
    if isinstance(exc, MaxRetryError):
        cause = exc.reason
        return VulnResult(
            status=VulnStatus.ERROR,
            error_msg=f"{phase} 重试失败: {type(cause).__name__}: {cause}",
        )
    if isinstance(exc, (U3Timeout, ConnectTimeoutError, ReadTimeoutError,
                        NewConnectionError, ProxyError)):
        return VulnResult(
            status=VulnStatus.ERROR,
            error_msg=f"{phase} 网络错: {type(exc).__name__}: {exc}",
        )
    if isinstance(exc, (SSLError, LocationValueError, LocationParseError)):
        return VulnResult(
            status=VulnStatus.ERROR,
            error_msg=f"{phase} 协议错: {type(exc).__name__}: {exc}",
        )
    return VulnResult(
        status=VulnStatus.ERROR,
        error_msg=f"{phase} 请求异常: {type(exc).__name__}: {exc}",
    )


def _check_body_evidence(body_text: str, path: str) -> Optional[str]:
    """根据 body 内容判断是否真命中, 返回 evidence 描述或 None.

    分级匹配:
    1. Swagger / OpenAPI 关键字 → "Swagger / OpenAPI 文档泄漏"
    2. Git 关键字 → "Git 仓库元数据泄漏"
    3. SVN 关键字 → "SVN 仓库元数据泄漏"
    4. .env 关键字 → "环境配置文件泄漏"
    5. phpinfo 关键字 → "phpinfo 信息泄漏"

    :param body_text: 响应体 (str, 已解码)
    :param path: 请求路径 (用于归类)
    :return: evidence 描述 (None = 不命中)
    """
    if not body_text:
        return None

    # 1) Swagger / OpenAPI 优先
    for kw in _SWAGGER_KEYWORDS:
        if kw in body_text:
            return f"敏感路径 {path} 命中关键字 {kw!r} (疑似 Swagger/OpenAPI)"

    # 2) Git 仓库泄漏
    for kw in _GIT_LEAK_KEYWORDS:
        if kw in body_text:
            return f"敏感路径 {path} 命中关键字 {kw!r} (疑似 Git 仓库)"

    # 3) SVN 仓库泄漏
    for kw in _SVN_LEAK_KEYWORDS:
        if kw in body_text:
            return f"敏感路径 {path} 命中关键字 {kw!r} (疑似 SVN 仓库)"

    # 4) .env 配置泄漏
    for kw in _ENV_KEYWORDS:
        if kw in body_text:
            return f"敏感路径 {path} 命中关键字 {kw!r} (疑似 .env 配置)"

    # 5) phpinfo
    for kw in _PHPINFO_KEYWORDS:
        if kw in body_text:
            return f"敏感路径 {path} 命中关键字 {kw!r} (疑似 phpinfo)"

    return None


# === 启发式编码探测 (从 web_client 解耦, 避免循环依赖) ===
_FALLBACK_ENCODINGS: tuple[str, ...] = ("utf-8", "gbk", "gb18030", "big5")
_CONTENT_TYPE_CHARSET = re.compile(r"charset\s*=\s*[\"']?([^\"';;\s]+)", re.IGNORECASE)


def _decode_body_simple(raw: bytes, content_type: str = "") -> str:
    """启发式编码探测 (从 web_client 复制简化版, 不依赖 chardet).

    优先级:
    0. Content-Type header 的 charset= 字段
    1. BOM (UTF-8 / UTF-16)
    2. UTF-8 严格
    3. 中文 Web 常见: GBK → GB18030 → BIG5
    4. UTF-8 errors="replace" 兜底

    :param raw: 响应字节流
    :param content_type: 响应 Content-Type header
    """
    if not raw:
        return ""
    # 0. Content-Type charset=
    if content_type:
        m = _CONTENT_TYPE_CHARSET.search(content_type)
        if m:
            declared = m.group(1).strip().lower()
            if declared in _FALLBACK_ENCODINGS or declared in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                try:
                    return raw.decode(declared)
                except (UnicodeDecodeError, LookupError):
                    pass
    # 1. BOM
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    # 2. UTF-8 严格
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # 3. 中文 Web 常见
    for enc in _FALLBACK_ENCODINGS[1:]:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    # 4. 兜底
    return raw.decode("utf-8", errors="replace")


def detect_sensitive(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测敏感信息泄漏漏洞.

    内置敏感路径列表 (~17 条: Swagger / OpenAPI / Git / SVN / .env / phpinfo),
    逐条 GET 检测, 任一命中 → 返回 FOUND; 全部 401/403 → SAFE; 网络错 → ERROR.

    payload / param 参数被忽略 — sensitive 检测用内置路径列表.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/') — 当前未使用 (sensitive 用内置列表),
                 保留参数是为了统一 12 个 utils 的签名
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE') — 推荐 'GET'
    :param param: 参数名 — 当前未使用
    :param payload: 注入 payload — 当前未使用
    :param cookie: 可选 Cookie 头 (例: 'session=abc; token=xyz')
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    # method 规范化 (sensitive 路径探测用 GET 更稳, 但保留 caller 的选择)
    method_u = method.upper() if method else "GET"
    if method_u not in ("GET", "HEAD", "POST"):
        method_u = "GET"

    headers: dict[str, str] = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36",
        "Accept": "*/*",
    }
    if cookie:
        headers["Cookie"] = cookie

    timeout = 10
    retries = Retry(total=0, redirect=0)
    cert_reqs = "CERT_NONE"  # 黑盒检测 → 不验 SSL, 避免自签证书干扰

    http = urllib3.PoolManager(cert_reqs=cert_reqs, retries=retries)
    try:
        try:
            error_count = 0
            total = len(_SENSITIVE_PATHS)
            for sp in _SENSITIVE_PATHS:
                url = target.rstrip("/") + sp
                try:
                    resp = http.request(
                        method=method_u,
                        url=url,
                        headers=headers,
                        timeout=urllib3.Timeout(connect=3, read=timeout),
                        redirect=False,
                    )
                except HTTPError as e:
                    # 单条路径错 → 跳过, 继续试下一条 (不直接 ERROR)
                    logger.debug(f"sensitive {sp} 异常: {type(e).__name__}: {e}")
                    error_count += 1
                    continue

                status = resp.status
                raw = (resp.data or b"")[: 1 * 1024 * 1024]
                body_text = _decode_body_simple(raw, resp.headers.get("Content-Type", ""))

                if 200 <= status < 300:
                    evidence = _check_body_evidence(body_text, sp)
                    if evidence:
                        return VulnResult(
                            status=VulnStatus.FOUND,
                            vuln_type="sensitive",
                            url=url,
                            payload=sp,
                            evidence=evidence,
                            response_size=len(raw),
                            response_status=status,
                        )
                    # 200 但无关键字符串 → 可能是 SPA 主页 / 自定义 404 页, 不算命中
                elif status in (301, 302, 303, 307, 308):
                    # 重定向到登录页 / 错误页 → 路径存在但受保护
                    location = resp.headers.get("Location", "") or resp.headers.get("location", "")
                    if any(k in location.lower() for k in ("login", "auth", "signin")):
                        return VulnResult(
                            status=VulnStatus.SUSPECTED,
                            vuln_type="sensitive",
                            url=url,
                            payload=sp,
                            evidence=f"敏感路径 {sp} 存在但 {status}→{location} (疑似需登录)",
                            response_size=len(raw),
                            response_status=status,
                        )
                # 401/403 → 跳过; 4xx/5xx → 跳过; 继续试

            # 全部路径走完没命中
            # 全部 error → ERROR
            if error_count == total:
                return VulnResult(
                    status=VulnStatus.ERROR,
                    vuln_type="sensitive",
                    url=target,
                    payload="",
                    evidence=f"所有 {total} 条敏感路径请求均失败 (网络/协议错)",
                    response_status=0,
                )
            return VulnResult(
                status=VulnStatus.SAFE,
                vuln_type="sensitive",
                url=target,
                payload="",
                evidence=f"内置 {total} 条敏感路径全部无命中 (错误 {error_count} 条)",
                response_status=200,
            )
        except HTTPError as e:
            result = _classify_http_exception(e, phase="sensitive GET")
            result.vuln_type = "sensitive"  # 补 vuln_type 字段
            return result
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"sensitive http.clear() 失败: {type(e).__name__}: {e}")