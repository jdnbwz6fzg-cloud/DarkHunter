#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/auth_bypass_utils.py
@Author  : 星澄河阮 (agent-misc)
@Time    : 2026/6/29
@脚本说明:
v1.2.0 web-vuln-scan / auth_bypass_utils.py — 认证绕过 / 越权检测 (VulnResult 4 态)。

核心逻辑:
- 内置 ~10 条 protected 路径列表 (/admin / /Admin / /management / /dashboard 等)
- 直接无 cookie 访问, 命中规则:
  - 200 OK → FOUND (路径未授权保护)
  - 302 → SUSPECTED (跳转到登录页, 可能要 cookie)
  - 401/403 → SAFE (权限拦截, 路径受保护)
  - 404 / 5xx → SAFE (不存在或服务错)
- 路径绕过 (路径形态差异):
  - /admin vs /Admin vs /admin/ vs /admin.
  - 常见 Web 容器会 normalize 路径, 但 ASP.NET (大小写敏感) / Tomcat
    (大小写敏感) 等不会, 走 "path confusion" 检测

payload / param 参数被忽略 — auth_bypass 用内置路径列表.

Vulinbox 验证:
- /vul/auth-bypass/unsafe → 200 → FOUND
- /vul/auth-bypass/safe → 401 → SAFE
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

__all__ = ["detect_auth_bypass"]


# === 内置受保护路径列表 (按优先级 — 高频优先) ===
# 涵盖常见 Web 应用 (CMS / OA / 后台 / 监控 / 配置)
_AUTH_PATHS: tuple[str, ...] = (
    "/admin",
    "/admin/",
    "/Admin",
    "/admin.",                # ASP / IIS 路径变形绕过
    "/management",
    "/dashboard",
    "/console",
    "/manage",
    "/superadmin",
    "/wp-admin",              # WordPress
    "/administrator",         # Joomla / 通用
    "/system",                # 通用 (Java 系)
    "/controlpanel",
    "/manage.html",
    "/admin.php",
    "/user",
    "/users",
    "/profile",
)


# === 启发式 body 解码 (从 web_client 解耦) ===
_FALLBACK_ENCODINGS: tuple[str, ...] = ("utf-8", "gbk", "gb18030", "big5")
_CONTENT_TYPE_CHARSET = re.compile(r"charset\s*=\s*[\"']?([^\"';;\s]+)", re.IGNORECASE)


def _decode_body_simple(raw: bytes, content_type: str = "") -> str:
    """启发式编码探测 (简化版, 复用敏感工具的同名函数)."""
    if not raw:
        return ""
    if content_type:
        m = _CONTENT_TYPE_CHARSET.search(content_type)
        if m:
            declared = m.group(1).strip().lower()
            if declared in _FALLBACK_ENCODINGS or declared in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                try:
                    return raw.decode(declared)
                except (UnicodeDecodeError, LookupError):
                    pass
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for enc in _FALLBACK_ENCODINGS[1:]:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


# === 响应 body 里的 "登录页" 关键字 (用于区分 FOUND vs SUSPECTED) ===
_LOGIN_KEYWORDS: tuple[str, ...] = (
    "login", "signin", "登录", "登陆", "logon", "auth",
    "请先登录", "用户登录", "用户登陆",
)

# === 命中 admin 页面的关键字 (辅助确认 FOUND, 避免 SPA 200 假阳) ===
_ADMIN_KEYWORDS: tuple[str, ...] = (
    "dashboard", "管理后台", "控制台", "admin panel",
    "welcome", "logout", "退出登录", "登出",
    "user management", "用户管理",
)


def _classify_http_exception(exc: BaseException, phase: str) -> VulnResult:
    """urllib3 异常 → VulnResult (ERROR), 跟 web_client 对齐."""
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


def _is_admin_response(body_text: str) -> bool:
    """判断 200 OK 响应是否真的是 admin/dashboard 页面 (避免 SPA 主页假阳)."""
    if not body_text:
        return False
    body_low = body_text.lower()
    return any(kw.lower() in body_low for kw in _ADMIN_KEYWORDS)


def detect_auth_bypass(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测认证绕过 / 越权漏洞.

    内置 ~17 条受保护路径列表 (/admin / /Admin / /wp-admin 等),
    直接无凭据访问, 检测是否缺少认证保护.

    payload / param 参数被忽略 — auth_bypass 用内置路径列表.
    但 caller 传入的 `path` 参数优先级最高 (用于定向测试, 例: caller 想测
    /vul/auth-bypass/unsafe 直接传 path='/vul/auth-bypass/unsafe' 即可).

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 — 非空时优先用 (caller 指定), 空时用内置列表
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE') — 推荐 'GET'
    :param param: 参数名 — 当前未使用
    :param payload: 注入 payload — 当前未使用
    :param cookie: 可选 Cookie 头 (留空 = 不带凭据, 默认行为)
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    method_u = method.upper() if method else "GET"
    if method_u not in ("GET", "HEAD", "POST"):
        method_u = "GET"

    # 路径列表 — caller 指定 path 时, 用 caller 的; 否则用内置列表
    if path and path.strip() and path.strip() != "/":
        paths_to_check = (path,)
    else:
        paths_to_check = _AUTH_PATHS

    headers: dict[str, str] = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36",
        "Accept": "*/*",
    }
    # 注意: cookie 故意保留 (caller 传了就用, 留空就是无凭据 — 这是核心场景)
    if cookie:
        headers["Cookie"] = cookie

    timeout = 10
    retries = Retry(total=0, redirect=False)  # auth_bypass 不跟 redirect — 我们要看到 302
    cert_reqs = "CERT_NONE"

    http = urllib3.PoolManager(cert_reqs=cert_reqs, retries=retries)
    try:
        try:
            error_count = 0
            total = len(paths_to_check)
            for p in paths_to_check:
                # 路径拼接 (caller 可能传 "/admin" 或 "admin", 都补前导 /)
                if not p.startswith("/"):
                    p = "/" + p
                url = target.rstrip("/") + p
                try:
                    resp = http.request(
                        method=method_u,
                        url=url,
                        headers=headers,
                        timeout=urllib3.Timeout(connect=3, read=timeout),
                        redirect=False,
                    )
                except HTTPError as e:
                    # 单条路径错 → 跳过, 继续试下一条
                    logger.debug(f"auth_bypass {p} 异常: {type(e).__name__}: {e}")
                    error_count += 1
                    continue

                status = resp.status
                raw = (resp.data or b"")[: 1 * 1024 * 1024]
                body_text = _decode_body_simple(raw, resp.headers.get("Content-Type", ""))

                if 200 <= status < 300:
                    # 200 OK → 检查是否真的是 admin 页面
                    if _is_admin_response(body_text):
                        return VulnResult(
                            status=VulnStatus.FOUND,
                            vuln_type="authbypass",
                            url=url,
                            payload=p,
                            evidence=f"路径 {p} 无认证访问即返回 200, 含 admin/dashboard 关键字",
                            response_size=len(raw),
                            response_status=status,
                        )
                    # 200 但不是 admin 页 (可能是 SPA 主页 / 404 软错误) → SUSPECTED
                    return VulnResult(
                        status=VulnStatus.SUSPECTED,
                        vuln_type="authbypass",
                        url=url,
                        payload=p,
                        evidence=f"路径 {p} 返回 200 但未含 admin 关键字 (可能是 SPA / 软 404)",
                        response_size=len(raw),
                        response_status=status,
                    )
                elif status in (301, 302, 303, 307, 308):
                    # 302 重定向 — 检查 Location 是否是登录页
                    location = resp.headers.get("Location", "") or resp.headers.get("location", "")
                    if any(kw in location.lower() for kw in _LOGIN_KEYWORDS):
                        # 跳登录页 → 受保护, 但可能是路径绕过 / 未跟 redirect 的误判
                        return VulnResult(
                            status=VulnStatus.SUSPECTED,
                            vuln_type="authbypass",
                            url=url,
                            payload=p,
                            evidence=f"路径 {p} {status}→{location} (跳登录页, 路径可能绕过)",
                            response_size=len(raw),
                            response_status=status,
                        )
                    # 302 到其他路径 → 可能是路径跳转 (例如 /admin → /admin/login) 也算 SUSPECTED
                    return VulnResult(
                        status=VulnStatus.SUSPECTED,
                        vuln_type="authbypass",
                        url=url,
                        payload=p,
                        evidence=f"路径 {p} {status}→{location} (跳非登录页, 需人工 review)",
                        response_size=len(raw),
                        response_status=status,
                    )
                elif status in (401, 403):
                    # 权限拦截 → SAFE (这条路径受保护, 继续试下一条)
                    continue
                # 404 / 5xx → SAFE (不存在), 继续

            # 全部路径走完
            # 全部 error (主机不可达 / SSL 错) → ERROR
            if error_count == total:
                return VulnResult(
                    status=VulnStatus.ERROR,
                    vuln_type="authbypass",
                    url=target,
                    payload="",
                    evidence=f"所有 {total} 条路径请求均失败 (网络/协议错)",
                    response_status=0,
                )
            # 部分 error + 部分 SAFE → SAFE (路径受保护)
            return VulnResult(
                status=VulnStatus.SAFE,
                vuln_type="authbypass",
                url=target,
                payload="",
                evidence=f"内置 {total} 条路径全部受保护或不存在 (错误 {error_count} 条)",
                response_status=200,
            )
        except HTTPError as e:
            result = _classify_http_exception(e, phase="auth_bypass GET")
            result.vuln_type = "authbypass"  # 补 vuln_type 字段
            return result
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"auth_bypass http.clear() 失败: {type(e).__name__}: {e}")