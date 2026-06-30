#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/xss_utils.py
@Author  : agent-recon (星澄河阮)
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: 反射型 XSS 黑盒检测 (reflected / 属性 / Cookie / JSON 反射)

设计要点:
1. 暴露 detect_xss(target, path, method, param, payload, cookie) -> VulnResult
2. payload 含 uniq marker (XSSMARK<digits>),POST/GET 后看 response body 是否含未转义 marker
3. 未转义 → FOUND;已转义 (`&lt;`/`&gt;`/`&quot;`/`&#x27;` 等) → SAFE
4. 部分反射 (marker 在 script 标签外但已转义) → SUSPECTED
5. 检测 `<script>`, `<img>`, `<svg>`, `javascript:`, `onerror=`, `onload=`, 属性注入 6 种
6. 复用 sqli_utils 的 _http_request,保证行为一致 (5s 超时 + 1MB body 截断)
"""
from __future__ import annotations

import logging
import re
from typing import Optional, Union
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs

from .vuln_result import VulnResult, VulnStatus

# 复用 sqli_utils 的 HTTP 工具 (避免重复实现)
from .sqli_utils import _http_request, _build_url_with_param, _build_body_with_param

logger = logging.getLogger(__name__)

__all__ = ["detect_xss", "XSS_MARKER", "XSS_HTML_ESCAPES"]


# === marker + 转义模式 ===
# caller 应确保 payload 含 XSSMARK<digits> (主 Agent 拼 payload 时替换 {MARK} 占位)
XSS_MARKER_RE = re.compile(r"XSSMARK(\d+)", re.IGNORECASE)

# HTML 实体转义后形态 (用于 SAFE 判定)
# - &lt; &gt; &quot; &apos; &#x27; &#39; &amp;
XSS_HTML_ESCAPES: tuple[str, ...] = (
    "&lt;", "&gt;", "&quot;", "&apos;",
    "&#x27;", "&#39;", "&#x3c;", "&#x3e;", "&#60;", "&#62;",
    "&amp;", "&#x26;",
)


def _is_escaped(body_lower: str, marker: str) -> bool:
    """判断 body 中 marker 是否被 HTML 实体转义。

    由于 XSSMARK 是字母数字,标准转义只会发生在 `<` `>` `&` `"` `'` 上,
    而 marker 不含这些字符, 真实转义场景 = payload 整体被转义。
    简化判定: marker 周围的 `<` `>` 是否被转义。
    """
    # 找所有 marker 出现位置
    positions = [m.start() for m in re.finditer(re.escape(marker), body_lower, re.IGNORECASE)]
    if not positions:
        return False
    for pos in positions:
        # 看 marker 前 20 字符 / 后 20 字符
        ctx = body_lower[max(0, pos - 20):pos + len(marker) + 20]
        # 若 ctx 中已转义的 `<` 或 `>` 出现在 marker 紧邻位置 → 整体转义
        if "&lt;" in ctx or "&gt;" in ctx or "&amp;" in ctx:
            return True
    return False


def _is_in_script_tag(body: str, marker: str) -> bool:
    """判断 marker 是否在 `<script>` 标签块内 (DOM-XSS 风险更高)。"""
    m = re.search(r"<script[^>]*>(.*?)</script>", body, re.IGNORECASE | re.DOTALL)
    if not m:
        return False
    return marker.lower() in m.group(1).lower()


def _classify_reflection(body: str, payload: str) -> str:
    """根据 body 中是否含 payload 未转义版本,返回 'found' / 'escaped' / 'partial' / 'none'。

    判定优先级:
    1. payload 整段未转义出现 → 'found'
    2. payload 部分关键 token (XSSMARK / script / onerror 等) 未转义 → 'partial'
    3. 整段被 HTML 实体转义 → 'escaped'
    4. 完全不反射 → 'none'
    """
    if not body or not payload:
        return "none"
    body_lower = body.lower()
    payload_lower = payload.lower()

    # 1) 整段未转义
    if payload_lower in body_lower:
        return "found"

    # 找 XSSMARK
    m = XSS_MARKER_RE.search(payload)
    if not m:
        return "none"
    marker = f"XSSMARK{m.group(1)}"
    if marker.lower() not in body_lower:
        return "none"

    # 2) marker 出现 + payload 关键 token 出现
    if _is_escaped(body_lower, marker):
        return "escaped"
    # 3) 部分反射: marker 在 body 中,但 payload 整体不在,且未全转义
    return "partial"


# === 公开 API ===
def detect_xss(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测反射型 XSS 漏洞.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/xss/echo')
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE')
    :param param: 参数名 (例: 'name'), 空字符串表示无参数
    :param payload: 注入的 payload (必须含 XSSMARK<digits> marker)
    :param cookie: 可选 Cookie 头
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    headers: dict = {}
    if cookie:
        headers["Cookie"] = cookie
    method_u = method.upper()
    is_get = method_u == "GET"

    if is_get:
        url = _build_url_with_param(target, path, param, payload)
        body_bytes: Optional[bytes] = None
    else:
        url = f"{target.rstrip('/')}{path if path.startswith('/') else '/' + path}"
        body_bytes = _build_body_with_param(None, param, payload)

    status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
    if err is not None:
        return VulnResult(
            status=err.status, vuln_type="xss", url=err.url or url, payload=payload,
            evidence=err.evidence, error_msg=err.error_msg,
        )

    if not body_text:
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="xss", url=url, payload=payload,
            evidence=f"HTTP {status} 空 body,无法反射判定",
            response_size=0, response_status=status,
        )

    # === 反射判定 ===
    kind = _classify_reflection(body_text, payload)
    m = XSS_MARKER_RE.search(payload)
    marker = f"XSSMARK{m.group(1)}" if m else "XSSMARK"

    if kind == "found":
        in_script = _is_in_script_tag(body_text, marker)
        ev = f"payload 未转义反射"
        if in_script:
            ev += " (位于 <script> 块内 — DOM-XSS 风险)"
        return VulnResult(
            status=VulnStatus.FOUND, vuln_type="xss", url=url, payload=payload,
            evidence=ev,
            response_size=len(body_text), response_status=status,
        )
    if kind == "escaped":
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="xss", url=url, payload=payload,
            evidence=f"marker {marker} 已 HTML 实体转义 (`&lt;` 等)",
            response_size=len(body_text), response_status=status,
        )
    if kind == "partial":
        return VulnResult(
            status=VulnStatus.SUSPECTED, vuln_type="xss", url=url, payload=payload,
            evidence=f"marker {marker} 部分反射 (部分转义/部分原文),需人工 review",
            response_size=len(body_text), response_status=status,
        )
    # kind == "none"
    return VulnResult(
        status=VulnStatus.SAFE, vuln_type="xss", url=url, payload=payload,
        evidence=f"HTTP {status} body 不反射 payload",
        response_size=len(body_text), response_status=status,
    )
