#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/ssti_utils.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: Web SSTI / 表达式注入黑盒检测 util.

检测策略 (3 层证据, FOUND/SUSPECTED 分级):
- FOUND  : 模板引擎错误回显 (响应含 Jinja2/Twig/Freemarker/Thymeleaf/Velocity/Smarty 等)
           + 数学表达式求值成功 (响应含 "49" 但不含 payload 中的 "7*7")
- SUSPECTED: 响应含弱信号 ("Template" / "Twig" / "TemplateException" 等关键字)
              但未直接命中完整错误栈或数学求值
- SAFE   : 响应正常, payload 被原样回显或被转义, 无模板引擎特征
- ERROR  : 网络/协议错误 (HTTP 000 / Timeout / SSL)

支持模板引擎 (6 个主流 + 2 个表达式语言):
- Jinja2 (Python)
- Twig (PHP)
- Freemarker (Java)
- Thymeleaf (Java)
- Velocity (Java)
- Smarty (PHP)
- OGNL (Struts2)
- SpEL (Spring)
"""
from __future__ import annotations

import logging
from typing import Optional, Union
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs

import urllib3
from urllib3.exceptions import HTTPError

from .vuln_result import VulnResult, VulnStatus
from .web_client import _classify_http_exception, MAX_BODY_BYTES, _build_http, _decode_body

logger = logging.getLogger(__name__)

__all__ = ["detect_ssti"]


# === 模板引擎错误关键字 (FOUND 强证据) ===
# 命中任一即视为模板引擎指纹, 触发 FOUND
_TEMPLATE_ERROR_KEYWORDS: tuple[str, ...] = (
    # Jinja2 (Python Flask)
    "jinja2.exceptions",
    "UndefinedError",
    "TemplateSyntaxError",
    "werkzeug.debug",
    # Twig (PHP Symfony)
    "Twig_Error",
    "Twig\\Exception",
    "Twig_Error_Syntax",
    # Freemarker (Java)
    "freemarker.template",
    "FreeMarkerException",
    "TemplateException",
    # Thymeleaf (Java Spring)
    "org.thymeleaf",
    "TemplateProcessingException",
    # Velocity (Java)
    "org.apache.velocity",
    "VelocityException",
    "ResourceNotFoundException",
    # Smarty (PHP)
    "Smarty_",
    "SmartyException",
    # Mako (Python)
    "mako.exceptions",
    # OGNL (Struts2)
    "ognl.OgnlException",
    "ognl.InappropriateExpressionException",
    # SpEL (Spring)
    "org.springframework.expression",
    "SpelEvaluationException",
    "ExpressionParseException",
    # ERB (Ruby)
    "ERB::SyntaxError",
    # Mustache / Handlebars (JS)
    "Handlebars::ParseError",
    # 通用模板关键字
    "TemplateError",
    "TemplateNotFound",
    "TemplateSyntax",
)


# === 弱信号关键字 (SUSPECTED 弱证据, 单独出现不 FOUND) ===
_TEMPLATE_WEAK_KEYWORDS: tuple[str, ...] = (
    "Template",
    "Twig",
    "Freemarker",
    "Thymeleaf",
    "Velocity",
    "Smarty",
    "Expression",
    "evaluates to",
    "rendered",
    "compiled",
)


# === 数学求值 payload (FOUND 强证据) ===
# 响应含 "49" (即 7*7) 但 payload 里没 49 → 模板执行成功
_MATH_PAYLOADS: tuple[str, ...] = (
    "{{7*7}}",         # Jinja2 / Twig / Freemarker / Thymeleaf
    "${7*7}",          # JSP EL / Velocity / Freemarker
    "#{7*7}",          # Thymeleaf / Ruby erb (部分版本)
    "<%= 7*7 %>",      # ERB (Ruby)
    "${7*7}",          # OGNL
    "#{7*7}",          # SpEL
)


def _build_ssti_url(url: str, param: str, payload: str) -> tuple[str, Optional[bytes], dict]:
    """构造 SSTI 测试 URL / body / headers.

    - param 非空: GET 拼 query; POST form 放 body
    - param 空: payload 直接拼到 path 末尾 (罕见, 留给 CTF 风格)
    """
    parsed = urlparse(url)
    headers = {"Accept": "*/*"}
    if not param:
        # 无参数: 直接把 payload 拼到 path 末
        path = parsed.path.rstrip("/") + "/" + payload
        return urlunparse(parsed._replace(path=path)), None, headers
    # GET → query
    return urlunparse(parsed._replace(
        query=urlencode({param: payload}, doseq=True),
    )), None, headers


def _send(method: str, url: str, body: Optional[bytes], headers: dict,
          timeout: int = 5) -> tuple[int, str, dict]:
    """单次 HTTP 请求 (urllib3), 走 web_client 的辅助函数保持一致.

    返回 (status, body_text, response_headers). 网络/协议错抛 HTTPError.
    """
    connect_to = max(1, min(timeout, 3))
    read_to = max(1, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)
    http = _build_http(proxy=None, verify_ssl=True, follow_redirects=True)
    try:
        try:
            resp = http.request(
                method=method.upper(),
                url=url,
                body=body,
                headers=headers,
                timeout=u3_timeout,
                redirect=True,
            )
        except HTTPError:
            raise
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"ssti http.clear() 失败: {type(e).__name__}: {e}")
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))
    return resp.status, body_text, dict(resp.headers)


def detect_ssti(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测 SSTI / 表达式注入漏洞.

    触发方式: GET 拼 query / POST form 注入 payload 到指定 param, 然后扫描响应:
    1. 模板引擎错误关键字 → FOUND
    2. 数学求值成功 (payload={{7*7}}, 响应含 "49" 但不含 "7*7") → FOUND
    3. 弱模板关键字单独出现 → SUSPECTED
    4. 无命中 → SAFE

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/expr/injection')
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE')
    :param param: 参数名 (例: 'expr'), 空字符串表示无参数 (直接拼 path)
    :param payload: 注入的 payload (如 '{{7*7}}' / '${7*7}')
    :param cookie: 可选 Cookie 头
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    if not target or not payload:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="ssti",
            url=target,
            payload=payload,
            error_msg="target 或 payload 为空",
        )

    # === 构造请求 ===
    base_url = target.rstrip("/") + path
    if method.upper() in ("GET", "HEAD"):
        url, body, headers = _build_ssti_url(base_url, param, payload)
    else:
        # POST/PUT/DELETE: payload 放 body (form)
        url = base_url
        body = urlencode({param: payload}, doseq=True).encode("utf-8") if param else payload.encode("utf-8")
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "*/*"}
    if cookie:
        headers["Cookie"] = cookie

    # === 发请求 + 归类网络错 ===
    try:
        status, body_text, _resp_headers = _send(method, url, body, headers, timeout=5)
    except HTTPError as e:
        classified = _classify_http_exception(e, phase="ssti")
        # 网络错 → UNREACHABLE → ERROR (LoginStatus.UNREACHABLE 与 VulnStatus.ERROR 含义不同, 这里统一映射到 ERROR)
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="ssti",
            url=url,
            payload=payload,
            error_msg=classified.error_msg,
        )
    except (OSError, ValueError, RuntimeError, TypeError) as e:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="ssti",
            url=url,
            payload=payload,
            error_msg=f"协议错: {type(e).__name__}: {e}",
        )

    response_size = len(body_text)
    # === 命中判定 ===
    # 1) 模板引擎错误关键字 (FOUND)
    matched_errors: list[str] = []
    body_lower = body_text
    for kw in _TEMPLATE_ERROR_KEYWORDS:
        if kw in body_lower:
            matched_errors.append(kw)
            break  # 取第一个即可, 避免 evidence 过长
    if matched_errors:
        return VulnResult(
            status=VulnStatus.FOUND,
            vuln_type="ssti",
            url=url,
            payload=payload,
            evidence=f"模板引擎错误关键字命中: {matched_errors[0]}",
            response_size=response_size,
            response_status=status,
        )

    # 2) 数学求值成功 (FOUND)
    # payload 是数学表达式如 {{7*7}} / ${7*7} / #{7*7} / <%= 7*7 %>
    # 响应含 "49" 且不含 "7*7" 字面量 → 模板求值成功
    is_math_payload = any(
        p.replace("{{", "").replace("}}", "").replace("${", "").replace("}", "").replace("#{", "").replace("<%= ", "").replace(" %>", "").strip() == payload.strip()
        for p in _MATH_PAYLOADS
    ) or ("7*7" in payload and ("{{" in payload or "${" in payload or "#{" in payload or "<%=" in payload))
    if is_math_payload and "49" in body_text and "7*7" not in body_text:
        return VulnResult(
            status=VulnStatus.FOUND,
            vuln_type="ssti",
            url=url,
            payload=payload,
            evidence=f"数学表达式求值成功: {payload} → 49 (响应含 49 但不含 7*7)",
            response_size=response_size,
            response_status=status,
        )

    # 3) 弱信号 (SUSPECTED) — 模板关键字单独出现但不是完整错误
    matched_weak: list[str] = []
    for kw in _TEMPLATE_WEAK_KEYWORDS:
        if kw in body_text:
            matched_weak.append(kw)
            break
    if matched_weak:
        return VulnResult(
            status=VulnStatus.SUSPECTED,
            vuln_type="ssti",
            url=url,
            payload=payload,
            evidence=f"弱信号: 响应含模板关键字 {matched_weak[0]}",
            response_size=response_size,
            response_status=status,
        )

    # 4) SAFE
    return VulnResult(
        status=VulnStatus.SAFE,
        vuln_type="ssti",
        url=url,
        payload=payload,
        evidence="无模板引擎错误关键字 + 无数学求值成功",
        response_size=response_size,
        response_status=status,
    )