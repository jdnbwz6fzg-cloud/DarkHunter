#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/deser_utils.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: Web 反序列化 (Fastjson / Jackson) 黑盒检测 util.

检测策略 (3 层证据, FOUND/SUSPECTED 分级):
- FOUND  : 响应含明确的反序列化异常栈 (Fastjson AutoType / Jackson polymorphic 触发
           ClassNotFoundException / JNDI lookup fail / TemplateImpl 加载错等)
- SUSPECTED: 响应含弱信号 (含 @type / JNDI / ClassLoader / TemplateImpl / JdbcRowSetImpl
              等关键字) 但无完整异常栈
- SAFE   : 响应正常, 无反序列化特征 (服务端可能未启用 AutoType / 漏洞未触发)
- ERROR  : 网络/协议错误

payload 字典覆盖:
- Fastjson 1.2.24 (任意 @type AutoType)
- Fastjson 1.2.48 (绕过补丁, com.sun.rowset.JdbcRowSetImpl)
- Fastjson 1.2.80+ (依赖 gadget 黑名单绕过)
- Jackson defaultTyping + polymorphicDeserialization
"""
from __future__ import annotations

import json
import logging
from typing import Optional
from urllib.parse import urlencode, urlparse, urlunparse

import urllib3
from urllib3.exceptions import HTTPError

from .vuln_result import VulnResult, VulnStatus
from .web_client import _classify_http_exception, MAX_BODY_BYTES, _build_http, _decode_body

logger = logging.getLogger(__name__)

__all__ = ["detect_deser"]


# === 反序列化异常关键字 (FOUND 强证据) ===
# 命中任一即视为反序列化漏洞触发 (异常栈回显)
_DESER_ERROR_KEYWORDS: tuple[str, ...] = (
    # Fastjson
    "com.alibaba.fastjson.JSONException",
    "com.alibaba.fastjson.parser.ParseException",
    "fastjson.autoType",
    "AutoType is not support",
    "autoType is not support",
    "TypeUtils.loadClass",
    # Jackson
    "com.fasterxml.jackson.databind.exc",
    "MismatchedInputException",
    "UnrecognizedPropertyException",
    "InvalidTypeIdException",
    "Could not resolve type id",
    "enableDefaultTyping",
    # JNDI / 反序列化触发类
    "javax.naming.InitialContext",
    "javax.naming.NamingException",
    "javax.management.BadAttributeValueExpException",
    "javax.management.remote.rmi.RMIConnector",
    # JdbcRowSetImpl (Fastjson/Jackson 经典 gadget)
    "com.sun.rowset.JdbcRowSetImpl",
    "JdbcRowSetImpl",
    "dataSourceName",
    # TemplatesImpl (字节码加载)
    "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
    "TemplatesImpl",
    "TransletClassLoader",
    # 通用反序列化异常
    "ClassNotFoundException",
    "ObjectInputStream",
    "readObject",
    "InvalidClassException",
    "ClassCastException",
    "InvocationTargetException",
    # JNDI 注入关键字
    "ldap://",
    "rmi://",
    "JNDI",
    "InitialContext.lookup",
)


# === 弱信号关键字 (SUSPECTED 弱证据, 单独出现不 FOUND) ===
_DESER_WEAK_KEYWORDS: tuple[str, ...] = (
    "@type",
    "ClassLoader",
    "TemplateImpl",
    "JNDI",
    "fastjson",
    "jackson",
    "serialVersionUID",
    "java.lang.Class",
    "java.beans.XMLDecoder",
)


def _is_json_payload(payload: str) -> bool:
    """粗略判断 payload 是不是 JSON (Fastjson/Jackson 都吃 JSON)."""
    p = payload.strip()
    return p.startswith("{") or p.startswith("[")


def _build_deser_request(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str,
) -> tuple[str, Optional[bytes], dict, str]:
    """构造反序列化测试请求.

    支持 4 种 payload 位置:
    1. POST + JSON body (主流 Fastjson/Jackson 入口): body = payload, Content-Type=application/json
    2. POST + form body: payload 放 param
    3. GET + query: payload 放 param
    4. 无 param + JSON payload: body = payload
    """
    base_url = target.rstrip("/") + path
    headers: dict = {"Accept": "*/*"}
    if cookie:
        headers["Cookie"] = cookie

    payload_loc = "body"
    body: Optional[bytes] = None
    url = base_url

    if _is_json_payload(payload):
        # JSON payload: 优先 body (POST), method 是 GET 也放 query (兼容 form 接口)
        if method.upper() in ("POST", "PUT", "DELETE"):
            body = payload.encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif param:
            # GET + JSON payload + param: 拼 query (罕见, 留给 CTF)
            parsed = urlparse(url)
            url = urlunparse(parsed._replace(query=urlencode({param: payload}, doseq=True)))
            payload_loc = "query"
        else:
            # GET + JSON + 无 param: body 也行 (urllib3 不限制 GET 带 body)
            body = payload.encode("utf-8")
            headers["Content-Type"] = "application/json"
            payload_loc = "body"
    else:
        # 非 JSON: 当 form/query 处理
        if method.upper() in ("GET", "HEAD"):
            parsed = urlparse(url)
            url = urlunparse(parsed._replace(
                query=urlencode({param: payload}, doseq=True) if param else payload,
            ))
            payload_loc = "query"
        else:
            body = urlencode({param: payload}, doseq=True).encode("utf-8") if param else payload.encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    return url, body, headers, payload_loc


def _send(method: str, url: str, body: Optional[bytes], headers: dict,
          timeout: int = 5) -> tuple[int, str, dict]:
    """单次 HTTP 请求 (urllib3)."""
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
            logger.debug(f"deser http.clear() 失败: {type(e).__name__}: {e}")
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))
    return resp.status, body_text, dict(resp.headers)


def detect_deser(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测 Fastjson / Jackson 反序列化漏洞.

    触发方式: 把 JSON payload (含 @type / polymorphic 等) 发到目标 endpoint,
    然后扫描响应是否含反序列化异常关键字.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/fastjson/json-in-body')
    :param method: HTTP 方法
    :param param: 参数名 (例: 'data'), 空字符串 = payload 放 body
    :param payload: JSON 注入 payload (如 '{"@type":"com.sun.rowset.JdbcRowSetImpl",...}')
    :param cookie: 可选 Cookie 头
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    if not target or not payload:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="deser",
            url=target,
            payload=payload,
            error_msg="target 或 payload 为空",
        )

    # === 构造请求 ===
    try:
        url, body, headers, payload_loc = _build_deser_request(
            target, path, method, param, payload, cookie,
        )
    except (ValueError, TypeError) as e:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="deser",
            url=target,
            payload=payload,
            error_msg=f"payload 解析失败: {e}",
        )

    # === 发请求 ===
    try:
        status, body_text, _resp_headers = _send(method, url, body, headers, timeout=5)
    except HTTPError as e:
        classified = _classify_http_exception(e, phase="deser")
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="deser",
            url=url,
            payload=payload,
            error_msg=classified.error_msg,
        )
    except (OSError, ValueError, RuntimeError, TypeError) as e:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="deser",
            url=url,
            payload=payload,
            error_msg=f"协议错: {type(e).__name__}: {e}",
        )

    response_size = len(body_text)

    # === 命中判定 ===
    # 1) 反序列化异常关键字 (FOUND)
    matched_errors: list[str] = []
    for kw in _DESER_ERROR_KEYWORDS:
        if kw in body_text:
            matched_errors.append(kw)
            break
    if matched_errors:
        return VulnResult(
            status=VulnStatus.FOUND,
            vuln_type="deser",
            url=url,
            payload=payload,
            evidence=f"反序列化异常关键字命中: {matched_errors[0]} (payload_loc={payload_loc})",
            response_size=response_size,
            response_status=status,
        )

    # 2) 500 状态码 + payload 含 @type (高概率反序列化触发, 但无异常栈)
    if status == 500 and "@type" in payload:
        return VulnResult(
            status=VulnStatus.SUSPECTED,
            vuln_type="deser",
            url=url,
            payload=payload,
            evidence=f"HTTP 500 + payload 含 @type (疑似反序列化触发, 但无异常栈)",
            response_size=response_size,
            response_status=status,
        )

    # 3) 弱信号 (SUSPECTED)
    matched_weak: list[str] = []
    for kw in _DESER_WEAK_KEYWORDS:
        if kw in body_text:
            matched_weak.append(kw)
            break
    if matched_weak:
        return VulnResult(
            status=VulnStatus.SUSPECTED,
            vuln_type="deser",
            url=url,
            payload=payload,
            evidence=f"弱信号: 响应含反序列化关键字 {matched_weak[0]}",
            response_size=response_size,
            response_status=status,
        )

    # 4) SAFE
    return VulnResult(
        status=VulnStatus.SAFE,
        vuln_type="deser",
        url=url,
        payload=payload,
        evidence=f"无反序列化异常关键字 (status={status})",
        response_size=response_size,
        response_status=status,
    )