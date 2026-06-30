#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/sqli_utils.py
@Author  : agent-recon (星澄河阮)
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: SQL 注入黑盒检测 (4 类: boolean-based / time-based / error-based / UNION-based)

设计要点:
1. 暴露 detect_sqli(target, path, method, param, payload, cookie) -> VulnResult
2. 4 类检测按 payload 形态自动分流 (keyword 嗅探),不强制 caller 传 type
3. boolean-based 需双 payload 配合 (or true vs or false),单独 payload 仅给 SUSPECTED
4. time-based 阈值 2.5s (sleep(3) 容忍 0.5s 网络抖动)
5. error-based 关键字覆盖 MySQL / PostgreSQL / MSSQL / SQLite / Oracle / MongoDB
6. UNION-based 仅做存在性探测 (NULL 列),SUSPECTED;column 数探测留给后续 plugin
7. 不动 response body 大小写归一化(降低错判);evidence 截前 80 字符避免日志爆
"""
from __future__ import annotations

import logging
import re
import time
from typing import Optional, Union
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs

import urllib3
from urllib3.exceptions import (
    TimeoutError as U3Timeout,
    NewConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    ProxyError,
    MaxRetryError,
    SSLError,
    LocationValueError,
    LocationParseError,
    HTTPError,
)
from urllib3.util.retry import Retry

from .vuln_result import VulnResult, VulnStatus

logger = logging.getLogger(__name__)

__all__ = ["detect_sqli", "SQLI_ERROR_PATTERNS", "BOOLEAN_LEN_DIFF_THRESHOLD", "TIME_BLIND_THRESHOLD"]


# === 阈值 / 模式常量 ===
# boolean-based: True/False 响应长度差异阈值 (字节) — 太严会漏,太松会误报
BOOLEAN_LEN_DIFF_THRESHOLD = 16

# time-based: sleep(3) 触发后允许的最大响应时间 (秒) — 比 sleep(3) 略小,容忍网络抖动
TIME_BLIND_THRESHOLD = 2.5

# error-based: 覆盖主流 DB 错误关键字 (大小写不敏感,见 _match_sql_error)
SQLI_ERROR_PATTERNS: tuple[str, ...] = (
    # MySQL
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "mysqli_",
    "mysql_num_rows",
    "mysql_query",
    "unclosed quotation mark",
    "odbc mysql",
    # PostgreSQL
    "pg_query",
    "pg_exec",
    "postgresql",
    "unterminated quoted string",
    "syntax error at or near",
    # MSSQL
    "microsoft ole db provider",
    "unclosed quotation mark after the character string",
    "mssql_query",
    "odbc sql server driver",
    "sqlstate",
    "inccorect syntax near",
    "incorrect syntax near",
    # SQLite
    "sqlite3_",
    "sqlite_",
    "sql logic error",
    # Oracle
    "ora-00933",
    "ora-01756",
    "ora-",
    "quoted string not properly terminated",
    # MongoDB (NoSQL 注入报错)
    "mongoerror",
    "bson",
    # 通用
    "sql syntax",
    "database error",
    "db error",
    "sql error",
    "jdbc.sqle",
)


# === payload 形态嗅探 (决定走哪条检测路径)===
_TRUE_SENTINELS = ("'1'='1", "\"1\"=\"1", "1=1", "' or '1", "\" or \"1", " or 1", "or true", "and true")
_FALSE_SENTINELS = ("'1'='2", "\"1\"=\"2", "1=2", "' or '1", "\" or \"1", " or 0", "or false", "and false")
_TIME_SENTINELS = ("sleep(", "waitfor delay", "pg_sleep", "benchmark(", "dbms_pipe.receive_message")
_UNION_SENTINELS = ("union", "union all", "union select", "order by")
_ERROR_SENTINELS = ("'", "\"", "\\", "--", "#", "/*", " or ", " and ", ";")


# === 通用 HTTP 工具 (与 web_client 行为一致,但只用 1 个 manager) ===
def _http_get(
    url: str,
    *,
    headers: Optional[dict] = None,
    timeout: int = 5,
    follow_redirects: bool = True,
) -> tuple[int, str, dict, Optional[VulnResult]]:
    """单次 GET 请求,失败时返回 (0, "", {}, VulnResult(ERROR/...))。"""
    req_headers = dict(headers) if headers else {}
    req_headers.setdefault("Accept", "*/*")
    req_headers.setdefault("User-Agent", "Mozilla/5.0 (DarkHunter)")
    connect_to = max(1, min(timeout, 3))
    read_to = max(1, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)
    retries = Retry(total=0, redirect=3 if follow_redirects else 0, raise_on_redirect=False)
    http = urllib3.PoolManager(cert_reqs="CERT_NONE", retries=retries)
    try:
        try:
            resp = http.request("GET", url, headers=req_headers, timeout=u3_timeout, redirect=follow_redirects)
        except HTTPError as e:
            return 0, "", {}, _classify_err(e, "GET")
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"http.clear() failed: {type(e).__name__}: {e}")
    from .web_client import _decode_body, MAX_BODY_BYTES  # 复用
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))
    return resp.status, body_text, dict(resp.headers), None


def _http_request(
    method: str,
    url: str,
    *,
    headers: Optional[dict] = None,
    body: Optional[bytes] = None,
    timeout: int = 5,
    follow_redirects: bool = True,
) -> tuple[int, str, dict, Optional[VulnResult]]:
    method_u = method.upper()
    if method_u == "GET":
        return _http_get(url, headers=headers, timeout=timeout, follow_redirects=follow_redirects)
    # POST/PUT/DELETE 等走通用路径
    req_headers = dict(headers) if headers else {}
    req_headers.setdefault("Accept", "*/*")
    req_headers.setdefault("User-Agent", "Mozilla/5.0 (DarkHunter)")
    if body is not None and "Content-Type" not in req_headers and "content-type" not in req_headers:
        # 默认 form; 调用方未传时兜底
        req_headers["Content-Type"] = "application/x-www-form-urlencoded"
    connect_to = max(1, min(timeout, 3))
    read_to = max(1, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)
    retries = Retry(total=0, redirect=3 if follow_redirects else 0, raise_on_redirect=False)
    http = urllib3.PoolManager(cert_reqs="CERT_NONE", retries=retries)
    try:
        try:
            resp = http.request(method_u, url, body=body, headers=req_headers, timeout=u3_timeout, redirect=follow_redirects)
        except HTTPError as e:
            return 0, "", {}, _classify_err(e, method_u)
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"http.clear() failed: {type(e).__name__}: {e}")
    from .web_client import _decode_body, MAX_BODY_BYTES
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))
    return resp.status, body_text, dict(resp.headers), None


def _classify_err(exc: BaseException, phase: str) -> VulnResult:
    """urllib3 异常归类 → VulnResult(ERROR,带 error_msg)。"""
    if isinstance(exc, MaxRetryError):
        cause = exc.reason
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="sql",
            error_msg=f"{phase} HTTP 错: {type(cause).__name__}: {cause}",
        )
    if isinstance(exc, (U3Timeout, ConnectTimeoutError, ReadTimeoutError, NewConnectionError, ProxyError)):
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="sql",
            error_msg=f"{phase} 网络错: {type(exc).__name__}: {exc}",
        )
    if isinstance(exc, (SSLError, LocationValueError, LocationParseError)):
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="sql",
            error_msg=f"{phase} 协议错: {type(exc).__name__}: {exc}",
        )
    return VulnResult(
        status=VulnStatus.ERROR,
        vuln_type="sql",
        error_msg=f"{phase} 异常: {type(exc).__name__}: {exc}",
    )


def _build_url_with_param(target: str, path: str, param: str, value: str) -> str:
    """把 param=value 拼到 target+path,自动处理原 query string。"""
    base = f"{target.rstrip('/')}{path if path.startswith('/') else '/' + path}"
    parsed = urlparse(base)
    existing = parse_qs(parsed.query, keep_blank_values=True)
    if param:
        existing[param] = [value]
    new_q = urlencode(existing, doseq=True)
    return urlunparse(parsed._replace(query=new_q))


def _build_body_with_param(body: Optional[Union[str, bytes, dict]], param: str, value: str) -> bytes:
    """把 param=value 注入到 body(form / json / str)。空 body 时按 form 兜底。"""
    if body is None:
        if param:
            return urlencode({param: value}).encode("utf-8")
        return b""
    if isinstance(body, dict):
        d = dict(body)
        if param:
            d[param] = value
        # 简单判断: 含 list/非字符串值 → 走 json; 全部 str → form
        try:
            import json
            return json.dumps(d).encode("utf-8")
        except (TypeError, ValueError):
            return urlencode(d, doseq=True).encode("utf-8")
    if isinstance(body, bytes):
        body_str = body.decode("utf-8", errors="replace")
    else:
        body_str = body
    # 尝试 parse_qs (form) → 注入 → re-encode
    parsed = parse_qs(body_str, keep_blank_values=True)
    if parsed:
        if param:
            parsed[param] = [value]
        return urlencode(parsed, doseq=True).encode("utf-8")
    # 尝试 JSON
    try:
        import json
        d = json.loads(body_str)
        if isinstance(d, dict):
            if param:
                d[param] = value
            return json.dumps(d).encode("utf-8")
    except (TypeError, ValueError):
        pass
    # 兜底:原样返回 (raw 模式,caller 应自管)
    return body_str.encode("utf-8") if isinstance(body, str) else body


# === 4 类检测分支 ===
def _match_sql_error(body: str) -> Optional[str]:
    """在 body 中嗅探 SQL 错误关键字,返回命中的关键字 (or None)。"""
    if not body:
        return None
    body_lower = body.lower()
    for pat in SQLI_ERROR_PATTERNS:
        if pat in body_lower:
            return pat
    return None


def _classify_payload(payload: str) -> str:
    """嗅探 payload 形态 → 'time' | 'union' | 'boolean' | 'error' | 'plain'。"""
    p = payload.lower()
    if any(s in p for s in _TIME_SENTINELS):
        return "time"
    if any(s in p for s in _UNION_SENTINELS):
        return "union"
    if any(s in p for s in _TRUE_SENTINELS) or any(s in p for s in _FALSE_SENTINELS):
        return "boolean"
    if any(s in p for s in _ERROR_SENTINELS):
        return "error"
    return "plain"


# === 公开 API ===
def detect_sqli(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测 SQL 注入漏洞.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/user/id')
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE')
    :param param: 参数名 (例: 'id'), 空字符串表示无参数(直接请求 path)
    :param payload: 注入的 payload (从 sqli_payloads.txt 加载)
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

    # === 分流 ===
    ptype = _classify_payload(payload)

    # 1) time-based: 1 次请求,看响应时长
    if ptype == "time":
        t0 = time.time()
        status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=8, follow_redirects=False)
        if err is not None:
            return err
        elapsed = time.time() - t0
        if elapsed >= TIME_BLIND_THRESHOLD:
            return VulnResult(
                status=VulnStatus.FOUND, vuln_type="sql", url=url, payload=payload,
                evidence=f"sleep 触发 (elapsed={elapsed:.2f}s >= {TIME_BLIND_THRESHOLD}s)",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="sql", url=url, payload=payload,
            evidence=f"time-blind 未触发 (elapsed={elapsed:.2f}s)",
            response_size=len(body_text), response_status=status,
        )

    # 2) error-based: 单次 payload,嗅探错误关键字
    if ptype == "error":
        status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
        if err is not None:
            return err
        hit = _match_sql_error(body_text)
        if hit:
            ev = f"SQL error keyword '{hit}' 命中" + (f"; near: {body_text[max(0, body_text.lower().find(hit) - 20):body_text.lower().find(hit) + 80]}" if body_text else "")
            return VulnResult(
                status=VulnStatus.FOUND, vuln_type="sql", url=url, payload=payload,
                evidence=ev[:200],
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="sql", url=url, payload=payload,
            evidence="无 SQL 错误回显",
            response_size=len(body_text), response_status=status,
        )

    # 3) union-based: 单次探测,SUSPECTED
    if ptype == "union":
        status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
        if err is not None:
            return err
        if status == 200:
            # 200 OK + UNION 关键字 payload,不能直接证明注入 (列数未对齐也会 500)
            return VulnResult(
                status=VulnStatus.SUSPECTED, vuln_type="sql", url=url, payload=payload,
                evidence=f"UNION 200 OK; body_len={len(body_text)} 需列数探测",
                response_size=len(body_text), response_status=status,
            )
        # 500 → 列数错位,但说明 SQL 在跑
        if 500 <= status < 600:
            return VulnResult(
                status=VulnStatus.SUSPECTED, vuln_type="sql", url=url, payload=payload,
                evidence=f"UNION {status}; 列数或语法错位,需调整",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="sql", url=url, payload=payload,
            evidence=f"UNION 响应 {status}",
            response_size=len(body_text), response_status=status,
        )

    # 4) boolean-based: 单 payload 仅给 SUSPECTED (需双 payload 配合才能 FOUND)
    if ptype == "boolean":
        status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
        if err is not None:
            return err
        # 单 payload 不能定 FOUND,提示 caller 走 '1'/'2' 双 payload 配对
        if any(s in payload.lower() for s in _TRUE_SENTINELS):
            return VulnResult(
                status=VulnStatus.SUSPECTED, vuln_type="sql", url=url, payload=payload,
                evidence=f"boolean TRUE payload 200; body_len={len(body_text)}; 需配 FALSE payload 比对",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SUSPECTED, vuln_type="sql", url=url, payload=payload,
            evidence=f"boolean payload 响应 {status}; body_len={len(body_text)}; 需双 payload 配对",
            response_size=len(body_text), response_status=status,
        )

    # 5) plain: 纯静默探测,200 + 正常 body → SAFE
    status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
    if err is not None:
        return err
    return VulnResult(
        status=VulnStatus.SAFE, vuln_type="sql", url=url, payload=payload,
        evidence=f"plain payload 响应 {status},无错误回显",
        response_size=len(body_text), response_status=status,
    )
