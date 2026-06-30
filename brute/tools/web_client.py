#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : web_client.py
@Author : auto-generated
@Time : 2026/6/26
@脚本说明 :
基于 urllib3 的单次 HTTP 请求封装 (供 web_brute 使用)
完全去掉 requests 依赖 — Python 3.8 / 3.10+ 通用 (requests 2.30+ 在 3.8 下报错因 PEP 604 语法)。

设计要点:
1. 不复用 PoolManager — 每次调用新建,避免连接池错误混淆 (与原 requests 单次设计一致)
2. Body 截断 1MB (防恶意 100GB 响应 OOM)
3. timeout=(min(t,3), t) — connect 短于 read,快速失败
4. 模块级一次性 urllib3.disable_warnings (verify_ssl=False 时不再刷屏)
5. 异常映射 → LoginResult 4 态 (对齐原 requests 版本):
   - Timeout / NewConnectionError // ProxyError / MaxRetryError(reason is network) → UNREACHABLE
   - SSLError / LocationValueError / LocationParseError / MaxRetryError(其它) → ERROR
   - HTTPError (基类 catch-all) → ERROR
   - KeyboardInterrupt / SystemExit → 重抛 (不吞)
6. 编码探测: BOM > UTF-8 > GBK > GB18030 > BIG5 > UTF-8-replace
   (替代 requests.apparent_encoding, 不依赖 chardet)
"""
from __future__ import annotations

import logging
import re
import urllib3
from typing import Optional
from urllib3.exceptions import (
    # 网络层错 → UNREACHABLE
    TimeoutError as U3Timeout,
    NewConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    ProxyError,
    MaxRetryError,
    # 协议层错 → ERROR
    SSLError,
    LocationValueError,
    LocationParseError,
    # 基类 catch-all
    HTTPError,
)
from urllib3.util.retry import Retry

from .login_result import LoginResult, LoginStatus

logger = logging.getLogger(__name__)

# Body 截断上限 (防 OOM; 正常 HTML / JSON 响应远小于 1MB)
MAX_BODY_BYTES = 1 * 1024 * 1024

# 模块级一次性 — 用户传 verify_ssl=False 时 SSL 警告不再刷屏
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 编码探测回退链 (Web 主流编码, 替代 requests.apparent_encoding)
_FALLBACK_ENCODINGS: tuple[str, ...] = ("utf-8", "gbk", "gb18030", "big5")


def _decode_body(raw: bytes, content_type: str = "") -> str:
    """启发式编码探测, 不依赖 chardet

    优先级:
    0. Content-Type header 的 charset= 字段 (80% 命中率, 直接命中跳过 BOM/启发式)
    1. BOM (UTF-8 / UTF-16)
    2. UTF-8 严格 (成功就返回, 失败继续)
    3. 中文 Web 常见: GBK → GB18030 → BIG5
    4. UTF-8 errors="replace" 兜底

    :param raw: 响应字节流
    :param content_type: 响应 Content-Type header (含 charset= 才解析;否则走启发式)
    """
    if not raw:
        return ""
    # 0. Content-Type charset= 字段 (80% 命中率;大小写不敏感 + 前后空白)
    if content_type:
        # 解析 charset (大小写不敏感,容忍引号和前后空白)
        m = re.search(r"charset\s*=\s*[\"']?([^\"';\s]+)", content_type, re.IGNORECASE)
        if m:
            declared = m.group(1).strip().lower()
            # 只在已知安全编码集里使用声明值,防止声明 ISO-8859-1 之类引发解码错
            if declared in _FALLBACK_ENCODINGS or declared in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                try:
                    return raw.decode(declared)
                except (UnicodeDecodeError, LookupError):
                    pass  # 声明错或不支持 → 退到启发式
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
    for enc in _FALLBACK_ENCODINGS[1:]:  # skip utf-8
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    # 4. 兜底
    return raw.decode("utf-8", errors="replace")


def _is_network_error(exc: BaseException) -> bool:
    """判断异常 (含 MaxRetryError.reason) 是否属于网络层错 → UNREACHABLE"""
    if isinstance(exc, ProxyError):
        return True
    if isinstance(exc, (U3Timeout, ConnectTimeoutError, ReadTimeoutError,
                        NewConnectionError,)):
        return True
    return False


def _classify_http_exception(exc: BaseException, phase: str) -> LoginResult:
    """将 urllib3 异常归类为 LoginResult (UNREACHABLE / ERROR)

    :param exc: urllib3 抛出的异常 (含 HTTPError 子类)
    :param phase: 调用上下文描述,用于错误消息,如 "HTTP" / "vcode GET" / "login"
    :return: LoginResult,status 已归类,error_msg 含 phase + 异常类型 + 原始消息

    复用 web_request / _vcode_attempt 等多处,保持异常分类逻辑单一来源。
    KeyboardInterrupt / SystemExit 不属于 HTTPError 子类,不在本函数处理 — 由调用方自然重抛。
    """
    # MaxRetryError 包装了下层异常,优先拆 cause 判定
    if isinstance(exc, MaxRetryError):
        cause = exc.reason
        if _is_network_error(cause):
            return LoginResult(
                status=LoginStatus.UNREACHABLE,
                error_msg=f"{phase} 网络错: {type(cause).__name__}: {cause}",
            )
        return LoginResult(
            status=LoginStatus.ERROR,
            error_msg=f"{phase} 协议错: {type(cause).__name__}: {cause}",
        )
    if _is_network_error(exc):
        return LoginResult(
            status=LoginStatus.UNREACHABLE,
            error_msg=f"{phase} 网络错: {type(exc).__name__}: {exc}",
        )
    if isinstance(exc, (SSLError, LocationValueError, LocationParseError)):
        return LoginResult(
            status=LoginStatus.ERROR,
            error_msg=f"{phase} 协议错: {type(exc).__name__}: {exc}",
        )
    # 其它 HTTPError (基类) → ERROR
    return LoginResult(
        status=LoginStatus.ERROR,
        error_msg=f"{phase} 请求异常: {type(exc).__name__}: {exc}",
    )


def _build_http(proxy: Optional[str], verify_ssl: bool, follow_redirects: bool):
    """构造单次请求的 PoolManager / ProxyManager

    不复用连接池 — 与原 requests 单次设计一致, 避免连接错误混淆。
    """
    cert_reqs = "CERT_REQUIRED" if verify_ssl else "CERT_NONE"
    retries = Retry(
        total=0,                                  # 业务错误不重试 (暴力破解场景)
        redirect=3 if follow_redirects else 0,    # 重定向次数控制
        raise_on_redirect=False,                  # redirect=False 时让 urllib3 不抛 TooManyRedirects
    )
    if proxy:
        return urllib3.ProxyManager(
            proxy_url=proxy,
            cert_reqs=cert_reqs,
            retries=retries,
        )
    return urllib3.PoolManager(
        cert_reqs=cert_reqs,
        retries=retries,
    )


def web_request(
    method: str,
    url: str,
    *,
    headers: Optional[dict] = None,
    body: Optional[bytes] = None,
    timeout: int = 5,
    proxy: Optional[str] = None,
    verify_ssl: bool = True,
    follow_redirects: bool = True,
) -> tuple[int, str, dict, Optional[LoginResult]]:
    """发单次 HTTP 请求, 返回 (status_code, body_text, response_headers, err_result)

    err_result 非 None 时表示出错 (已归类为 UNREACHABLE/ERROR), caller 直接 return。
    err_result 为 None 表示请求成功, caller 用 status + body 判定 SUCCESS/DENIED。
    """
    # 组装最终 headers (UA 由 caller 在传入前 merge)
    req_headers = dict(headers) if headers else {}
    # UA 兜底 — 防止 caller 忘传 UA 时 urllib3 默认值
    # ``python-urllib/2.x.x`` 被现代 WAF/CDN 反爬直接拒绝 (症状同 python-requests UA)。
    # 与 try_web_login / web_autodetect 共享 FALLBACK_UA 单一来源 (约束 §3.2 优先复用)。
    from .web_utils import FALLBACK_UA
    req_headers.setdefault("User-Agent", FALLBACK_UA)
    # 默认 Accept (部分 Web 服务靠它识别浏览器)
    req_headers.setdefault("Accept", "*/*")

    # connect 短于 read, 快速失败; 最少 1 秒
    connect_to = max(1, min(timeout, 3))
    read_to = max(1, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)

    http = _build_http(proxy, verify_ssl, follow_redirects)
    try:
        try:
            resp = http.request(
                method=method.upper(),
                url=url,
                body=body,
                headers=req_headers,
                timeout=u3_timeout,
                redirect=follow_redirects,
            )
        # HTTPError 是 urllib3 所有异常的基类,统一 catch 后丢给 _classify_http_exception 分类
        # KeyboardInterrupt / SystemExit 不属于 HTTPError,自然重抛
        except HTTPError as e:
            return 0, "", {}, _classify_http_exception(e, phase="HTTP")
    finally:
        # 主动清空连接池,避免 fd 泄露 (与"单次尝试"设计一致)
        try:
            http.clear()
        except Exception as e:
            logger.debug(f"http.clear() 失败 (fd 可能已释放): {type(e).__name__}: {e}")

    # Body 截断 1MB + 启发式编码探测
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))

    return resp.status, body_text, dict(resp.headers), None