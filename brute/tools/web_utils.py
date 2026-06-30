#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : web_utils.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 :
Web 弱口令爆破的业务层(走 urllib3 单次请求封装, 已脱 requests 依赖)

设计要点:
1. try_web_login 返回 LoginResult 4 态,与 try_redis_login / try_mysql_login 对称
2. 命中判定 6 优先级:err_result → 401/403 → 5xx → 30x → status + body → else
3. load_ua_pool 处理 User-Agent: 前缀 + 去重保序 + 5000 上限 + fallback ~20 条 UA
4. validate_proxy regex 严格匹配(ip:port + 可选 user:pass@)
5. delay 节流下放到 worker(per-worker jitter),主循环不 sleep
6. open-redirect 防御:final url hostname 必须 == host(防喂凭据)
"""
from __future__ import annotations

import ipaddress
import json
import logging
import random
import re
import socket
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import base64
import hashlib
import urllib3
from urllib3.exceptions import (
    TimeoutError as U3Timeout,
    ConnectTimeoutError,
    ReadTimeoutError,
    NewConnectionError,
    ProxyError,
    MaxRetryError,
    SSLError,
    HTTPError,
)
from urllib3.util.retry import Retry

from tools.result_writer import mask_credential

from .login_result import LoginResult, LoginStatus
from .vcode_solver import solve as vcode_solve
from .web_client import MAX_BODY_BYTES, _classify_http_exception, _decode_body, _is_network_error, web_request

logger = logging.getLogger(__name__)

__all__ = [
    "LoginStatus",
    "LoginResult",
    "try_web_login",
    "load_ua_pool",
    "validate_proxy",
    "DEFAULT_UA_POOL",
    "FALLBACK_UA",
]

# 探测/兜底 UA (web_request / try_web_login / web_autodetect 三处统一)
# 选 DEFAULT_UA_POOL 第 1 条作为兜底,避免 urllib3 默认值
# ``python-urllib/2.x.x`` 被现代 WAF/CDN/反爬直接拒绝(症状同 python-requests UA)
# 单一来源常量,三处共享,不重复字面量 (跟约束 §3.2 优先复用 一致)
FALLBACK_UA: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

# === 内置 fallback UA 池(~20 条主流浏览器)===
# 文件缺失 / None 时使用。覆盖 Chrome/Firefox/Safari/Edge Win/Mac/Linux/iOS/Android
DEFAULT_UA_POOL: list[str] = [
    # Chrome Win/Mac/Linux/Android
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    # Firefox Win/Mac/Linux
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    # Safari Mac/iOS
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    # Edge Win
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    # 常见爬虫 UA(部分站点对默认爬虫 UA 行为不同,作为补充)
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/8.4.0",
    "Wget/1.21.4",
    # Opera
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/116.0.0.0",
    # Samsung Internet
    "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36",
    # UC Browser(国内场景常见)
    "Mozilla/5.0 (Linux; U; Android 14; zh-CN; Mi 10 Build/QQ3A.200805.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/100.0.4896.58 MQQBrowser/14.5 Mobile Safari/537.36",
]

# UA 文件解析上限(防恶意超大文件 OOM)
UA_POOL_MAX = 5000

# proxy URL 严格校验:scheme://[user:pass@]host:port[/]
PROXY_URL_RE = re.compile(
    r"^https?://"
    r"(?:[^:@/\s]+(?::[^@/\s]*)?@)?"   # 可选 user[:pass]@
    r"[^:/\s]+"                        # host
    r":\d{1,5}"                        # :port
    r"/?$"                              # 可选结尾 /
)


# === UA 加载 ===
def load_ua_pool(path: Optional[str]) -> list[str]:
    """从文件加载 UA 字典;None / 缺失 → fallback DEFAULT_UA_POOL

    处理:
    - 跳过空行 + # 注释
    - 剥离 `User-Agent:` 前缀(常见格式如 `User-Agent: Mozilla/...`)
    - dict.fromkeys 去重保序
    - 上限 UA_POOL_MAX(防 OOM)
    """
    if not path:
        return list(DEFAULT_UA_POOL)
    p = Path(path)
    if not p.is_file():
        logger.warning(f"UA 文件不存在,使用 fallback: {path}")
        return list(DEFAULT_UA_POOL)
    pool: list[str] = []
    try:
        # utf-8-sig 自动剥 UTF-8 BOM(兼容 Windows Notepad / PowerShell
        # Out-File 写的带 BOM 文件); 无 BOM 文件与 utf-8 行为一致
        with p.open("r", encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.lower().startswith("user-agent:"):
                    s = s.split(":", 1)[1].strip()
                # Round 6: 过滤非 ASCII 字符 — urllib3 在 HTTP header 编码时会触发
                # latin-1 UnicodeEncodeError (RFC 7230: HTTP header 应该是 ASCII)
                # 保留前 200 字符内第一个 ASCII 子串
                ascii_s = "".join(c if (32 <= ord(c) <= 126) else " " for c in s).strip()
                if not ascii_s:
                    continue
                pool.append(ascii_s)
    except OSError as e:
        logger.warning(f"UA 文件读取失败({e}),使用 fallback")
        return list(DEFAULT_UA_POOL)
    pool = list(dict.fromkeys(pool))[:UA_POOL_MAX]
    if not pool:
        logger.warning(f"UA 文件解析后为空,使用 fallback: {path}")
        return list(DEFAULT_UA_POOL)
    logger.info(f"UA 池加载: {len(pool)} 条(来自 {path})")
    return pool


# === Proxy URL 校验 ===
def validate_proxy(url: str) -> bool:
    """校验 proxy URL 格式;格式错返 False(由 caller 决定退出/警告)"""
    if not url:
        return True   # 空 = 未设代理
    return bool(PROXY_URL_RE.match(url))


# === 命中判定核心 ===
def _judge(
    status: int,
    body_text: str,
    resp_headers: dict,
    *,
    host: str,
    port: int,
    user: str,
    password: str,
    success_string: Optional[str],
    fail_string: Optional[str],
    success_status: int,
    success_redirect: bool,
    success_redirect_excludes: tuple[str, ...],
    follow_redirects: bool,
) -> LoginResult:
    """6 优先级命中判定(共享给 try_web_login / try_web_login_with_session)"""
    if status in (401, 403):
        return LoginResult(status=LoginStatus.DENIED, password=password,
                           error_msg=f"HTTP {status}")
    if 500 <= status < 600:
        return LoginResult(status=LoginStatus.ERROR, password=password,
                           error_msg=f"HTTP {status} 服务端故障")
    # H4 修复:30x 命中判定 — web_brute.validate_args 已隐式 no_follow_redirect=True,
    # 让 urllib3 不自动跟 30x,此分支才能拿到 302 状态码。
    # 默认 follow_redirects=True 时 urllib3 已跟到 200,会直接进 success_status 分支。
    if not follow_redirects and 300 <= status < 400:
        loc = resp_headers.get("Location", "") or resp_headers.get("location", "")
        if success_redirect and not any(x in loc for x in success_redirect_excludes):
            # v3.0 codereview B-005: 30x 命中判定统一走 SUCCESS msg 模板
            # (用户名: {user} | 密码: {mask_credential(password)}), 便于 brute_runner._PASSWORD_MSG_PATTERNS 兜底匹配
            msg = f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | 302→{loc}"
            return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
        return LoginResult(status=LoginStatus.DENIED, password=password,
                           error_msg=f"HTTP {status} Location={loc}")
    if status == success_status:
        if success_string is not None and success_string not in body_text:
            return LoginResult(status=LoginStatus.DENIED, password=password,
                               error_msg=f"HTTP 200 但缺 success_string")
        if fail_string is not None and fail_string in body_text:
            return LoginResult(status=LoginStatus.DENIED, password=password,
                               error_msg=f"HTTP 200 含 fail_string(防 false-positive)")
        # H3 修复:SUCCESS error_msg 走 mask_credential 遮蔽密码(对齐 redis_utils.py:160 / web_brute.py:835)
        # 全局约束 §6.1 (日志规范 — 不记录敏感信息) + 本项目规范 §2.4 (mask_credential 统一遮蔽)
        msg = f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)}"
        return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
    return LoginResult(status=LoginStatus.DENIED, password=password,
                       error_msg=f"HTTP {status} 不命中")


# === vcode 单次尝试(给 vcode-retry 循环用)===
def _vcode_attempt(
    *,
    attempt_idx: int,
    max_attempts: int,
    vcode_abs_url: str,
    url: str,
    method: str,
    body_bytes: Optional[bytes],
    body_format: str,
    vcode_field: str,
    headers: dict,
    timeout: int,
    verify_ssl: bool,
    proxy: Optional[str],
    follow_redirects: bool,
    host: str,
    port: int,
    user: str,
    password: str,
    success_string: Optional[str],
    fail_string: Optional[str],
    success_status: int,
    success_redirect: bool,
    success_redirect_excludes: tuple[str, ...],
    vcode_model: str,
    vcode_length: Optional[int],
) -> LoginResult:
    """单次 vcode 登录尝试:GET vcode → OCR → 拼 body → POST → judge。

    返回 LoginResult(SUCCESS/DENIED/UNREACHABLE/ERROR)。caller 据此决定重试/终止。

    body 改写规则:
    - form 模式:parse query string → 插 vcode_field → re-encode
    - json 模式:parse json dict → 插 vcode_field → re-dump
    - raw 模式:跳过(模板里没占位符,用户自管)
    - GET 模式:把 vcode 拼到 query(原 url.user/pwd 已有)
    """
    # === 共享配置:每个 manager 独立管,finally 里 clear() 释放 fd ===
    connect_to = max(1, min(timeout, 3))
    read_to = max(1, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)
    cert_reqs = "CERT_REQUIRED" if verify_ssl else "CERT_NONE"
    retries_get = Retry(total=0, redirect=0)        # GET vcode 不重定向

    def _build_http(retries: Retry) -> urllib3.BaseHTTPResponse:
        """按 proxy 标志构造 PoolManager / ProxyManager (每请求独立)"""
        if proxy:
            return urllib3.ProxyManager(
                proxy_url=proxy, cert_reqs=cert_reqs, retries=retries,
            )
        return urllib3.PoolManager(
            cert_reqs=cert_reqs, retries=retries,
        )

    cookies: dict[str, str] = {}    # 从 vcode 响应 Set-Cookie 提取, 注入 POST
    vcode_bytes: bytes = b""

    # === 1) GET 验证码 (urllib3 + 手动 cookie 提取) ===
    http = _build_http(retries_get)
    try:
        vresp = http.request(
            "GET", vcode_abs_url, headers=headers, timeout=u3_timeout,
        )
        # Round 4: vcode 错误细化 — 区分 4xx (客户端/防刷) vs 5xx (服务端故障) vs 429 (rate limit)
        if vresp.status == 429:
            return LoginResult(
                status=LoginStatus.UNREACHABLE, password=password,
                error_msg=(f"vcode URL rate-limited (HTTP 429)"
                           f" attempt {attempt_idx}/{max_attempts} — 建议加大 --delay"),
            )
        if vresp.status >= 500:
            return LoginResult(
                status=LoginStatus.ERROR, password=password,
                error_msg=f"vcode URL 服务端故障 (HTTP {vresp.status}) attempt {attempt_idx}/{max_attempts}",
            )
        if vresp.status >= 400:
            return LoginResult(
                status=LoginStatus.ERROR, password=password,
                error_msg=f"vcode URL 客户端错 (HTTP {vresp.status}) attempt {attempt_idx}/{max_attempts}",
            )
        vcode_bytes = vresp.data[:MAX_BODY_BYTES]
        if not vcode_bytes:
            return LoginResult(
                status=LoginStatus.ERROR, password=password,
                error_msg=f"vcode URL 空响应 body (HTTP {vresp.status}) attempt {attempt_idx}/{max_attempts}",
            )
        # 提取 Set-Cookie, 合并到 cookies dict(后到覆盖前到,符合 RFC 6265)
        for set_cookie in vresp.headers.getlist("Set-Cookie"):
            name_val = set_cookie.split(";", 1)[0].strip()
            if "=" in name_val:
                k, v = name_val.split("=", 1)
                cookies[k.strip()] = v.strip()
    except HTTPError as e:
        # HTTPError 是 urllib3 异常的基类,统一 catch 后丢给 _classify_http_exception 分类
        # phase 带 attempt 上下文,方便日志/钉盘区分是哪次重试
        phase = f"vcode GET attempt {attempt_idx}/{max_attempts}"
        return _classify_http_exception(e, phase)
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:  # Round 4: 异常缩窄
            logger.debug(f"http.clear() 失败 (fd 可能已释放): {type(e).__name__}: {e}")

    # === 2) OCR 识别(失败 → 填空 / 长度不符 → 填空,服务端按 fail-string 拒绝 → 自然 DENIED) ===
    try:
        vcode_text = vcode_solve(vcode_bytes, model=vcode_model, length=vcode_length) or ""
    except ImportError:
        return LoginResult(status=LoginStatus.ERROR, password=password,
                           error_msg="ddddocr 未装,pip install ddddocr")
    # Round 4: OCR 失败归类 — 空字符串 → 明确 ERROR (前端 OCR 模块问题, 让 max_errors 计入)
    if not vcode_text:
        return LoginResult(
            status=LoginStatus.ERROR, password=password,
            error_msg=f"vcode OCR 识别为空 (可能图片格式错/非字符验证码) attempt {attempt_idx}/{max_attempts}",
        )
    # OCR 长度不符(vcode_length 启用时)→ 视为识别失败,直接返 DENIED 触发 retry
    if vcode_length and len(vcode_text) != vcode_length:
        return LoginResult(
            status=LoginStatus.DENIED, password=password,
            error_msg=(f"vcode 识别长度不符(实际 {len(vcode_text)} 期望 {vcode_length})"
                       f" attempt {attempt_idx}/{max_attempts}"),
        )

    # === 3) 把识别结果塞 body(form/json 都用同一 dict 重组) ===
    post_body_bytes = body_bytes
    post_url = url
    if body_format == "form":
        from urllib.parse import parse_qs, urlencode
        if post_body_bytes is None:
            # GET 模式 + vcode:罕见,query 已有 user/pwd,把 vcode 单独拼到 query
            from urllib.parse import urlparse, urlunparse, parse_qs as _parse_qs
            parsed = urlparse(url)
            existing = _parse_qs(parsed.query, keep_blank_values=True)
            existing[vcode_field] = [vcode_text]
            post_url = urlunparse(parsed._replace(query=urlencode(existing, doseq=True)))
        else:
            data = dict(parse_qs(post_body_bytes.decode("utf-8"), keep_blank_values=True))
            data[vcode_field] = [vcode_text]
            post_body_bytes = urlencode(data, doseq=True).encode("utf-8")
    elif body_format == "json":
        if post_body_bytes is None:
            return LoginResult(
                status=LoginStatus.ERROR, password=password,
                error_msg="GET + json + vcode 不支持(GET 无 body,JSON vcode 无处放)",
            )
        data = json.loads(post_body_bytes.decode("utf-8"))
        data[vcode_field] = vcode_text
        post_body_bytes = json.dumps(data).encode("utf-8")
    elif body_format == "raw":
        # raw 模式不支持 vcode(模板里没占位符),跳过
        pass

    # === 4) POST 登录(走独立 manager,带 vcode cookie 注入) ===
    retries_post = Retry(total=0, redirect=3 if follow_redirects else 0)
    http_post = _build_http(retries_post)
    # 注入 cookie 到 headers(手动;原 requests.Session 是自动)
    post_headers = dict(headers)
    if cookies:
        post_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    try:
        resp = http_post.request(
            method=method.upper(),
            url=post_url,
            body=post_body_bytes,
            headers=post_headers,
            timeout=u3_timeout,
            redirect=follow_redirects,
        )
    except HTTPError as e:
        phase = f"login attempt {attempt_idx}/{max_attempts}"
        return _classify_http_exception(e, phase)
    finally:
        try:
            http_post.clear()
        except (OSError, ValueError, RuntimeError) as e:  # Round 4: 异常缩窄
            logger.debug(f"http_post.clear() 失败 (fd 可能已释放): {type(e).__name__}: {e}")
    # 5) 解码响应(用 _decode_body 替代 resp.apparent_encoding, 不依赖 chardet)
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))

    return _judge(
        status=resp.status, body_text=body_text, resp_headers=dict(resp.headers),
        host=host, port=port, user=user, password=password,
        success_string=success_string, fail_string=fail_string,
        success_status=success_status, success_redirect=success_redirect,
        success_redirect_excludes=success_redirect_excludes,
        follow_redirects=follow_redirects,
    )


def try_web_login(
    host: str,
    port: int,
    *,
    scheme: str,
    method: str,
    path: str,
    user: str,
    password: str,
    user_field: str = "username",
    pass_field: str = "password",
    body_format: str = "form",
    body_template: Optional[str] = None,
    success_string: Optional[str] = None,
    fail_string: Optional[str] = None,
    success_status: int = 200,
    success_redirect: bool = False,
    success_redirect_excludes: tuple[str, ...] = ("/login", "/signin"),
    timeout: int = 5,
    delay: float = 0,
    proxy: Optional[str] = None,
    verify_ssl: bool = True,
    follow_redirects: bool = True,
    ua: Optional[str] = None,
    extra_headers: Optional[dict] = None,
    vcode_url: Optional[str] = None,
    vcode_field: Optional[str] = "verifycode",
    csrf_field: Optional[str] = None,
    csrf_value: Optional[str] = None,
    password_transform: Optional[str] = None,
    vcode_retry: int = 1,
        # vcode 分支总尝试次数(默认 1 = 不重试 = 旧行为)
        # > 1 时每次失败(SUCCESS 之外)会重新 GET+OCR+POST
        # 同 (user, pwd) 组合最多发 vcode_retry 次请求,直到命中或达到上限
    vcode_model: str = "standard",
        # ddddocr 模型: "standard"(默认) | "beta"
        # beta 是另一套权重,部分大小写混合码场景更准(也可能更差,按站定)
    vcode_length: Optional[int] = None,
        # 验证码期望长度(整数);None = 不裁剪
        # 启用后:识别结果短于期望 → 视为 None 触发 retry;长于期望 → 截前 N 位
) -> LoginResult:
    """单次登录尝试,返回 LoginResult

    命中判定 6 优先级:
    1. web_request 返回 err_result → 直接 return
    2. status ∈ {401, 403} → DENIED
    3. status ∈ 5xx → ERROR(计入 error_count)
    4. --no-follow-redirect + 30x: success_redirect + Location 不含登录关键词 → SUCCESS
    5. status == success_status: 双向校验(success-string 必含 + fail-string 必不含)→ SUCCESS
    6. 其余 → DENIED

    delay > 0 时 worker 入口 sleep(带 ±30% jitter)。

    vcode_url / vcode_field:验证码场景。每 user/pwd 组合都会:
    1. GET vcode_url 拿图片 bytes(走同一 Session 保持 cookie)
    2. ddddocr 识别 → 失败返 None → POST 时仍填空,服务端按 fail-string 拒绝
    3. 把识别结果填入 vcode_field,随 body 一起 POST

    csrf_field / csrf_value:CSRF token 注入(form / json 通用,raw 跳过)。
    1. v1 仅支持静态 token(从 form hidden input 一次性提取)
    2. 注入位置:body 拼装完成后、vcode 重组之前(CSRF 和 vcode 共存 body)
    3. 动态 cookie 形式的 CSRF(Laravel XSRF-TOKEN 等)v1 不支持

    password_transform:客户端 JS 端做密码变换后 POST,服务端按变换后的值校验。
    支持 None / "md5" / "sha1" / "sha256" / "base64"。
    应用位置:delay 之后、body 拼装之前(只对 password 字段做变换,user 不变)。
    raw 模式跳过(用户模板自管,可在模板里调用 b64 / md5)。
    """
    if delay > 0:
        time.sleep(delay * random.uniform(0.7, 1.3))

    # === 密码变换(客户端 JS 端常见:md5 / base64 / sha1 / sha256)===
    # 应用在 body 拼装前;raw 模式跳过(用户模板自管)
    if password_transform and password_transform != "none":
        if password_transform == "md5":
            password = hashlib.md5(password.encode("utf-8")).hexdigest()
        elif password_transform == "sha1":
            password = hashlib.sha1(password.encode("utf-8")).hexdigest()
        elif password_transform == "sha256":
            password = hashlib.sha256(password.encode("utf-8")).hexdigest()
        elif password_transform == "base64":
            password = base64.b64encode(password.encode("utf-8")).decode("ascii")
        else:
            return LoginResult(
                status=LoginStatus.ERROR, password=password,
                error_msg=f"未知 password_transform: {password_transform}",
            )

    # === 构造 URL + body + headers ===
    url = f"{scheme}://{host}:{port}{path}"
    headers: dict[str, str] = {}
    # UA 兜底 — 防止上层传 ua=None 时 urllib3 默认值
    # ``python-urllib/2.x.x`` 被现代 WAF/CDN 反爬直接拒绝 (症状同 python-requests UA)。
    # 三处统一走 FALLBACK_UA 单一来源 (web_request / try_web_login / web_autodetect)。
    headers["User-Agent"] = ua if ua else FALLBACK_UA
    if extra_headers:
        headers.update(extra_headers)

    body_bytes: Optional[bytes] = None
    if body_format == "form":
        # application/x-www-form-urlencoded
        from urllib.parse import urlencode
        body_bytes = urlencode({user_field: user, pass_field: password}).encode("utf-8")
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif body_format == "json":
        body_bytes = json.dumps({user_field: user, pass_field: password}).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    elif body_format == "raw":
        if not body_template or "%U%" not in body_template or "%P%" not in body_template:
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg="body_format=raw 必须传 --body-template 且含 %U% 和 %P%",
            )
        # L16:raw 模式用户自管模板,user/password 含 JSON/XML 破坏字符会让 body 失效
        # 拒绝控制字符 + 反斜杠 + 双引号 (覆盖 JSON / XML / form-urlencoded 编码错乱场景)
        def _has_unsafe_chars(s: str) -> bool:
            for ch in s:
                cp = ord(ch)
                # 控制字符 (除 \t \n \r):0x00-0x08, 0x0B, 0x0C, 0x0E-0x1F
                if cp < 0x20 and cp not in (0x09, 0x0A, 0x0D):
                    return True
                # DEL 字符
                if cp == 0x7F:
                    return True
                # 反斜杠 / 双引号(防 JSON / XML 注入)
                if ch in ('\\', '"'):
                    return True
            return False
        if _has_unsafe_chars(user) or _has_unsafe_chars(password):
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg="raw 模式 user/password 含不安全字符 (控制字符 / \\ / \"),建议用 --body-format=json",
            )
        # raw 模式:模板替换 %U%/%P% 后原样发送,Content-Type 由用户自管
        body_bytes = body_template.replace("%U%", user).replace("%P%", password).encode("utf-8")
    else:
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg=f"未知 body_format: {body_format}",
        )

    # === CSRF 注入(form / json 通用,raw 跳过 — 用户模板自管)===
    # 必须在 vcode 重组之前完成:vcode 分支会再 parse body 一次,基于已有 body 重组,不会丢 CSRF
    # raw 模式不动(模板里可能已有 csrf 占位)
    if csrf_field and csrf_value is not None and body_format in ("form", "json"):
        if body_format == "form":
            from urllib.parse import parse_qs, urlencode
            data = dict(parse_qs(body_bytes.decode("utf-8"), keep_blank_values=True))
            data[csrf_field] = [csrf_value]
            body_bytes = urlencode(data, doseq=True).encode("utf-8")
        else:  # json
            data = json.loads(body_bytes.decode("utf-8"))
            data[csrf_field] = csrf_value
            body_bytes = json.dumps(data).encode("utf-8")

    # GET/HEAD/OPTIONS 无 body:user/pwd 必须拼到 query string 才算真正传了凭据
    # 否则所有凭据组合响应一致,success-string 永远命中(误报)
    if method.upper() in ("GET", "HEAD", "OPTIONS"):
        from urllib.parse import urlencode, urlparse, urlunparse, parse_qs
        parsed = urlparse(url)
        existing = parse_qs(parsed.query, keep_blank_values=True)
        existing[user_field] = [user]
        existing[pass_field] = [password]
        url = urlunparse(parsed._replace(query=urlencode(existing, doseq=True)))
        body_bytes = None  # GET 不带 body

    # === 验证码分支(用 Session 保持 cookie,GET vcode 和 POST login 同一会话)===
    # vcode-retry > 1 时每次失败会重试(同 user/pwd,新 Session 拿新图)
    # 退出条件:SUCCESS / UNREACHABLE / ERROR / 用完 max_attempts
    if vcode_url:
        if vcode_url.startswith(("http://", "https://")):
            # 绝对 URL:必须与目标 host 等值 (防 SSRF 喂凭据到 attacker.example)
            parsed_vcode = urlsplit(vcode_url)
            # 端口校验:绝对 URL 无端口时按 scheme 默认(http=80/https=443)
            vcode_url_port = parsed_vcode.port or (443 if parsed_vcode.scheme == "https" else 80)
            if parsed_vcode.hostname != host or vcode_url_port != port:
                return LoginResult(
                    status=LoginStatus.ERROR,
                    password=password,
                    error_msg=f"vcode 绝对 URL host:port 必须等于目标 ({host}:{port}),实际 {parsed_vcode.hostname}:{vcode_url_port}",
                )
            vcode_abs_url = vcode_url
        else:
            vcode_abs_url = f"{scheme}://{host}:{port}{vcode_url}"
        max_attempts = max(1, vcode_retry)
        result: Optional[LoginResult] = None
        for attempt_idx in range(1, max_attempts + 1):
            result = _vcode_attempt(
                attempt_idx=attempt_idx, max_attempts=max_attempts,
                vcode_abs_url=vcode_abs_url, url=url, method=method,
                body_bytes=body_bytes, body_format=body_format,
                vcode_field=vcode_field, headers=headers,
                timeout=timeout, verify_ssl=verify_ssl, proxy=proxy,
                follow_redirects=follow_redirects, host=host, port=port,
                user=user, password=password,
                success_string=success_string, fail_string=fail_string,
                success_status=success_status, success_redirect=success_redirect,
                success_redirect_excludes=success_redirect_excludes,
                vcode_model=vcode_model, vcode_length=vcode_length,
            )
            # SUCCESS → 直接 return
            if result.status is LoginStatus.SUCCESS:
                return result
            # UNREACHABLE / ERROR → 网络/协议层错,重试意义不大,直接 return
            if result.status in (LoginStatus.UNREACHABLE, LoginStatus.ERROR):
                return result
            # DENIED → 看是否还有重试机会
            if attempt_idx >= max_attempts:
                return result
            logger.debug(
                f"vcode attempt {attempt_idx}/{max_attempts} 失败(DENIED):"
                f" {result.error_msg},重新 GET vcode 重试"
            )
        # 不可达(防御性,for 循环一定 return):for 一定 return,这里留兜底
        return result if result is not None else LoginResult(
            status=LoginStatus.ERROR, password=password,
            error_msg="vcode 重试循环未返回 result(框架 bug)",
        )

    # === 无验证码分支(走 web_request 单次封装)===
    status, body_text, resp_headers, err = web_request(
        method=method, url=url,
        headers=headers, body=body_bytes,
        timeout=timeout, proxy=proxy,
        verify_ssl=verify_ssl, follow_redirects=follow_redirects,
    )
    if err is not None:
        # 透传 web_request 已归类的状态,补 password 字段
        return LoginResult(
            status=err.status,
            password=password,
            error_msg=err.error_msg,
        )

    return _judge(
        status=status, body_text=body_text, resp_headers=resp_headers,
        host=host, port=port, user=user, password=password,
        success_string=success_string, fail_string=fail_string,
        success_status=success_status, success_redirect=success_redirect,
        success_redirect_excludes=success_redirect_excludes,
        follow_redirects=follow_redirects,
    )
