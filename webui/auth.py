"""@Project : DarkHunter
@File    : webui/auth.py
@Author  : darkhunter-team
@Time    : 2026-07-03
@脚本说明: WebUI Token / Cookie 统一鉴权 helper.

设计要点:
    - ``--token`` 关闭时全部放行; 启用时 HTTP / WebSocket 共用 ``is_authorized``.
    - API 客户端继续用 ``Authorization: Bearer <token>``; 浏览器登录后只拿签名 cookie.
    - Cookie 只保存版本 + 签发时间 + HMAC, 不保存明文 token; token 变更后旧 cookie 自动失效.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Mapping, Optional

AUTH_COOKIE_NAME = "darkhunter_webui_auth"  # 浏览器登录后的签名会话 cookie 名.
AUTH_COOKIE_MAX_AGE_SECONDS = 12 * 60 * 60  # 登录有效期; 到期后需重新提交 --token.
LOGIN_BODY_LIMIT_BYTES = 4096  # 登录表单最大字节数, 防误提交超大 body.
_COOKIE_VERSION = "v1"  # cookie 格式版本, 未来换签名格式时向后兼容用.
_CLOCK_SKEW_SECONDS = 60  # 允许客户端/服务端轻微时间漂移.


def is_anonymous_path(path: str) -> bool:
    """判断 ``--token`` 启用后仍允许匿名访问的 HTTP 路径.

    :param path: ``request.url.path``.
    :return: True 表示 middleware 可直接放行.
    """
    return path == "/health" or path == "/login" or path.startswith("/static/")


def is_authorized(
    headers: Mapping[str, str],
    cookies: Mapping[str, str],
    auth_token: Optional[str],
) -> bool:
    """统一校验 Bearer Token 或浏览器签名 cookie.

    :param headers: HTTP / WebSocket headers.
    :param cookies: HTTP / WebSocket cookies.
    :param auth_token: CLI ``--token``; None / 空字符串表示未启用鉴权.
    :return: True 表示请求已授权.
    """
    if not auth_token:
        return True
    if _bearer_authorized(headers, auth_token):
        return True
    return validate_auth_cookie(cookies.get(AUTH_COOKIE_NAME, ""), auth_token)


def token_value_valid(candidate: str, auth_token: Optional[str]) -> bool:
    """常量时间比较用户提交 token 与配置 token.

    :param candidate: 登录表单提交的 token.
    :param auth_token: CLI ``--token``.
    :return: True 表示 token 完全匹配.
    """
    if not candidate or not auth_token:
        return False
    return hmac.compare_digest(candidate, auth_token)


def make_auth_cookie_value(auth_token: str, issued_at: Optional[int] = None) -> str:
    """生成不含明文 token 的签名 cookie 值.

    :param auth_token: CLI ``--token``; 作为 HMAC secret 使用.
    :param issued_at: 可选 Unix 秒级时间戳; None 表示当前时间.
    :return: ``v1.<issued_at>.<signature>``.
    """
    ts = str(int(issued_at if issued_at is not None else time.time()))
    return ".".join((_COOKIE_VERSION, ts, _sign_cookie(auth_token, ts)))


def validate_auth_cookie(
    value: str,
    auth_token: Optional[str],
    now: Optional[int] = None,
) -> bool:
    """校验浏览器签名 cookie 是否有效且未过期.

    :param value: cookie 原始值.
    :param auth_token: CLI ``--token``; 作为 HMAC secret 使用.
    :param now: 可选 Unix 秒级时间戳; 测试可注入.
    :return: True 表示 cookie 合法.
    """
    if not value or not auth_token:
        return False
    parts = value.split(".", 2)
    if len(parts) != 3 or parts[0] != _COOKIE_VERSION:
        return False
    issued_at_text, supplied_sig = parts[1], parts[2]
    try:
        issued_at = int(issued_at_text)
    except ValueError:
        return False
    now_ts = int(now if now is not None else time.time())
    if issued_at > now_ts + _CLOCK_SKEW_SECONDS:
        return False
    if now_ts - issued_at > AUTH_COOKIE_MAX_AGE_SECONDS:
        return False
    expected_sig = _sign_cookie(auth_token, issued_at_text)
    return hmac.compare_digest(supplied_sig, expected_sig)


def safe_next_path(value: Optional[str]) -> str:
    """把登录跳转目标限制为站内路径, 防开放重定向.

    :param value: 表单或 query 中的 next 值.
    :return: 安全的站内 path, 非法时返回 ``/``.
    """
    if not value:
        return "/"
    if "\r" in value or "\n" in value:
        return "/"
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    return value


def _bearer_authorized(headers: Mapping[str, str], auth_token: str) -> bool:
    """校验 ``Authorization: Bearer`` header.

    :param headers: HTTP / WebSocket headers.
    :param auth_token: CLI ``--token``.
    :return: True 表示 Bearer token 正确.
    """
    header = headers.get("authorization") or headers.get("Authorization") or ""
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    return token_value_valid(parts[1], auth_token)


def _sign_cookie(auth_token: str, issued_at_text: str) -> str:
    """用 CLI token 对 cookie payload 做 HMAC-SHA256.

    :param auth_token: CLI ``--token``.
    :param issued_at_text: 秒级签发时间字符串.
    :return: 十六进制签名.
    """
    msg = (AUTH_COOKIE_NAME + ":" + issued_at_text).encode("utf-8")
    return hmac.new(auth_token.encode("utf-8"), msg, hashlib.sha256).hexdigest()
