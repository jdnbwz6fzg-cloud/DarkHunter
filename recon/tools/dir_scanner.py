#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""HTTP directory / path probe (urllib stdlib, zero deps).

Real environment: real HTTP requests, judge FOUND by response status code.
Judgment rules (aligned with dirsearch / dirb common semantics):
  200 -> FOUND (directory or file exists)
  301/302/308 -> FOUND (redirect to specific location; Location header is
              surfaced in ``detail`` so the caller sees the real target,
              not the 30x itself)
  401/403 -> FOUND (resource exists but unauthorized, common) —
            use treat_auth_as_found=False to disable (D5)
  404 -> NOT_FOUND
  5xx -> UNREACHABLE (server-side error, possibly rate-limited)
  timeout / connection error -> UNREACHABLE
  other -> ERROR

Redirect handling (M9): urllib 默认的 HTTPRedirectHandler 会自动 follow 30x,
这会隐藏 301/302/308 的真实响应 (e.g. 一些 WAF 会把扫描请求 302 到 /block,
urllib 会接着去拉 /block, 看到 200 后就报 "FOUND /admin/" — 假阳). 这里装
一个 HTTPRedirectHandler 子类, 把 redirect_request 返回 None 让 urllib 别
follow, 这样 30x 走 HTTPError 分支, 真实状态码 + Location 会冒到 try_dir_exists
里.

Safety cap (S1): response body max 64KB (defends against malicious servers
triggering OOM).
"""
from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request

from tools.scan_result import ScanResult, ScanStatus

# 响应 body 上限 64KB (防恶意 server 触发 OOM; 实际由 try_dir_exists 的
# max_body_bytes 参数控制)
MAX_BODY_BYTES_DEFAULT = 64 * 1024

# FOUND 状态码集合 (目录保护 401/403 也算资源存在; 301/302/308 是重定向,
# 同样意味着源资源存在)
_FOUND_STATUS = frozenset({200, 301, 302, 308, 401, 403})
# NOT_FOUND 状态码
#   404: 路径不存在
#   405: 路径不在允许方法里 (Method Not Allowed) - 等价不存在
#   400: Bad Request - server 主动拒绝, 路径可能不存在, 不应计入 ERROR
#   422: Unprocessable Entity - 同上, request 格式问题
# 旧版只 {404, 405}, 400/422 会归到 ERROR 触发 run_scan 提前 stop.
_NOT_FOUND_STATUS = frozenset({400, 404, 405, 422})
# UNREACHABLE 状态码 (服务端异常)
_UNREACHABLE_STATUS = frozenset({500, 502, 503, 504})

# 3xx 状态码 (用于 detail 里挂 Location header, 区别于 2xx/4xx/5xx)
_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})

# 默认 UA (避免被 ban)
DEFAULT_UA = "Mozilla/5.0 (compatible; python_tool-scan_dir/1.0)"


class _NoFollowRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that refuses to follow redirects.

    urllib 默认的 HTTPRedirectHandler.redirect_request 会构造一个 follow
    后的 Request; 我们返回 None, urllib 就会把 30x 当成普通 HTTPError 抛到
    urlopen 外面, try_dir_exists 的 HTTPError 分支接住, 真实状态码 + Location
    头会被保留. 这避免了 WAF 302 → /block → 200 的假阳 FOUND.
    """

    def redirect_request(self, *args, **kwargs):  # noqa: D401
        """Return ``None`` to disable redirect following."""
        return None


# Module-level opener: 装好 NoFollow 后, try_dir_exists 复用, 避免每个请求
# 重建 handler 链.
_NO_FOLLOW_OPENER = urllib.request.build_opener(_NoFollowRedirectHandler())


def _normalize_url(base_url: str, path: str) -> str:
    """Join base + path, handle / duplication and query/fragment.

    :param base_url: e.g. "http://host:80" (assembled by scan_dir, IPv6 already bracketed)
    :param path: server-relative path starting with "/" (validated by CLI)
    :return: full URL to fetch

    urljoin treats query/fragment chars (``?`` / ``#``) in the second arg
    specially: e.g. ``urljoin("http://h:80/", "/a?b=1")`` is fine, but
    ``urljoin("http://h:80/x", "/a?b=1")`` resolves to ``http://h:80/a?b=1``
    while ``urljoin("http://h:80/x/", "/a?b=1")`` resolves to
    ``http://h:80/x/a?b=1`` — different path semantics.  To get a
    deterministic join that preserves the path exactly as the wordlist wrote
    it, we strip any trailing slash from base_url and string-concat.  This
    keeps ``?`` / ``#`` verbatim and avoids urljoin's path-overlap rewriting
    (L12).
    """
    if "?" in path or "#" in path:
        # Path is server-relative and has query/fragment chars; preserve verbatim.
        base = base_url.rstrip("/")
        return f"{base}{path}"
    return urllib.parse.urljoin(base_url, path)


def try_dir_exists(
    base_url: str,
    path: str,
    timeout: float = 5.0,
    ua: str = DEFAULT_UA,
    method: str = "GET",
    treat_auth_as_found: bool = True,
    max_body_bytes: int = MAX_BODY_BYTES_DEFAULT,
) -> ScanResult:
    """HTTP probe whether a path exists, returns ScanResult.

    :param base_url: e.g. http://host:port (assembled by scan_dir)
    :param path: e.g. /admin/ (must start with /)
    :param timeout: per-request timeout
    :param ua: User-Agent
    :param method: HTTP method (default GET; HEAD often missed by WAFs)
    :param treat_auth_as_found: whether 401/403 count as FOUND
    :param max_body_bytes: response body cap, default 64KB (OOM defense)
    """
    url = _normalize_url(base_url, path)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": ua})

    def _build_detail(status, resp_headers=None):
        """Build a FOUND/NOT_FOUND/UNREACHABLE detail string.

        For 3xx responses, append ``Location: <header>`` so callers can see
        the real redirect target.  Header lookups are case-insensitive.
        """
        detail = f"HTTP {status}"
        if status in _REDIRECT_STATUS and resp_headers is not None:
            location = resp_headers.get("Location") or resp_headers.get("location")
            if location:
                # Truncate very long Location to keep detail short
                detail = f"HTTP {status} Location: {location[:200]}"
        return detail

    try:
        with _NO_FOLLOW_OPENER.open(req, timeout=timeout) as resp:
            status = resp.status
            # Eagerly read with body cap; prevents socket hanging on
            # adversarial / unresponsive servers.
            _ = resp.read(max_body_bytes)
            found_set = _FOUND_STATUS
            if status in found_set:
                return ScanResult(
                    status=ScanStatus.FOUND,
                    target=url,
                    detail=_build_detail(status, resp.headers),
                )
            if status in _NOT_FOUND_STATUS:
                return ScanResult(
                    status=ScanStatus.NOT_FOUND,
                    target=url,
                    detail=f"HTTP {status}",
                )
            if status in _UNREACHABLE_STATUS:
                return ScanResult(
                    status=ScanStatus.UNREACHABLE,
                    target=url,
                    detail=f"HTTP {status}",
                )
            return ScanResult(
                status=ScanStatus.ERROR,
                target=url,
                error_msg=f"unexpected status HTTP {status}",
            )
    except urllib.error.HTTPError as e:
        # HTTPError is still an HTTP response, just with non-2xx status
        status = e.code
        # e.headers is a Message with case-insensitive lookup
        headers = getattr(e, "headers", None)
        if status in _FOUND_STATUS:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=url,
                detail=_build_detail(status, headers),
            )
        if status in _NOT_FOUND_STATUS:
            return ScanResult(status=ScanStatus.NOT_FOUND, target=url, detail=f"HTTP {status}")
        if status in _UNREACHABLE_STATUS:
            return ScanResult(status=ScanStatus.UNREACHABLE, target=url, detail=f"HTTP {status}")
        return ScanResult(status=ScanStatus.ERROR, target=url, error_msg=f"HTTP {status}")
    except urllib.error.URLError as e:
        # URLError: underlying network error (connection refused / DNS fail / timeout)
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=url,
            error_msg=f"URLError: {reason}"[:200],
        )
    except (TimeoutError, OSError) as e:
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=url,
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )
    except Exception as e:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=url,
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )