#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""HTTP directory / path probe (urllib stdlib, zero deps).

Real environment: real HTTP requests, judge FOUND by response status code.
Judgment rules (aligned with dirsearch / dirb common semantics):
  200 -> FOUND (directory or file exists)
  301/302 -> FOUND (redirect to specific location)
  401/403 -> FOUND (resource exists but unauthorized, common) —
            use treat_auth_as_found=False to disable (D5)
  404 -> NOT_FOUND
  5xx -> UNREACHABLE (server-side error, possibly rate-limited)
  timeout / connection error -> UNREACHABLE
  other -> ERROR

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

# FOUND 状态码集合 (目录保护 401/403 也算资源存在)
_FOUND_STATUS = frozenset({200, 301, 302, 401, 403})
# NOT_FOUND 状态码
#   404: 路径不存在
#   405: 路径不在允许方法里 (Method Not Allowed) - 等价不存在
#   400: Bad Request - server 主动拒绝, 路径可能不存在, 不应计入 ERROR
#   422: Unprocessable Entity - 同上, request 格式问题
# 旧版只 {404, 405}, 400/422 会归到 ERROR 触发 run_scan 提前 stop.
_NOT_FOUND_STATUS = frozenset({400, 404, 405, 422})
# UNREACHABLE 状态码 (服务端异常)
_UNREACHABLE_STATUS = frozenset({500, 502, 503, 504})

# 默认 UA (避免被 ban)
DEFAULT_UA = "Mozilla/5.0 (compatible; python_tool-scan_dir/1.0)"


def _normalize_url(base_url: str, path: str) -> str:
    """Join base + path, handle / duplication and query/fragment.
    - path must start with / (validated by CLI)
    - Uses urljoin, which auto-handles trailing / on base.
    """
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

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            # Eagerly read with body cap; prevents socket hanging on
            # adversarial / unresponsive servers.
            _ = resp.read(max_body_bytes)
            found_set = _FOUND_STATUS
            if status in found_set:
                return ScanResult(
                    status=ScanStatus.FOUND,
                    target=url,
                    detail=f"HTTP {status}",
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
        found_set = _FOUND_STATUS
        if status in found_set:
            return ScanResult(status=ScanStatus.FOUND, target=url, detail=f"HTTP {status}")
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