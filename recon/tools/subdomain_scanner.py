#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Subdomain DNS resolution probe (stdlib gethostbyname).

Real environment: real DNS resolution (gethostbyname -> system resolver -> DNS
server); does NOT simulate dict matching.

Note: socket.gethostbyname has no native timeout on Windows.
The thread-pool "soft timeout" is enforced by the caller: each task is
submitted and the main loop's as_completed queue drain handles backlog.
Hard timeout: caller should set timeout small (local resolver < 1s typically),
and concurrent tasks >> max_workers naturally queues slow tasks.
"""
from __future__ import annotations

import socket

from tools.scan_result import ScanResult, ScanStatus


def try_subdomain_resolve(sub: str, timeout: float = 2.0) -> ScanResult:
    """DNS-resolve a subdomain, returns ScanResult (FOUND/NOT_FOUND/UNREACHABLE/ERROR).

    :param sub: e.g. "admin.target.com" (full domain)
    :param timeout: soft timeout (gethostbyname has no native timeout; only
                    used as log / throttling reference; the thread pool queue
                    is the real back-pressure)

    Judgment:
    - gethostbyname returns IP -> FOUND (detail = IP)
    - socket.gaierror (NXDOMAIN etc.) -> NOT_FOUND
    - other OSError (res_init failure / ENETUNREACH etc.) -> UNREACHABLE
    - other Exception -> ERROR

    Note: gethostbyname does NOT raise socket.timeout on Windows (no native
    timeout), so the previous `except (socket.timeout, OSError)` had an
    unreachable `socket.timeout` branch — removed.
    """
    try:
        # gethostbyname is a blocking call; no native timeout parameter.
        # On Windows, system resolver typically < 1s (local DNS cache hit < 1ms).
        # Concurrency is controlled by thread-pool max_workers; backlog queues
        # naturally.
        ip = socket.gethostbyname(sub)
        return ScanResult(
            status=ScanStatus.FOUND,
            target=sub,
            detail=ip,
        )
    except socket.gaierror as e:
        # NXDOMAIN / no address associated with name
        return ScanResult(
            status=ScanStatus.NOT_FOUND,
            target=sub,
            error_msg=f"gaierror: {e}"[:200],
        )
    except OSError as e:
        # Note: socket.gaierror is an OSError subclass; it would be caught by
        # this except too — but the gaierror branch above runs first and
        # returns NOT_FOUND, so this OSError branch only sees other system
        # errors (res_init failure / ENETUNREACH etc.) -> UNREACHABLE
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=sub,
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )
    except Exception as e:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=sub,
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )