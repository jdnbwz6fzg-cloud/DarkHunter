#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""TCP connect port scanner (stdlib only, cross-platform).

Real environment: real TCP 3-way handshake (create_connection success == port
open); does NOT simulate SYN (that needs raw socket, too heavy on Windows due
to Npcap dependency).
"""
from __future__ import annotations

import socket

from tools.scan_result import ScanResult, ScanStatus


def try_port_open(host: str, port: int, timeout: float = 1.0) -> ScanResult:
    """TCP connect probe whether port is open, returns ScanResult.

    Judgment:
    - create_connection succeeds  -> FOUND
    - ConnectionRefusedError (target sends RST) -> NOT_FOUND (port exists but
      not listening)
    - socket.timeout / OSError   -> UNREACHABLE
    - other exception             -> ERROR
    """
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        # Close socket immediately; full-port scan + high concurrency will
        # exhaust fds otherwise.
        return ScanResult(
            status=ScanStatus.FOUND,
            target=f"{host}:{port}",
        )
    except ConnectionRefusedError:
        # Target RST: port exists but not listening (closed)
        return ScanResult(
            status=ScanStatus.NOT_FOUND,
            target=f"{host}:{port}",
        )
    except (socket.timeout, OSError) as e:
        # Covers socket.timeout / EHOSTUNREACH / ENETUNREACH / ConnectionResetError
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=f"{host}:{port}",
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )
    except Exception as e:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port}",
            error_msg=f"{type(e).__name__}: {e}"[:200],
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass