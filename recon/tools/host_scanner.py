#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Host aliveness probing (cross-platform, no third-party deps).

Supports 4 probe modes (scan_host --probe):
  icmp  classic ping (default, cross-platform). Works when ICMP not firewalled.
  tcp   try connect to common ports (80/443/22/3389/8080/8443/21/25/3306). Use when ICMP blocked.
  auto  icmp first, fall back to tcp on UNREACHABLE. Recommended for most cases.
  arp   LAN ARP scan. Requires Npcap (Windows) or root (Linux) + scapy. Stub.
"""
from __future__ import annotations

import logging
import os
import socket
import subprocess

from tools.scan_result import ScanResult, ScanStatus

logger = logging.getLogger(__name__)


# TCP probe default common ports
DEFAULT_TCP_PORTS = (80, 443, 22, 3389, 8080, 8443, 21, 25, 3306)


def _build_ping_args(host: str, timeout: float) -> list:
    """Build cross-platform ping command.
    - Windows: ping -n 1 -w <ms> <host>  (-w unit ms)
    - Linux/macOS: ping -c 1 -W <sec> <host>  (-W unit sec, integer)
    """
    if os.name == "nt":
        return ["ping", "-n", "1", "-w", str(max(100, int(timeout * 1000))), host]
    return ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), host]


def _icmp_ping(host: str, timeout: float) -> ScanResult:
    """ICMP ping probe (uses system ping command, cross-platform).

    FOUND \u65f6 detail = "icmp" (\u4e0d\u88c5\u539f\u59cb ping \u8f93\u51fa\uff0c\u907f\u514d\u547d\u4e2d\u884c\u88c5\u4e0d\u4e0b)
    UNREACHABLE \u65f6 error_msg = \u539f\u59cb ping \u8f93\u51fa (\u9650 200 \u5b57\u8282) \u4f9b\u8c03\u8bd5

    Bug K fix (2026-06-27): Windows ping \u5728\u76ee\u6807\u4e0d\u53ef\u8fbe\u65f6\u4e5f\u4f1a\u56de ICMP
    Destination host unreachable \u5305, ping returncode \u4ecd\u4e3a 0, \u65e7\u903b\u8f91
    \u201creturncode==0 \u2192 FOUND\u201d \u76f4\u63a5\u8bef\u5224\u5bfc\u81f4\u6574\u4e2a /24
    254 \u547d\u4e2d (\u5047\u9633\u6027). \u73b0\u5728 exit 0 \u65f6\u8fd8\u8981\u4e8c\u6b21\u89e3\u6790 output
    \u770b\u662f\u5426\u542b unreachable \u5173\u952e\u5b57.
    """
    args = _build_ping_args(host, timeout)
    try:
        result = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 1,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=host,
            error_msg="ping timeout (>" + str(timeout) + "s)",
        )
    except FileNotFoundError:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg="ping command not found (system missing ICMP tool?)",
        )
    except OSError as e:
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=host,
            error_msg="socket ping failed: " + str(e),
        )

    output = (result.stdout or "") + (result.stderr or "")
    output_lower = output.lower()
    # Windows \u5728\u76ee\u6807\u4e0d\u53ef\u8fbe\u65f6\u4f1a\u56de ICMP \u9519\u8bef\u5305 (e.g.
    # "Destination host unreachable"), \u4f46 ping \u8fdb\u7a0b exit code = 0. \u8fd9\u91cc
    # \u4e8c\u6b21\u8fc7\u6ee4: exit 0 \u4f46 output \u542b unreachable \u5173\u952e\u5b57 \u2192
    # \u5b9e\u9645\u4e0d\u53ef\u8fbe, \u4e0d\u80fd\u7b97 FOUND.
    has_unreachable_marker = (
        "destination host unreachable" in output_lower
        or "destination unreachable" in output_lower
        or "destination net unreachable" in output_lower
    )
    if result.returncode == 0 and not has_unreachable_marker:
        # \u771f\u6d3b: detail \u53ea\u8bb0\u6a21\u5f0f\u540d, \u4e0d\u88c5 ping \u8f93\u51fa
        return ScanResult(
            status=ScanStatus.FOUND,
            target=host,
            detail="icmp",
        )
    # Non-zero exit \u6216 unreachable \u6807\u8bb0: \u533a\u5206 UNREACHABLE vs ERROR
    unreachable_markers = (
        "unreachable", "timed out", "100% packet loss", "100% loss",
        "transmit failed", "general failure",
    )
    if any(m in output_lower for m in unreachable_markers):
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=host,
            error_msg=output.strip()[:200],
        )
    return ScanResult(
        status=ScanStatus.ERROR,
        target=host,
        error_msg="ping exit code " + str(result.returncode) + ": " + output.strip()[:200],
    )


def try_host_alive_tcp(
    host: str,
    ports=DEFAULT_TCP_PORTS,
    timeout: float = 1.0,
) -> ScanResult:
    """TCP probe: try connecting to common ports. Any success = host alive.

    FOUND \u65f6 detail = "tcp:{port}" (which port succeeded)
    \u53ef\u80fd\u7684\u72b6\u6001:
      FOUND + \u5e38\u89c4 SYN-ACK (\u4e3b\u673a\u5b58\u6d3b\u4e14\u670d\u52a1\u5f00\u7740 -> detail="tcp:{port}")
      UNREACHABLE (\u6240\u6709\u7aef\u53e3\u90fd timeout / refused / unreachable)

    \u5386\u53f2\u53d8\u66f4 (RST \u4e0d\u518d\u7b97 FOUND):
      \u65e7\u903b\u8f91: ConnectionRefusedError \u4e5f\u8fd4\u56de FOUND, \u7406\u7531\u662f "RST \u610f\u5473\u7740
        \u4e3b\u673a\u5b58\u6d3b\u4f46\u7aef\u53e3\u5173\u95ed". \u5b9e\u9645\u7f51\u7edc\u4e2d, \u8def\u7531\u5668 / NAT / \u9632\u706b\u5899\u4f1a\u5bf9\u6574\u4e2a
        \u5b50\u7f51\u505a reflexive RST, \u5bfc\u81f4 scan-host --probe tcp \u628a\u6574 /24 \u5168\u62a5
        alive (\u5047\u9633\u6027).
      \u65b0\u903b\u8f91: \u53ea\u6709\u6210\u529f connect (SYN-ACK) \u624d\u7b97 FOUND; RST / timeout / \u5176\u5b83
        OSError \u5168\u90e8\u5f52 UNREACHABLE, \u8ba9 ICMP \u63a2\u6d4b\u6216 auto \u6a21\u5f0f\u7684\u4e8c\u6b21\u5224\u5b9a
        \u6765\u515c\u5e95. \u727a\u7272 "\u4e3b\u673a\u5b58\u6d3b\u4f46\u7aef\u53e3\u5168\u5173" \u7684\u5224\u5b9a, \u6362\u96f6\u5047\u9633\u6027.
    """
    last_err = ""
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return ScanResult(
                    status=ScanStatus.FOUND,
                    target=host,
                    detail="tcp:" + str(port),
                )
        except socket.timeout:
            last_err = "tcp:" + str(port) + " timeout"
            continue
        except ConnectionRefusedError:
            # RST: \u76ee\u6807\u4e3b\u52a8\u62d2\u7edd. \u5728 reflex-RST \u7f51\u7edc\u91cc\u8fd9\u4e0d\u53ef\u4fe1, \u5f53 timeout \u5904\u7406.
            last_err = "tcp:" + str(port) + " refused"
            continue
        except OSError as e:
            last_err = "tcp:" + str(port) + " " + type(e).__name__ + ": " + str(e)
            continue
    return ScanResult(
        status=ScanStatus.UNREACHABLE,
        target=host,
        error_msg=last_err or "all tcp ports failed",
    )


def try_host_alive_arp(host: str, timeout: float = 2.0) -> ScanResult:
    """
    ARP probe via scapy (requires Npcap on Windows or root on Linux).

    Use cases: LAN only (/16, /24), ICMP/TCP blocked, no false positives.
    Windows: install Npcap from https://npcap.com + pip install scapy
    Linux:   pip install scapy (run as root for raw socket)

    Strategy: ARP request to broadcast, ask who has <host>?.
    If we get a reply (is-at) -> host is up. No reply -> unreachable.
    """
    try:
        from scapy.all import ARP, Ether, conf, srp1
    except ImportError as e:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg="scapy not installed (pip install scapy); " + str(e),
        )
    try:
        conf.verb = 0
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=host)
        ans = srp1(pkt, timeout=timeout, verbose=False)
        if ans is not None:
            mac = getattr(ans, "hwsrc", "?")
            return ScanResult(
                status=ScanStatus.FOUND,
                target=host,
                detail="arp:" + mac,
            )
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=host,
            error_msg="no arp reply (timeout=" + str(timeout) + "s, may not be on local LAN)",
        )
    except Exception as e:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg="arp probe failed: " + type(e).__name__ + ": " + str(e),
        )

def try_host_alive(
    host: str,
    timeout: float = 2.0,
    mode: str = "icmp",
    tcp_ports=DEFAULT_TCP_PORTS,
) -> ScanResult:
    """Unified probe entry.

    Args:
        host:      target IP or hostname
        timeout:   per-probe timeout seconds
        mode:      icmp / tcp / arp / auto
        tcp_ports: ports to try in tcp/auto mode

    Returns ScanResult with detail field:
      icmp          -> "icmp"
      tcp           -> "tcp:{port}" or "tcp:{port} refused"
      auto (TCP)    -> "tcp:auto tcp:{port}"
    """
    if mode == "icmp":
        return _icmp_ping(host, timeout)
    if mode == "tcp":
        return try_host_alive_tcp(host, tcp_ports, timeout)
    if mode == "arp":
        return try_host_alive_arp(host, timeout)
    if mode == "auto":
        # ICMP first; fall back to TCP on UNREACHABLE
        r = _icmp_ping(host, timeout)
        if r.status == ScanStatus.FOUND:
            return r
        if r.status == ScanStatus.UNREACHABLE:
            tcp_r = try_host_alive_tcp(host, tcp_ports, timeout)
            # Mark auto fallback in detail
            if tcp_r.status == ScanStatus.FOUND and tcp_r.detail:
                tcp_r.detail = "tcp:auto " + tcp_r.detail
            return tcp_r
        return r
    raise ValueError("unknown probe mode: " + repr(mode) + " (expected icmp/tcp/arp/auto)")