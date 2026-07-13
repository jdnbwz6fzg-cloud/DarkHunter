#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Host aliveness probing (cross-platform, no third-party deps).

Supports 4 probe modes (scan_host --probe):
  icmp  classic ping (default, cross-platform). Works when ICMP not firewalled.
  tcp   try connect to common ports (80/443/22/3389/8080/8443/21/25/3306). Use when ICMP blocked.
  auto  icmp first, fall back to tcp on UNREACHABLE. Recommended for most cases.
  arp   LAN ARP scan via scapy. Requires Npcap (Windows) or root (Linux) + scapy.

scapy 入口统一走 ``tools.scapy_compat`` (2026-06-29 scapy 融合升级): 业务层不再直接
``from scapy.all import ...``, 由 scapy_compat 负责 import 守护 / 跨平台能力检测 /
sr1/srp 安全包装. 加了 ``try_host_alive_arp_batch`` 一次性扫 /24 路径.
"""
from __future__ import annotations

import logging
import os
import re
import socket
import subprocess
import sys
from typing import Dict, List, Optional

from tools.scan_result import ScanResult, ScanStatus
from tools.scapy_compat import (
    check_runtime,
    is_available,
    pick_iface_for_target,
    srp_batch,
)  # scapy 融合 (2026-06-29)

logger = logging.getLogger(__name__)


# TCP probe default common ports
DEFAULT_TCP_PORTS = (80, 443, 22, 3389, 8080, 8443, 21, 25, 3306)


# Bug #18 fix (2026-07-01): Windows ping 输出含 GBK 中文 (e.g. "来自 ..." /
# "Ping 统计信息"), 旧实现硬编码 encoding="utf-8" 会把中文字节解码成 �
# 占位符, 进一步导致 output.lower() 拿不到 "destination host unreachable" /
# "100% loss" 这些 ASCII 关键字, 整次扫描被 common.run_scan 当 protocol error
# 累计满 max_errors 后 abort. 修复:
#   1. 按平台选编码: Win 优先 oem codepage (CP936/CP950, ping 用 OEM 写控制台),
#      fallback GBK 再 UTF-8; POSIX 走 UTF-8.
#   2. ANSI 转义 (cprint 染过色) 先剥再 lower 比较关键字.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
def _decode_ping_bytes(raw: bytes) -> str:
    """Decode ping stdout/stderr bytes in a cross-platform safe way.

    Windows ping 走 oem codepage 写控制台 (CP936 简中 / CP950 繁中), subprocess
    不重定向时 stdlib 默认用 cp1252 解会爆; 用 sys.stdout.encoding (实际 console
    code page) 兜底. POSIX 系统 locale 通常是 UTF-8.
    """
    if not raw:
        return ""
    # 优先按 sys.stdout.encoding 解 (uiautomation / 调度器场景也匹配 console).
    enc_try = []
    if sys.stdout and getattr(sys.stdout, "encoding", None):
        enc_try.append(sys.stdout.encoding)
    if os.name == "nt":
        # Windows 控制台 OEM codepage, ping 写这里
        try:
            import ctypes
            cp = ctypes.windll.kernel32.GetConsoleOutputCP()
            if cp:
                enc_try.append(f"cp{cp}")
        except Exception:
            pass
        enc_try.extend(["gbk", "cp936", "utf-8", "latin-1"])
    else:
        enc_try.extend(["utf-8", "latin-1"])
    seen = set()
    for enc in enc_try:
        if not enc or enc.lower() in seen:
            continue
        seen.add(enc.lower())
        try:
            # Bug fix 2026-07-01 (webui 验收发现): 旧版 errors="replace" 让 utf-8
            # 把 GBK 字节替换成 后直接 return, 永远 fall through 不到 gbk / cp936.
            # 改 errors="strict" 后 utf-8 解 GBK 字节会抛 UnicodeDecodeError,
            # 真正逐个编码试, cp936 / gbk 解出原始中文 (正在 Ping...).
            return raw.decode(enc, errors="strict")
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", errors="replace")


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (\\x1b[...m) from text."""
    if not text:
        return text
    return _ANSI_RE.sub("", text)


def _build_ping_args(host: str, timeout: float) -> list:
    """Build cross-platform ping command.
    - Windows: ping -n 1 -w <ms> <host>  (-w unit ms)
    - Linux/macOS: ping -c 1 -W <sec> <host>  (-W unit sec, integer)
    """
    if os.name == "nt":
        return ["ping", "-n", "1", "-w", str(max(100, int(timeout * 1000))), host]
    return ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), host]


def _icmp_ping(host: str, timeout: float, *, confirm: bool = True) -> ScanResult:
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
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 1,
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

    # Bug #18 fix (2026-07-01): 跨平台解码 (Win ping 写 GBK / OEM, POSIX UTF-8),
    # 再剥 ANSI 让 lower 关键字匹配 "destination host unreachable" 等不被色码干扰.
    raw = (proc.stdout or b"") + (proc.stderr or b"")
    output = _strip_ansi(_decode_ping_bytes(raw))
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
    if proc.returncode == 0 and not has_unreachable_marker:
        # Bug #23 \u4fee (2026-07-01): \u7b2c\u4e00\u6b21 exit 0 \u6807 FOUND, \u4f46\u5185\u7f51\u5927\u91cf
        # \u5047\u9633\u6027 (ARP \u7f13\u5b58 / reflexive RST / NAT). confirm=True \u65f6
        # \u518d ping \u4e00\u6b21; \u4e8c\u6b21\u975e FOUND \u2192 \u964d\u7ea7 UNREACHABLE (\u4e22\u5047\u9633\u6027).
        # \u4e8c\u6b21 ping \u7528 confirm=False \u907f\u514d\u65e0\u9650\u9012\u5f52.
        if confirm:
            second = _icmp_ping(host, timeout, confirm=False)
            if second.status is not ScanStatus.FOUND:
                return ScanResult(
                    status=ScanStatus.UNREACHABLE,
                    target=host,
                    error_msg=(
                        "confirm-ping failed (1st FOUND, 2nd "
                        + second.status.name + "): "
                        + (second.error_msg or "")
                    )[:200],
                )
        # \u771f\u6d3b (\u6216 confirm=False): detail \u53ea\u8bb0\u6a21\u5f0f\u540d, \u4e0d\u88c5 ping \u8f93\u51fa
        return ScanResult(
            status=ScanStatus.FOUND,
            target=host,
            detail="icmp",
        )
    # Non-zero exit \u6216 unreachable \u6807\u8bb0: \u533a\u5206 UNREACHABLE vs ERROR.
    # Bug #18 fix (2026-07-01): Windows ping \u5199 OEM cp936 \u65f6, "\u4e22\u5931" "\u8bf7\u6c42\u8d85\u65f6"
    # \u7b49\u4e2d\u6587\u5173\u952e\u5b57\u89e3\u7801\u9519\u4f4d (\ufffd \u5360\u4f4d), \u65e7 marker "100% loss" / "unreachable"
    # \u5168\u662f ASCII \u62ff\u4e0d\u5230. \u52a0 GBK \u89e3\u7801\u5f02\u5e38\u6001\u7684\u7279\u5f81\u4e32 (\u542b \ufffd \u4efb\u610f\u5b57\u7b26) \u515c\u5e95:
    # \u51fa\u73b0 "100% " + \u89e3\u7801\u9519\u4f4d\u7247\u6bb5 + 1 (100%) \u2192 UNREACHABLE; "100% " + "\u4e22"
    # \u4e5f\u515c\u5e95 (Linux/\u90e8\u5206 macOS \u4e2d\u6587 locale).
    import re as _re
    has_100pct = _re.search(r"100\s*%\s*([\ufffd\S]{0,6}\u4e22\u5931|\s*loss|\s*packet\s*loss|\s*packet\s*loss)", output_lower or "")
    has_request_timeout = ("\u8bf7\u6c42\u8d85\u65f6" in output) or ("request timed out" in output_lower)
    has_destination_unreachable = (
        "destination host unreachable" in output_lower
        or "destination net unreachable" in output_lower
        or "\u76ee\u6807\u4e3b\u673a\u4e0d\u53ef\u8fbe" in output
        or "\u76ee\u6807\u7f51\u7edc\u4e0d\u53ef\u8fbe" in output
    )
    unreachable_markers = (
        "unreachable", "timed out", "100% packet loss", "100% loss",
        "transmit failed", "general failure",
    )
    if (
        any(m in output_lower for m in unreachable_markers)
        or has_100pct
        or has_request_timeout
        or has_destination_unreachable
    ):
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=host,
            error_msg=output.strip()[:200],
        )
    return ScanResult(
        status=ScanStatus.ERROR,
        target=host,
        error_msg="ping exit code " + str(proc.returncode) + ": " + output.strip()[:200],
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


def try_host_alive_arp(host: str, timeout: float = 2.0, iface: Optional[str] = None) -> ScanResult:
    """
    ARP probe via scapy (requires Npcap on Windows or root on Linux).

    Use cases: LAN only (/16, /24), ICMP/TCP blocked, no false positives.
    Windows: install Npcap from https://npcap.com + pip install scapy
    Linux:   pip install scapy (run as root for raw socket)

    Strategy: ARP request to broadcast, ask who has <host>?.
    If we get a reply (is-at) -> host is up. No reply -> unreachable.

    2026-06-29 scapy 融合升级: 走 ``tools.scapy_compat`` 统一入口, 不再直接
    ``from scapy.all import ...``. 启动期 pre-check (scapy 缺包 / Npcap 未装 /
    非管理员) 走 scapy_compat.check_runtime, 给 actionable 错误信息.

    2026-06-29 增 iface: 多网卡 Windows 默认 conf.iface 可能选错 (Wi-Fi
    DISCONNECTED 但目标在 VMware VMnet8 上). ``conf.route.route(host)`` 选
    路由表里真正到目标的 NPF. 调用方也可显式传 ``iface`` 兜底.
    """
    # 1. scapy 包检查 (不依赖 Npcap, 仅仅是 Python 包 import)
    if not is_available():
        return ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg=(
                "scapy not installed (pip install scapy>=2.5); "
                "ARP probe needs scapy"
            ),
        )
    # 2. 跨平台能力检查 (Windows Npcap / Linux root)
    ok, err = check_runtime(require_l2=True)
    if not ok:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg="arp runtime check failed: " + err,
        )
    # 3. 选 iface: 显式 > auto (route) > conf.iface
    chosen_iface = iface or pick_iface_for_target(host)
    # 4. 真实探测: srp1 一次性发包, 收包
    try:
        from scapy.all import ARP, Ether, srp1
        from scapy.all import conf as scapy_conf
        old_verb = scapy_conf.verb
        old_iface = scapy_conf.iface
        if chosen_iface:
            scapy_conf.iface = chosen_iface
        scapy_conf.verb = 0
        try:
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=host)
            srp_kwargs = {"timeout": timeout, "verbose": False}
            if chosen_iface:
                srp_kwargs["iface"] = chosen_iface
            ans = srp1(pkt, **srp_kwargs)
        finally:
            scapy_conf.verb = old_verb
            if chosen_iface:
                scapy_conf.iface = old_iface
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
            error_msg="no arp reply (timeout=%.1fs, may not be on local LAN)" % timeout,
        )
    except OSError as e:
        # PermissionError / NetworkUnreachable / 都被防火墙挡
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=host,
            error_msg="arp OSError: " + type(e).__name__ + ": " + str(e),
        )
    except Exception as e:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg="arp probe failed: " + type(e).__name__ + ": " + str(e),
        )


def try_host_alive_arp_batch(
    hosts: List[str], timeout: float = 3.0, iface: Optional[str] = None,
) -> Dict[str, ScanResult]:
    """
    批量 ARP 探测 (适合 /24 /16 网段) — 一次广播询问多台主机, 比串行单包快 10x.

    :param hosts: 目标 IP 列表, 必须同 /24 子网 (e.g. ["192.168.3.1", "192.168.3.45"]).
                   跨 /24 会自动退化为单包串行, 但效果差 (广播不到其他子网).
    :param timeout: 收包超时秒数 (默认 3s, /24 一般 1-2s 出).
    :param iface: 显式 NPF GUID (Windows) / interface name (Linux/macOS). 不传
                   则用 ``pick_iface_for_target`` 按 hosts[0] 路由自动选.
    :return: ``{host_ip: ScanResult}`` 字典. 命中 ``FOUND + detail="arp:{mac}"``;
             未回应 ``UNREACHABLE``; 启动期错 ``ERROR + scapy_compat 错误信息``.

    性能: 192.168.3.0/24 (254 hosts) 实测 <2s (单次广播), 串行单包需 ~30s.
    限制: 跨 /24 不行 (ARP 是 L2 广播, 不跨路由器), 跨子网需配路由.
    """
    if not hosts:
        return {}
    # 启动期 pre-check (走 scapy_compat 同一路径, 与单包版一致)
    if not is_available():
        return {
            h: ScanResult(
                status=ScanStatus.ERROR,
                target=h,
                error_msg="scapy not installed (pip install scapy>=2.5); ARP batch needs scapy",
            )
            for h in hosts
        }
    ok, err = check_runtime(require_l2=True)
    if not ok:
        return {
            h: ScanResult(status=ScanStatus.ERROR, target=h, error_msg="arp batch runtime: " + err)
            for h in hosts
        }
    # 选 iface: 显式 > auto (route 表, 用 hosts[0] 推断) > conf.iface
    chosen_iface = iface or pick_iface_for_target(hosts[0])
    # 单主机直接走单包路径, 不拼 /24
    if len(hosts) == 1:
        return {hosts[0]: try_host_alive_arp(hosts[0], timeout, iface=chosen_iface)}
    # 拼 /24 网络段: 假设同 /24, 提取 base prefix (e.g. "192.168.3")
    first = hosts[0]
    parts = first.rsplit(".", 1)
    if len(parts) != 2 or not parts[1].isdigit():
        # IP 解析失败: 退化为串行单包
        return {h: try_host_alive_arp(h, timeout, iface=chosen_iface) for h in hosts}
    base = parts[0]
    # 验证所有 host 都在同一 /24, 否则提示用户 (不阻断, 退化为串行)
    same_subnet = all(
        (h.rsplit(".", 1)[0] == base) if h.count(".") == 3 else False
        for h in hosts
    )
    if not same_subnet:
        logger.warning(
            "arp_batch: hosts 跨 /24, 退化为串行单包 (ARP 广播不跨路由器). "
            "请按子网分组调用."
        )
        return {h: try_host_alive_arp(h, timeout, iface=chosen_iface) for h in hosts}
    # 一次性广播 /24
    try:
        from scapy.all import ARP, Ether
        from scapy.all import conf as scapy_conf
        old_iface = scapy_conf.iface
        if chosen_iface:
            scapy_conf.iface = chosen_iface
        try:
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=base + ".0/24")
            srp_kwargs = {"timeout": timeout, "retry": 1}
            if chosen_iface:
                srp_kwargs["iface"] = chosen_iface
            answered, _unanswered = srp_batch(pkt, **srp_kwargs)
        finally:
            if chosen_iface:
                scapy_conf.iface = old_iface
    except Exception as e:
        return {
            h: ScanResult(
                status=ScanStatus.ERROR,
                target=h,
                error_msg="arp batch srp failed: " + type(e).__name__ + ": " + str(e),
            )
            for h in hosts
        }
    # 解析回包: psrc=IP, hwsrc=MAC
    mac_by_ip: Dict[str, str] = {}
    for _sent, recv in answered:
        if hasattr(recv, "psrc") and hasattr(recv, "hwsrc"):
            mac_by_ip[recv.psrc] = recv.hwsrc
    results: Dict[str, ScanResult] = {}
    for h in hosts:
        if h in mac_by_ip:
            results[h] = ScanResult(
                status=ScanStatus.FOUND,
                target=h,
                detail="arp:" + mac_by_ip[h],
            )
        else:
            results[h] = ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=h,
                error_msg="no arp reply (host not on LAN or firewalled)",
            )
    return results

def try_host_alive(
    host: str,
    timeout: float = 2.0,
    mode: str = "icmp",
    tcp_ports=DEFAULT_TCP_PORTS,
    iface: Optional[str] = None,
    *,
    confirm: bool = True,
) -> ScanResult:
    """Unified probe entry.

    Args:
        host:      target IP or hostname
        timeout:   per-probe timeout seconds
        mode:      icmp / tcp / arp / auto
        tcp_ports: ports to try in tcp/auto mode
        iface:     arp 模式专用, 显式 NPF GUID / interface 名 (None = auto)
        confirm:   icmp / auto 模式专用 — 第一次 ping exit 0 标 FOUND
                   后, 是否再 ping 一次确认. 默认 True (用户验收批次
                   1 加, 抗 ARP / NAT / RST 假阳性); False 走最大吞
                   吐. tcp / arp 模式忽略此参数.

    Returns ScanResult with detail field:
      icmp          -> "icmp"
      tcp           -> "tcp:{port}" or "tcp:{port} refused"
      auto (TCP)    -> "tcp:auto tcp:{port}"
      arp           -> "arp:{mac}"
    """
    if mode == "icmp":
        return _icmp_ping(host, timeout, confirm=confirm)
    if mode == "tcp":
        return try_host_alive_tcp(host, tcp_ports, timeout)
    if mode == "arp":
        return try_host_alive_arp(host, timeout, iface=iface)
    if mode == "auto":
        # ICMP first; fall back to TCP on UNREACHABLE
        r = _icmp_ping(host, timeout, confirm=confirm)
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