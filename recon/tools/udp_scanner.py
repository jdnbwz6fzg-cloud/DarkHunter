#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/udp_scanner.py
@脚本说明: UDP 端口扫描器 (scapy IP/UDP 一发一收).
          设计要点:
            1. UDP 跟 TCP 完全不同: 无 connect, 收到 ICMP port-unreachable 表示
               端口关闭 (ScanStatus.NOT_FOUND), 收到 UDP 回包表示端口开
               (ScanStatus.FOUND), 超时无法区分 open|filtered
               (ScanStatus.UNREACHABLE). 这套 4 态语义跟 ScanResult 对齐.
            2. 服务签名字典 UDP_SERVICE_SIGNATURES 内置 port→service 映射,
               FOUND 时 detail="udp:{service_name}" 给 _format_hit 直接渲染.
               端口号不在字典里时 detail="udp:port={port}" (兜底).
            3. scapy 入口全部走 ``tools.scapy_compat.sr1_safe`` (2026-06-29
               scapy 融合): 业务层不直接 ``from scapy.all import ...``,
               OSError/PermissionError 由 scapy_compat 统一吞, 业务层只看返回.
            4. 跨 Python 3.8+ 兼容: ``from __future__ import annotations``
               + ``Optional`` / ``Tuple``, 不用 PEP 604 / 不可用 match/case.
            5. ``try_udp_batch`` 接口风格对齐 ``try_host_alive_arp_batch``:
               内部 ``ThreadPoolExecutor`` 调度, 返回 ``{(host,port): ScanResult}``.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from tools.scan_result import ScanResult, ScanStatus
from tools.scapy_compat import is_available, sr1_safe

logger = logging.getLogger(__name__)


# 常见 UDP 服务签名表. 命中 FOUND 时直接用作 detail.
# 端口号不在表里时 detail="udp:port={p}" (兜底, 不强加猜测).
UDP_SERVICE_SIGNATURES: Dict[int, str] = {
    53: "dns",
    69: "tftp",
    123: "ntp",
    137: "netbios-ns",
    138: "netbios-dgm",
    161: "snmp",
    162: "snmp-trap",
    500: "isakmp",
    514: "syslog",
    520: "rip",
    1701: "l2tp",
    1812: "radius",
    1900: "ssdp",
    5060: "sip",
    11211: "memcached",
}


def _build_udp_packet(host: str, port: int):
    """Lazy build scapy IP/UDP packet, only inside try_udp_port when needed.

    Import scapy layers inside the worker to keep import cost off the cold
    path (avoids loading scapy.all for callers that only inspect helpers).

    :param host: destination IPv4 string.
    :param port: destination UDP port.
    :return: scapy ``IP(dst=host)/UDP(dport=port, sport=RandShort())`` packet.
    """
    from scapy.all import IP, UDP, RandShort  # type: ignore
    return IP(dst=host) / UDP(dport=port, sport=RandShort())


def _is_icmp_port_unreachable(recv) -> bool:
    """Detect ICMP port-unreachable response (RFC 792 type 3 code 3).

    Scapy returns the inner ICMP error wrapped in an IP packet (look at
    ``recv[1]``). Match either via type/code attributes (newer scapy) or
    via the magic ``ICMPv4Unreachable`` payload class as a fallback.

    :param recv: scapy ``Packet`` returned by ``sr1``.
    :return: True iff the response is an ICMP port-unreachable.
    """
    if recv is None:
        return False
    inner = None
    try:
        inner = recv[1]
    except (IndexError, TypeError):
        return False
    if inner is None:
        return False
    type_attr = getattr(inner, "type", None)
    code_attr = getattr(inner, "code", None)
    if type_attr == 3 and code_attr == 3:
        return True
    # Fallback: payload class name (scapy renames it across versions)
    return type(inner).__name__ == "ICMPv4Unreachable" and code_attr == 3


def try_udp_port(host: str, port: int, timeout: float = 2.0) -> ScanResult:
    """UDP single-port probe via scapy ``sr1``.

    4-state semantics (same as ScanResult):
      FOUND        => got a UDP reply (DNS/NTP/SNMP/NETBIOS responder)
      NOT_FOUND    => got ICMP port-unreachable (RFC 792 type 3 code 3)
      UNREACHABLE  => no reply in timeout (open|filtered, indistinguishable)
      ERROR        => scapy exception / not installed / runtime check failed

    :param host: target IPv4 string (no DNS, raw IP only).
    :param port: UDP port number (1-65535).
    :param timeout: ``sr1`` timeout in seconds (default 2s; UDP is silent).
    :return: ScanResult. FOUND detail="udp:{service_name}" (e.g. ``"udp:sip"``)
             or ``"udp:port={port}"`` fallback.
    """
    # 1. scapy availability gate. 失败立刻 ERROR, 不进 raw socket 兜底 (避免
    # 跟 TCP scan-port 行为混淆; UDP 必须用 scapy 才能区分 ICMP unreachable).
    if not is_available():
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port}",
            error_msg=(
                "scapy not installed (pip install scapy>=2.5); "
                "UDP probe requires scapy sr1"
            ),
        )

    target_str = f"{host}:{port}"
    # service 名先行算好 (port < 1024 几乎全是常见服务, 字典里查不到也写 port=).
    svc = UDP_SERVICE_SIGNATURES.get(port, f"port={port}")
    detail_str = f"udp:{svc}"

    try:
        pkt = _build_udp_packet(host, port)
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg="udp pkt build failed: " + type(e).__name__ + ": " + str(e),
        )

    try:
        recv = sr1_safe(pkt, timeout=timeout, verbose=False)
    except RuntimeError as e:
        # scapy_compat 会在 is_available()=False 时抛 RuntimeError;
        # 业务层已经 gate 过, 这里兜底, 不计入 ERROR 计数以免跟扫描错误混.
        # 实际不会触发 (上面 is_available 已过), 留作 future-proof.
        logger.debug("sr1_safe RuntimeError: %s", e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=str(e)[:200],
        )
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg="sr1 exception: " + type(e).__name__ + ": " + str(e)[:200],
        )

    if recv is None:
        # 默认 sr1 不区分 ICMP unreachable vs 静默过滤 — 两者都返回 None,
        # 在某些 OS 上 sr1 会绕过 ICMP 层只匹配 UDP. 用 sr1(filter=...) 会更
        # 准确但接口复杂; 当前实现: timeout 统一 UNREACHABLE, 跟 nmap 的
        # open|filtered 语义一致.
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg="no reply within %.1fs (open|filtered)" % timeout,
        )

    # 收到回包: 区分 ICMP unreachable vs UDP 应答
    if _is_icmp_port_unreachable(recv):
        return ScanResult(
            status=ScanStatus.NOT_FOUND,
            target=target_str,
            detail=f"udp:closed:{svc}",
        )

    # 其它回包 (UDP/ICMP echo 等) 都算 FOUND
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=detail_str,
    )


def try_udp_batch(
    hosts: List[str],
    ports: List[int],
    timeout: float = 2.0,
    threads: Optional[int] = None,
) -> Dict[Tuple[str, int], ScanResult]:
    """Batch UDP probe across (host, port) pairs.

    接口风格对齐 ``try_host_alive_arp_batch`` (recon/tools/host_scanner.py):
    内部 ``ThreadPoolExecutor`` 调度, 返回 ``{(host, port): ScanResult}`` 字典.

    :param hosts: target IP 列表.
    :param ports: UDP port 列表 (会去重保序).
    :param timeout: single-probe timeout seconds.
    :param threads: ThreadPoolExecutor workers (default = min(50, len(items))).
    :return: result dict keyed by ``(host, port)``. 找不到/异常 → ``ERROR``.
    """
    if not hosts or not ports:
        return {}
    # 去重保序, 避免 (h, p) 重复 key 浪费 sr1
    seen: set = set()
    pairs: List[Tuple[str, int]] = []
    for h in hosts:
        for p in ports:
            key = (h, p)
            if key in seen:
                continue
            seen.add(key)
            pairs.append(key)
    if not pairs:
        return {}

    workers = threads or min(50, len(pairs))
    # 上限软约束: UDP 比较慢, 默认线程 50 而非 200, 避免大端口数把网卡打满.
    # 用户可以用 threads 显式提高.
    results: Dict[Tuple[str, int], ScanResult] = {}

    def _worker(pair: Tuple[str, int]) -> Tuple[Tuple[str, int], ScanResult]:
        return pair, try_udp_port(pair[0], pair[1], timeout)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for pair, res in ex.map(_worker, pairs):
            results[pair] = res
    return results


if __name__ == "__main__":
    # 自检: 只打印状态码, 不发包 (发包需要 admin).
    print("udp_scanner self-check")
    print("  is_available() =", is_available())
    print("  UDP_SERVICE_SIGNATURES size =", len(UDP_SERVICE_SIGNATURES))
    print("  port 53 svc   =", UDP_SERVICE_SIGNATURES.get(53))
    print("  port 9999 svc =", UDP_SERVICE_SIGNATURES.get(9999, "(not in dict)"))
