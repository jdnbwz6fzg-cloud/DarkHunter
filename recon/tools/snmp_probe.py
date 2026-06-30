#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/snmp_probe.py
@脚本说明: SNMP community string 探测 (scapy IP/UDP/SNMP/SNMPget).
          设计要点:
            1. SNMP 默认 community 列表 (RFC 1157/3411 公共社区字符串,
               真实运维中常见未授权配置): public/private/manager/admin
               /cisco/monitor. 配合 brute/snmp-brute 用作探活.
            2. ``try_snmp_community`` 用 scapy layers.snmp 构造
               ``IP/UDP(dport=161)/SNMP(community=...)/SNMPget(..., OID=...)``
               发包. 收到回包并解出 sysDescr 截前 60 字符 → FOUND +
               detail="snmp:{community}:{sysDescr 截前 60 字}".
            3. ``try_snmp_communities`` 早退: 第一个 FOUND 就停, 不再
               测后续 community. 跟 ``try_host_alive_arp_batch`` 接口
               对齐: 返 ``{community: ScanResult}``.
            4. 启动期 scapy 缺失检测跟 ``udp_scanner.try_udp_port`` 一致;
               都走 ``tools.scapy_compat.is_available()``.
            5. 跨 Python 3.8+ 兼容: ``Optional`` / ``List`` / ``Dict``,
               ``from __future__ import annotations``, 不用 PEP 604 /
               match/case.
"""
from __future__ import annotations

import logging
from typing import Dict, List, Optional

from tools.scan_result import ScanResult, ScanStatus
from tools.scapy_compat import is_available, sr1_safe

logger = logging.getLogger(__name__)


# 默认 SNMP community 探测列表 (默认 community 通常 public/private 已
# 满足常见未授权检测, 但企业里也常用 manager/admin/cisco/monitor).
SNMP_COMMUNITY_DEFAULTS: tuple = (
    "public",
    "private",
    "manager",
    "admin",
    "cisco",
    "monitor",
)

# 默认探测 OID: 1.3.6.1.2.1.1.1.0 = sysDescr (RFC 1213 MIB-II system group).
# SNMP v1/v2c GET, 收到响应就证明 community 验证通过.
SNMP_DEFAULT_OID: str = "1.3.6.1.2.1.1.1.0"


def _build_snmp_get_packet(host: str, community: str, oid: str):
    """Lazy build scapy ``IP/UDP/SNMP/SNMPget`` packet.

    Imports scapy.layers.snmp inside the function to keep cold-path cheap.

    :param host: destination IP.
    :param community: SNMP community string (bytes).
    :param oid: dotted numeric OID string (e.g. "1.3.6.1.2.1.1.1.0").
    :return: scapy packet ready for ``sr1``.
    """
    from scapy.all import IP, UDP  # type: ignore
    from scapy.layers.snmp import SNMP, SNMPget  # type: ignore
    pkt = IP(dst=host) / UDP(dport=161, sport=161) / SNMP(
        community=community.encode("utf-8", errors="replace")
    ) / SNMPget(oid=oid)
    return pkt


def _extract_sysdescr(recv) -> Optional[str]:
    """Best-effort extract sysDescr text from a scapy SNMP response.

    scapy decodes SNMP/SNMPget var-bind list into ``SNMPvarbind`` items.
    We pull the first var-bind value as string; if it's a raw ``VarBind``
    without introspection, fall back to ``pkt.show()`` flat text (slow).

    :param recv: scapy ``Packet`` from ``sr1`` containing ``SNMP/SNMPgetresponse``.
    :return: best-effort sysDescr string, or None if extraction fails.
    """
    if recv is None:
        return None
    try:
        # Walk the layers looking for a VarBind-like value (OctetString).
        # scapy >=2.5 includes SNMPvarbind in scapy.layers.snmp.
        layers = list(recv)
        for layer in layers:
            class_name = type(layer).__name__
            if "SNMPvarbind" in class_name or class_name == "SNMPvarbind":
                val = getattr(layer, "value", None)
                if val is None:
                    val = getattr(layer, "val", None)
                if isinstance(val, str):
                    return val
                if isinstance(val, bytes):
                    try:
                        return val.decode("utf-8", errors="replace")
                    except Exception as e:  # noqa: BLE001
                        logger.debug("snmp sysdescr val bytes decode failed, fallback to hex: %s", e)
                        return val.hex()
                # SNMP OctetString 类型, 走 dict 拿 val 字段
                obj_val = getattr(val, "val", None)
                if isinstance(obj_val, bytes):
                    try:
                        return obj_val.decode("utf-8", errors="replace")
                    except Exception as e:  # noqa: BLE001
                        logger.debug("snmp sysdescr obj_val bytes decode failed, fallback to hex: %s", e)
                        return obj_val.hex()[:120]
        # Fallback: surface packet repr (避免 none, 截前 60 字给 detail 用)
        repr_str = recv.__repr__()
        # 截断减少 detail 体积
        return repr_str[:60]
    except Exception as e:  # noqa: BLE001
        logger.debug("snmp sysdescr extract failed: %s", e)
        return None


def try_snmp_community(
    host: str,
    community: str = "public",
    timeout: float = 2.0,
    oid: str = SNMP_DEFAULT_OID,
) -> ScanResult:
    """SNMP community probe via scapy ``sr1``.

    :param host: target IP (run as admin/root; Windows Npcap required).
    :param community: community string to test (default "public").
    :param timeout: ``sr1`` timeout seconds (UDP is silent, 2s default).
    :param oid: dotted numeric OID (default sysDescr).
    :return: ScanResult. FOUND detail="snmp:{community}:{sysDescr[:60]}";
             UNREACHABLE on no reply; ERROR on scapy missing / runtime / parse.
    """
    target_str = f"{host}:161"

    if not is_available():
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=(
                "scapy not installed (pip install scapy>=2.5); "
                "SNMP probe requires scapy sr1"
            ),
        )

    try:
        pkt = _build_snmp_get_packet(host, community, oid)
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg="snmp pkt build failed: " + type(e).__name__ + ": " + str(e),
        )

    try:
        recv = sr1_safe(pkt, timeout=timeout, verbose=False)
    except RuntimeError as e:
        logger.debug("snmp sr1_safe RuntimeError: %s", e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=str(e)[:200],
        )
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg="snmp sr1 exception: " + type(e).__name__ + ": " + str(e)[:200],
        )

    if recv is None:
        # UDP 静默 (无 reply 无 ICMP unreachable): open|filtered 不可区分
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg="no snmp reply for community=%r within %.1fs" % (community, timeout),
        )

    # 收到回包: 解析 sysDescr 给 detail. 即使不是 sysDescr (SNMP error 也
    # 是包), 走 extract 时 fall back 到 packet repr, 总体算 FOUND.
    sysdescr = _extract_sysdescr(recv)
    if sysdescr:
        sysdescr_short = sysdescr[:60]
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="snmp:%s:%s" % (community, sysdescr_short),
        )
    # 包回来了但解析失败: 仍算 FOUND (UDP 收到回应), detail 给个干净标识
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail="snmp:%s:reply-no-parse" % community,
    )


def try_snmp_communities(
    host: str,
    communities: Optional[List[str]] = None,
    timeout: float = 2.0,
) -> Dict[str, ScanResult]:
    """SNMP community probe across a list of communities (early-exit on FOUND).

    :param host: target IP.
    :param communities: list of community strings (default ``SNMP_COMMUNITY_DEFAULTS``).
    :param timeout: per-probe timeout seconds.
    :return: ``{community: ScanResult}`` dict containing only communities
             that were tested (up to and including the first FOUND); the
             remaining communities are NOT tested.
    """
    comm_list = list(communities) if communities else list(SNMP_COMMUNITY_DEFAULTS)
    if not comm_list:
        return {}

    results: Dict[str, ScanResult] = {}
    for community in comm_list:
        res = try_snmp_community(host, community=community, timeout=timeout)
        results[community] = res
        # 早退: 第一个 FOUND 不再测后续 community (节省时间, 跟 brute
        # 复用语义一致). 如用户想全跑, 显式调用 try_snmp_community.
        if res.status is ScanStatus.FOUND:
            break
    return results


if __name__ == "__main__":
    print("snmp_probe self-check")
    print("  is_available() =", is_available())
    print("  SNMP_COMMUNITY_DEFAULTS   =", SNMP_COMMUNITY_DEFAULTS)
    print("  SNMP_DEFAULT_OID          =", SNMP_DEFAULT_OID)
    print("  community count =", len(SNMP_COMMUNITY_DEFAULTS))
