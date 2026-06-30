#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/port_rules.py
@脚本说明: 应急响应 - 端口黑名单规则库 (RAT / 木马 / 伪装 C2).
          设计要点:
            1. RULES 列表暴露 7 条端口黑名单, 覆盖 123.pcap 实战遇到的 Gh0st (12485)
               + 通用 RAT 端口 (4444 / 5555 / 9999 / 12345 / 27374) + 启发式 8080.
            2. check(payload, info) 签名跟其他 3 类规则对齐, payload 实际不用
               (端口规则看 info['sport'] / info['dport']).
            3. 8080 给 LOW (业务端口可豁免, 避免噪音), 其他 6 条 HIGH/MID.
"""
from __future__ import annotations

import logging
from typing import Callable, Dict, List

logger = logging.getLogger(__name__)


def _port_hit(port: int) -> Callable[[bytes, dict], bool]:
    """生成端口匹配 callable: 检查 sport 或 dport == port.

    :param port: 黑名单端口.
    :return: ``check(payload, info) -> bool`` 形式函数.
    """

    def _check(_payload: bytes, info: dict) -> bool:
        try:
            sport = info.get("sport")
            dport = info.get("dport")
            return sport == port or dport == port
        except Exception as e:  # noqa: BLE001
            logger.debug("port_rules._port_hit(%d) exception: %s", port, e)
            return False

    return _check


RULES: List[dict] = [
    {
        "rule_id": "PRT-12485",
        "port": 12485,
        "name": "Gh0st RAT",
        "severity": "HIGH",
        "summary": "Gh0st RAT 默认端口 (123.pcap 实战命中)",
        "check": _port_hit(12485),
    },
    {
        "rule_id": "PRT-4444",
        "port": 4444,
        "name": "Metasploit default handler",
        "severity": "HIGH",
        "summary": "Metasploit 默认 handler 端口",
        "check": _port_hit(4444),
    },
    {
        "rule_id": "PRT-5555",
        "port": 5555,
        "name": "ADB / PlugBot",
        "severity": "HIGH",
        "summary": "Android ADB 调试端口 / PlugBot 后门",
        "check": _port_hit(5555),
    },
    {
        "rule_id": "PRT-9999",
        "port": 9999,
        "name": "PlugBot alt",
        "severity": "MID",
        "summary": "PlugBot 备用端口",
        "check": _port_hit(9999),
    },
    {
        "rule_id": "PRT-12345",
        "port": 12345,
        "name": "NetBus",
        "severity": "HIGH",
        "summary": "NetBus 经典木马默认端口",
        "check": _port_hit(12345),
    },
    {
        "rule_id": "PRT-27374",
        "port": 27374,
        "name": "SubSeven",
        "severity": "HIGH",
        "summary": "SubSeven 2.x 默认后门端口",
        "check": _port_hit(27374),
    },
    {
        "rule_id": "PRT-8080",
        "port": 8080,
        "name": "伪装 HTTP C2 (启发)",
        "severity": "LOW",
        "summary": "HTTP 代理端口被滥用为 C2 (业务端口可豁免, 启发)",
        "check": _port_hit(8080),
    },
]


def match(payload: bytes, info: dict) -> List[dict]:
    """匹配入口: 遍历 RULES, 命中返回 copy() 后的 rule dict.

    :param payload: 原始 TCP/UDP payload bytes (端口规则不消费, 仅占位).
    :param info: 抓包上下文 dict, 含 ``sport`` / ``dport`` / ``src_ip`` / ``dst_ip``.
    :return: 命中的 rule dict 列表 (空列表表示无命中).
    """
    hits: List[dict] = []
    for rule in RULES:
        try:
            if rule["check"](payload, info):
                hits.append(dict(rule))
        except Exception as e:  # noqa: BLE001
            logger.debug("port_rules.match rule %s exception: %s", rule.get("rule_id"), e)
    return hits


if __name__ == "__main__":
    # === 自测 ===
    print("port_rules self-check")
    print(f"  RULES count = {len(RULES)}")

    # Case 1: Gh0st 端口 12485 命中
    info = {"sport": 12485, "dport": 80, "proto": "TCP", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}
    hits = match(b"", info)
    assert len(hits) == 1 and hits[0]["rule_id"] == "PRT-12485", f"case 1 failed: {hits}"
    print(f"  case 1 (Gh0st 12485) OK: [{hits[0]['severity']}] {hits[0]['rule_id']}")

    # Case 2: 业务端口 80 不命中
    info = {"sport": 80, "dport": 12345, "proto": "TCP", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}
    hits = match(b"", info)
    assert any(h["rule_id"] == "PRT-12345" for h in hits), f"case 2 failed: {hits}"
    print(f"  case 2 (NetBus 12345 dst) OK: {[h['rule_id'] for h in hits]}")

    # Case 3: 普通业务端口 443 / 8443 不命中
    info = {"sport": 443, "dport": 8443, "proto": "TCP", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}
    hits = match(b"", info)
    assert hits == [], f"case 3 should be empty: {hits}"
    print(f"  case 3 (443/8443) no hit OK")

    print("ALL port_rules SELF-TEST PASS")
