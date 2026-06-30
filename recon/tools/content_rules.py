#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/content_rules.py
@脚本说明: 应急响应 - 内容特征规则库 (WebShell / 木马 magic).
          设计要点:
            1. RULES 暴露 6 条内容规则, 覆盖 AntSword (asoutput / asenc / halo) /
               Caidao 4+4 delimiter / Gh0st magic header / 暗链/重定向 meta refresh.
            2. ANT-A / ANT-B / CAI-B / GHO-A / MYK-A 用字节串 contains 检查 (re.search
               也行, 短串 contains 更快); CAI-A 用 re.compile 提一次性能.
            3. 6 条规则都从 123.pcap 实战沉淀, 不是凭空 - 见方案 §5.2.
"""
from __future__ import annotations

import logging
import re
from typing import Callable, Dict, List

logger = logging.getLogger(__name__)

# Caidao 4+4 delimiter 提一次编译, 性能 + 可读性
_CAI_A_PATTERN = re.compile(rb'echo\s+"[0-9a-f]{4}"\s*\.\s*"[0-9a-f]{4}"')


def _check_substring(needle: bytes) -> Callable[[bytes, dict], bool]:
    """生成字节串 contains 检查 callable.

    :param needle: 目标字节串 (e.g. b"asoutput").
    :return: ``check(payload, info) -> bool`` 形式函数.
    """

    def _check(payload: bytes, _info: dict) -> bool:
        if not payload:
            return False
        try:
            return needle in payload
        except Exception as e:  # noqa: BLE001
            logger.debug("content_rules substring check exception: %s", e)
            return False

    return _check


def _check_cai_a(payload: bytes, _info: dict) -> bool:
    """Caidao 4+4 delimiter: 匹配 ``echo "abcd"."efgh"`` 形式.

    :param payload: 原始 payload bytes.
    :return: True 表示命中.
    """
    if not payload:
        return False
    try:
        return _CAI_A_PATTERN.search(payload) is not None
    except Exception as e:  # noqa: BLE001
        logger.debug("content_rules CAI-A exception: %s", e)
        return False


RULES: List[dict] = [
    {
        "rule_id": "ANT-A",
        "pattern": b"asoutput",
        "severity": "HIGH",
        "summary": "AntSword webshell HTTP body 锚点 (asoutput)",
        "check": _check_substring(b"asoutput"),
    },
    {
        "rule_id": "ANT-B",
        "pattern": b"function asenc",
        "severity": "HIGH",
        "summary": "AntSword 加密函数定义 (function asenc)",
        "check": _check_substring(b"function asenc"),
    },
    {
        "rule_id": "CAI-A",
        "pattern": _CAI_A_PATTERN,
        "severity": "HIGH",
        "summary": "Caidao 菜刀 4+4 delimiter 模式 (echo \"xxxx\".\"xxxx\")",
        "check": _check_cai_a,
    },
    {
        "rule_id": "CAI-B",
        "pattern": b"#Halo AntSword!",
        "severity": "LOW",
        "summary": "AntSword halo banner (验证可达性, 误报高)",
        "check": _check_substring(b"#Halo AntSword!"),
    },
    {
        "rule_id": "GHO-A",
        "pattern": b"\x47\x68\x30\x73\x74",
        "severity": "HIGH",
        "summary": "Gh0st RAT magic header (\\x47\\x68\\x30\\x73\\x74 = 'Gh0st')",
        "check": _check_substring(b"\x47\x68\x30\x73\x74"),
    },
    {
        "rule_id": "MYK-A",
        "pattern": b'<meta http-equiv="refresh"',
        "severity": "MID",
        "summary": "HTML meta refresh 暗链 / 重定向马",
        "check": _check_substring(b'<meta http-equiv="refresh"'),
    },
]


def match(payload: bytes, info: dict) -> List[dict]:
    """匹配入口: 遍历 RULES, 命中返回 copy() 后的 rule dict.

    :param payload: 原始 TCP/UDP payload bytes.
    :param info: 抓包上下文 dict (内容规则不消费, 仅占位).
    :return: 命中的 rule dict 列表 (空列表表示无命中).
    """
    hits: List[dict] = []
    for rule in RULES:
        try:
            if rule["check"](payload, info):
                hits.append(dict(rule))
        except Exception as e:  # noqa: BLE001
            logger.debug("content_rules.match rule %s exception: %s", rule.get("rule_id"), e)
    return hits


if __name__ == "__main__":
    # === 自测 ===
    print("content_rules self-check")
    print(f"  RULES count = {len(RULES)}")

    # Case 1: AntSword asoutput 命中
    info = {"sport": 80, "dport": 1234, "proto": "TCP", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}
    payload = b'function asoutput() { echo "x"."y"; }'
    hits = match(payload, info)
    assert any(h["rule_id"] == "ANT-A" for h in hits), f"case 1 failed: {hits}"
    print(f"  case 1 (asoutput) OK: {[h['rule_id'] for h in hits]}")

    # Case 2: Caidao 4+4 命中
    payload = b'echo "4a0c"."dc70"'
    hits = match(payload, info)
    assert any(h["rule_id"] == "CAI-A" for h in hits), f"case 2 failed: {hits}"
    print(f"  case 2 (Caidao 4+4) OK: {[h['rule_id'] for h in hits]}")

    # Case 3: Gh0st magic 命中
    payload = b"\x47\x68\x30\x73\x74\x4d\x79\x00\x00\x00\x41"
    hits = match(payload, info)
    assert any(h["rule_id"] == "GHO-A" for h in hits), f"case 3 failed: {hits}"
    print(f"  case 3 (Gh0st magic) OK: {[h['rule_id'] for h in hits]}")

    # Case 4: 空 payload 不命中
    hits = match(b"", info)
    assert hits == [], f"case 4 should be empty: {hits}"
    print(f"  case 4 (empty payload) no hit OK")

    print("ALL content_rules SELF-TEST PASS")
