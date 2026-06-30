#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/encode_rules.py
@脚本说明: 应急响应 - 编码 / 传输启发式规则库 (明文凭据 / gzip 大 body / 长 base64).
          设计要点:
            1. RULES 暴露 3 条编码规则: 明文凭据外发 (HIGH) / gzip raw deflate
               > 100KB (LOW, 可能是大资源) / 连续 200+ base64 字符 (LOW).
            2. ENC-CLEARTEXT / ENC-BASE64-LONG 用 re.compile 提一次性能.
            3. ENC-BIG-GZIP 用 zlib.decompress(obj, -zlib.MAX_WBITS) 解 raw deflate
               (无 gzip 头, 跟 HTTP Content-Encoding: gzip 底层 zlib stream 一致).
               解压失败属正常 (非压缩流), 走 logger.debug 不吞.
            4. ENC-CLEARTEXT 跟 content_rules 区分: 这里匹配 URL 编码后的 GET/POST
               字符串 (password= 这种键值对), content_rules 偏 webshell 源码特征.
"""
from __future__ import annotations

import logging
import re
import zlib
from typing import Callable, Dict, List

logger = logging.getLogger(__name__)

# 提一次编译
_CLEARTEXT_PATTERN = re.compile(rb"password=|user=admin&")
_BAS64_LONG_PATTERN = re.compile(rb"[A-Za-z0-9+/]{200,}")

# gzip 解压后大小阈值 (100KB = 102400 bytes)
_GZIP_DECOMPRESS_THRESHOLD = 102400


def _check_cleartext(payload: bytes, _info: dict) -> bool:
    """ENC-CLEARTEXT: payload 含明文凭据 (password= / user=admin&).

    :param payload: 原始 payload bytes.
    :param _info: 抓包上下文 (本规则不消费, 占位).
    :return: True 表示命中.
    """
    if not payload:
        return False
    try:
        return _CLEARTEXT_PATTERN.search(payload) is not None
    except Exception as e:  # noqa: BLE001
        logger.debug("encode_rules ENC-CLEARTEXT exception: %s", e)
        return False


def _check_big_gzip(payload: bytes, _info: dict) -> bool:
    """ENC-BIG-GZIP: raw deflate 解压后 > 100KB.

    走 ``zlib.decompress(data, -zlib.MAX_WBITS)`` 解 raw deflate (无 zlib 头).
    HTTP ``Content-Encoding: gzip`` 解出来就是这种流.

    :param payload: 原始 payload bytes.
    :param _info: 抓包上下文 (本规则不消费, 占位).
    :return: True 表示命中.
    """
    if not payload or len(payload) < 32:
        # 32 字节以下不可能是有效 gzip 流, 提前跳过
        return False
    try:
        decompressed = zlib.decompress(payload, -zlib.MAX_WBITS)
        return len(decompressed) > _GZIP_DECOMPRESS_THRESHOLD
    except zlib.error:
        # 非压缩流 / 损坏流, 属正常, 静默 (非异常)
        return False
    except Exception as e:  # noqa: BLE001
        logger.debug("encode_rules ENC-BIG-GZIP exception: %s", e)
        return False


def _check_base64_long(payload: bytes, _info: dict) -> bool:
    """ENC-BASE64-LONG: 连续 200+ 字节 base64 字符 (无填充符的简化匹配).

    :param payload: 原始 payload bytes.
    :param _info: 抓包上下文 (本规则不消费, 占位).
    :return: True 表示命中.
    """
    if not payload:
        return False
    try:
        return _BAS64_LONG_PATTERN.search(payload) is not None
    except Exception as e:  # noqa: BLE001
        logger.debug("encode_rules ENC-BASE64-LONG exception: %s", e)
        return False


RULES: List[dict] = [
    {
        "rule_id": "ENC-CLEARTEXT",
        "pattern": _CLEARTEXT_PATTERN,
        "severity": "HIGH",
        "summary": "TCP payload 含明文凭据 (password= / user=admin&)",
        "check": _check_cleartext,
    },
    {
        "rule_id": "ENC-BIG-GZIP",
        "pattern": "raw-deflate",
        "severity": "LOW",
        "summary": "gzip raw deflate 解压后 > 100KB (大文件外发)",
        "check": _check_big_gzip,
    },
    {
        "rule_id": "ENC-BASE64-LONG",
        "pattern": _BAS64_LONG_PATTERN,
        "severity": "LOW",
        "summary": "连续 200+ 字节 base64 字符 (命令 / Payload 编码外发)",
        "check": _check_base64_long,
    },
]


def match(payload: bytes, info: dict) -> List[dict]:
    """匹配入口: 遍历 RULES, 命中返回 copy() 后的 rule dict.

    :param payload: 原始 TCP/UDP payload bytes.
    :param info: 抓包上下文 dict (编码规则不消费, 仅占位).
    :return: 命中的 rule dict 列表 (空列表表示无命中).
    """
    hits: List[dict] = []
    for rule in RULES:
        try:
            if rule["check"](payload, info):
                hits.append(dict(rule))
        except Exception as e:  # noqa: BLE001
            logger.debug("encode_rules.match rule %s exception: %s", rule.get("rule_id"), e)
    return hits


if __name__ == "__main__":
    # === 自测 ===
    print("encode_rules self-check")
    print(f"  RULES count = {len(RULES)}")

    # Case 1: ENC-CLEARTEXT - 明文 password= 命中
    info = {"sport": 80, "dport": 1234, "proto": "TCP", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}
    payload = b"POST /login HTTP/1.1\r\nHost: target\r\n\r\nuser=admin&password=admin123"
    hits = match(payload, info)
    assert any(h["rule_id"] == "ENC-CLEARTEXT" for h in hits), f"case 1 failed: {hits}"
    print(f"  case 1 (cleartext) OK: {[h['rule_id'] for h in hits]}")

    # Case 2: ENC-BASE64-LONG - 250 字符 base64
    payload = b"data: " + b"A" * 250 + b"=="
    hits = match(payload, info)
    assert any(h["rule_id"] == "ENC-BASE64-LONG" for h in hits), f"case 2 failed: {hits}"
    print(f"  case 2 (base64 long) OK: {[h['rule_id'] for h in hits]}")

    # Case 3: ENC-BIG-GZIP - 构造 200KB 数据, 用 zlib raw deflate 压缩
    big_data = b"x" * (200 * 1024)
    compressed = zlib.compress(big_data, level=6)[2:-4]  # 去 zlib 头尾, 变 raw deflate
    hits = match(compressed, info)
    assert any(h["rule_id"] == "ENC-BIG-GZIP" for h in hits), f"case 3 failed: {hits}"
    print(f"  case 3 (big gzip) OK: {[h['rule_id'] for h in hits]}")

    # Case 4: 随机 bytes 不命中
    payload = b"\x00\x01\x02\x03 not a match here"
    hits = match(payload, info)
    assert not any(h["rule_id"] == "ENC-BIG-GZIP" for h in hits), f"case 4 gzip miss: {hits}"
    assert not any(h["rule_id"] == "ENC-CLEARTEXT" for h in hits), f"case 4 cleartext miss: {hits}"
    print(f"  case 4 (no hits) OK")

    # Case 5: 空 payload 不命中
    hits = match(b"", info)
    assert hits == [], f"case 5 should be empty: {hits}"
    print(f"  case 5 (empty) no hit OK")

    print("ALL encode_rules SELF-TEST PASS")
