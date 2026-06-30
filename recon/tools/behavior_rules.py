#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/behavior_rules.py
@脚本说明: 应急响应 - 行为启发式规则库 (有状态: 滑动窗口 / 流表 LRU / 字节累计).
          设计要点:
            1. RULES 暴露 4 条行为规则: 固定间隔 beacon / 长持续流 / 单向大流量 /
               高熵 payload (疑似加密 C2).
            2. 有状态: 暴露 update(info, state) -> list[dict] 而非 match(payload, info).
               state 整个 sniff_alert 进程共享一个 dict, 行为规则用它存滑动窗口.
            3. state key 设计: ``{src}:{dst}:{dport}`` 三元组区分流;
               BEH-LONG 追加 ``_first`` 后缀, BEH-BIG 追加 ``_bytes`` 后缀, 避免冲突.
            4. BEH-HIGH-ENTROPY 是 4 条里唯一无状态的 (每次都重算), 但走 update
               统一接口, 业务层不分支.
            5. 熵函数用 math.log2 防整数除法精度问题, 字节 0 概率跳过.
"""
from __future__ import annotations

import logging
import math
from typing import Dict, List

logger = logging.getLogger(__name__)

# === 启发式阈值常量 (集中可调) ===
_BEACON_WINDOW = 60.0       # 滑动窗口秒数
_BEACON_MIN_SAMPLES = 10    # 最少 10 个包才计算标准差
_BEACON_STDDEV_RATIO = 0.05 # 标准差 / 均值 < 5% 视为 beacon

_LONG_THRESHOLD = 300.0     # 单流持续 > 5min 告警
_BIG_THRESHOLD = 1048576    # 单方向累计 > 1MB 告警 (1024 * 1024)
_HIGH_ENTROPY = 7.5         # Shannon 熵 > 7.5 视为加密
_HIGH_ENTROPY_MIN_LEN = 50  # 短 payload (<50 字节) 熵不可靠, 跳过


def _flow_key(info: dict) -> str:
    """构造流 key: ``{src}:{dst}:{dport}``. src/dst 缺失时用 '?' 占位.

    :param info: 抓包上下文 dict.
    :return: 流 key 字符串.
    """
    return "{}:{}:{}".format(
        info.get("src_ip", "?"),
        info.get("dst_ip", "?"),
        info.get("dport", 0),
    )


def _ts_intervals(timestamps: List[float]) -> List[float]:
    """从时间戳列表算相邻间隔 (秒). 至少 2 个点才有间隔.

    :param timestamps: 时间戳列表 (秒).
    :return: 相邻间隔列表, 长度 = len(timestamps) - 1.
    """
    return [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]


def _shannon_entropy(data: bytes) -> float:
    """计算 bytes 的 Shannon 熵 (bit/symbol). 公式 ``-sum(p * log2(p))``.

    :param data: 原始 bytes.
    :return: 熵值 (0.0 - 8.0). 空输入返 0.0.
    """
    if not data:
        return 0.0
    try:
        length = len(data)
        counts: Dict[int, int] = {}
        for b in data:
            counts[b] = counts.get(b, 0) + 1
        entropy = 0.0
        for cnt in counts.values():
            p = cnt / length
            entropy -= p * math.log2(p)
        return entropy
    except Exception as e:  # noqa: BLE001
        logger.debug("behavior_rules._shannon_entropy exception: %s", e)
        return 0.0


# === RULES 定义: 每条带 rule_id / severity / summary / check callable ===
# check 签名: ``check(info, state) -> bool`` (跟 update 内部调用一致)


def _check_beacon(info: dict, state: dict) -> bool:
    """BEH-BEACON: 60s 滑动窗口, 包间隔标准差 / 均值 < 5%.

    :param info: 抓包上下文 dict, 含 ``ts`` (float 秒).
    :param state: 进程级状态 dict, 本规则用 ``flow_key -> [ts, ts, ...]``.
    :return: True 表示命中.
    """
    try:
        ts = info.get("ts")
        if ts is None:
            return False
        key = _flow_key(info)
        buf = state.setdefault(key, [])
        buf.append(float(ts))
        # 滑动窗口: 砍掉 (now - 60s) 之前的旧点
        cutoff = float(ts) - _BEACON_WINDOW
        while buf and buf[0] < cutoff:
            buf.pop(0)
        if len(buf) < _BEACON_MIN_SAMPLES:
            return False
        intervals = _ts_intervals(buf)
        if not intervals:
            return False
        mean = sum(intervals) / len(intervals)
        if mean <= 0:
            return False
        # 总体标准差
        variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        stddev = math.sqrt(variance)
        return (stddev / mean) < _BEACON_STDDEV_RATIO
    except Exception as e:  # noqa: BLE001
        logger.debug("behavior_rules BEH-BEACON exception: %s", e)
        return False


def _check_long(info: dict, state: dict) -> bool:
    """BEH-LONG: 单流持续 > 5min (300s). 首次见到时记 first_seen.

    :param info: 抓包上下文 dict, 含 ``ts``.
    :param state: 进程级状态 dict, 本规则用 ``{key}_first -> first_ts``.
    :return: True 表示命中.
    """
    try:
        ts = info.get("ts")
        if ts is None:
            return False
        key = _flow_key(info) + "_first"
        first = state.get(key)
        if first is None:
            state[key] = float(ts)
            return False
        return (float(ts) - first) > _LONG_THRESHOLD
    except Exception as e:  # noqa: BLE001
        logger.debug("behavior_rules BEH-LONG exception: %s", e)
        return False


def _check_big(info: dict, state: dict) -> bool:
    """BEH-BIG: 单方向累计 > 1MB. 每次累加 len(payload).

    :param info: 抓包上下文 dict, 含 ``payload`` (bytes, 可选).
    :param state: 进程级状态 dict, 本规则用 ``{key}_bytes -> int``.
    :return: True 表示命中.
    """
    try:
        payload = info.get("payload", b"")
        if not payload:
            return False
        key = _flow_key(info) + "_bytes"
        state[key] = state.get(key, 0) + len(payload)
        return state[key] > _BIG_THRESHOLD
    except Exception as e:  # noqa: BLE001
        logger.debug("behavior_rules BEH-BIG exception: %s", e)
        return False


def _check_high_entropy(info: dict, _state: dict) -> bool:
    """BEH-HIGH-ENTROPY: payload Shannon 熵 > 7.5 且长度 > 50.

    :param info: 抓包上下文 dict, 含 ``payload``.
    :param _state: 进程级状态 dict (本规则无状态, 占位).
    :return: True 表示命中.
    """
    try:
        payload = info.get("payload", b"")
        if not payload or len(payload) < _HIGH_ENTROPY_MIN_LEN:
            return False
        return _shannon_entropy(payload) > _HIGH_ENTROPY
    except Exception as e:  # noqa: BLE001
        logger.debug("behavior_rules BEH-HIGH-ENTROPY exception: %s", e)
        return False


RULES: List[dict] = [
    {
        "rule_id": "BEH-BEACON",
        "severity": "MID",
        "summary": "固定间隔 beacon (60s 窗口, 包间隔 CV<5%)",
        "check": _check_beacon,
    },
    {
        "rule_id": "BEH-LONG",
        "severity": "LOW",
        "summary": "单流持续 > 5min (300s)",
        "check": _check_long,
    },
    {
        "rule_id": "BEH-BIG",
        "severity": "MID",
        "summary": "单方向累计 payload > 1MB",
        "check": _check_big,
    },
    {
        "rule_id": "BEH-HIGH-ENTROPY",
        "severity": "MID",
        "summary": "payload Shannon 熵 > 7.5 (疑似加密 C2)",
        "check": _check_high_entropy,
    },
]


def update(info: dict, state: dict) -> List[dict]:
    """行为规则匹配入口 (有状态, 跟内容/端口规则的 match() 接口不同).

    :param info: 抓包上下文 dict, 至少含 ``ts`` / ``src_ip`` / ``dst_ip`` / ``dport`` / ``payload``.
    :param state: 进程级共享状态 dict, BEH-BEACON / BEH-LONG / BEH-BIG 会写入.
    :return: 命中的 rule dict 列表 (空列表表示无命中).
    """
    hits: List[dict] = []
    for rule in RULES:
        try:
            if rule["check"](info, state):
                hits.append(dict(rule))
        except Exception as e:  # noqa: BLE001
            logger.debug("behavior_rules.update rule %s exception: %s",
                         rule.get("rule_id"), e)
    return hits


if __name__ == "__main__":
    # === 自测 ===
    print("behavior_rules self-check")
    print(f"  RULES count = {len(RULES)}")

    # Case 1: BEH-HIGH-ENTROPY - 256 字节随机 bytes 熵接近 8
    state = {}
    info = {
        "src_ip": "a", "dst_ip": "b", "dport": 8888,
        "ts": 0.0, "payload": bytes(range(256)),
    }
    hits = update(info, state)
    assert any(h["rule_id"] == "BEH-HIGH-ENTROPY" for h in hits), f"case 1 failed: {hits}"
    print(f"  case 1 (high entropy) OK: {[h['rule_id'] for h in hits]}")

    # Case 2: BEH-BEACON - 15 个等距 1.0s 包
    state2 = {}
    beacon_hit_ts = None
    for i in range(15):
        info2 = {
            "src_ip": "c", "dst_ip": "d", "dport": 9999,
            "ts": float(i), "payload": b"",
        }
        hits = update(info2, state2)
        if hits and any(h["rule_id"] == "BEH-BEACON" for h in hits):
            beacon_hit_ts = i
            break
    assert beacon_hit_ts is not None, f"case 2 should hit BEH-BEACON, state={state2}"
    print(f"  case 2 (beacon, 15 equal-spaced 1s) hit at i={beacon_hit_ts} OK")

    # Case 3: BEH-BEACON - 15 个不等距包 (0, 1, 5, 6, 10, ...) 不命中
    state3 = {}
    for i, ts in enumerate([0, 1, 5, 6, 10, 11, 15, 16, 20, 21, 25, 26, 30, 31, 35]):
        info3 = {
            "src_ip": "e", "dst_ip": "f", "dport": 7777,
            "ts": float(ts), "payload": b"",
        }
        update(info3, state3)
    info3_last = {
        "src_ip": "e", "dst_ip": "f", "dport": 7777,
        "ts": 40.0, "payload": b"",
    }
    hits = update(info3_last, state3)
    assert not any(h["rule_id"] == "BEH-BEACON" for h in hits), f"case 3 should not hit: {hits}"
    print(f"  case 3 (irregular intervals) no beacon hit OK")

    # Case 4: BEH-LONG - 同一流 ts 间隔 350s
    state4 = {}
    info4 = {"src_ip": "g", "dst_ip": "h", "dport": 6666, "ts": 0.0, "payload": b""}
    update(info4, state4)
    info4["ts"] = 350.0
    hits = update(info4, state4)
    assert any(h["rule_id"] == "BEH-LONG" for h in hits), f"case 4 failed: {hits}"
    print(f"  case 4 (long flow 350s) OK: {[h['rule_id'] for h in hits]}")

    # Case 5: BEH-BIG - 累计 > 1MB
    state5 = {}
    info5 = {
        "src_ip": "i", "dst_ip": "j", "dport": 5555,
        "ts": 0.0, "payload": b"x" * (1048577),
    }
    hits = update(info5, state5)
    assert any(h["rule_id"] == "BEH-BIG" for h in hits), f"case 5 failed: {hits}"
    print(f"  case 5 (big bytes 1MB+) OK: {[h['rule_id'] for h in hits]}")

    print("ALL behavior_rules SELF-TEST PASS")
