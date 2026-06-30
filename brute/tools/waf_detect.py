#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : brute/tools/waf_detect.py
@Author : 星澄河阮 / @Time : 2026/6/28
@脚本说明 : WAF 探测工具 (主动指纹 + 被动观测)

设计要点:
1. WafMode 枚举: AUTO / ON / OFF (与 CLI --waf-mode choices 对齐)
2. WafProbeResult dataclass: detected (True/False/None) + confidence (0-1) + reason + suggested_mode
3. probe_waf(host, port, protocol, timeout) 统一入口
4. 主动指纹: 协议特定字符串 (MySQL 非法 command / Redis SQL injection 特征)
5. 被动观测: N=5 次握手统计 ConnectionResetError 比例
6. 探测不明确时 (confidence < 0.7) 返回 detected=None, 调用方交互提示
"""
from __future__ import annotations

import logging
import socket
import struct
import sys
import time
from dataclasses import dataclass
from enum import Enum

from setting.color import cprint  # codereview M3: GBK-safe print

logger = logging.getLogger(__name__)


class WafMode(Enum):
    """WAF 模式: AUTO=探测后决定, ON=强制分片, OFF=禁用分片"""
    AUTO = "auto"
    ON = "on"
    OFF = "off"


@dataclass
class WafProbeResult:
    """探测结果

    :param detected: True=WAF 命中, False=无 WAF, None=不明确
    :param confidence: 0-1, >=0.7 视为明确, <0.7 触发交互提示
    :param reason: 探测说明, 用于日志和 prompt
    :param suggested_mode: ON/OFF, 不明确时给用户参考
    """
    detected: bool
    confidence: float
    reason: str
    suggested_mode: WafMode


# === 主动指纹 (协议特定) ===
# MySQL 协议: 4 字节 header (3 字节 length + 1 字节 seq) + 1 字节 command type
# 0x85 是 MySQL 保留 command, 正常 MySQL 返回 -ERR, 但 WAF 会先 RST
MYSQL_WAF_FINGERPRINT = b"\x03\x00\x00\x01\x85"

# Redis 协议: 含 SQL injection 特征的 AUTH 命令, 正常 Redis 返回 -ERR,
# 但 WAF 看到 SQL 关键字会先 RST
REDIS_WAF_FINGERPRINT = b"*2\r\n$4\r\nAUTH\r\n$14\r\n' OR 1=1--\r\n"

# MSSQL 协议: 简化 PRELOGIN (type=0x12, status=0x01, length=0x0010, 全 0),
# 正常 MSSQL 回 PRELOGIN response (type=0x04); WAF 直接 RST
# 16 字节 TDS header 已被长度包含, 简化只发 8 字节
MSSQL_WAF_FINGERPRINT = b"\x12\x01\x00\x10\x00\x00\x00\x00"

# Postgres 协议: 8 字节 SSLRequest (length=8, code=80877103),
# P0 不走 SSL, 但服务端通常回 'S' (支持 SSL) 或 'N' (不支持), WAF 看到 PG magic 会先 RST
POSTGRES_WAF_FINGERPRINT = struct.pack(">II", 8, 80877103)

# MongoDB 协议: 16 字节 header + 1 字节 section kind 0, messageLength=21
# 正常 MongoDB 回 OP_MSG 响应; WAF 直接 RST
MONGODB_WAF_FINGERPRINT = struct.pack("<iiiI", 21, 1, 0, 2013) + b"\x00\x00\x00\x00\x00"

# SMB 协议 (Phase 1 2026-06-29, agent-B): SMB1 Negotiate Request
# 36 字节最小 header, 0x72 = SMB_COM_NEGOTIATE;
# 正常 SMB server 回 Negotiate Response (0xff 0xsmb / 0xfe 0xsmb2);
# WAF/IPS 看到 SMB 特征会先 RST
# 注意: 邻近 bytes literal 自动拼接, 但 bytes 乘法 (b"x" * N) 不行 (会打断拼接链),
# 因此 12 字节 reserved 用 12 个 \x00 显式列出
SMB_WAF_FINGERPRINT = (
    b"\xff\x53\x4d\x42"  # 0xFF 'SMB' 协议 magic (SMB1)
    b"\x72"              # 0x72 = SMB_COM_NEGOTIATE
    b"\x00\x00\x00"      # 保留
    b"\x18"              # Flags (case-sensitive)
    b"\x53\xc0"          # Flags2 (Unicode + NT Status)
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # 12 字节 reserved
    b"\x00\x00"          # ByteCount
)


def _send_tcp(host: str, port: int, data: bytes, timeout: float) -> bytes:
    """TCP 短连接发送 + 接收, 用于主动指纹探测

    :return: 响应字节, b'' 表示连接被关闭
    :raises ConnectionResetError: RST
    """
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendall(data)
            return sock.recv(1024)
        except (ConnectionResetError, socket.timeout):
            raise


def _probe_passive(host: str, port: int, timeout: float, n: int = 5) -> tuple:
    """被动观测: N 次握手, 统计 ConnectionResetError 比例

    :return: (reset_ratio, reason)
    """
    resets = 0
    timeouts = 0
    for _ in range(n):
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(b"")
                time.sleep(0.05)
        except ConnectionResetError:
            resets += 1
        except (socket.timeout, OSError):
            timeouts += 1
    ratio = resets / n
    reason = f"被动观测 {n} 次握手, {resets} 次 RST, {timeouts} 次超时 (RST 比例 {ratio:.0%})"
    return ratio, reason


def _probe_active(host: str, port: int, protocol: str, timeout: float) -> tuple:
    """主动指纹: 协议特定字符串

    :return: (waf_signal, reason) - waf_signal: True/False/None
    """
    if protocol == "mysql":
        payload = MYSQL_WAF_FINGERPRINT
    elif protocol == "redis":
        payload = REDIS_WAF_FINGERPRINT
    elif protocol == "mssql":
        payload = MSSQL_WAF_FINGERPRINT
    elif protocol == "postgres":
        payload = POSTGRES_WAF_FINGERPRINT
    elif protocol == "mongo":
        payload = MONGODB_WAF_FINGERPRINT
    elif protocol == "smb":
        payload = SMB_WAF_FINGERPRINT
    else:
        return None, f"主动指纹不支持协议: {protocol}"

    try:
        resp = _send_tcp(host, port, payload, timeout)
        # 正常协议响应首字节分类
        # Redis: -, +, :, $, *
        # MySQL: pkt header (多种)
        # MSSQL: 0x04 (response)
        # Postgres: 'R' (auth), 'E' (error)
        # MongoDB: 4 字节 length (int32)
        if resp[:1] in (b"-", b"+", b":", b"$", b"*", b"R", b"E"):
            return False, f"主动指纹: 收到合法协议响应 ({resp[:30]!r})"
        if resp[:1] == b"\x04" and protocol == "mssql":
            return False, f"主动指纹: 收到合法 TDS response ({resp[:30]!r})"
        # MongoDB 响应是 int32 length, 至少 4 字节且 > 16
        if len(resp) >= 16 and protocol == "mongo":
            try:
                msg_len = struct.unpack("<i", resp[:4])[0]
                if 16 <= msg_len <= 100000:
                    return False, f"主动指纹: 收到合法 MongoDB 响应 (msg_len={msg_len})"
            except struct.error:
                pass
        # SMB 响应: 0xFF 'SMB' (SMB1) 或 0xFE 'SMB' (SMB2) magic
        if len(resp) >= 4 and protocol == "smb":
            if resp[:4] in (b"\xff\x53\x4d\x42", b"\xfe\x53\x4d\x42"):
                return False, f"主动指纹: 收到合法 SMB 响应 (magic={resp[:4]!r})"
        return None, f"主动指纹: 收到非协议响应 ({resp[:30]!r})"
    except ConnectionResetError:
        return True, "主动指纹: 连接被 RST (WAF 拦截特征)"
    except (socket.timeout, OSError) as e:
        return None, f"主动指纹: {type(e).__name__}: {e}"


def probe_waf(host: str, port: int, protocol: str = "mysql", timeout: float = 5) -> WafProbeResult:
    """WAF 探测统一入口

    流程:
    1. 被动观测 N=5 次握手, 统计 RST 比例
    2. 主动指纹 1 次, 根据响应判断
    3. 综合判定: confidence < 0.7 返回 detected=None, 调用方交互提示

    :param host: 目标 IP
    :param port: 目标端口
    :param protocol: "mysql" 或 "redis" (影响主动指纹 payload)
    :param timeout: 探测超时秒数
    :return: WafProbeResult
    """
    # 1) 被动观测
    reset_ratio, passive_reason = _probe_passive(host, port, timeout)

    # 2) 主动指纹
    waf_signal, active_reason = _probe_active(host, port, protocol, timeout)

    # 3) 综合判定 (主动指纹优先)
    if waf_signal is True:
        return WafProbeResult(
            detected=True, confidence=0.9,
            reason=f"{active_reason}; {passive_reason}",
            suggested_mode=WafMode.ON,
        )
    if waf_signal is False and reset_ratio < 0.2:
        return WafProbeResult(
            detected=False, confidence=0.9,
            reason=f"{active_reason}; {passive_reason}",
            suggested_mode=WafMode.OFF,
        )
    if reset_ratio >= 0.5:
        return WafProbeResult(
            detected=True, confidence=0.8,
            reason=f"RST 比例 {reset_ratio:.0%} 偏高; {active_reason}",
            suggested_mode=WafMode.ON,
        )

    # 不明确
    return WafProbeResult(
        detected=None, confidence=0.4,
        reason=f"探测信号不一致: {passive_reason}; {active_reason}",
        suggested_mode=WafMode.OFF,
    )


def prompt_user_waf_mode(result: WafProbeResult) -> WafMode:
    """探测不明确时, 交互提示用户选择

    3 选项: 1=on (强制分片, 防 WAF), 2=off (禁用分片, 高速), 3=auto (默认 off)
    """
    cprint(f"[?] WAF 探测不明确: {result.reason}", file=sys.stderr)
    cprint(f"    推荐模式: {result.suggested_mode.value}", file=sys.stderr)
    cprint(f"    选择分片模式:", file=sys.stderr)
    cprint(f"      1) on  (强制分片, 防 WAF ban)", file=sys.stderr)
    cprint(f"      2) off (禁用分片, 高速, 默认)", file=sys.stderr)
    cprint(f"      3) auto (本次 off, 后续探测)", file=sys.stderr)
    try:
        choice = input("    请选择 (1/2/3, 默认 3): ").strip()
    except EOFError:
        choice = ""
    if choice == "1":
        return WafMode.ON
    if choice == "2":
        return WafMode.OFF
    return WafMode.AUTO
