#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File : brute/tools/snmp_utils.py
@Author : 星澄河阮
@Time : 2026/6/29
@脚本说明 :
SNMPv2c 弱 community 爆破协议层(自写 BER 编码 + UDP GET,纯 stdlib)。

【设计要点】
1. 纯 stdlib (struct + socket) — 不依赖 pysnmp / scapy, 避免 Windows 装库难题
2. 走 UDP (port 161 默认), 因此不能复用 precheck_port (那是 TCP), 调用方需直接跳预检
3. 参数名是 community 而非 password (SNMP 协议约定, 不爆用户只验证 community string)
4. 命中语义:community 正确且能读到 sysDescr.0 → SUCCESS;
   服务端回 GetResponse 且 varbind 标记 NO_SUCH_OBJECT/NO_SUCH_INSTANCE → DENIED;
   服务端不回 / UDP 不可达 → UNREACHABLE; BER 解析失败 → ERROR

【协议层契约 (Phase 1 Group C 方案 §4.7)】
try_snmp_login(host, port=161, community, timeout=3) -> LoginResult

SNMPv2c GET 包结构 (BER):
  SEQUENCE {
    INTEGER        version     -- 0x01 (SNMPv2c)
    OCTET STRING   community
    GetRequest-PDU (0xa0) {
      INTEGER      request-id  -- 0x01 (单调递增即可)
      INTEGER      error       -- 0x00
      INTEGER      error-index -- 0x00
      SEQUENCE     varbinds {
        SEQUENCE {
          OID       1.3.6.1.2.1.1.1.0  -- sysDescr.0
          NULL
        }
      }
    }
  }
"""

from __future__ import annotations

import logging
import random
import socket
import struct
import time

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v3.0 codereview: SUCCESS msg 源端遮蔽 (B-003, SNMP community 也算敏感凭据)

logger = logging.getLogger(__name__)


# ============================================================
# BER 编码辅助
# ============================================================
def _ber_length(length: int) -> bytes:
    """BER 长度字段 (definite form, short / long form)

    - < 128: 单字节 (短形式)
    - >= 128: 多字节 (长形式, 最高位置 1, 其余 7 位为后续字节数)
    """
    if length < 128:
        return bytes([length])
    # 长形式:计算最少需要多少字节表示
    octets = []
    n = length
    while n > 0:
        octets.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(octets)] + octets)


def _ber_tlv(tag: int, value: bytes) -> bytes:
    """BER TLV (tag + length + value)"""
    return bytes([tag]) + _ber_length(len(value)) + value


def _ber_integer(value: int) -> bytes:
    """BER INTEGER — 假设 value >= 0 且 < 2^127 (爆破场景够用)"""
    # 单字节整数直接打包
    if value < 0x80:
        body = bytes([value])
    elif value < 0x8000:
        body = struct.pack(">H", value)
    elif value < 0x800000:
        body = struct.pack(">I", value)[1:]  # 去掉前导 0x00
    else:
        body = struct.pack(">I", value)
    return _ber_tlv(0x02, body)


def _ber_octet_string(s: str) -> bytes:
    """BER OCTET STRING (tag 0x04)"""
    return _ber_tlv(0x04, s.encode("ascii", errors="replace"))


def _ber_oid(oid: tuple[int, ...]) -> bytes:
    """BER OID (tag 0x06)

    第一个字节编码前 2 个 component: 40*x + y (x,y >= 0)
    """
    if len(oid) < 2:
        raise ValueError(f"OID 至少 2 个 component, 实际 {len(oid)}")
    encoded = [40 * oid[0] + oid[1]]
    for comp in oid[2:]:
        encoded.extend(_ber_base128(comp))
    return _ber_tlv(0x06, bytes(encoded))


def _ber_base128(value: int) -> list[int]:
    """Base-128 编码 (OID 单 component 长形式)"""
    if value < 0x80:
        return [value]
    octets = []
    v = value
    while v > 0:
        octets.insert(0, v & 0x7F)
        v >>= 7
    # 最高位 1
    for i in range(len(octets) - 1):
        octets[i] |= 0x80
    return octets


def _ber_null() -> bytes:
    """BER NULL (tag 0x05, length 0x00)"""
    return bytes([0x05, 0x00])


def _ber_sequence(payload: bytes) -> bytes:
    """BER SEQUENCE (tag 0x30)"""
    return _ber_tlv(0x30, payload)


def _build_get_request(community: str, request_id: int) -> bytes:
    """构造 SNMPv2c GetRequest-PDU 完整字节流

    OID 1.3.6.1.2.1.1.1.0 = sysDescr.0 (RFC 1213, MIB-II)
    """
    # varbind: SEQUENCE { OID, NULL }
    varbind = _ber_sequence(
        _ber_oid((1, 3, 6, 1, 2, 1, 1, 1, 0)) + _ber_null()
    )
    varbinds = _ber_sequence(varbind)
    # GetRequest-PDU (context tag 0xa0)
    pdu_body = (
        _ber_integer(request_id) +
        _ber_integer(0) +  # error-status
        _ber_integer(0) +  # error-index
        varbinds
    )
    pdu = _ber_tlv(0xA0, pdu_body)

    # top-level SEQUENCE: version + community + pdu
    msg = _ber_sequence(
        _ber_integer(1) +  # version: 1 = SNMPv2c
        _ber_octet_string(community) +
        pdu
    )
    return msg


# ============================================================
# BER 解析辅助 (服务端响应)
# ============================================================
def _ber_parse_length(data: bytes, offset: int) -> tuple[int, int]:
    """解析 BER 长度字段, 返 (length, new_offset)"""
    if offset >= len(data):
        raise ValueError("BER 长度字段越界")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    num_octets = first & 0x7F
    if num_octets == 0:
        raise ValueError("BER indefinite length 不支持")
    if offset + num_octets > len(data):
        raise ValueError("BER 长形式越界")
    length = 0
    for i in range(num_octets):
        length = (length << 8) | data[offset + i]
    return length, offset + num_octets


def _ber_read_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """读一个 TLV, 返 (tag, length, value_start_offset)"""
    if offset >= len(data):
        raise ValueError("BER TLV tag 越界")
    tag = data[offset]
    length, value_offset = _ber_parse_length(data, offset + 1)
    return tag, length, value_offset


def _ber_skip_tlv(data: bytes, offset: int) -> int:
    """跳过整个 TLV, 返下一个 TLV 的 offset"""
    _, length, value_offset = _ber_read_tlv(data, offset)
    return value_offset + length


# ============================================================
# SNMPv2c 登录尝试
# ============================================================
def try_snmp_login(host: str, port: int, community: str,
                   timeout: float = 3.0, delay: float = 0, **kwargs) -> LoginResult:
    """单次 community 验证, 返 LoginResult

    与其它 brute 协议不同:
    - 不需要 user 参数 (SNMP 不区分用户)
    - 走 UDP, 因此 precheck_port 不适用 (调用方不要预检)
    - community 是字符串, 主循环需要保证与 task tuple 顺序一致 (host, port, community, timeout, delay)

    delay > 0 时, 在 worker 入口 sleep (与 mysql 一致), 节流并发生效。
    """
    if delay > 0:
        time.sleep(delay * random.uniform(0.7, 1.3))

    request_id = random.randint(1, 0x7FFFFFFF)
    pkt = _build_get_request(community, request_id)

    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(pkt, (host, port))

        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            return LoginResult(
                status=LoginStatus.UNREACHABLE,
                error_msg=f"UDP {host}:{port} 超时 (timeout={timeout}s)",
            )

        if not data:
            return LoginResult(
                status=LoginStatus.UNREACHABLE,
                error_msg=f"UDP {host}:{port} 服务端关闭连接",
            )

        # 简单响应分析:前几个字节是 SEQUENCE { INTEGER version, OCTET STRING community }
        # 我们只关心 varbind 中是否有 NoSuchObject/Instance (community 错) 或正常值
        is_denied = _response_indicates_denied(data)
        if is_denied:
            return LoginResult(
                status=LoginStatus.DENIED,
                password=community,
                error_msg=f"community 错误或无权读取 sysDescr.0",
            )

        # 走到这里:服务端回包结构正常且 varbind 非 NO_SUCH_* → community 正确
        # v3.0 codereview B-003: community 跟 password 同等敏感 (SNMP ACL 凭据), 走 mask_credential 遮蔽
        msg = f"[+] {host}:{port} community 命中: {mask_credential(community)}"
        return LoginResult(
            status=LoginStatus.SUCCESS,
            password=community,
            error_msg=msg,
        )

    except OSError as e:
        # socket.gaierror / ConnectionRefusedError 等
        return LoginResult(
            status=LoginStatus.UNREACHABLE,
            password=community,
            error_msg=f"网络错误: {type(e).__name__}: {e}",
        )
    except (ValueError, IndexError, struct.error) as e:
        # BER 解析失败 → 协议错
        return LoginResult(
            status=LoginStatus.ERROR,
            password=community,
            error_msg=f"BER 解析失败: {type(e).__name__}: {e}",
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _response_indicates_denied(data: bytes) -> bool:
    """粗略判断响应包是否表示 community 错 / 无权读取

    命中规则:
    - 顶层 SEQUENCE → OK 走深度检查
    - GetResponse-PDU error-status != 0 → DENIED
    - varbind value tag 是 NO_SUCH_OBJECT (0x80) / NO_SUCH_INSTANCE (0x81) → DENIED
    - 其它 (合法 OID 值 / OCTET STRING 等) → 不是 denied

    简化:不完整解析嵌套, 只检查顶层 4 个 TLV 的 tag 与 error-status 的低字节
    """
    try:
        offset = 0
        # SEQUENCE (top-level message)
        tag, length, value_start = _ber_read_tlv(data, offset)
        if tag != 0x30:
            return True  # 非 SEQUENCE 视为错

        # 跳到 INTEGER version
        offset = _ber_skip_tlv(data, value_start)
        # 跳到 OCTET STRING community
        offset = _ber_skip_tlv(data, offset)

        # 接下来是 PDU (GetResponse = 0xa2)
        if offset >= len(data):
            return True
        pdu_tag = data[offset]
        if pdu_tag != 0xA2:  # 不是 GetResponse-PDU
            # 可能是 0xa0 (GetRequest 反射) / 0xa3 (SetRequest) / 0xa6 (Report)
            # 都视为协议异常 → DENIED (保守)
            return True

        # 读 PDU 内部:request-id, error-status, error-index, varbinds
        _, pdu_length, pdu_value = _ber_read_tlv(data, offset)
        pdu_end = pdu_value + pdu_length

        # skip request-id
        cur = _ber_skip_tlv(data, pdu_value)
        # error-status
        if cur >= pdu_end:
            return True
        es_tag, es_length, es_value = _ber_read_tlv(data, cur)
        if es_tag != 0x02 or es_length < 1:
            return True
        # error-status = 0 时社区对 (即使 varbind 是 NO_SUCH_* 也算 OK, 但
        # 真实场景里 community 错服务端要么不回, 要么回 error-status != 0)
        # 我们再看 varbind 里的 value tag 是否是 NO_SUCH_OBJECT/INSTANCE
        # skip error-index
        cur = es_value + es_length
        cur = _ber_skip_tlv(data, cur)
        # 进入 varbinds SEQUENCE
        if cur >= pdu_end:
            return False  # 无 varbinds 但 error-status=0, 当 OK
        # 简单看 error-status 字节本身:SNMPv2 GET 出错时这里非 0
        if es_length >= 1:
            err_byte = data[es_value]
            if err_byte != 0:
                return True

        # 看 varbind 第一层 value tag
        # SEQUENCE { OID, <value> }
        # 跳到 varbinds 内部, 再到第一个 varbind, 再到 OID, 然后看下一个 TLV tag
        seq_tag, seq_len, seq_start = _ber_read_tlv(data, cur)
        if seq_tag != 0x30:
            return False
        # 进第一个 varbind SEQUENCE
        cur2 = _ber_skip_tlv(data, seq_start)
        # 进第一个 varbind
        cur2 = _ber_read_tlv(data, cur2)[2]  # 跳到 SEQUENCE 内部
        # skip OID
        cur2 = _ber_skip_tlv(data, cur2)
        # 看 value tag
        if cur2 >= len(data):
            return False
        value_tag = data[cur2]
        # NO_SUCH_OBJECT = 0x80, NO_SUCH_INSTANCE = 0x81, END_OF_MIB_VIEW = 0x82
        if value_tag in (0x80, 0x81, 0x82):
            return True

        return False
    except (ValueError, IndexError):
        # 解析失败:保守当 denied (社区错通常服务端会回异常包)
        return True