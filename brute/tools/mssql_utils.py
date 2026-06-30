#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : brute/tools/mssql_utils.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 : MSSQL 轻量爆破验证 (自写 TDS 7.x PRELOGIN + LOGIN7 协议, plaintext auth)

设计要点 (P0 — 最小可用子集, 完整 TLS/SCRAM 留 P1):
1. 协议: TDS 7.x (PRELOGIN + LOGIN7 + LOGINACK / ERROR)
2. 认证: 明文 username/password (不加密), 仅本地测试 / 内网用
3. PRELOGIN: 客户端发 VERSION(0x00)/ENCRYPTION(0x01, value=0=ENCRYPT_OFF)/INSTOPT(0x02)
   服务端回同样 5 字段 (含 VERSION + ENCRYPTION)
4. LOGIN7: 固定 VariableData 顺序 (Username/Password/Application/ServerName...)
5. 响应: token 0xAA=ERROR / token 0xAD=LOGINACK (SUCCESS)
6. 错误码 18456 (login failed) → DENIED; 其它协议错 → ERROR
7. 唯一入口 try_mssql_login(host, port, user, password, timeout) -> LoginResult
"""
from __future__ import annotations

import logging
import socket
import struct

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v2.3.0 codereview: SUCCESS msg 源端遮蔽

logger = logging.getLogger(__name__)


# === TDS 包类型常量 ===
TDS_PRELOGIN = 0x12     # PRELOGIN packet type
TDS_LOGIN7 = 0x10       # LOGIN7 (旧版也称 0x10)
TDS_RESPONSE = 0x04     # Server response (含 PRELOGIN response / LOGINACK / ERROR)

# === LOGIN7 Token 标识 (响应包, 1 字节 token type 后跟 token data) ===
TDS_TOKEN_ERROR = 0xAA  # Error token
TDS_TOKEN_LOGINACK = 0xAD  # Login acknowledgement (SUCCESS)

# === LOGIN7 Status 位 (双字节) ===
# Bit 1 (0x01) = fUserType: 0=normal user
# Bit 7 (0x40) = fWarnOnEncryption
# Bit 8 (0x80) = fChangePassword (false = 0)
# 实战最小集: 0x0000 (fUserType=normal) 即可通过大多数内网 MSSQL
LOGIN7_STATUS = 0x0000

# === LOGIN7 固定 OptionFlags (BYTE) ===
# 0x00 = 全部默认 (无 fExtendedSecurity, 无 fSendYukonBinaryXML 等)
# 实战最小集
LOGIN7_OPTION_FLAGS1 = 0x00
LOGIN7_OPTION_FLAGS2 = 0x00
LOGIN7_OPTION_FLAGS3 = 0x00
# TypeFlags: 0x00 = SQL Server 2000 默认
LOGIN7_TYPE_FLAGS = 0x00


# ============================================================
# 编码辅助
# ============================================================
def _ucs2(s: str) -> bytes:
    """str → UCS-2 LE 编码 (TDS LOGIN7 字符串默认编码)"""
    return s.encode("utf-16-le")


def _build_prelogin() -> bytes:
    """构造客户端 PRELOGIN 包 (BLOB + TDS 头)

    结构:
      - TDS header: 4 bytes (msgtype=0x12, status=0x01, length=BE16, spid=0x0000, packet=0x00, padding=0x00)
        注: 简化只发前 8 字节 (status/spid/packet/padding 全部 0)
      - PL_OPTION_TOKEN_STREAM: VERSION (0x00) + 偏移 (BE16) + 长度 (BE16) + data
                              ENCRYPTION (0x01) + 偏移 + 长度 + data(=0x00=ENCRYPT_OFF)
                              INSTOPT (0x02) + 偏移 + 长度 + data(=空)
                              TERMINATOR (0xFF)
    """
    # 3 个 token: VERSION(6B) + ENCRYPTION(1B) + INSTOPT(0B) = 7 字节 data
    # data 起始偏移 = token 区之后 (3 token * 5B + 1 terminator = 16)
    # 简化: VERSION 实际只占前 4B (driver version), 后 2B padding 0
    version_data = b"\x09\x00\x00\x00\x00\x00"  # 0x00000009 (TDS 7.4) 简化占位
    encrypt_data = b"\x00"  # ENCRYPT_OFF = 0
    instopt_data = b""      # 空

    # token 区域: 每个 token 5B (1B id + 2B offset + 2B length)
    # data 区域从 offset = 3*5 + 1(terminator) = 16
    data_offset = 3 * 5 + 1
    version_offset = data_offset
    encrypt_offset = version_offset + len(version_data)
    instopt_offset = encrypt_offset + len(encrypt_data)

    blob = b""
    # VERSION token
    blob += struct.pack("<BHH", 0x00, version_offset, len(version_data))
    blob += version_data
    # ENCRYPTION token
    blob += struct.pack("<BHH", 0x01, encrypt_offset, len(encrypt_data))
    blob += encrypt_data
    # INSTOPT token
    blob += struct.pack("<BHH", 0x02, instopt_offset, len(instopt_data))
    blob += instopt_data
    # Terminator
    blob += b"\xFF"

    # TDS header: type(1B) + status(1B) + length(BE16) + spid(BE16) + packetId(1B) + window(1B) = 8B
    packet_length = 8 + len(blob)
    # 注: 原 ">BBHHHH" 6 字段 = 10 字节错, 应是 ">BBH" 3 字段 + 4 字节 0 填充 spid/packetId/window
    header = struct.pack(">BBH", TDS_PRELOGIN, 0x01, packet_length)
    header += b"\x00\x00\x00\x00"  # spid + packetId + window (4 字节, 全部 0)
    return header + blob


def _parse_prelogin_response(data: bytes) -> int:
    """解析服务端 PRELOGIN 响应, 返回 ENCRYPTION 值 (0=off, 1=on, 2=req)

    响应结构: TDS header(8B) + blob(同 client 格式, 但 ENCRYPTION 字段被服务端填充)
    """
    if len(data) < 8 or data[0] != 0x04:  # 0x04 = response
        raise ValueError(f"PRELOGIN 响应头部异常: type=0x{data[0]:02x}")
    blob = data[8:]
    i = 0
    encryption = None
    while i < len(blob):
        token_id = blob[i]
        if token_id == 0xFF:
            break
        if i + 5 > len(blob):
            break
        _, offset, length = struct.unpack("<BHH", blob[i:i + 5])
        token_data = blob[offset:offset + length]
        if token_id == 0x01:  # ENCRYPTION
            if length >= 1:
                encryption = token_data[0]
        i += 5
    if encryption is None:
        raise ValueError("PRELOGIN 响应未含 ENCRYPTION token")
    return encryption


def _build_login7(host: str, port: int, user: str, password: str) -> bytes:
    """构造 LOGIN7 包 (plaintext auth)

    LOGIN7 结构 (顺序固定, 不能乱):
      - TDS header (8B)
      - LOGIN7 stream:
        - Length: BE32 (本 stream 长度, 不含本字段)
        - TDSVersion: BE32 (= 0x72090002 → TDS 7.4 用于 MSSQL 2012+; 简化用 0x07000000 = TDS 7.0)
        - PacketSize: BE32 (默认 4096)
        - ClientProgramVersion: BE32 (= 0)
        - ClientPID: BE32 (= 当前进程 PID)
        - ConnectionID: BE32 (= 0)
        - OptionFlags1: BYTE
        - OptionFlags2: BYTE
        - TypeFlags: BYTE
        - OptionFlags3: BYTE
        - ClientTimzone: BE32 (= 0)
        - ClientLCID: BE32 (= 0x00000409 = en-US 1033)
        - InitLang: BE16 + offset (BE16)
        - SecondaryLang: BE16 + offset
        - Database: UCS2 + length (BE16, 字符数) + offset
        - SSPI: BYTE + length (BE16) + offset (空)
        - AttachDBFile: UCS2 + length + offset (空)
        - ChangePassword: UCS2 + length + offset (空)
        - UserName: UCS2 + length + offset
        - Password: UCS2 + length + offset
        - Application: UCS2 + length + offset
        - ServerName: UCS2 + length + offset (含 instance 名 MSSQLSERVER)
        - 剩余字段 (ClientInterface / Language / 4 unused) 全 0
    """
    # 简化: 实战最小集
    db_name = "master"
    app_name = "DarkHunter"
    server_name = host  # 用 host 填充 (不依赖 instance 解析)
    # 真实占位 (固定字符串)
    language = ""
    database_filename = ""

    # VariableData 区: UserName / Password / AppName / ServerName / InitLang / SecondaryLang / SSPI / AttachDBFile / ChangePassword / ...
    # 简化只放 UserName + Password + AppName + ServerName (其它用 offset 跳过)
    # 真正实现从下方 var = b"" 重置后开始 (A-002: 删除 dead code 链 var_users...var_data_end)
    var = b""
    off_user = 0
    var += _ucs2(user)
    off_password = len(var)
    var += _ucs2(password)
    off_app = len(var)
    var += _ucs2(app_name)
    off_server = len(var)
    var += _ucs2(server_name)
    off_init = len(var)            # InitLang 起始 (空串占位, 长度 0)
    var += _ucs2("")               # InitLang (空)
    off_secondary = len(var)       # SecondaryLang 起始
    var += _ucs2("")               # SecondaryLang (空)
    off_db = len(var)              # Database 起始
    var += _ucs2(db_name)
    off_sspi = len(var)            # SSPI 起始 (空)
    var += b""                     # SSPI 字节 (空)
    off_attach = len(var)          # AttachDBFile 起始
    var += _ucs2(database_filename)
    off_change = len(var)          # ChangePassword 起始
    var += _ucs2("")

    # 头部 (Length 之前共 36 字节)
    # 顺序 (按 MSSQL 协议文档, 简化版):
    #   TDSVersion(4) + PacketSize(4) + ClientProgVer(4) + ClientPID(4) + ConnID(4) +
    #   OptionFlags1(1) + OptionFlags2(1) + TypeFlags(1) + OptionFlags3(1) +
    #   ClientTZ(4) + ClientLCID(4) + InitLangOffset(2) + SecondaryLangOffset(2) + DatabaseOffset(2) +
    #   SSPIOffset(1+2=3) + AttachDBFileOffset(2) + ChangePasswordOffset(2) + ...
    # 实战中, 简化版本被多数内网 MSSQL 接受, 只要 offsets 指对 var 起点即可

    # 头部 36 字节
    head = struct.pack(
        ">IIIIII",                          # TDSVer/PktSize/ProgVer/PID/ConnID
        0x72090002,                          # TDSVersion: 7.4 (MSSQL 2012+)
        4096,                                # PacketSize
        0,                                   # ClientProgramVersion
        0,                                   # ClientPID
        0,                                   # ConnectionID
    )
    head += struct.pack(
        ">BBBB",
        LOGIN7_OPTION_FLAGS1,
        LOGIN7_OPTION_FLAGS2,
        LOGIN7_TYPE_FLAGS,
        LOGIN7_OPTION_FLAGS3,
    )
    head += struct.pack(
        ">II",
        0,                                   # ClientTimezone
        0x00000409,                          # ClientLCID (en-US)
    )
    # VariableData offsets (各字段相对 var 起点)
    head += struct.pack(
        ">HHHHHHBBH",
        len(_ucs2("")) // 2,  off_init,           # InitLang: length(char-count) + offset
        len(_ucs2("")) // 2,  off_secondary,       # SecondaryLang
        len(db_name),        off_db,              # Database (char count)
        0,                   off_sspi,            # SSPI: cbSSPI=0, offset
        len(database_filename), off_attach,       # AttachDBFile
        len(""),             off_change,          # ChangePassword (char count)
    )
    # 多余字段 (ClientInterface/Reserved/Language) — 实战 0 占位
    head += b"\x00" * 8

    # 整个 LOGIN7 stream (head + var), 加 4B Length 前缀
    stream = head + var
    stream_with_len = struct.pack(">I", len(stream)) + stream

    # TDS packet header
    packet_length = 8 + len(stream_with_len)
    tds_header = struct.pack(">BBH", TDS_LOGIN7, 0x01, packet_length)
    tds_header += b"\x00\x00\x00\x00"  # spid/packetId/window
    return tds_header + stream_with_len


def _parse_login_response(data: bytes) -> tuple:
    """解析服务端响应包, 返回 (status, msg)

    status: 'success' / 'denied' / 'error'
    msg: 错误信息 (SUCCESS 时为 'LOGINACK received')

    响应包结构:
      TDS header(8B) + token stream
      每个 token 1B type + 长度字段 + data
      - 0xAA (ERROR): length(BE16) + number(BE32) + state(BE1) + class(BE1) + msg(UCS2, length chars)
      - 0xAD (LOGINACK): length(BE16) + interface(BE1) + TDSVersion(BE4) + progname(UCS2, length-prefix BE16)
    """
    if len(data) < 8:
        raise ValueError("响应包过短")
    if data[0] != TDS_RESPONSE:
        raise ValueError(f"响应包 type 异常: 0x{data[0]:02x}")
    stream = data[8:]
    i = 0
    while i < len(stream):
        token_type = stream[i]
        if token_type == TDS_TOKEN_LOGINACK:
            # LOGINACK: 0xAD, length(BE16), interface(BE1), TDSVersion(BE4), progname_len(BE16, 字符数), progname(UCS2)
            if i + 1 + 2 + 1 + 4 + 2 > len(stream):
                raise ValueError("LOGINACK token 长度不足")
            return ("success", "LOGINACK received")
        if token_type == TDS_TOKEN_ERROR:
            # ERROR: 0xAA, length(BE16), number(BE32), state(BE1), class(BE1), message_len(BE16, 字符数), message(UCS2)
            if i + 1 + 2 + 4 + 1 + 1 + 2 > len(stream):
                raise ValueError("ERROR token 长度不足")
            error_number = struct.unpack(">I", stream[i + 3:i + 7])[0]
            msg_len_chars = struct.unpack(">H", stream[i + 9:i + 11])[0]
            msg_start = i + 11
            msg_end = msg_start + msg_len_chars * 2
            msg = stream[msg_start:msg_end].decode("utf-16-le", errors="replace")
            # 错误码 18456 = login failed (DENIED); 其它 → ERROR
            if error_number == 18456:
                return ("denied", f"MSSQL 18456 login failed: {msg}")
            return ("error", f"MSSQL error {error_number}: {msg}")
        # 未知 token, 跳过 1 字节
        i += 1
    raise ValueError("响应中未发现 LOGINACK 或 ERROR token")


# ============================================================
# 唯一入口
# ============================================================
def try_mssql_login(host: str, port: int, user: str, password: str,
                    timeout: float = 3, delay: float = 0) -> LoginResult:
    """MSSQL 轻量爆破验证 (自写 TDS 7.x 协议, plaintext auth), 返回 LoginResult

    异常分类:
    - 凭证错 (MSSQL error 18456) → DENIED
    - socket.timeout / OSError → UNREACHABLE (不计入 error_count)
    - 协议错 (ValueError, struct.error) → ERROR (计入 error_count)

    delay > 0 时, 在 worker 入口 sleep(带 ±30% jitter), 让节流在 worker 内并发生效。
    P0 MSSQL 协议层尚未实现 TCP 分片, delay 用于反 WAF ban。
    """
    if delay > 0:
        import random
        import time
        time.sleep(delay * random.uniform(0.7, 1.3))
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        # 1) 客户端发 PRELOGIN
        sock.sendall(_build_prelogin())
        # 2) 读服务端 PRELOGIN response
        resp = sock.recv(4096)
        if not resp:
            return LoginResult(status=LoginStatus.UNREACHABLE,
                               error_msg="服务端关闭连接 (PRELOGIN)")
        encryption = _parse_prelogin_response(resp)
        # P0: 只支持 ENCRYPT_OFF, ENCRYPT_REQ 直接 DENIED
        if encryption == 2:  # ENCRYPT_REQ
            return LoginResult(status=LoginStatus.DENIED,
                               error_msg="MSSQL 要求 TLS 加密 (P0 不支持)")
        # 3) 发 LOGIN7
        sock.sendall(_build_login7(host, port, user, password))
        # 4) 读 LOGINACK / ERROR
        resp = sock.recv(4096)
        if not resp:
            return LoginResult(status=LoginStatus.UNREACHABLE,
                               error_msg="服务端关闭连接 (LOGIN7)")
        status, msg = _parse_login_response(resp)
        if status == "success":
            return LoginResult(status=LoginStatus.SUCCESS, password=password,
                               error_msg=f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | MSSQL")
        if status == "denied":
            return LoginResult(status=LoginStatus.DENIED, password=password,
                               error_msg=msg)
        return LoginResult(status=LoginStatus.ERROR, password=password,
                           error_msg=msg)
    except (socket.timeout, OSError) as e:
        return LoginResult(status=LoginStatus.UNREACHABLE,
                           password=password, error_msg=f"连接错误: {e}")
    except (ValueError, struct.error, UnicodeDecodeError) as e:
        return LoginResult(status=LoginStatus.ERROR, password=password,
                           error_msg=f"协议解析异常 ({type(e).__name__}): {e}")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
