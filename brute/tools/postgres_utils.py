#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : brute/tools/postgres_utils.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 : PostgreSQL 轻量爆破验证 (自写 PG 3.0 协议, MD5 password auth)

设计要点 (P0 — 最小可用子集, 完整 SCRAM-SHA-256 / SSL 留 P1):
1. 协议: PG 3.0 StartupMessage + AuthenticationMD5Password + ErrorResponse/AuthenticationOk
2. 认证: MD5 password = md5(md5(password + username) + salt)  (RFC 5802 算法二)
3. 跳过 SSL 协商 (P0 不支持 SSLRequest), 直接发 StartupMessage
4. 服务端回 'R' (Authentication): type 0=Ok, 5=MD5, 10=SASL(留 P1)
5. 错误码 28P01 (invalid_password) → DENIED
6. 唯一入口 try_postgres_login(host, port, user, password, timeout) -> LoginResult
"""
from __future__ import annotations

import hashlib
import logging
import socket
import struct

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v2.3.0 codereview: SUCCESS msg 源端遮蔽

logger = logging.getLogger(__name__)


# === PG 消息类型标识 (1 字节) ===
PG_AUTHENTICATION = b"R"     # 服务端认证请求
PG_ERROR_RESPONSE = b"E"     # 服务端错误响应
PG_PARAMETER_STATUS = b"S"   # 服务端参数通知 (可忽略)
PG_BACKEND_KEY_DATA = b"K"   # 服务端发密钥 (可忽略)
PG_READY_FOR_QUERY = b"Z"    # 服务端就绪 (SUCCESS 后必有)
PG_NOTICE_RESPONSE = b"N"    # 服务端通知 (可忽略)


def _build_startup_message(user: str, database: str = "postgres") -> bytes:
    """构造客户端 StartupMessage (PG 3.0, 跳过 SSLRequest)

    结构 (大端):
      - length(BE32): 含 length 字段本身
      - protocol(BE32): 0x00030000 (PG 3.0)
      - 多个 key/value 对 (C string, null 终止)
      - 末尾 0x00
    """
    # user 必填, database 可选 (默认 postgres)
    # 简化: 只发 user + database 两个参数
    body = struct.pack(">I", 0x00030000)
    body += b"user\x00" + user.encode("utf-8") + b"\x00"
    body += b"database\x00" + database.encode("utf-8") + b"\x00"
    body += b"\x00"  # 终止
    length = 4 + len(body)
    return struct.pack(">I", length) + body


def _md5_password(user: str, password: str, salt: bytes) -> bytes:
    """计算 MD5 password response: md5(md5(password + user) + salt)

    salt 是 4 字节 (服务端在 AuthenticationMD5Password 中提供)
    返回 32 字节十六进制字符串的字节形式 (1 字节 = 2 hex char)
    """
    inner = hashlib.md5((password + user).encode("utf-8")).hexdigest()
    outer = hashlib.md5((inner + salt.decode("latin-1")).encode("utf-8")).hexdigest()
    return outer.encode("ascii")


def _build_password_message(md5_hex: bytes) -> bytes:
    """构造客户端 PasswordMessage (响应 MD5 认证)

    结构: type(1B = 'p') + length(BE32) + password(UTF-8 + null)
    """
    body = md5_hex + b"\x00"
    length = 4 + len(body)
    return b"p" + struct.pack(">I", length) + body


def _recv_msg(sock: socket.socket) -> tuple:
    """读一个完整 PG 消息, 返回 (type_byte, body_bytes)

    异常抛 socket.timeout / OSError
    """
    # PG 消息头: type(1B) + length(BE32) — length 含 length 字段本身 (4B) 但不含 type(1B)
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            raise ConnectionError("服务端关闭连接 (msg header)")
        header += chunk
    msg_type = header[0:1]
    msg_len = struct.unpack(">I", header[1:5])[0]
    body_len = msg_len - 4  # 实际 body 字节数
    body = b""
    while len(body) < body_len:
        chunk = sock.recv(body_len - len(body))
        if not chunk:
            raise ConnectionError("服务端关闭连接 (msg body)")
        body += chunk
    return msg_type, body


def _parse_error_response(body: bytes) -> tuple:
    """解析 ErrorResponse, 返回 (sqlstate, message)

    格式: 多个 field 段, 每段 1B type + 字符串 + 0x00, 末尾 0x00
    常用 field type: 'C' = SQLSTATE, 'M' = message
    """
    sqlstate = ""
    message = ""
    i = 0
    while i < len(body):
        if body[i:i + 1] == b"\x00":
            break
        field_type = chr(body[i])
        # 找下一个 0x00
        j = body.index(b"\x00", i + 1)
        field_value = body[i + 1:j].decode("utf-8", errors="replace")
        if field_type == "C":
            sqlstate = field_value
        elif field_type == "M":
            message = field_value
        i = j + 1
    return sqlstate, message


# ============================================================
# 唯一入口
# ============================================================
def try_postgres_login(host: str, port: int, user: str, password: str,
                       timeout: float = 3, delay: float = 0) -> LoginResult:
    """PostgreSQL 轻量爆破验证 (自写 PG 3.0 协议, MD5 auth), 返回 LoginResult

    异常分类:
    - 凭证错 (SQLSTATE 28P01) → DENIED
    - socket.timeout / OSError → UNREACHABLE
    - 协议错 (struct.error, ConnectionError) → ERROR

    delay > 0 时, 在 worker 入口 sleep(带 ±30% jitter), 让节流在 worker 内并发生效。
    """
    if delay > 0:
        import random
        import time
        time.sleep(delay * random.uniform(0.7, 1.3))
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        # 1) 客户端发 StartupMessage (跳过 SSLRequest)
        sock.sendall(_build_startup_message(user))
        # 2) 循环读服务端消息
        auth_received = False
        while True:
            try:
                msg_type, body = _recv_msg(sock)
            except ConnectionError as e:
                return LoginResult(status=LoginStatus.UNREACHABLE,
                                   password=password, error_msg=f"连接错误: {e}")
            if msg_type == PG_AUTHENTICATION:
                auth_type = struct.unpack(">I", body[0:4])[0]
                if auth_type == 0:  # AuthenticationOk
                    return LoginResult(status=LoginStatus.SUCCESS, password=password,
                                       error_msg=f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | PostgreSQL")
                if auth_type == 5:  # AuthenticationMD5Password
                    if len(body) < 8:
                        return LoginResult(status=LoginStatus.ERROR, password=password,
                                           error_msg="MD5 salt 长度异常")
                    salt = body[4:8]  # 4 字节 salt
                    md5_hex = _md5_password(user, password, salt)
                    sock.sendall(_build_password_message(md5_hex))
                    auth_received = True
                elif auth_type == 10:  # AuthenticationSASL
                    return LoginResult(status=LoginStatus.DENIED,
                                       password=password,
                                       error_msg="PG 要求 SCRAM-SHA-256 (P0 仅支持 MD5)")
                elif auth_type == 3:  # AuthenticationCleartextPassword
                    # 极少数 PG 配置走明文, P0 不支持
                    return LoginResult(status=LoginStatus.DENIED,
                                       password=password,
                                       error_msg="PG 要求 cleartext password (P0 不支持)")
                else:
                    return LoginResult(status=LoginStatus.ERROR,
                                       password=password,
                                       error_msg=f"未知 auth type: {auth_type}")
            elif msg_type == PG_ERROR_RESPONSE:
                sqlstate, message = _parse_error_response(body)
                if sqlstate == "28P01":
                    return LoginResult(status=LoginStatus.DENIED,
                                       password=password,
                                       error_msg=f"PG 28P01: {message}")
                # 其它 error (如 3D000 数据库不存在) → ERROR
                return LoginResult(status=LoginStatus.ERROR,
                                   password=password,
                                   error_msg=f"PG {sqlstate}: {message}")
            elif msg_type in (PG_PARAMETER_STATUS, PG_BACKEND_KEY_DATA, PG_NOTICE_RESPONSE):
                # 忽略, 继续读下一个
                continue
            elif msg_type == PG_READY_FOR_QUERY:
                # SUCCESS 路径后会到这里 (但正常情况下我们已在 AuthenticationOk 返回)
                if not auth_received:
                    return LoginResult(status=LoginStatus.ERROR,
                                       password=password,
                                       error_msg="收到 ReadyForQuery 但未通过 auth")
                return LoginResult(status=LoginStatus.SUCCESS, password=password,
                                   error_msg=f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | PostgreSQL")
            else:
                # 未知 type, 继续
                continue
    except (socket.timeout, OSError) as e:
        return LoginResult(status=LoginStatus.UNREACHABLE,
                           password=password, error_msg=f"连接错误: {e}")
    except (struct.error, UnicodeDecodeError, IndexError) as e:
        return LoginResult(status=LoginStatus.ERROR, password=password,
                           error_msg=f"协议解析异常 ({type(e).__name__}): {e}")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
