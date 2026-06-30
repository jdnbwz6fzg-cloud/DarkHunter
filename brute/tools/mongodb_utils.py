#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : brute/tools/mongodb_utils.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 : MongoDB 轻量爆破验证 (自写 OP_MSG 协议 + SCRAM-SHA-1)

设计要点 (P0 — 最小可用子集, 完整 SCRAM-SHA-256 / x509 留 P1):
1. 协议: MongoDB Wire Protocol 3.x (OP_MSG, opcode 2013)
2. 认证: SCRAM-SHA-1 (server 必支持; 3.0+ 走 SASL)
3. 流程:
   a) 发 ismaster 命令 (无 auth) → 拿 maxWireVersion + saslSupportedMechs
   b) 走 SASL 认证:
      - saslStart: { saslStart: 1, mechanism: "SCRAM-SHA-1", payload: "n,,n=<user>,r=<client-nonce>" }
      - saslContinue: { saslContinue: 1, conversationId: <id>, payload: "c=biws,r=<server-nonce>,p=<proof>" }
      - saslContinue 完成, conversationId=1 (一次性, 直接 done)
4. payload: BSON 文档用 minimal bson encode (只支持 int32/cstring/string/document/array, 不含 all types)
5. 唯一入口 try_mongodb_login(host, port, user, password, timeout) -> LoginResult
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import socket
import struct

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v2.3.0 codereview: SUCCESS msg 源端遮蔽

logger = logging.getLogger(__name__)


# === MongoDB Wire Protocol ===
OP_MSG = 2013
MSG_HEADER_SIZE = 16  # messageLength(4) + requestID(4) + responseTo(4) + opCode(4)


# ============================================================
# 极简 BSON 编码器 (只支持爆破需要的类型: int32, cstring, string, document, array)
# ============================================================
def _bson_cstring(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _bson_string(s: str) -> bytes:
    encoded = s.encode("utf-8")
    return struct.pack("<i", len(encoded) + 1) + encoded + b"\x00"


def _bson_kv_int(name: str, v: int) -> bytes:
    """键值对: int32"""
    return b"\x10" + _bson_cstring(name) + struct.pack("<i", v)


def _bson_kv_str(name: str, v: str) -> bytes:
    """键值对: string"""
    return b"\x02" + _bson_cstring(name) + _bson_string(v)


def _bson_kv_doc(name: str, body: bytes) -> bytes:
    """键值对: embedded document"""
    doc = b"\x00" + body  # doc 末尾 0x00
    return b"\x03" + _bson_cstring(name) + struct.pack("<i", len(doc)) + doc


def _bson_document(body: bytes) -> bytes:
    """完整 BSON 文档: 长度前缀 + body + 0x00 终止"""
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


# ============================================================
# OP_MSG 构建
# ============================================================
def _build_op_msg(request_id: int, doc: bytes) -> bytes:
    """构造 OP_MSG 包

    格式:
      - messageLength(LE32) — 含本字段
      - requestID(LE32)
      - responseTo(LE32) = 0
      - opCode(LE32) = 2013
      - flagBits(LE32) = 0 (P0 不传 checksum)
      - section: kind(1B) = 0 (body), body(bson document)
    """
    body = struct.pack("<I", 0)  # flagBits
    body += b"\x00"              # section kind 0 = body
    body += doc
    msg_length = MSG_HEADER_SIZE + len(body)
    header = struct.pack("<iiiI", msg_length, request_id, 0, OP_MSG)
    return header + body


def _parse_op_msg_response(data: bytes) -> dict:
    """解析 OP_MSG 响应, 提取关键字段 (ok, conversationId, payload, saslSupportedMechs)

    简化: 扫描 'ok' int32 (0=success, 非0=error) + 'errmsg' string + 'conversationId' + 'payload'
    """
    if len(data) < MSG_HEADER_SIZE:
        raise ValueError("OP_MSG 响应过短")
    msg_length, request_id, response_to, op_code = struct.unpack("<iiiI", data[:MSG_HEADER_SIZE])
    if op_code != OP_MSG:
        raise ValueError(f"opCode 异常: {op_code}")
    body = data[MSG_HEADER_SIZE:]
    if len(body) < 5:
        raise ValueError("OP_MSG body 过短")
    flag_bits = struct.unpack("<I", body[0:4])[0]
    pos = 4
    out: dict = {"ok": None, "errmsg": None, "conversationId": None, "payload": None, "done": False}
    while pos < len(body):
        section_kind = body[pos]
        pos += 1
        if section_kind == 0:  # body
            if pos + 5 > len(body):
                break
            doc_len = struct.unpack("<i", body[pos:pos + 4])[0]
            doc_end = pos + doc_len
            if doc_end > len(body):
                break
            _scan_bson(body[pos:doc_end], out)
            pos = doc_end
        elif section_kind == 1:  # document sequence (P0 不用)
            pos += 4  # skip size
            break
        else:
            break
    return out


def _scan_bson(bson_data: bytes, out: dict):
    """简化 BSON 扫描: 只取 ok/errmsg/conversationId/payload/saslSupportedMechs"""
    if len(bson_data) < 5:
        return
    doc_len = struct.unpack("<i", bson_data[0:4])[0]
    if doc_len != len(bson_data):
        return
    pos = 4
    while pos < len(bson_data) - 1:
        if bson_data[pos] == 0:
            break
        elem_type = bson_data[pos]
        pos += 1
        # 读 cstring (key)
        key_end = bson_data.index(b"\x00", pos)
        key = bson_data[pos:key_end].decode("utf-8", errors="replace")
        pos = key_end + 1
        if elem_type == 0x10 and pos + 4 <= len(bson_data):
            value = struct.unpack("<i", bson_data[pos:pos + 4])[0]
            pos += 4
            if key in out:
                out[key] = value
        elif elem_type == 0x02 and pos + 4 <= len(bson_data):
            slen = struct.unpack("<i", bson_data[pos:pos + 4])[0]
            pos += 4
            if slen > 0:
                value = bson_data[pos:pos + slen - 1].decode("utf-8", errors="replace")
                pos += slen
            else:
                value = ""
            if key in out:
                out[key] = value
            elif key == "errmsg":
                out["errmsg"] = value
        elif elem_type == 0x03 and pos + 4 <= len(bson_data):
            embedded_len = struct.unpack("<i", bson_data[pos:pos + 4])[0]
            if key in out:
                _scan_bson(bson_data[pos:pos + embedded_len], out)
            pos += embedded_len
        elif elem_type == 0x04 and pos + 4 <= len(bson_data):
            arr_len = struct.unpack("<i", bson_data[pos:pos + 4])[0]
            if key == "saslSupportedMechs" or key in out:
                mechs = _scan_bson_array(bson_data[pos:pos + arr_len])
                out["saslSupportedMechs"] = mechs
            pos += arr_len
        else:
            # 未知类型, 放弃扫描
            return


def _scan_bson_array(bson_data: bytes) -> list:
    """简化 BSON array 扫描: 取所有 string 元素"""
    if len(bson_data) < 5:
        return []
    doc_len = struct.unpack("<i", bson_data[0:4])[0]
    if doc_len != len(bson_data):
        return []
    out_list = []
    pos = 4
    while pos < len(bson_data) - 1:
        if bson_data[pos] == 0:
            break
        elem_type = bson_data[pos]
        pos += 1
        key_end = bson_data.index(b"\x00", pos)
        pos = key_end + 1
        if elem_type == 0x02 and pos + 4 <= len(bson_data):
            slen = struct.unpack("<i", bson_data[pos:pos + 4])[0]
            pos += 4
            if slen > 0:
                value = bson_data[pos:pos + slen - 1].decode("utf-8", errors="replace")
                pos += slen
            else:
                value = ""
            out_list.append(value)
        else:
            return out_list
    return out_list


# ============================================================
# SCRAM-SHA-1
# ============================================================
def _scram_sha1_client_first(user: str, client_nonce: str) -> str:
    """构造 SCRAM-SHA-1 client-first-message (bare)"""
    # "n,,n=<user>,r=<nonce>"  (n,, 是 GS2 header)
    return f"n,,n={user},r={client_nonce}"


def _scram_sha1_parse_server_first(server_first: str) -> tuple:
    """解析 server-first-message, 返回 (server_nonce, salt_b64, iterations)"""
    # 格式: r=<server-nonce>,s=<salt-base64>,i=<iter>
    parts = {}
    for segment in server_first.split(","):
        if "=" in segment:
            k, v = segment.split("=", 1)
            parts[k] = v
    if "r" not in parts or "s" not in parts or "i" not in parts:
        raise ValueError(f"server-first 格式异常: {server_first!r}")
    return parts["r"], parts["s"], int(parts["i"])


def _scram_sha1_client_final(client_first_bare: str, server_first: str,
                             password: str) -> tuple:
    """构造 client-final-message, 返回 (client_final, server_signature_expect)

    参数:
    - client_first_bare: SCRAM client-first-message-bare ("n=<user>,r=<client-nonce>")
    - server_first: 原始 server-first-message ("r=<server-nonce>,s=<salt>,i=<iter>")
                    必须用原串拼 AuthMessage (RFC 5802 §6: 含 r=,s=,i= 全部段),
                    不能只拼 server_nonce — 那样会让服务端验签 AuthMessage 失配,
                    整个 SCRAM 会话以 "Authentication failed" 拒绝。
    - password: 明文密码

    返回:
    - client_final: "c=biws,r=<server-nonce>,p=<base64-proof>"
    - server_signature: 服务端最终回 v=<sig> 时预期签名的原始字节 (供后续比对)
    """
    # biws = base64("n,,") (GS2 header "n,," 的 base64)
    server_nonce, salt_b64, iterations = _scram_sha1_parse_server_first(server_first)
    client_final_without_proof = f"c=biws,r={server_nonce}"
    # RFC 5802 §6 AuthMessage = client-first-message-bare + "," + server-first-message + "," + client-final-message-without-proof
    auth_message = f"{client_first_bare},{server_first},{client_final_without_proof}"
    # SaltedPassword = PBKDF2(SHA1, password, salt, iterations, 20)  (RFC 5802 §5, SHA-1 输出 20 字节)
    # 2026-06-29 brute codereview 顺修: dklen=32 是历史 bug, 32 字节 SaltedPassword 会让 ClientKey/ServerKey
    # 全错, mongodb_brute 对真 MongoDB 仍然 0% 命中 (跟 H1 同影响, 但 H1 是 RFC §6, 这是 RFC §5)
    import base64
    salt = base64.b64decode(salt_b64)
    salted_password = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"),
                                          salt, iterations, dklen=20)
    # ClientKey = HMAC(SaltedPassword, "Client Key")
    client_key = hmac.new(salted_password, b"Client Key", hashlib.sha1).digest()
    # StoredKey = SHA1(ClientKey)
    stored_key = hashlib.sha1(client_key).digest()
    # ClientSignature = HMAC(StoredKey, AuthMessage)
    client_signature = hmac.new(stored_key, auth_message.encode("utf-8"), hashlib.sha1).digest()
    # ClientProof = ClientKey XOR ClientSignature
    client_proof = bytes(a ^ b for a, b in zip(client_key, client_signature))
    proof_b64 = base64.b64encode(client_proof).decode("ascii")
    client_final = f"{client_final_without_proof},p={proof_b64}"
    # ServerSignature = HMAC(ServerKey, AuthMessage)
    server_key = hmac.new(salted_password, b"Server Key", hashlib.sha1).digest()
    server_signature = hmac.new(server_key, auth_message.encode("utf-8"), hashlib.sha1).digest()
    return client_final, server_signature


# ============================================================
# 协议层主流程
# ============================================================
def try_mongodb_login(host: str, port: int, user: str, password: str,
                      timeout: float = 3, delay: float = 0) -> LoginResult:
    """MongoDB 轻量爆破验证 (自写 OP_MSG + SCRAM-SHA-1), 返回 LoginResult

    异常分类:
    - 凭证错 (SCRAM "Authentication failed" / ok=0) → DENIED
    - socket.timeout / OSError → UNREACHABLE
    - 协议错 (BSON 异常, conversationId 丢失) → ERROR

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
        # 1) ismaster 探活 (无 auth) — request_id = 1
        ismaster_body = _bson_kv_int("ismaster", 1) + b"\x00"
        ismaster_doc = _bson_document(ismaster_body)
        sock.sendall(_build_op_msg(request_id=1, doc=ismaster_doc))
        resp = _recv_full_msg(sock)
        ismaster_resp = _parse_op_msg_response(resp)
        if ismaster_resp.get("ok") != 1:
            return LoginResult(status=LoginStatus.ERROR,
                               password=password,
                               error_msg=f"ismaster 失败: ok={ismaster_resp.get('ok')} errmsg={ismaster_resp.get('errmsg')}")
        # 检查 saslSupportedMechs (若返回, 校验含 SCRAM-SHA-1)
        mechs = ismaster_resp.get("saslSupportedMechs") or []
        if mechs and "SCRAM-SHA-1" not in mechs:
            return LoginResult(status=LoginStatus.DENIED,
                               password=password,
                               error_msg=f"MongoDB 不支持 SCRAM-SHA-1 (mechs={mechs})")

        # 2) saslStart (request_id = 2)
        client_nonce = os.urandom(16).hex()  # 32 hex chars
        client_first_payload = _scram_sha1_client_first(user, client_nonce)
        # bare = "n=<user>,r=<nonce>" (去掉 GS2 header "n,,")
        client_first_bare = client_first_payload[3:]
        sasl_start_body = (
            _bson_kv_int("saslStart", 1)
            + _bson_kv_str("mechanism", "SCRAM-SHA-1")
            + _bson_kv_str("payload", client_first_payload)
        )
        # 加 $db 字段
        sasl_start_body += _bson_kv_str("$db", "admin")
        sasl_start_doc = _bson_document(sasl_start_body)
        sock.sendall(_build_op_msg(request_id=2, doc=sasl_start_doc))
        resp = _recv_full_msg(sock)
        sasl_start_resp = _parse_op_msg_response(resp)
        if sasl_start_resp.get("ok") != 1:
            return LoginResult(status=LoginStatus.DENIED,
                               password=password,
                               error_msg=f"saslStart 拒绝: {sasl_start_resp.get('errmsg') or 'unknown'}")
        if not sasl_start_resp.get("done"):
            conversation_id = sasl_start_resp.get("conversationId")
            server_first_payload = sasl_start_resp.get("payload")
            if not conversation_id or not server_first_payload:
                return LoginResult(status=LoginStatus.ERROR,
                                   password=password,
                                   error_msg="saslStart 响应缺 conversationId 或 payload")
            # 计算 client-final (RFC 5802 §6 AuthMessage 必须含 server-first 完整 r=,s=,i= 段)
            try:
                client_final, _server_signature = _scram_sha1_client_final(
                    client_first_bare, server_first_payload, password)
            except (ValueError, ImportError) as e:
                return LoginResult(status=LoginStatus.ERROR,
                                   password=password,
                                   error_msg=f"SCRAM 计算失败: {e}")
            # 3) saslContinue (request_id = 3)
            sasl_continue_body = (
                _bson_kv_int("saslContinue", 1)
                + _bson_kv_int("conversationId", conversation_id)
                + _bson_kv_str("payload", client_final)
            )
            sasl_continue_body += _bson_kv_str("$db", "admin")
            sasl_continue_doc = _bson_document(sasl_continue_body)
            sock.sendall(_build_op_msg(request_id=3, doc=sasl_continue_doc))
            resp = _recv_full_msg(sock)
            sasl_continue_resp = _parse_op_msg_response(resp)
            if sasl_continue_resp.get("ok") != 1:
                return LoginResult(status=LoginStatus.DENIED,
                                   password=password,
                                   error_msg=f"SCRAM auth 失败: {sasl_continue_resp.get('errmsg') or 'invalid credentials'}")
            # 成功
            return LoginResult(status=LoginStatus.SUCCESS, password=password,
                               error_msg=f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | MongoDB")
        else:
            # saslStart 直接 done (极少见, 走单消息流)
            return LoginResult(status=LoginStatus.SUCCESS, password=password,
                               error_msg=f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | MongoDB")
    except (socket.timeout, OSError) as e:
        return LoginResult(status=LoginStatus.UNREACHABLE,
                           password=password, error_msg=f"连接错误: {e}")
    except (ValueError, struct.error, UnicodeDecodeError, KeyError, IndexError) as e:
        return LoginResult(status=LoginStatus.ERROR, password=password,
                           error_msg=f"协议解析异常 ({type(e).__name__}): {e}")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _recv_full_msg(sock: socket.socket) -> bytes:
    """读完整的 MongoDB 消息 (16 字节头 + body)"""
    header = b""
    while len(header) < MSG_HEADER_SIZE:
        chunk = sock.recv(MSG_HEADER_SIZE - len(header))
        if not chunk:
            raise ConnectionError("服务端关闭连接 (msg header)")
        header += chunk
    msg_length, _, _, _ = struct.unpack("<iiiI", header)
    body = b""
    while len(body) < msg_length - MSG_HEADER_SIZE:
        chunk = sock.recv(msg_length - MSG_HEADER_SIZE - len(body))
        if not chunk:
            raise ConnectionError("服务端关闭连接 (msg body)")
        body += chunk
    return header + body
