#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : mysql_raw_client.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 :
基于 socket 的 MySQL 协议客户端(handshake v10 + mysql_native_password 认证),
TCP 分片发送全随机(用于绕过 WAF/IDS)。

设计要点:
1. 协议栈:每包 [3B length LE int24][1B seq][payload]
2. handshake v10:greeting 由服务端 seq=0 发送
3. auth response:客户端 seq=1,包含 capabilities/max-packet/charset/user/auth_response(auth_plugin)
4. 服务端响应 (seq=2):0x00=OK / 0xFF=ERR / 0xFE=auth switch
5. _send_packet 走 tools.socket_split.send_with_split(全随机分片)
6. read_packet 走 buffer-based:先凑齐 4 字节 header,再读 length 字节 payload
7. 只支持 mysql_native_password(MySQL 5.x 默认 / MySQL 8.0 可配置)
   不支持 caching_sha2_password(MySQL 8.0 默认);握手时检测到即 raise MysqlError
   (语义:协议不兼容,非密码错;try_mysql_login 据此归 ERROR,不会把"协议不支持"误当"密码错")
8. TCP_NODELAY 在 socket.create_connection 后立即设置(防 Nagle 合并分片)

错误分类(与 mysql_utils.try_mysql_login 配合):
- MysqlAuthError(err_code=1045) → DENIED(密码错,继续爆破)
- MysqlError(其他 ERR packet / auth switch 到不支持的 plugin) → ERROR(计入 error_count)
- socket.timeout / OSError → UNREACHABLE(不计入 error_count)
- Exception 兜底 → ERROR
"""
from __future__ import annotations

import hashlib
import logging
import socket

from .socket_split import enable_tcp_nodelay, send_with_split

logger = logging.getLogger(__name__)

RECV_CHUNK = 4096
# Round 2 实测对比 (RECV_CHUNK = 4096 / 8192 / 16384 在 88.66:3306 各跑 3 次):
# req/s 在 11.2-11.5 抖动, 无显著差异 (瓶颈是网络 RTT ~0.5ms, 不是 recv syscall)
# → 保留 4096; 短 auth response 包 (~50 字节) 单次 recv 已足够
MAX_PACKET = 0xFFFFFF                  # 16MB - 1, MySQL 协议单包最大 payload
# 客户端声明给服务端的"我能收多大" — 爆破场景服务端只回 auth response (~50B),
# 改小会让服务端选更小 write buffer, 无收益; 保持协议上限, 最大化兼容性
# Result Set 总字节上限(列定义 + EOF + row packet 累积)
# 防恶意 / 畸形 server 触发 OOM;爆破场景 SELECT VERSION() 只取第一行,
# 实际只 ~30 字节, 远低于 64MB; 64MB 是防御性上限, 不动
MAX_RESULT_BYTES = 64 * 1024 * 1024   # 64MB

# === MySQL Client Capability Flags(只列用到的)===
# Round 2 调优:实测 5 个 flag 是 mysql_native_password 握手 + auth switch + ERR packet 解析的最小集
# 不引入 CLIENT_FOUND_ROWS / CLIENT_MULTI_RESULTS(爆破场景不需要 SELECT 结果统计)
# 不引入 CLIENT_CONNECT_WITH_DB(爆破场景连完即认证,不预先选库)
CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_PLUGIN_AUTH = 0x00080000
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_TRANSACTIONS = 0x00002000


class MysqlError(Exception):
    """MySQL 服务端返回 ERR packet 时抛此异常"""


class MysqlAuthError(Exception):
    """认证失败(Access denied 1045)

    继承 Exception 而非 OSError,避免被 except (socket.timeout, OSError) 误捕。
    err_code = 1045 时 try_mysql_login 归 DENIED(密码错,继续爆破);
    其他错误码不应走此类 — 其他 ERR 走 MysqlError,try_mysql_login 归 ERROR。
    """

    def __init__(self, msg, err_code=None):
        super().__init__(msg)
        self.err_code = err_code


def _length_encoded_string(b: bytes) -> bytes:
    """length-encoded-string 编码(MySQL 协议片段)"""
    if len(b) < 0xFB:
        return bytes([len(b)]) + b
    if len(b) < 0x10000:
        return b'\xfc' + len(b).to_bytes(2, 'little') + b
    if len(b) < 0x1000000:
        return b'\xfd' + len(b).to_bytes(3, 'little') + b
    return b'\xfe' + len(b).to_bytes(8, 'little') + b


def _native_password_hash(password: str, salt: bytes) -> bytes:
    """mysql_native_password 哈希算法

    SHA1(password) XOR SHA1(salt + SHA1(SHA1(password)))
    """
    p1 = hashlib.sha1(password.encode('utf-8')).digest()
    p2 = hashlib.sha1(p1).digest()
    p3 = hashlib.sha1(salt + p2).digest()
    return bytes(a ^ b for a, b in zip(p1, p3))


def _read_length_encoded_int(data: bytes, pos: int) -> tuple:
    """读 length-encoded-integer,返回 (value, next_pos)"""
    first = data[pos]
    if first < 0xFB:
        return first, pos + 1
    if first == 0xFC:
        return int.from_bytes(data[pos+1:pos+3], 'little'), pos + 3
    if first == 0xFD:
        return int.from_bytes(data[pos+1:pos+4], 'little'), pos + 4
    # 0xFE
    return int.from_bytes(data[pos+1:pos+9], 'little'), pos + 9


def _read_length_encoded_string(data: bytes, pos: int) -> tuple:
    """读 length-encoded-string,返回 (str_or_None, next_pos);0xFB = NULL"""
    if data[pos] == 0xFB:
        return None, pos + 1
    length, pos = _read_length_encoded_int(data, pos)
    return data[pos:pos+length].decode('utf-8', errors='replace'), pos + length


class MysqlRawClient:
    """MySQL v10 协议客户端,支持 TCP 全随机分片 + mysql_native_password 认证"""

    def __init__(self, host, port, user, password, connect_timeout=3,
                 no_split_handshake=False, no_split=False):
        """
        no_split_handshake (M7):handshake 阶段(auth response 包)不走全随机分片,
        加速爆破(WAF 场景仍可在业务命令阶段走分片)。

        no_split (WAF Round): 全连接禁用 TCP 分片 (包括 handshake + 业务命令)。
        默认 False (WAF 探测后决定); True 时 _send_packet 直接 sendall, 不分片也不 sleep。
        适用: --waf-mode off 或探测明确无 WAF 场景。
        优先级: no_split > no_split_handshake (WAF 强制 off 覆盖所有阶段)。
        """
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self._read_timeout = connect_timeout
        self.no_split_handshake = no_split_handshake
        self.no_split = no_split  # WAF Round: --waf-mode off 触发的全连接禁分片
        self._in_handshake = False  # M7+ WAF Round: _send_packet 路由判断用
        self.sock = None
        self._buf = b''
        self.seq = 0
        self.server_version = None
        self.conn_id = None
        self.capabilities = None
        self.auth_plugin = None
        self._connect(connect_timeout)

    # === 连接与生命周期 ===
    def _connect(self, timeout):
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock.settimeout(self._read_timeout)
        # 立即禁用 Nagle — 确保 send_with_split 每段立即 flush,网络层分片不被合并
        enable_tcp_nodelay(self.sock)
        try:
            greeting = self._read_packet()  # seq=0
            self._parse_greeting(greeting)
            if self.auth_plugin != 'mysql_native_password':
                self.close()
                # 改 raise MysqlError(非 MysqlAuthError) — 协议不兼容,非密码错
                # try_mysql_login 据此归 ERROR(D4)
                # Round 5 + 本项目 §6:日志记录未支持的 auth plugin,便于排查 8.x caching_sha2 场景
                logger.debug(f"unsupported auth_plugin={self.auth_plugin!r} (server_version={self.server_version})")
                raise MysqlError(
                    f"unsupported auth plugin: {self.auth_plugin}\n"
                    f"  服务端声明 {self.auth_plugin},本工具仅支持 mysql_native_password。\n"
                    f"  MySQL 5.7 / 8.0 修复方法(管理员侧):\n"
                    f"    [mysqld]\n"
                    f"    default_authentication_plugin=mysql_native_password\n"
                    f"  8.0 也可对已存在用户单独切换:ALTER USER user@host IDENTIFIED WITH mysql_native_password BY 'pwd';"
                )
            auth_resp = _native_password_hash(self.password, self.auth_plugin_data)
            self.seq = 1
            # M7 + WAF Round: handshake 阶段标记 _in_handshake=True,
            # 让 _send_packet 内部按 no_split / no_split_handshake 路由
            # (统一走 _send_packet 后, no_split=--waf-mode off 也能覆盖握手)
            self._in_handshake = True
            self._send_packet(self._build_auth_response(auth_resp))
            self._in_handshake = False
            self.seq += 1
            resp = self._read_packet()  # seq=2
            if not resp:
                self.close()
                # empty 响应 = 协议层异常,非密码错;改 MysqlError → ERROR
                logger.debug(f"empty auth response (server_version={self.server_version})")
                raise MysqlError("empty auth response")
            if resp[0] == 0xFF:
                self.close()
                err_code = int.from_bytes(resp[1:3], 'little')
                # ERR packet 完整 layout 是 [0xFF][2B err_code][1B '#'][5B SQL state][...message],
                # 最少 9 字节(无 message);MySQL 5.5/5.6 RSA 错误偶尔产生 truncated 包。
                if len(resp) >= 9:
                    msg = resp[9:].decode('utf-8', errors='replace')
                    sql_state = resp[4:9].decode('ascii', errors='replace')
                else:
                    # 短包:仅 err_code 可信,无 message
                    msg = '(no message — truncated ERR packet)'
                    sql_state = '?????'
                # 仅 1045 (Access denied) 归 MysqlAuthError(语义:密码错 → DENIED);
                # 其他 err_code(1040 too many connections / 1129 host blocked / ...)归 MysqlError
                # (语义:服务端/协议问题 → ERROR,不应被当密码错吞掉 — S3 + D4)
                if err_code == 1045:
                    raise MysqlAuthError(
                        f"Access denied (code=1045, sqlstate={sql_state}): {msg}",
                        err_code=1045,
                    )
                raise MysqlError(
                    f"MySQL error (code={err_code}, sqlstate={sql_state}): {msg}"
                )
            if resp[0] == 0xFE:
                # auth switch request — 只支持 mysql_native_password,如果切到别处报错
                # 改 raise MysqlError(非 MysqlAuthError) — 语义是"协议/服务端不兼容",
                # 不是"密码错",try_mysql_login 据此归 ERROR(D4)
                self.close()
                try:
                    # 老版本 5.5/5.6 偶发无 null 终止包 — ValueError 兜底
                    name_end = resp.index(b'\0', 1)
                    new_plugin = resp[1:name_end].decode('latin-1')
                except (ValueError, UnicodeDecodeError) as e:
                    new_plugin = f'<malformed auth switch packet: {type(e).__name__}>'
                raise MysqlError(
                    f"auth switch requested to unsupported plugin: {new_plugin} "
                    f"(本工具仅支持 mysql_native_password;MySQL 8.0 修复见 docstring)"
                )
            # 0x00 = OK,认证成功
        except (MysqlAuthError, MysqlError):
            raise
        except Exception as e:
            logger.debug(f"mysql 认证握手兜底异常 (close+re-raise): {type(e).__name__}: {e}")
            self.close()
            raise

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    # === 解析 ===
    def _parse_greeting(self, data):
        """解析 handshake v10 greeting"""
        if not data or data[0] != 10:
            raise MysqlError(f"unsupported protocol version: {data[0] if data else 'empty'}")
        pos = 1
        # null-terminated server version
        end = data.index(b'\0', pos)
        self.server_version = data[pos:end].decode('latin-1')
        pos = end + 1
        # connection id
        self.conn_id = int.from_bytes(data[pos:pos+4], 'little')
        pos += 4
        # auth_plugin_data_part_1 (8 bytes)
        part1 = data[pos:pos+8]
        pos += 8
        # filler 0x00
        pos += 1
        # capability flags lower (2 bytes)
        cap_lower = int.from_bytes(data[pos:pos+2], 'little')
        pos += 2
        # character set
        self.charset = data[pos]
        pos += 1
        # status flags
        pos += 2
        # capability flags upper (2 bytes)
        cap_upper = int.from_bytes(data[pos:pos+2], 'little')
        pos += 2
        self.capabilities = (cap_upper << 16) | cap_lower
        # auth_plugin_data_len (1 byte):
        #   MySQL 5.x = 21 (part1=8 + part2=13,part2 末尾 1 字节是 null)
        #   MySQL 8.x = 20 (part1=8 + part2=12,末尾无 null — caching_sha2/sha2 不需要)
        # 直接用 auth_data_len - 8,不再 max(13, ...) — 否则 8.x 下多读 1 字节,
        # 把 auth_plugin_name 字段首字符吃掉(表现为 caching→aching)。
        auth_data_len = data[pos]
        pos += 1
        # 10 bytes reserved
        pos += 10
        # auth_plugin_data_part_2
        part2_len = max(0, auth_data_len - 8)
        part2 = data[pos:pos+part2_len]
        pos += part2_len
        # 拼接 salt(去掉末尾 null byte)
        self.auth_plugin_data = (part1 + part2)[:20]
        # auth_plugin_name (if CLIENT_PLUGIN_AUTH)
        if self.capabilities & CLIENT_PLUGIN_AUTH:
            end = data.index(b'\0', pos)
            self.auth_plugin = data[pos:end].decode('latin-1')
        else:
            self.auth_plugin = 'mysql_native_password'

    def _build_auth_response(self, auth_resp):
        """构造客户端 handshake response 负载"""
        cap = (CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_TRANSACTIONS
               | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH)
        payload = cap.to_bytes(4, 'little')
        payload += MAX_PACKET.to_bytes(4, 'little')  # max packet size
        payload += bytes([33])                         # utf8 charset
        payload += b'\x00' * 23                        # reserved
        payload += self.user.encode('utf-8') + b'\x00' # username null-term
        payload += _length_encoded_string(auth_resp)   # auth_response length-encoded
        payload += b'mysql_native_password\x00'        # auth_plugin_name null-term
        return payload

    # === I/O ===
    def _send_packet(self, payload):
        """发一个 packet:4 字节 header + payload,走全随机分片

        WAF Round: 按优先级路由:
        1. self.no_split (WAF 强制 off) → 直接 sendall
        2. self.no_split_handshake + _in_handshake (M7) → 直接 sendall
        3. 默认 → send_with_split (全随机分片)
        注: no_split 覆盖所有阶段, no_split_handshake 仅在 handshake 阶段生效。
        """
        if len(payload) > MAX_PACKET:
            raise ValueError(f"payload 超过单包上限 {MAX_PACKET}")
        header = len(payload).to_bytes(3, 'little') + bytes([self.seq])
        if self.no_split or (self.no_split_handshake and self._in_handshake):
            self.sock.sendall(header + payload)
        else:
            send_with_split(self.sock, header + payload)
        self.seq += 1

    def _read_exact(self, n):
        """从 socket 凑齐 n 字节进缓冲区"""
        while len(self._buf) < n:
            chunk = self.sock.recv(min(RECV_CHUNK, n - len(self._buf)))
            if not chunk:
                raise ConnectionResetError("对端关闭")
            self._buf += chunk

    def _read_packet(self):
        """读一个完整 packet(buffer-based)"""
        self._read_exact(4)
        header = self._buf[:4]
        self._buf = self._buf[4:]
        length = int.from_bytes(header[:3], 'little')
        seq = header[3]
        if length == 0:
            return b''
        self._read_exact(length)
        data = self._buf[:length]
        self._buf = self._buf[length:]
        # 记录 server 给的 seq(认证后 server seq=2,后续 server→client 包序号递增)
        self.seq = seq
        return data

    # === 业务 ===
    def query(self, sql):
        """COM_QUERY(0x03) + sql,返回第一行结果(爆破场景只取 version)

        累计字节超过 MAX_RESULT_BYTES 时强制 close socket + raise MysqlError,
        防止恶意/畸形 server 通过极大 Result Set 触发 OOM。
        """
        payload = bytes([0x03]) + sql.encode('utf-8')
        self._send_packet(payload)
        bytes_read = 0
        try:
            resp = self._read_packet()
            bytes_read += len(resp)
            if bytes_read > MAX_RESULT_BYTES:
                raise MysqlError(
                    f"result set exceeded MAX_RESULT_BYTES={MAX_RESULT_BYTES}"
                )
            if not resp:
                # 蜜罐或畸形服务可能返回零长包;不抛 IndexError,显式 MysqlError
                # 让调用方按协议层错误归类,而非被 except Exception 兜底
                raise MysqlError("empty query response packet (length=0)")
            if resp[0] == 0xFF:
                err_code = int.from_bytes(resp[1:3], 'little')
                # 同步 _connect 路径的 ERR packet 字段校验(L2)
                if len(resp) >= 9:
                    msg = resp[9:].decode('utf-8', errors='replace')
                    sql_state = resp[4:9].decode('ascii', errors='replace')
                else:
                    msg = '(no message — truncated ERR packet)'
                    sql_state = '?????'
                raise MysqlError(f"({err_code}, sqlstate={sql_state}) {msg}")
            if resp[0] == 0x00:
                return None  # OK,无结果集
            # Result Set:第一包是列数
            col_count = resp[0]
            # 跳 column definitions (col_count packets)
            for _ in range(col_count):
                pkt = self._read_packet()
                bytes_read += len(pkt)
                if bytes_read > MAX_RESULT_BYTES:
                    raise MysqlError(
                        f"result set exceeded MAX_RESULT_BYTES={MAX_RESULT_BYTES}"
                    )
            # EOF packet(protocol v41 必有)
            eof = self._read_packet()
            bytes_read += len(eof)
            if bytes_read > MAX_RESULT_BYTES:
                raise MysqlError(
                    f"result set exceeded MAX_RESULT_BYTES={MAX_RESULT_BYTES}"
                )
            # 读第一行
            row = self._read_packet()
            return self._parse_row(row)
        except Exception as e:
            # 任何异常(协议错 / 内存上限 / 对端关闭)前显式 close,
            # 避免 fd 泄漏到 __exit__(M8 + M10)
            logger.debug(f"mysql 查询兜底异常 (close+re-raise): {type(e).__name__}: {e}")
            self.close()
            raise

    @staticmethod
    def _parse_row(data):
        """解析 result set 一行(length-encoded string 序列)"""
        result = []
        pos = 0
        while pos < len(data):
            value, pos = _read_length_encoded_string(data, pos)
            result.append(value)
        return result