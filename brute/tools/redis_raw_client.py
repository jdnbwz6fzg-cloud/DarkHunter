#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : redis_raw_client.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 :
基于 socket 的 RESP2 协议客户端,TCP 分片发送全随机(用于绕过 WAF/IDS)。

设计要点:
1. read_response 走 buffer-based:一次性 recv 到内部缓冲区,按 \r\n 切行,避免每字节 syscall
2. Bulk String 走 _recv_exact 凑齐 length+2 字节,处理 TCP 分包
3. MAX_BULK 上限防 OOM(64MB,远超正常 CONFIG/INFO 返回)
4. 错误响应 / 未知协议返回时抛 RedisError,调用方区分错误类型
5. TCP 发送全随机分片(由 tools.socket_split 提供):随机选切割位置 + 随机 sleep
"""
from __future__ import annotations

import logging
import socket

from .socket_split import enable_tcp_nodelay, send_with_split

logger = logging.getLogger(__name__)

CRLF = b"\r\n"
MAX_BULK = 64 * 1024 * 1024           # 64MB,防恶意响应 OOM
RECV_CHUNK = 4096                       # 单次 recv 上限


class RedisError(Exception):
    """Redis 服务端返回 ERR/WRONGTYPE 等响应时抛此异常,区别于网络/认证错误"""

    def __init__(self, msg):
        super().__init__(msg)
        self.msg = msg


class RedisAuthError(Exception):
    """认证失败(AUTH 拒绝 / PING 异常) — 非网络错误,独立于 OSError 层级

    继承 Exception 而非 ConnectionError,避免被 except (socket.timeout, OSError) 误捕。
    """


class RedisProtocolMismatchError(RedisError):
    """协议不匹配(蜜罐 / RESP3 / 非 Redis 服务) — 让 caller 归 ERROR 而非 DENIED

    与 RedisError 的区别:
    - RedisError:服务端响应合法但内容是 ERR/NOAUTH/WRONGPASS 等真实 Redis 错误,
      通常是密码错 → 归 RedisAuthError → DENIED
    - RedisProtocolMismatchError:响应不合法(SSH banner / HTTP 响应 / RESP3 新首字节
      等),根本不是 Redis 服务或不是我们能解析的协议 → 应归 ERROR(让用户知道协议层错)

    替代了原先 `'未知响应类型' in str(e) or 'unexpected' in str(e)` 这种脆弱字符串匹配。
    """


def encode_cmd(*args):
    """将命令参数列表编码为 RESP2 协议字节串"""
    parts = [f"*{len(args)}".encode()]
    for arg in args:
        arg_bytes = arg if isinstance(arg, bytes) else str(arg).encode('utf-8', errors='replace')
        parts += [f"${len(arg_bytes)}".encode(), arg_bytes]
    # 每段后跟 CRLF,最后一段也跟
    return CRLF.join(parts) + CRLF


class RedisRawClient:
    """RESP2 协议客户端,支持 TCP 分片发送 + buffer-based 读取"""

    def __init__(self, host, port, password=None, connect_timeout=3, username=None,
                 server_type="auto", no_split=False):
        """
        username (L4):Redis 6+ ACL 多 user 支持。默认 None → 走 `AUTH <pwd>`(等价 default user)。
        显式传入 username 时走 `AUTH <user> <pwd>`,支持非 default user 爆破。

        server_type (Round 3): 强制 Redis 服务端版本, 控制 HELLO 2 vs 传统 AUTH 路径。
        - "auto": 自动探测 (当前默认行为, 先 HELLO 2 AUTH, 失败降级到 AUTH)
        - "2": 强制走 RESP2 协议 (无密码路径只发 PING, 不发 HELLO 2)
        - "5": 强制跳过 HELLO 2 (Redis 5.x 不支持 HELLO), 直接走 AUTH/PING
        - "6": 强制走 HELLO 2 AUTH (假设服务端是 Redis 6.x)
        - "7": 强制走 HELLO 2 AUTH (假设服务端是 Redis 7.x, 行为同 "6")
        防蜜罐场景: 服务端返回合法 RESP2 但其实不能 HELLO 时, 用户可强制走某条路径。

        no_split (Round 3): 禁用 TCP 全随机分片 (仅对当前连接生效)。
        默认 False (WAF/IDS 绕过模式); True 时 _send_raw 直接 sendall, 不分片也不 sleep。
        适用: 内网/自己搭的 Redis 服务, 实测 5-10x 加速 (类比 mysql_brute --no-split-handshake)。
        """
        self.host = host
        self.port = port
        self.password = password
        self.username = username
        self.server_type = server_type
        self.no_split = no_split
        self.sock = None
        self._read_timeout = connect_timeout
        self._buf = b""
        self._connect(connect_timeout)

    # === 连接与生命周期 ===
    def _connect(self, timeout):
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock.settimeout(self._read_timeout)
        # 禁用 Nagle 算法:确保 send_with_split 每段 sendall 都立即 flush 到网络,
        # 否则内核会把多段合并为一个 TCP segment,网络层分片失效。
        enable_tcp_nodelay(self.sock)
        # 统一认证验证:有密码 AUTH,无密码 PING 探针(protected-mode 下空密码会 NOAUTH)
        # L3:Redis 6+ 支持 HELLO 命令协商 RESP2/RESP3;默认 RESP3 引入新首字节类型
        # (_ / # / , / ( / % / ~ / & / > / =)我们的 _read_response 不识别,会抛
        # "未知响应类型"。发 HELLO 2 AUTH <user> <pwd> 显式锁定 RESP2 +
        # 完成认证。Redis 5.x 不支持 HELLO → 降级到传统 AUTH。
        # L4:Redis 6+ ACL 支持 AUTH <user> <pwd>;username=None 时等价于 default user。
        try:
            # Round 3: 按 server_type 路由 HELLO/AUTH 路径
            # "auto" → 当前自动探测逻辑 (不变)
            # "5"    → 跳过 HELLO 2, 直接走 AUTH/PING
            # "6"/"7"→ 强制 HELLO 2 AUTH, 失败不再降级 (用户已明确指定)
            # "2"    → 强制 RESP2 协议 (无密码路径只发 PING, 不发 HELLO)
            if self.server_type == "5":
                # Redis 5.x: 跳过 HELLO 2, 走传统 AUTH/PING
                if self.password:
                    if self.username:
                        resp = self.execute("AUTH", self.username, self.password)
                    else:
                        resp = self.execute("AUTH", self.password)
                    if resp != "OK":
                        self.close()
                        if not isinstance(resp, str):
                            raise RedisError(
                                f"unexpected AUTH response: {resp!r} (expected Simple String 'OK')"
                            )
                        raise RedisAuthError(f"认证失败: {resp}")
                else:
                    # 无密码路径: 5.x 直接 PING
                    try:
                        resp = self.execute("PING")
                        if resp != "PONG":
                            self.close()
                            raise RedisError(
                                f"unexpected PING response: {resp!r} (expected Simple String 'PONG')"
                            )
                    except RedisError as e:
                        if isinstance(e, RedisProtocolMismatchError):
                            self.close()
                            raise
                        self.close()
                        raise RedisAuthError(f"认证失败: {e}") from e
            elif self.server_type in ("6", "7"):
                # Redis 6/7.x: 强制 HELLO 2 AUTH, 失败抛 RedisError (不再降级)
                if self.password:
                    if not self._hello2_auth():
                        self.close()
                        raise RedisError(f"HELLO 2 AUTH 失败 (server_type={self.server_type}, 强制路径不降级)")
                else:
                    # 无密码路径: 强制 HELLO 2
                    self._hello2_plain()
                    try:
                        resp = self.execute("PING")
                        if resp != "PONG":
                            self.close()
                            raise RedisError(
                                f"unexpected PING response: {resp!r} (expected Simple String 'PONG')"
                            )
                    except RedisError as e:
                        if isinstance(e, RedisProtocolMismatchError):
                            self.close()
                            raise
                        self.close()
                        raise RedisAuthError(f"认证失败: {e}") from e
            elif self.server_type == "2":
                # 强制 RESP2 协议 (无 HELLO): 直接 PING 验证连接, 不发 HELLO 2
                if self.password:
                    if self.username:
                        resp = self.execute("AUTH", self.username, self.password)
                    else:
                        resp = self.execute("AUTH", self.password)
                    if resp != "OK":
                        self.close()
                        if not isinstance(resp, str):
                            raise RedisError(
                                f"unexpected AUTH response: {resp!r} (expected Simple String 'OK')"
                            )
                        raise RedisAuthError(f"认证失败: {resp}")
                else:
                    try:
                        resp = self.execute("PING")
                        if resp != "PONG":
                            self.close()
                            raise RedisError(
                                f"unexpected PING response: {resp!r} (expected Simple String 'PONG')"
                            )
                    except RedisError as e:
                        if isinstance(e, RedisProtocolMismatchError):
                            self.close()
                            raise
                        self.close()
                        raise RedisAuthError(f"认证失败: {e}") from e
            else:
                # "auto": 自动探测 (原逻辑, 不动)
                if self.password:
                    if not self._hello2_auth():
                        # HELLO 不支持(Redis < 6.0),降级到 AUTH <user> <pwd> 或 AUTH <pwd>
                        if self.username:
                            resp = self.execute("AUTH", self.username, self.password)
                        else:
                            resp = self.execute("AUTH", self.password)
                        if resp != "OK":
                            self.close()
                            # AUTH 合法成功响应只有 Simple String "OK";蜜罐可能返回
                            # list/bulk 等其他 RESP 类型伪装 — 视为协议不匹配
                            if not isinstance(resp, str):
                                raise RedisError(
                                    f"unexpected AUTH response: {resp!r} (expected Simple String 'OK')"
                                )
                            raise RedisAuthError(f"认证失败: {resp}")
                else:
                    # 无密码路径:尝试 HELLO 2(不传 AUTH)锁定 RESP2,失败降级
                    self._hello2_plain()
                    # PING 探针验证(protected-mode 会返回 NOAUTH)
                    try:
                        resp = self.execute("PING")
                        if resp != "PONG":
                            self.close()
                            # PING 合法响应只有 Simple String "PONG";蜜罐可能返回 bulk/array
                            # 等其他 RESP 类型伪装 — 视为协议不匹配,raise RedisError(归 ERROR)
                            raise RedisError(
                                f"unexpected PING response: {resp!r} (expected Simple String 'PONG')"
                            )
                    except RedisError as e:
                        # L7:区分蜜罐/协议不匹配(RESP3/非 PONG)与真实 Redis 业务错(NOAUTH 等)
                        if isinstance(e, RedisProtocolMismatchError):
                            # 协议不匹配(RESP3/非 Redis 服务):上抛 RedisError 让 caller 归 ERROR
                            self.close()
                            raise
                        # 业务错(NOAUTH 等)→ RedisAuthError → DENIED
                        self.close()
                        raise RedisAuthError(f"认证失败: {e}") from e
        except RedisError as e:
            # AUTH/PING 失败(WRONGPASS / NOAUTH 等)在业务语义上 = 连接失败
            # L7:区分"协议不匹配(蜜罐/非 Redis)"与"密码错":
            # - 蜜罐:返回非 Redis 协议字节(SSH/HTTP banner),_read_response 走
            #   "未知响应类型"分支 → 抛 RedisProtocolMismatchError(协议错);
            #   AUTH/PING 返回非 "OK"/"PONG" 字符串的伪装响应 → "unexpected ..." 也是协议错
            #   保留为 RedisError(让 try_redis_login 归 ERROR 而非 DENIED)
            # - 密码错:WRONGPASS / NOAUTH 等正常 Redis 错误 → 归 RedisAuthError → DENIED
            if isinstance(e, RedisProtocolMismatchError):
                # 协议不匹配(RESP3/非 Redis 服务):保留 RedisError 让 caller 归 ERROR
                self.close()
                raise
            self.close()
            raise RedisAuthError(f"认证失败: {e}") from e

    def _hello2_auth(self):
        """L3+L4:HELLO 2 AUTH <user> <pwd> 锁定 RESP2 + 完成认证

        返回 True 表示成功(已认证且 RESP2 锁定),False 表示 HELLO 不支持(Redis < 6.0),
        调用方应降级到传统 AUTH 路径。
        """
        try:
            if self.username:
                resp = self.execute("HELLO", "2", "AUTH", self.username, self.password)
            else:
                resp = self.execute("HELLO", "2", "AUTH", "default", self.password)
            # HELLO 成功响应是 7 字段 Array(版本/server 信息);
            # _read_response 已正确解析(Array 类型 → list);只要不是 Error 都视为成功
            if isinstance(resp, list) and len(resp) >= 1:
                return True
            return False
        except RedisError:
            # 服务端不支持 HELLO(< 6.0)或 NOAUTH 等 → 降级
            return False

    def _hello2_plain(self):
        """L3:无密码路径 HELLO 2(不传 AUTH)锁定 RESP2,失败忽略"""
        try:
            self.execute("HELLO", "2")
        except RedisError:
            pass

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

    # === 读取 ===
    def _fill_buffer(self, n):
        """从 socket 至少读入 n 字节进缓冲区(处理 TCP 分包)"""
        while len(self._buf) < n:
            chunk = self.sock.recv(min(RECV_CHUNK, n - len(self._buf)))
            if not chunk:
                # ConnectionResetError 是 OSError 子类,会被 try_redis_login 的
                # except (socket.timeout, OSError) 捕获 → 归类 UNREACHABLE
                raise ConnectionResetError("对端关闭")
            self._buf += chunk

    def _read_line(self):
        """从缓冲区读一行(以 CRLF 结尾),返回不含 CRLF 的字节"""
        while CRLF not in self._buf:
            chunk = self.sock.recv(RECV_CHUNK)
            if not chunk:
                raise ConnectionResetError("对端关闭")
            self._buf += chunk
        line, _, self._buf = self._buf.partition(CRLF)
        return line

    def _read_exact(self, n):
        """凑齐 n 字节,返回字节串(同时推进缓冲区)"""
        if n < 0:
            raise ValueError(f"非法长度: {n}")
        if n > MAX_BULK:
            raise ValueError(f"bulk 超过 MAX_BULK={MAX_BULK}")
        while len(self._buf) < n:
            want = min(RECV_CHUNK, n - len(self._buf))
            chunk = self.sock.recv(want)
            if not chunk:
                raise ConnectionResetError("对端关闭")
            self._buf += chunk
        data, self._buf = self._buf[:n], self._buf[n:]
        return data

    def _read_response(self):
        """解析一个完整 RESP 响应"""
        line = self._read_line()
        if not line:
            raise ConnectionError("空响应")
        type_byte, payload = line[0:1], line[1:]

        if type_byte == b"+":                           # Simple String
            return payload.decode("utf-8", errors="replace")
        if type_byte == b"-":                           # Error
            raise RedisError(payload.decode("utf-8", errors="replace"))
        if type_byte == b":":                           # Integer
            return int(payload)
        if type_byte == b"$":                           # Bulk String
            length = int(payload)
            if length == -1:
                return None
            data = self._read_exact(length + 2)         # +2 吃 trailing CRLF
            return data[:length]
        if type_byte == b"*":                           # Array
            count = int(payload)
            if count == -1:
                return None
            return [self._read_response() for _ in range(count)]
        raise RedisProtocolMismatchError(f"未知响应类型: {type_byte!r} (line={line!r})")

    # === 发送(全随机 TCP 分片绕过 WAF)===
    def _send_raw(self, data: bytes):
        """全随机切割 + 段间随机 sleep 发送(由 tools.socket_split 提供)

        Round 3: 按 self.no_split 路由:
        - False (默认): 全随机分片 + 段间 sleep (WAF/IDS 绕过)
        - True: 直接 sendall 不分片 (内网无 WAF 场景 5-10x 加速)

        OSError / socket.timeout 透传,让 try_redis_login 的
        except (socket.timeout, OSError) 捕获并归类为 UNREACHABLE。
        """
        if self.no_split:
            # Round 3: 旁路 TCP 分片, 直接单包发送
            self.sock.sendall(data)
        else:
            send_with_split(self.sock, data)

    def execute(self, *cmd_args):
        """发送命令 + 读响应(单条命令一次往返,无 pipeline)"""
        data = encode_cmd(*cmd_args)
        self._send_raw(data)
        return self._read_response()

    # === 常用命令封装 ===
    def config_set(self, key, value):
        result = self.execute("CONFIG", "SET", key, value)
        # CONFIG SET 成功响应是 +OK,失败是 -ERR;execute 已经把 - 抛 RedisError
        return result == "OK"

    def config_get(self, key):
        result = self.execute("CONFIG", "GET", key)
        if isinstance(result, list) and len(result) >= 2:
            key_val, val_bytes = result[0], result[1]
            key_str = key_val.decode("utf-8", errors="replace") if isinstance(key_val, bytes) else str(key_val)
            return {key_str: val_bytes}
        return result

    def set(self, key, value):
        return self.execute("SET", key, value)

    def get(self, key):
        return self.execute("GET", key)

    def save(self):
        return self.execute("SAVE")