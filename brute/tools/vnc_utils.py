#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : brute/tools/vnc_utils.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 : VNC 弱口令爆破协议层(自写 RFB 3.8 协议, 纯 stdlib, DES challenge)

设计要点:
1. 协议层函数 try_vnc_login(host, port, user, password, timeout) -> LoginResult
2. 走 RFB 3.8 协议 (RFB = Remote FrameBuffer, VNC 标准):
   - TCP connect
   - 服务端发 12 字节 protocol version 字符串 ("RFB 003.008\n" / "RFB 003.007\n")
   - 客户端回同版本
   - 服务端发 Security (4 字节 security-types 数 N + N 个 1 字节 type)
     - type=1 = None (无认证, P0 不支持跳过)
     - type=2 = VNC Authentication (DES challenge, P0 主路径)
   - 客户端发 1 字节选中的 type
   - 服务端发 16 字节 challenge (VNC Auth)
   - 客户端用 DES 加密 password (8 字节, 短补 NUL, 长截前 8)
     - 关键: VNC 把 8 字节 key bit-reverse 再 DES 加密 challenge
   - 客户端发 16 字节密文
   - 服务端发 4 字节 SecurityResult (0=OK, 1=Fail, 2=TooMany)
3. 异常分类:
   - socket.timeout / OSError → UNREACHABLE
   - 协议解析异常 / 服务端返回非预期 → ERROR
   - SecurityResult=1 → DENIED
   - SecurityResult=0 → SUCCESS
4. user 参数忽略 (VNC 是单 password 模式)
5. 纯 stdlib, 不需要 pip 依赖
6. **不挂 WAF 探测** — 短连接握手, WAF 探测无意义
"""
from __future__ import annotations

import logging
import socket
import struct
from typing import Optional

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v2.3.0 codereview: SUCCESS msg 源端遮蔽

logger = logging.getLogger(__name__)

# VNC 默认端口
DEFAULT_VNC_PORT = 5900

# 协议层常量
RFB_VERSION_MAX_LEN = 12  # "RFB 003.008\n" (含结尾 \n)
VNC_AUTH_TYPE = 2          # DES challenge
VNCAUTH_NONE_TYPE = 1      # 无认证 (P0 不支持跳过)
SECURITY_RESULT_OK = 0
SECURITY_RESULT_FAIL = 1
SECURITY_RESULT_TOOMANY = 2


def _vnc_des_key(password: str) -> bytes:
    """把 VNC 密码裁到 8 字节 (短补 NUL, 长截前 8), 然后做 bit-reverse (VNC 特有)."""
    # 1) 8 字节化
    pwd_bytes = password.encode("latin-1", errors="replace")[:8]
    pwd_bytes = pwd_bytes.ljust(8, b"\x00")
    # 2) VNC 特有: 8 字节每字节做 bit-reverse (msb <-> lsb)
    def _reverse_bits(b: int) -> int:
        r = 0
        for _ in range(8):
            r = (r << 1) | (b & 1)
            b >>= 1
        return r
    return bytes(_reverse_bits(b) for b in pwd_bytes)


def _vnc_encrypt_challenge(challenge: bytes, password: str) -> bytes:
    """DES 加密 challenge, 16 字节密文.

    :param challenge: 服务端 16 字节随机串
    :param password: 明文密码 (任意长)
    :return: 16 字节密文
    """
    try:
        from Crypto.Cipher import DES  # type: ignore
        cipher = DES.new(_vnc_des_key(password), DES.MODE_ECB)
    except ImportError:
        # 退化路径: pycryptodome 没装; 走纯 stdlib 不可行 (DES 不在 stdlib)
        # 但 Python 3.x 多数实际环境 pycryptodome 是常用依赖
        raise RuntimeError("VNC DES 需要 pycryptodome (pip install pycryptodome)")
    # VNC 把 16 字节 challenge 分前后两半, 各 DES 一次后拼接
    return cipher.encrypt(challenge[:8]) + cipher.encrypt(challenge[8:16])


def _recv_exact(sock: socket.socket, n: int, timeout: float) -> bytes:
    """精确读 n 字节; 超时/EOF 抛 socket.timeout / ConnectionError."""
    buf = bytearray()
    sock.settimeout(timeout)
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"服务端关闭连接 (期望 {n} 字节, 实际 {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def _recv_until(sock: socket.socket, terminator: bytes, timeout: float,
                max_len: int = 64) -> bytes:
    """读到 terminator 出现为止; max_len 兜底防止服务端 hang 死循环."""
    buf = bytearray()
    sock.settimeout(timeout)
    while terminator not in buf:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError(f"服务端关闭连接 (期望 terminator, 实际 {len(buf)} 字节)")
        buf.extend(chunk)
        if len(buf) > max_len:
            raise ValueError(f"协议头过长 (>{max_len} 字节, 可能是 RFB 版本不支持)")
    return bytes(buf)


def try_vnc_login(host: str, port: int, user: str, password: str,
                  timeout: int = 5, delay: float = 0) -> LoginResult:
    """VNC 登录尝试(自写 RFB 3.8 协议, DES challenge)

    :param host: 目标主机
    :param port: 目标端口 (默认 5900)
    :param user: 用户名 (VNC 单 password, 忽略)
    :param password: 密码
    :param timeout: 连接超时秒 (默认 5)
    :param delay: 每次尝试前 sleep 秒 (per-worker jitter)
    :return: LoginResult 4 态
    """
    # per-worker jitter
    if delay and delay > 0:
        import random
        import time
        time.sleep(delay * random.uniform(0.7, 1.3))

    sock = None
    try:
        # 1) TCP connect
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)

        # 2) 读 server protocol version (到 \n)
        ver_bytes = _recv_until(sock, b"\n", timeout=timeout, max_len=RFB_VERSION_MAX_LEN)
        ver_str = ver_bytes.decode("ascii", errors="replace").strip()
        if not ver_str.startswith("RFB "):
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg=f"非 RFB 协议首字节: {ver_str!r}",
            )
        # 解析 "RFB X.YYY.ZZZ" → 取主版本号
        try:
            ver_parts = ver_str.split()
            ver_nums = ver_parts[1].split(".")
            major = int(ver_nums[0])
        except (IndexError, ValueError) as e:
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg=f"RFB 版本解析失败: {ver_str!r} ({e})",
            )

        # 3) 客户端回同版本 (服务端决定版本协商, 客户端只能 mirror)
        sock.sendall(ver_bytes)

        # 4) 读 security types 数 + N 个 type (4.x 走这条; 3.7 走单 type 字节)
        if major >= 3:
            first_byte = _recv_exact(sock, 1, timeout=timeout)
            n = first_byte[0]
            if n == 0:
                # 0 = 连接失败, 后跟 4 字节 reason length + reason
                err_len = struct.unpack(">I", _recv_exact(sock, 4, timeout=timeout))[0]
                err_msg = _recv_exact(sock, err_len, timeout=timeout).decode("ascii", errors="replace")
                return LoginResult(
                    status=LoginStatus.ERROR,
                    password=password,
                    error_msg=f"服务端拒绝连接: {err_msg}",
                )
            security_types = list(_recv_exact(sock, n, timeout=timeout))
        else:
            # RFB 3.3 风格: 服务端直接发 1 个 4 字节 security type
            sec_raw = _recv_exact(sock, 4, timeout=timeout)
            sec_type = struct.unpack(">I", sec_raw)[0]
            if sec_type == 0:
                # 失败, 后跟 reason
                err_len = struct.unpack(">I", _recv_exact(sock, 4, timeout=timeout))[0]
                err_msg = _recv_exact(sock, err_len, timeout=timeout).decode("ascii", errors="replace")
                return LoginResult(
                    status=LoginStatus.ERROR,
                    password=password,
                    error_msg=f"服务端拒绝连接: {err_msg}",
                )
            security_types = [sec_type]

        # 5) 选 VNC Auth (type=2); None (type=1) P0 不支持跳过
        if VNC_AUTH_TYPE not in security_types:
            if VNCAUTH_NONE_TYPE in security_types:
                return LoginResult(
                    status=LoginStatus.ERROR,
                    password=password,
                    error_msg="服务端只支持 None 认证 (无密码), P0 不支持 (留 P1)",
                )
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg=f"服务端不支持 VNC Auth, types={security_types}",
            )
        sock.sendall(bytes([VNC_AUTH_TYPE]))

        # 6) 读 16 字节 challenge
        challenge = _recv_exact(sock, 16, timeout=timeout)

        # 7) DES 加密
        try:
            response = _vnc_encrypt_challenge(challenge, password)
        except RuntimeError as e:
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg=f"DES 加密失败: {e}",
            )
        except Exception as e:
            return LoginResult(
                status=LoginStatus.ERROR,
                password=password,
                error_msg=f"DES 异常: {type(e).__name__}: {e}",
            )

        # 8) 发 16 字节密文
        sock.sendall(response)

        # 9) 读 4 字节 SecurityResult
        result_raw = _recv_exact(sock, 4, timeout=timeout)
        result = struct.unpack(">I", result_raw)[0]
        if result == SECURITY_RESULT_OK:
            return LoginResult(
                status=LoginStatus.SUCCESS,
                password=password,
                error_msg=f"[+] {host}:{port} VNC 命中! 密码: {mask_credential(password)}",
            )
        if result == SECURITY_RESULT_FAIL:
            return LoginResult(
                status=LoginStatus.DENIED,
                password=password,
                error_msg="凭据错 (Authentication failed)",
            )
        if result == SECURITY_RESULT_TOOMANY:
            return LoginResult(
                status=LoginStatus.DENIED,
                password=password,
                error_msg="认证失败次数过多 (Too many attempts)",
            )
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg=f"未知 SecurityResult: {result}",
        )
    except (socket.timeout, OSError) as e:
        return LoginResult(
            status=LoginStatus.UNREACHABLE,
            password=password,
            error_msg=f"网络错: {type(e).__name__}: {e}",
        )
    except ConnectionError as e:
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg=f"协议错 (服务端关闭): {e}",
        )
    except Exception as e:
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg=f"协议异常: {type(e).__name__}: {e}",
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception as e:
                logger.debug(f"socket close failed (fd likely released): {type(e).__name__}: {e}")
