#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File : brute/tools/telnet_utils.py
@Author : 星澄河阮
@Time : 2026/6/29
@脚本说明 :
Telnet 弱口令爆破协议层(自写 socket 流, 不引 telnetlib — 3.11 已删除)。

【设计要点】
1. 走 stdlib socket 直连 (telnetlib 在 Python 3.11 已删除, P0 不引外部库)
2. P0 只覆盖 UNIX/Linux 提示符 ($ / # / >), Windows telnet 留 P1
3. 不做完整 RFC 854 IAC negotiation — 把 IAC 字节当 raw 跳过 (忽略 option 协商)
4. 短连接 — 命中或失败立刻 close

【协议层契约 (Phase 1 Group C 方案 §4.9)】
try_telnet_login(host, port, user, password, timeout) -> LoginResult

典型流程:
  1) TCP connect
  2) 读 server banner / 提示符 (login: / Login:)
  3) 发 user + \r\n
  4) 读 Password: 提示
  5) 发 password + \r\n
  6) 读 2-5s 内响应
     - 含 $ / # / > → SUCCESS
     - 含 "Login incorrect" / "login:" (重提示) → DENIED
     - timeout / ConnectionResetError → UNREACHABLE / ERROR
"""

from __future__ import annotations

import logging
import random
import re
import socket
import time

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v2.3.0 codereview: SUCCESS msg 源端遮蔽

logger = logging.getLogger(__name__)


# 命中提示符正则 (UNIX/Linux 主流)
# 匹配: 末尾或行内的 $ / # / >, 前面可有路径或非空白字符
# 例: "root@host:~$" / "[user@host /]# " / "user> "
_SUCCESS_PROMPT = re.compile(
    rb"(?:^|\n)"                # 行首
    rb"[^\r\n]*?"               # 任意非换行 (非贪婪)
    rb"[\$#>]\s*[\$#>\s]*"      # 提示符 + 尾随空白
    rb"(?:\x1b\[[0-9;]*[a-zA-Z])?"  # 可选 ANSI 颜色尾
    rb"$",                       # 行末
    re.MULTILINE,
)

# 失败 / 重提示 (DENIED)
_DENIED_MARKERS = (
    rb"login incorrect",
    rb"incorrect",
    rb"login failed",
    rb"authentication failure",
    rb"login:",         # 重提示 login
    rb"password:",      # 重提示 password (说明服务端没收)
)

# 接收缓冲区大小
_RECV_BUF = 4096


def _strip_iac(data: bytes) -> bytes:
    """去掉 RFC 854 IAC negotiation 字节

    IAC (0xFF) 后跟 WILL/WONT/DO/DONT (1 byte) + option (1 byte) → 整段 3 字节跳过
    还有 IAC SB ... IAC SE (子协商) → 找到 SE 跳过
    简化:只跳过 3 字节标准协商 + SB 块
    """
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == 0xFF and i + 2 < len(data):
            cmd = data[i + 1]
            if 0xF0 <= cmd <= 0xF9:  # SE / NOP / DM / BRK / IP / AO / AYT / EC / EL
                # 2 字节命令 (SE + 1)
                i += 2
                continue
            elif cmd == 0xFA:  # SB ... SE
                # 子协商, 找到 SE 结尾
                j = i + 2
                while j + 1 < len(data):
                    if data[j] == 0xFF and data[j + 1] == 0xF0:
                        i = j + 2
                        break
                    j += 1
                else:
                    # 没找到 SE, 跳到末尾
                    return bytes(out)
                continue
            else:
                # WILL / WONT / DO / DONT (3 字节)
                i += 3
                continue
        out.append(b)
        i += 1
    return bytes(out)


def _recv_until(sock: socket.socket, timeout: float) -> bytes:
    """读 socket 直到 timeout 或数据空闲超过 0.5s

    telnet server 经常分多次发字符, 不能一次 recv 到底。
    """
    sock.settimeout(timeout)
    buf = b""
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            # 单次 select 用 0.5s 间隔, 既能赶上分批, 又能在没数据时及时返回
            sock.settimeout(min(0.5, remaining))
            try:
                chunk = sock.recv(_RECV_BUF)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            # 已读 2KB + 没看到提示符, 认为读够
            if len(buf) > 2048:
                break
    except OSError:
        pass
    return buf


def try_telnet_login(host: str, port: int, user: str, password: str,
                     timeout: float = 5.0, delay: float = 0, **kwargs) -> LoginResult:
    """单次 telnet 登录尝试, 返 LoginResult

    :param host: 目标 IP
    :param port: telnet 端口 (默认 23)
    :param user: 用户名
    :param password: 密码
    :param timeout: 单次 socket 操作超时秒数 (整体流程会消耗 3 个 timeout)
    :param delay: 节流秒数 (per-worker, 与 mysql_brute 对齐)
    :return: LoginResult 4 态
    """
    if delay > 0:
        time.sleep(delay * random.uniform(0.7, 1.3))

    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)

        # 阶段 1: 读 login: 提示 (部分 server 在 banner 后才给)
        banner = _recv_until(sock, timeout)
        cleaned = _strip_iac(banner).lower()
        if b"login:" not in cleaned and b"username:" not in cleaned:
            # 部分 telnet server 直接给 shell, 不需登录
            # 但题目场景是爆破, 应该先看到 login 提示
            # 跳过 login 发送步骤, 直接当成登入态处理
            pass
        else:
            sock.sendall(user.encode("ascii", errors="replace") + b"\r\n")

            # 阶段 2: 读 password: 提示
            prompt2 = _recv_until(sock, timeout)
            if b"password:" not in _strip_iac(prompt2).lower():
                # 部分 server 不发 password 提示, 默认密码已认 → fallback 继续发
                pass
            sock.sendall(password.encode("ascii", errors="replace") + b"\r\n")

        # 阶段 3: 读响应 (post-login shell / 重提示 / 错误信息)
        response = _recv_until(sock, timeout=min(timeout, 3.0))
        cleaned_resp = _strip_iac(response).lower()

        # DENIED 判定 (优先于 SUCCESS, 防止 server 同时发 [Login incorrect]$ 边缘 case)
        for marker in _DENIED_MARKERS:
            if marker in cleaned_resp:
                # 但如果同一响应里同时有提示符, 说明这是 retry 提示 (banner 重发), 仍按 DENIED
                return LoginResult(
                    status=LoginStatus.DENIED,
                    password=password,
                    error_msg=f"认证失败: {marker.decode('ascii', errors='replace')}",
                )

        # SUCCESS 判定
        # 用 raw (非 lower) 匹配提示符, 因为 $ # > 在大小写上没有差异但避免误伤
        if _SUCCESS_PROMPT.search(response):
            return LoginResult(
                status=LoginStatus.SUCCESS,
                password=password,
                error_msg=f"[+] {host}:{port} 命中弱口令! 用户名: {user} | 密码: {mask_credential(password)}",
            )

        # 边缘情况: 服务端无提示也无明显 DENIED marker, 但 TCP 未断
        # 注 (C-002): "服务器无响应或无标准提示符" 是协议/网络层现象, 不应算 DENIED (凭证错),
        # 应算 ERROR (协议问题, 计入 error_count). 原 DENIED 误归会让 telemetry 反映为"大批凭证错".
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg="无明确提示符 (服务器无响应或协议不标准, 计 ERROR 不计 DENIED)",
        )

    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        return LoginResult(
            status=LoginStatus.UNREACHABLE,
            password=password,
            error_msg=f"网络错误: {type(e).__name__}: {e}",
        )
    except (UnicodeDecodeError, ValueError) as e:
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg=f"协议错误: {type(e).__name__}: {e}",
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass