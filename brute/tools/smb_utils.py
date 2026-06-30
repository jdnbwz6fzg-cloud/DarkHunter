#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : brute/tools/smb_utils.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 : SMB2 弱口令爆破协议层(走 pysmb 库, NTLMv2)

设计要点:
1. 协议层函数 try_smb_login(host, port, user, password, timeout) -> LoginResult
2. 走 pysmb.SMBConnection(user, password, "darkhunter", host, domain="", use_ntlm_v2=True)
3. 异常分类:
   - pysmb.ntlm.AuthError → DENIED (凭据错)
   - socket.timeout / OSError → UNREACHABLE (不计 error_count)
   - Exception (协议错) → ERROR (计入 error_count)
4. 命中后立即 close(), 避免连接悬挂
5. 库缺失时延迟到 main() 启动期 (CLI 单独 sys.exit(2)), 不在这里硬 import
"""
from __future__ import annotations

import logging
import socket
from typing import Optional

from .login_result import LoginResult, LoginStatus
from tools.result_writer import mask_credential  # v2.3.0 codereview: SUCCESS msg 源端遮蔽

logger = logging.getLogger(__name__)

# SMB 默认端口 (445 主, 139 alt 留给 P1)
DEFAULT_SMB_PORT = 445


def _try_import_pysmb():
    """延迟导入 pysmb; 失败时返 None, 留给 CLI main() 启动期 sys.exit(2) 处理."""
    try:
        from pysmb.SMBConnection import SMBConnection  # noqa: F401
        from pysmb import ntlm
        return SMBConnection, ntlm
    except ImportError as e:
        logger.debug(f"pysmb 导入失败 (graceful 退化): {e}")
        return None, None


def try_smb_login(host: str, port: int, user: str, password: str,
                  timeout: int = 5, delay: float = 0,
                  domain: str = "", client_name: str = "darkhunter") -> LoginResult:
    """SMB 登录尝试(走 pysmb 库, NTLMv2)

    :param host: 目标主机
    :param port: 目标端口 (默认 445)
    :param user: 用户名
    :param password: 密码
    :param timeout: 连接超时秒 (默认 5)
    :param delay: 每次尝试前 sleep 秒 (per-worker jitter)
    :param domain: Windows 域 (默认空, 本地账户)
    :param client_name: 客户端机器名 (握手时告诉服务端)
    :return: LoginResult 4 态
    """
    # per-worker jitter (跟 mysql/redis/ssh_brute 对齐)
    if delay and delay > 0:
        import random
        import time
        time.sleep(delay * random.uniform(0.7, 1.3))

    SMBConnection, ntlm = _try_import_pysmb()
    if SMBConnection is None:
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg="pysmb 未安装, 无法连接 SMB (pip install pysmb>=1.2)",
        )

    # pysmb 默认不在 socket 层接 timeout, 我们包一层 sock + settimeout
    conn = None
    try:
        conn = SMBConnection(
            username=user,
            password=password,
            my_name=client_name,
            remote_name=host,
            domain=domain,
            use_ntlm_v2=True,
        )
        # pysmb 的 connect() 第三个参数是 timeout, 内部建 socket 时生效
        connected = conn.connect(host, port, timeout=timeout)
        if not connected:
            return LoginResult(
                status=LoginStatus.UNREACHABLE,
                password=password,
                error_msg=f"SMB connect 返 False (网络/防火墙拦截)",
            )
        # 命中: 拿到服务端信息后立即关闭
        try:
            server_info = conn.server_name() or "unknown"
            server_os = ""
            try:
                server_os = conn.get_server_os() or ""
            except Exception as e:
                # get_server_os 在某些服务端会失败, 但不阻断 SUCCESS (B-007 同类)
                logger.debug(f"get_server_os 失败 (凭据已命中, 不阻断 SUCCESS): {type(e).__name__}: {e}")
            share_list = []
            try:
                for s in conn.listShares():
                    share_list.append(s.name)
            except Exception as e:
                # listShares 失败 (凭据已命中, 不阻断 SUCCESS)
                logger.debug(f"listShares 失败 (凭据已命中, 不阻断 SUCCESS): {type(e).__name__}: {e}")
            shares_str = ",".join(share_list[:5]) if share_list else "(无共享)"
            msg = (
                f"[+] {host}:{port} SMB 命中! 用户: {user} | 密码: {mask_credential(password)} | "
                f"Server: {server_info} | OS: {server_os} | Shares: {shares_str}"
            )
        except Exception as e:
            logger.debug(f"server_info/listShares 解析失败 (凭据已命中, 退化到基础 msg): {type(e).__name__}: {e}")
            msg = f"[+] {host}:{port} SMB 命中! 用户: {user} | 密码: {mask_credential(password)}"
        return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
    except ntlm.AuthError as e:
        return LoginResult(
            status=LoginStatus.DENIED,
            password=password,
            error_msg=f"凭据错: {e}",
        )
    except (socket.timeout, OSError) as e:
        return LoginResult(
            status=LoginStatus.UNREACHABLE,
            password=password,
            error_msg=f"网络错: {type(e).__name__}: {e}",
        )
    except Exception as e:
        # pysmb 内部 SMB 协议异常 / 协商失败 / 等
        return LoginResult(
            status=LoginStatus.ERROR,
            password=password,
            error_msg=f"协议错: {type(e).__name__}: {e}",
        )
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception as e:
                logger.debug(f"conn.close() 失败 (凭据尝试结束, 不阻断结果): {type(e).__name__}: {e}")
