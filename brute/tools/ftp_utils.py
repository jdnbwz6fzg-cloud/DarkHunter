#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File : brute/tools/ftp_utils.py
@Author : 星澄河阮
@Time : 2026/6/29
@脚本说明 :
FTP 弱口令爆破协议层(走 stdlib ftplib)。

【设计要点】
1. 走 stdlib ftplib (Python 3.8+ / 3.12 仍保留), 无外部依赖
2. 短连接 — 每次 login() 后立即 quit() (避免连接悬挂)
3. 命中:FTP().login() 不抛异常 → SUCCESS
4. ftplib.error_perm (530 Login incorrect) → DENIED
5. OSError (Connection refused / timeout / DNS) → UNREACHABLE
6. ftplib.error_temp (421 Service not available) / 其它 → ERROR

【协议层契约 (Phase 1 Group C 方案 §4.8)】
try_ftp_login(host, port, user, password, timeout, anonymous=False) -> LoginResult

匿名登录特殊路径:anonymous=True 时强制走 FTP().login("anonymous", "anonymous@"),
跳过 user 字典 (调用方传 user="anonymous" 也行, 此 flag 主要给 CLI 层走显式路径)
"""

from __future__ import annotations

import ftplib
import logging
import random
import socket
import time

from tools.result_writer import mask_credential  # v3.0 codereview: SUCCESS msg 源端遮蔽 (B-002)

from .login_result import LoginResult, LoginStatus

logger = logging.getLogger(__name__)


def try_ftp_login(host: str, port: int, user: str, password: str,
                  timeout: float = 5.0, delay: float = 0,
                  anonymous: bool = False, **kwargs) -> LoginResult:
    """单次 FTP 登录尝试, 返 LoginResult

    :param host: 目标 IP / 域名
    :param port: FTP 控制端口 (默认 21)
    :param user: 用户名 (anonymous=True 时此参数被忽略)
    :param password: 密码 (anonymous=True 时此参数被忽略)
    :param timeout: 整体超时秒数 (connect + login)
    :param delay: 节流秒数 (per-worker, 与 mysql_brute 对齐)
    :param anonymous: True=走匿名登录 FTP().login("anonymous", "anonymous@")
    :return: LoginResult 4 态之一
    """
    if delay > 0:
        time.sleep(delay * random.uniform(0.7, 1.3))

    if anonymous:
        eff_user, eff_password = "anonymous", "anonymous@"
    else:
        eff_user, eff_password = user, password

    ftp = None
    try:
        ftp = ftplib.FTP()
        ftp.connect(host, port, timeout=timeout)
        ftp.login(eff_user, eff_password)
        msg = f"[+] {host}:{port} 命中弱口令! 用户名: {eff_user} | 密码: {mask_credential(eff_password)}"
        return LoginResult(
            status=LoginStatus.SUCCESS,
            password=eff_password,
            error_msg=msg,
        )
    except ftplib.error_perm as e:
        # 530 Login incorrect (密码错) / 331 (需要密码但...) → DENIED
        code = e.args[0] if e.args else "?"
        return LoginResult(
            status=LoginStatus.DENIED,
            password=eff_password,
            error_msg=f"FTP 认证失败 (code={code}): {e}",
        )
    except ftplib.error_temp as e:
        # 421 Service not available / 120 Inactivity timeout
        return LoginResult(
            status=LoginStatus.ERROR,
            password=eff_password,
            error_msg=f"FTP 服务暂时不可用: {e}",
        )
    except (socket.timeout, OSError) as e:
        # Connection refused / timeout / DNS
        return LoginResult(
            status=LoginStatus.UNREACHABLE,
            password=eff_password,
            error_msg=f"网络错误: {type(e).__name__}: {e}",
        )
    except ftplib.all_errors as e:
        # 兜底 ftplib 其它异常 (协议错)
        return LoginResult(
            status=LoginStatus.ERROR,
            password=eff_password,
            error_msg=f"FTP 协议错误: {type(e).__name__}: {e}",
        )
    finally:
        if ftp is not None:
            try:
                ftp.quit()
            except (ftplib.error_temp, ftplib.error_perm, OSError, EOFError):
                # quit 异常 (服务已断 / timeout) 不影响爆破结果
                try:
                    ftp.close()
                except Exception as e:
                    logger.debug(f"ftp.close() fallback after quit() failed: {type(e).__name__}: {e}")
            except Exception as e:
                # 兜底, ftplib quit 偶尔会抛奇怪异常
                logger.debug(f"ftp.quit() 兜底异常 (走 close): {type(e).__name__}: {e}")
                try:
                    ftp.close()
                except Exception as ce:
                    logger.debug(f"ftp.close() 兜底二次失败: {type(ce).__name__}: {ce}")