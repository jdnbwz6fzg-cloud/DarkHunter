#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : mysql_utils.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 : MySQL 轻量爆破验证(走 TCP 全随机分片)

唯一入口:`try_mysql_login` 基于 MysqlRawClient,被 mysql_brute.py 调用。
L8 已删 DBUtil 类(pymysql fallback)— 之前无外部调用方,且走 plaintext socket 的 MysqlRawClient
覆盖了所有爆破场景需求。

try_mysql_login 返回 LoginResult dataclass(与 try_redis_login 对称),状态分类:
- SUCCESS      : 凭证命中,LoginResult.password = 真实密码
- DENIED       : 凭证错(密码错 / 不支持的 auth_plugin)
- UNREACHABLE  : 网络层错误(socket.timeout / OSError),不计入 error_count
- ERROR        : 协议/未知错误,计入 error_count
"""

import logging
import random
import socket
import time

from .login_result import LoginResult, LoginStatus
from .mysql_raw_client import MysqlAuthError, MysqlError, MysqlRawClient
from tools.result_writer import mask_credential

logger = logging.getLogger(__name__)


def try_mysql_login(host, port, user, password, timeout=3, delay=0,
                    no_split_handshake=False, no_split=False):
    """轻量爆破验证(走 TCP 全随机分片),返回 LoginResult

    异常分类:
    - MysqlAuthError → DENIED(密码错 / 不支持的 auth_plugin)
    - socket.timeout / OSError(含 ConnectionResetError)→ UNREACHABLE(不计入 error_count)
    - MysqlError → ERROR(协议层错误,计入 error_count)
    - 其它 Exception → ERROR(兜底)

    delay > 0 时,在 worker 入口 sleep(带 ±30% jitter),让节流在 worker 内并发生效,
    而不是阻塞主循环的 as_completed 消费(否则多线程降级为串行)。

    no_split_handshake (M7, 保留 alias): handshake 阶段(auth response)不走分片,
    加速爆破(WAF 不匹配握手阶段明文时推荐 True)。
    默认 False(全程分片,最强绕过模式)。

    no_split (WAF Round): 全连接禁用 TCP 分片。优先级:
    no_split > no_split_handshake (WAF 强制 off 覆盖所有阶段,包括 handshake)。
    默认 False (WAF 探测后决定)。
    """
    if delay > 0:
        time.sleep(delay * random.uniform(0.7, 1.3))
    try:
        with MysqlRawClient(host=host, port=port, user=user, password=password,
                            connect_timeout=timeout,
                            no_split_handshake=no_split_handshake,
                            no_split=no_split) as rt:
            # D7:不再调 rt.query("SELECT VERSION()") 取版本号
            # 根因:MySQL 5.7+/MariaDB 10.x 在 auth OK 后会发后续 packet(如
            # CLIENT_PLUGIN_AUTH 扩展),MysqlRawClient._connect 只读了第一个 OK packet,
            # 之后 client 主动发 query 会被服务端当成协议错 → 服务端 abort →
            # WinError 10053 → 误判为 UNREACHABLE,造成密码对的弱口令被漏报。
            # 改用 greeting packet 自带的 server_version(更稳)。
            version = rt.server_version or 'unknown'
        # §2.4 + §6.1: 业务命中 msg 必走 mask_credential,避免 password 进 log/stdout/落盘
        # 源端遮蔽而非依赖 brute_runner H3 兜底 (兜底 pattern '密码:' 显式触发,这里主动)
        msg = f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)} | 版本: {version}"
        return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
    except MysqlAuthError as e:
        return LoginResult(status=LoginStatus.DENIED, password=password, error_msg=str(e))
    except (socket.timeout, OSError) as e:
        return LoginResult(status=LoginStatus.UNREACHABLE,
                           password=password, error_msg=f"连接错误: {e}")
    except MysqlError as e:
        return LoginResult(status=LoginStatus.ERROR,
                           password=password, error_msg=f"协议错误: {e}")
    except (ValueError, UnicodeDecodeError, AttributeError, KeyError, IndexError) as e:
        # Round 5 + 本项目 §7:收紧兜底范围到已知协议解析异常
        # 不吞 MemoryError / RecursionError / SystemExit(后者继承 BaseException 不在此列)
        # 真正未知的 Exception 上抛,由主循环 future.result() 接住(便于发现未知 bug)
        # 与 redis_utils.L10 对齐
        return LoginResult(status=LoginStatus.ERROR,
                           password=password, error_msg=f"协议解析异常 ({type(e).__name__}): {e}")