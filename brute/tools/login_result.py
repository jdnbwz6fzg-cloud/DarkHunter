#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : login_result.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 : 爆破尝试结果的统一类型(LoginStatus 枚举 + LoginResult dataclass)

Redis / MySQL 两条爆破路径共享同一结果类型,主循环用 LoginResult.is_continuable
判定是否计入 error_count,避免 redis 用 dataclass / mysql 用 tuple 的对称性违例。

4 态精确分类:
- SUCCESS    : 凭证命中
- DENIED     : 凭证错(可继续,不计错误)
- UNREACHABLE: 网络层错误(socket.timeout / OSError),不计错误
- ERROR      : 协议 / 未知错误,计入 error_count
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Optional


class LoginStatus(enum.Enum):
    """登录尝试的状态分类"""
    SUCCESS = "success"
    DENIED = "denied"          # 凭证错(可继续)
    UNREACHABLE = "unreachable"  # 网络层错误(socket.timeout / OSError)
    ERROR = "error"             # 协议/未知错误


@dataclass
class LoginResult:
    """爆破尝试的统一返回类型(redis/mysql 共用)"""
    status: LoginStatus
    password: Optional[str] = None
    error_msg: Optional[str] = None

    @property
    def is_continuable(self):
        """是否计入连续错误计数(只有 ERROR 计入,UNREACHABLE/DENIED 不计入)"""
        return self.status is LoginStatus.ERROR