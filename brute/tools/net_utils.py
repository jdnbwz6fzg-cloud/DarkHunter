#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : net_utils.py
@Author : 星澄河阮
@Time : 2026/6/27
@脚本说明 :
网络层公共工具(端口预检 / 主机名校验 / 等)
- 单一来源下沉,避免各 CLI 重复实现
- 严格 except 子类(不放裸 Exception),与 redis_brute_io 原版对齐
"""
from __future__ import annotations

import socket


def precheck_port(host: str, port: int, timeout: float = 2) -> bool:
    """快速 TCP 端口探测(连接成功即视为开放)

    严格 except 子类 — 不吞 OSError 之外的异常(避免屏蔽 KeyError 等 bug)

    :param host: 目标主机(IP 或域名)
    :param port: 目标端口
    :param timeout: 连接超时秒数(默认 2)
    :return: True = 端口可达 / False = 不可达
    :raises ValueError: port 超出合法范围(交给上层 CLI 校验,本函数不抛)
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False
