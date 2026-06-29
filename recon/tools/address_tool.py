#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : address_tool.py
@Author : 星澄河阮
@Time : 2026/6/24
@脚本说明 : IP 地址/网段解析工具(静态方法 API,无实例副作用)
"""
from __future__ import annotations

import ipaddress
import re

# 单段范围上限 /16 (65536 IP);更大的请用 CIDR
MAX_RANGE_SIZE = 65536
# 输入字符集限制:仅数字 . : / - , 拒绝换行/tab/空格注入
# 逗号用于分隔多段(如 "192.168.3.1,192.168.3.2")
SEGMENT_CHARSET = re.compile(r"^[0-9a-fA-F.:/\-,]+$")
def parse(segment):
    """解析网段字符串,返回主机 IP 列表(纯函数,无副作用)

    支持格式:
    - 单 IP:    192.168.1.1   /   ::1
    - CIDR:     192.168.1.0/24  /  2001:db8::/64
    - 范围:     192.168.1.1-192.168.1.254(仅 IPv4,且 start.bit_length == end.bit_length)

    Raises:
        ValueError: 输入非法 / 范围超过 MAX_RANGE_SIZE / CIDR 过大
    """
    if not isinstance(segment, str):
        raise ValueError(f"segment 必须是字符串,收到 {type(segment).__name__}")
    segment = segment.strip()
    if not segment:
        raise ValueError("segment 不能为空")
    if not SEGMENT_CHARSET.match(segment):
        raise ValueError(f"segment 含非法字符: {segment!r}")

    try:
        # 逗号分隔的 IP/CIDR/范围列表(如 "192.168.3.1,192.168.3.2" 或
        # "192.168.3.0/24,10.0.0.1-10.0.0.10"),逐项解析后去重保序
        if "," in segment:
            seen: set[str] = set()
            merged: list[str] = []
            for part in segment.split(","):
                part = part.strip()
                if not part:
                    continue
                for ip in parse(part):
                    if ip not in seen:
                        seen.add(ip)
                        merged.append(ip)
            return merged
        if "/" in segment:
            return _parse_cidr(segment)
        if "-" in segment:
            return _parse_range(segment)
        return _parse_single(segment)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"无效地址段: {segment!r} ({e})") from e
def _parse_cidr(segment):
    """CIDR 网段:上限 MAX_RANGE_SIZE,IPv4 自动排除 net/broadcast"""
    network = ipaddress.ip_network(segment, strict=False)
    if network.num_addresses > MAX_RANGE_SIZE:
        raise ValueError(
            f"CIDR 过大: {segment} 含 {network.num_addresses} IP "
            f"(上限 {MAX_RANGE_SIZE},请缩小网段)"
        )
    return [str(ip) for ip in network.hosts()]
def _parse_range(segment):
    """范围段:start-end 完整 IP,且 IP 版本一致,上限 MAX_RANGE_SIZE"""
    if segment.count("-") != 1:
        raise ValueError(f"range 写法必须恰好 1 个 '-': {segment!r}")
    start_str, end_str = segment.split("-", 1)
    start_ip = ipaddress.ip_address(start_str)
    end_ip = ipaddress.ip_address(end_str)

    # 一致性:必须同族(IPv4/IPv6)
    if start_ip.version != end_ip.version:
        raise ValueError(f"start/end IP 版本不一致: {start_ip} ({start_ip.version}) vs "
                         f"{end_ip} ({end_ip.version})")
    if start_ip > end_ip:
        raise ValueError(f"起始地址大于结束地址: {start_ip} > {end_ip}")

    size = int(end_ip) - int(start_ip) + 1
    if size > MAX_RANGE_SIZE:
        raise ValueError(
            f"范围过大: {segment} 含 {size} IP "
            f"(上限 {MAX_RANGE_SIZE},请用 CIDR 写法)"
        )

    return [str(ipaddress.ip_address(int_ip)) for int_ip in range(int(start_ip), int(end_ip) + 1)]
def _parse_single(segment):
    """单个 IP"""
    return [str(ipaddress.ip_address(segment))]
