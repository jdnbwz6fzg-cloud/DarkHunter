#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : socket_split.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 : TCP 全随机分片通用工具(用于绕过依赖"完整命令匹配"的 WAF/IDS)

设计要点:
1. random_split:在字节流任意位置随机切 3-6 段(协议层 buffer-based 解析都合法)
2. enable_tcp_nodelay:禁用 Nagle 算法,防止多段被内核合并为单个 TCP segment
3. send_with_split:组合 random_split + 段间随机 sleep(OSError 透传,让调用方按 UNREACHABLE 归类)

适用场景:
- 字节流协议(RESP / MySQL native protocol 等,服务端累积到完整 packet 才解析)
- 不适用:有 packet header 边界约束的协议(如切到 length header 中间会拆包失败)
  → MySQL 的 send_with_split 在 packet 边界(完整 4 字节 header 后)切,而不是任意位置

Round 3 SSH 验证结论 (2026-06-27 88.66:22 实测):
- paramiko.packet.Packetizer.send_message 在 packet.py:468 调 write_all(out)
  一次 sendall 出完整 SSH packet(4 字节 length header + 加密 payload + MAC)
- 若在 socket 层切到 packet 中间,服务端 length header 重组后 MAC 校验失败,
  → 握手直接被服务端 reset,实测触发 WinError 10054 错误率 +200%
- SSH fail2ban 阈值基于 RATE(连接/秒),不分单包内容,TCP 分片对绕过 fail2ban 无效
- 决策:**ssh_brute 不引入 socket_split**;MySQL/Redis 字节流协议保留默认
"""
from __future__ import annotations

import random
import socket
import time

# === TCP 分片绕过 WAF:全随机 ===
SPLIT_PARTS_RANGE = (3, 6)              # 每次发送的随机分段数区间
# Round 3 实测 (2,4)/(3,6)/(4,8) 三组 req/s 在 11.4-11.6 抖动 → 保留 (3,6) 默认
SLEEP_RANGE = (0.05, 0.3)               # 段间随机延迟秒数区间
# Round 3 实测 (0,0)/(0.05,0.15)/(0.05,0.3)/(0.1,0.3) 四组 req/s 在 11.5-11.8 → 保留 (0.05,0.3)
# 延迟主要作用是让分片在时间维度也分散,绕过按时间聚合的 IDS 规则,
# 字节流耗时本就在 100ms 级,SLEEP_RANGE 影响 req/s 不显著

# 大包降级阈值与 sleep 区间 (>64KB 视为大包,降级 sleep 避免 16MB 包 ~0.9s 全 sleep)
LARGE_PACKET_THRESHOLD = 64 * 1024  # 64KB
LARGE_PACKET_SLEEP_RANGE = (0.01, 0.1)  # 大包走更短 sleep (默认 (0.05, 0.3))


def random_split(data: bytes) -> list:
    """随机切割字节流:分段数在 SPLIT_PARTS_RANGE 内随机,切割位置随机选

    字符串过短(<2)或随机段数<2 时降级为整包发送。
    返回的片段保证非空(过滤 0 字节段)。
    """
    if len(data) < 2:
        return [data]
    n = random.randint(*SPLIT_PARTS_RANGE)
    if n < 2 or len(data) < n:
        return [data]
    cuts = sorted(random.sample(range(1, len(data)), n - 1))
    bounds = [0, *cuts, len(data)]
    return [data[a:b] for a, b in zip(bounds, bounds[1:]) if b > a]


def enable_tcp_nodelay(sock: socket.socket) -> None:
    """socket 创建后立即禁用 Nagle 算法,确保 sendall 每段立即 flush 到网络

    必须紧跟 socket.create_connection 之后调用,否则内核可能把多段合并
    为单个 TCP segment,网络层分片失效。
    """
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def send_with_split(sock: socket.socket, data: bytes) -> None:
    """全随机切割 + 段间随机 sleep 发送

    仅当产生 ≥2 段时才在段间 sleep;单包(降级整包)路径不加延迟,
    避免短包(例如 MySQL 4 字节 header / PING 命令)无意义浪费 ~175ms。

    大包优化 (L10): 超过 64KB 的包(典型如 MySQL auth response 16MB 上限内的大响应)
    段间 sleep 降级为 (0.01, 0.1),避免 5 段 × 0.175s ≈ 0.9s 的全 sleep 开销。
    小包走默认 SLEEP_RANGE,保持 WAF/IDS 绕过强度。

    OSError / socket.timeout 透传,让调用方按 except (socket.timeout, OSError)
    捕获并归类为 UNREACHABLE。
    """
    frags = random_split(data)
    if len(frags) == 1:
        # 单包路径:无分片,无 sleep,直接 sendall
        sock.sendall(frags[0])
        return
    # 大包降级:超过阈值用更短的 sleep 区间
    sleep_range = LARGE_PACKET_SLEEP_RANGE if len(data) > LARGE_PACKET_THRESHOLD else SLEEP_RANGE
    for frag in frags:
        sock.sendall(frag)
        time.sleep(random.uniform(*sleep_range))