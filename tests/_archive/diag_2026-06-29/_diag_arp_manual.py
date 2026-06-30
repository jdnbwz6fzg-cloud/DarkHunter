#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""手动指定 conf.iface 到 VMnet8 NPF, 验证 arp 88.1 真能命中."""
import sys
sys.path.insert(0, r"D:\Woniu\DarkHunter")
import recon.tools  # 触发动态加载
from scapy.all import conf, ARP, Ether, srp, get_if_hwaddr
from recon.tools.host_scanner import try_host_alive_arp

# 显式选 VMnet8 那张 NPF (用户 88.1 所在)
NPF = r"\Device\NPF_{5CBA9DC2-3A95-4876-91D0-6C60EA605FA4}"
print(f"=== 手动选 iface = {NPF!r} ===")
print(f"  MAC: {get_if_hwaddr(NPF)}")
conf.iface = NPF
print()

# 1. 直接 srp
print("=== 1. 直接 srp ARP 88.1 ===")
ans, unans = srp(
    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="192.168.88.1", psrc="192.168.88.1"),
    timeout=2, verbose=False, iface=NPF,
)
print(f"  ans={len(ans)} unans={len(unans)}")
for sent, recv in ans[:3]:
    print(f"    recv: {recv.summary()}")
print()

# 2. 用我们的 host_scanner try_host_alive_arp
print("=== 2. host_scanner.try_host_alive_arp(88.1) ===")
r = try_host_alive_arp("192.168.88.1", timeout=2.0)
print(f"  status: {r.status.value}")
print(f"  detail: {r.detail}")
print(f"  error:  {r.error_msg}")
