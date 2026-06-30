#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""诊断: pick_iface_for_target 在 High shell 实际返什么, scan-host 走什么路径."""
import sys
sys.path.insert(0, r"D:\Woniu\DarkHunter")
import recon.tools  # 触发动态加载
from scapy.all import conf as scapy_conf, get_if_list
from tools.scapy_compat import pick_iface_for_target
from tools.host_scanner import try_host_alive_arp

print("=== 1. scapy conf.route.route(192.168.88.1) 直接查 ===")
try:
    r = scapy_conf.route.route("192.168.88.1")
    print(f"  type: {type(r).__name__}")
    print(f"  repr: {r!r}")
    print(f"  [0]:  {r[0]!r}")
except Exception as e:
    print(f"  异常: {type(e).__name__}: {e}")
print()

print("=== 2. pick_iface_for_target(192.168.88.1) ===")
result = pick_iface_for_target("192.168.88.1")
print(f"  返: {result!r}")
print(f"  type: {type(result).__name__}")
if result:
    print(f"  在 get_if_list 里? {result in get_if_list()}")
    print(f"  包含 NPF 标记? {'NPF' in str(result)}")
print()

print("=== 3. 显式传 iface 给 try_host_alive_arp ===")
# 用 diag_iface.py 找到的 VMnet8 NPF
NPF = r"\Device\NPF_{5CBA9DC2-3A95-4876-91D0-6C60EA605FA4}"
r = try_host_alive_arp("192.168.88.1", timeout=2.0, iface=NPF)
print(f"  status: {r.status.value}")
print(f"  detail: {r.detail}")
print()

print("=== 4. 不传 iface (auto) 给 try_host_alive_arp ===")
r = try_host_alive_arp("192.168.88.1", timeout=2.0)
print(f"  status: {r.status.value}")
print(f"  detail: {r.detail}")
print(f"  error:  {r.error_msg}")
