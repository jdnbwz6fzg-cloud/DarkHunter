#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""临时诊断: 列出所有 NPF GUID 对应的 IP 地址, 找出 88.1 在哪张卡.

跑法: 在 High shell 跑 `python tests\_diag_iface.py`
"""
import sys
sys.path.insert(0, r"D:\Woniu\DarkHunter")
import recon.tools  # 触发动态加载
from scapy.all import conf, get_if_list, get_if_hwaddr
from scapy.arch.windows import get_windows_if_list  # scapy 2.5+ 才有

print("=== NPF GUID -> IP 映射 (找 192.168.88.1 在哪张) ===\n")
for iface in get_windows_if_list():
    guid = iface.get("guid")
    name = iface.get("name", "?")
    desc = iface.get("description", "?")
    ip = iface.get("ips", ["?"])
    mac = iface.get("mac", "?")
    npf = f"\\Device\\NPF_{{{guid}}}"
    has_88 = any("192.168.88" in str(x) for x in ip) if ip else False
    flag = " <-- ★ 88.1 在这张 ★" if has_88 else ""
    print(f"  {name}{flag}")
    print(f"    desc:   {desc}")
    print(f"    NPF:    {npf}")
    print(f"    IP:     {ip}")
    print(f"    MAC:    {mac}")
    print()
