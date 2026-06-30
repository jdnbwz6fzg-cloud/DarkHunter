#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""临时诊断: 验证 Npcap 真能发包/收包.

跑法: 在 High shell 跑 `python tests\_diag_npcap_send.py`
"""
import sys
sys.path.insert(0, r"D:\Woniu\DarkHunter")
import recon.tools  # 触发动态加载
import ctypes
import ctypes.wintypes as w
import time

print("=== 1. scapy conf ===")
from scapy.all import conf, get_if_list, get_if_hwaddr, ARP, Ether, srp, sr1
print("  use_pcap:    ", conf.use_pcap)
print("  conf.iface:  ", conf.iface)
print("  if_list (前 5):")
for i, name in enumerate(get_if_list()[:5]):
    print(f"    [{i}] {name}")
print()

print("=== 2. 真发 ARP (不靠 scapy wrapper) ===")
# 用 srp 直接发, 不走 sr1_safe 包装, 看真实异常
pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="192.168.88.1", psrc="192.168.88.1")
print(f"  构造: {pkt.summary()}")
print(f"  在 iface={conf.iface!r} 上 srp (timeout=2s) ...")
t0 = time.time()
try:
    ans, unans = srp(pkt, timeout=2, verbose=False, iface=conf.iface)
    print(f"  srp 返 (ans={len(ans)}, unans={len(unans)}), 耗时 {time.time()-t0:.2f}s")
    if ans:
        for sent, recv in ans[:3]:
            print(f"    recv: {recv.summary()}")
    else:
        print("    无回包 (unans 也为空)")
except Exception as e:
    print(f"  srp 抛异常: {type(e).__name__}: {e}")

print()
print("=== 3. 试 sendp / sr1 (更基础) ===")
try:
    t0 = time.time()
    resp = sr1(ARP(pdst="192.168.88.1"), timeout=2, verbose=False)
    print(f"  sr1 返 {resp!r}, 耗时 {time.time()-t0:.2f}s")
except Exception as e:
    print(f"  sr1 抛异常: {type(e).__name__}: {e}")

print()
print("=== 4. 试 conf.iface = 显式选 88.1 那张 ===")
# 找含 88.1 的接口
import socket
import re
target_iface = None
for name in get_if_list():
    try:
        ip = conf.iface  # 简化, 只 print 不强切
        # 用 psutil 拿 IP 不一定有, 跳过自动选
    except Exception:
        pass
print(f"  (请手动对比 ipconfig 的接口名, 让 conf.iface 选 88.1 那张)")

print()
print("=== 5. Win Npcap 服务状态 (subprocess) ===")
import subprocess
for cmd in [["sc", "query", "npcap"], ["sc", "query", "NPF"]]:
    print(f"  $ {' '.join(cmd)}")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        out = "\n".join(line for line in (r.stdout or "").splitlines()[:6])
        print(f"    {out.replace(chr(10), chr(10) + '    ')}")
    except Exception as e:
        print(f"    异常: {e}")
