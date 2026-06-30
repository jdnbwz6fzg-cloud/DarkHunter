#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""临时诊断脚本: 在当前 PowerShell 启的 Python 进程里查 admin token.

跑法 (在你那个 S-1-16-12288 High shell 里):
    python tests\\_diag_admin.py

会打印:
  - IsUserAnAdmin (旧 API, 只查组)
  - _is_admin() (新 API, 查 token elevation)
  - check_runtime (综合, 含 Npcap)
  - 若失败会带 gle= 错误码

不要 git 跟踪. 用完即可删.
"""
import sys
sys.path.insert(0, r"D:\Woniu\DarkHunter")
import recon.tools  # 触发 recon/tools/__init__.py 动态加载
from tools.scapy_compat import (
    _is_admin, _is_admin_last_err, _has_npcap, _has_npcap_last_err,
    check_runtime, reset_cache, is_available, get_version,
)
import ctypes

print("=== 1. scapy 包 ===")
print("  is_available:    ", is_available())
print("  get_version:     ", get_version())

print()
print("=== 2. IsUserAnAdmin (旧 API, 只查 Administrators 组) ===")
try:
    print("  IsUserAnAdmin:   ", bool(ctypes.windll.shell32.IsUserAnAdmin()))
except Exception as e:
    print("  exception:       ", type(e).__name__, e)

print()
print("=== 3. _is_admin (新 API, 查 token elevation) ===")
reset_cache()
print("  _is_admin():           ", _is_admin())
print("  _is_admin_last_err():  ", repr(_is_admin_last_err()))

print()
print("=== 4. _has_npcap ===")
reset_cache()
print("  _has_npcap():          ", _has_npcap())
print("  _has_npcap_last_err(): ", repr(_has_npcap_last_err()))

print()
print("=== 5. check_runtime 综合 ===")
reset_cache()
ok, err = check_runtime(require_l2=True)
print("  check_runtime(L2):     ", ok)
print("  err:                   ", err)
