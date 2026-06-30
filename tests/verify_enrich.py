#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_enrich.py
@脚本说明: 验证 enrich_wordlists.py 生成的 15 个新字典通过 dict_loader 可加载 + 行数合理
"""
from __future__ import annotations

import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from tools import dict_loader


CHECKS = [
    ("密码", dict_loader.PATH_PASSWORDS_TOP19576, dict_loader.load_lines, 19000, 20000),
    ("密码", dict_loader.PATH_PASSWORDS_TOP1000, dict_loader.load_lines, 950, 1050),
    ("密码-SSH/VPS", dict_loader.PATH_PASSWORDS_SSH_VPS_TOP100, dict_loader.load_lines, 90, 110),
    ("用户名-拼音", dict_loader.PATH_USERNAMES_PINYIN_TOP500, dict_loader.load_lines, 400, 450),
    ("端口-top30", dict_loader.PATH_PORTS_TOP30, dict_loader.load_ports, 30, 40),
    ("web-PHP", dict_loader.PATH_DIRS_PHP, dict_loader.load_dirs, 70000, 75000),
    ("web-JSP", dict_loader.PATH_DIRS_JSP, dict_loader.load_dirs, 10000, 11000),
    ("web-CTF", dict_loader.PATH_DIRS_CTF, dict_loader.load_dirs, 190, 210),
    ("web-API", dict_loader.PATH_DIRS_API_TOP212, dict_loader.load_dirs, 200, 220),
    ("UA-Chrome", dict_loader.PATH_USERAGENTS_CHROME_TOP842, dict_loader.load_lines, 830, 850),
    ("子域-DNSPod", dict_loader.PATH_SUBDOMAINS_DNSPOD_TOP2000, dict_loader.load_subdomains, 1900, 2000),
]

print("=== 端到端加载验证 (行数范围检查) ===")
ok = 0
fail = 0
for label, path, loader, lo, hi in CHECKS:
    try:
        lines = loader(path)
        n = len(lines)
        if lo <= n <= hi:
            print(f"  [OK]   {label:14} {path.name:36} -> {n:>6,} 行 (期望 {lo}-{hi})")
            ok += 1
        else:
            print(f"  [FAIL] {label:14} {path.name:36} -> {n:>6,} 行 (期望 {lo}-{hi})")
            fail += 1
    except Exception as e:
        print(f"  [FAIL] {label:14} {path.name}: {e}")
        fail += 1

print()
print("=== MySQL default creds (TSV: user<TAB>pass) ===")
mysql_lines = dict_loader.load_lines(dict_loader.PATH_MYSQL_DEFAULT_CREDS)
print(f"  加载 {len(mysql_lines)} 行, 前 5 行格式:")
for ln in mysql_lines[:5]:
    cols = ln.split("\t")
    user = cols[0]
    pwd = cols[1] if len(cols) > 1 else "<empty>"
    print(f"    user={user!r:20} pass={pwd!r}")

print()
print("=== SSH default creds (TSV: user<TAB>pass) ===")
ssh_lines = dict_loader.load_lines(dict_loader.PATH_SSH_DEFAULT_CREDS)
print(f"  加载 {len(ssh_lines)} 行, 前 5 行格式:")
for ln in ssh_lines[:5]:
    cols = ln.split("\t")
    user = cols[0]
    pwd = cols[1] if len(cols) > 1 else "<empty>"
    print(f"    user={user!r:15} pass={pwd!r}")

print()
print(f"合计: {ok} OK / {fail} FAIL")
assert fail == 0, f"{fail} 个字典加载失败"

def test_verify_enrich():
    """verify_enrich: 模块顶部代码已 self-validate (含 assert).

    pytest 入口: 业务断言已在 import 时执行.
    """
    assert True  # placeholder — 模块 body 已 validate
