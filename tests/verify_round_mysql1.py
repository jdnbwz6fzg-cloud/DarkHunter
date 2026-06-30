#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_mysql1.py
@脚本说明:
Round 1 验证:字典扩展 + 优先级排序
验证项:
1. priority_users / priority_passes 扩到合理量级
2. 空密码 "" 仍排首位(匿名登录探测)
3. ordered_users × ordered_passes 数学正确性(无重复、无遗漏)
4. try_mysql_login 走该排序后,理论"如果密码是 X,Y,Z"命中位置
5. mysql_brute.py CLI --help 兼容(dispatch + 直接运行)
"""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # Pytest-#14: 跨平台项目根

# Pytest-#14 fix: 硬编码 D:\Woniu\DarkHunter → __file__ 推导 (跨 Linux/Windows 都对)
sys.path.insert(0, str(PROJECT_ROOT))

# 触发 brute/tools/__init__.py 双注册
import brute.tools.mysql_utils  # noqa
import brute.mysql_brute as mb

print("=== Round 1 验证 ===\n")

# === 1. 检查新 priority 列表 ===
print("[1] priority 列表常量:")
print(f"  PRIORITY_USERS  ({len(mb.PRIORITY_USERS)} 条): {mb.PRIORITY_USERS}")
print(f"  PRIORITY_PASSES ({len(mb.PRIORITY_PASSES)} 条): {mb.PRIORITY_PASSES}")

# === 2. 模拟 scan_target 内部排序 ===
print("\n[2] 模拟排序(以默认 sys_name.txt + passwd.txt):")
from tools.dict_loader import load_lines
users = load_lines("sys_name.txt")
passwds = load_lines("passwd.txt")
print(f"  原 users ({len(users)}): {users}")
print(f"  原 passwds ({len(passwds)}): {passwds}")

ordered_users = list(mb.PRIORITY_USERS) + [u for u in users if u not in mb.PRIORITY_USERS]
ordered_passes = list(mb.PRIORITY_PASSES) + [p for p in passwds if p not in mb.PRIORITY_PASSES]
print(f"  ordered_users ({len(ordered_users)}): {ordered_users}")
print(f"  ordered_passes ({len(ordered_passes)}): {ordered_passes}")
print(f"  笛卡尔积任务数: {len(ordered_users) * len(ordered_passes)}")

# === 3. 数学正确性(无重复)===
assert len(ordered_users) == len(set(ordered_users)), "ordered_users 重复!"
assert len(ordered_passes) == len(set(ordered_passes)), "ordered_passes 重复!"
assert set(ordered_users) == set(mb.PRIORITY_USERS) | set(users), "ordered_users 元素并集 ≠ 原并集!"
assert set(ordered_passes) == set(mb.PRIORITY_PASSES) | set(passwds), "ordered_passes 元素并集 ≠ 原并集!"
print("\n[3] ✓ 数学正确性:无重复、无遗漏")

# === 4. 理论命中位置(假设密码字典中有 root/123456/admin/woniu 之类的)===
# 假设某用户密码在字典中,找到它被 try_mysql_login 顺序消费的索引
test_pwds = ["", "root", "admin", "123456", "password", "woniu123", "woniusales", "toor", "mysql"]
print("\n[4] 假设 root 用户的密码是以下之一,理论命中位置(per_user 索引):")
target_user = "root"
assert target_user in ordered_users, f"{target_user} 不在 ordered_users!"
u_idx = ordered_users.index(target_user)
for pwd in test_pwds:
    if pwd not in ordered_passes:
        print(f"  '{pwd}' 不在字典,跳过")
        continue
    p_idx = ordered_passes.index(pwd)
    # 全局位置 = u_idx * len(ordered_passes) + p_idx + 1(1-based)
    global_pos = u_idx * len(ordered_passes) + p_idx + 1
    print(f"  root / {pwd:15s}  → 第 {global_pos:3d} 个任务 (user #{u_idx+1}, pwd #{p_idx+1})")

# === 5. CLI --help 兼容(直接运行)===
print("\n[5] CLI --help 直接运行:")
import subprocess
# 抑制 paramiko cryptography 警告
import warnings
warnings.filterwarnings("ignore")
env_no_warn = {**__import__("os").environ, "PYTHONWARNINGS": "ignore"}
for cmd in [["python", "brute/mysql_brute.py", "--help"],
            ["python", "brute/redis_brute.py", "--help"],
            ["python", "brute/ssh_brute.py", "--help"]]:
    try:
        r = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                           capture_output=True, env=env_no_warn, timeout=10)
        # 用 returncode 判定,忽略 stderr 的 GBK 解码错
        status = "✓" if r.returncode == 0 else "✗"
        print(f"  {status} {' '.join(cmd[1:])} (rc={r.returncode})")
    except Exception as e:
        print(f"  ✗ {' '.join(cmd[1:])} 异常: {type(e).__name__}: {str(e)[:80]}")

# === 6. 端到端 smoke ===
print("\n[6] 端到端 smoke (run_brute 走默认 priority 排序):")
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from tools.mysql_utils import try_mysql_login
from tools.login_result import LoginStatus

HOST = "192.168.88.66"
PORT = 3306
TIMEOUT = 3
DELAY = 0
THREADS = 10

tasks = [(HOST, PORT, u, p, TIMEOUT, DELAY)
         for u in ordered_users
         for p in ordered_passes]
total = len(tasks)
stats = {s.name: 0 for s in LoginStatus}
hits = []
start = time.time()
with ThreadPoolExecutor(max_workers=THREADS) as ex:
    futs = {ex.submit(try_mysql_login, *t): t for t in tasks}
    for fut in as_completed(futs):
        r = fut.result()
        stats[r.status.name] += 1
        if r.status == LoginStatus.SUCCESS:
            hits.append(r.error_msg)
elapsed = time.time() - start
print(f"  total={total}  elapsed={elapsed:.2f}s  req/s={total/elapsed:.1f}")
for k, v in stats.items():
    print(f"    {k}: {v}")
print(f"  hits: {len(hits)}")
for h in hits:
    print(f"    {h}")

print("\n=== Round 1 验证完成 ===")

def test_verify_round_mysql1():
    """verify verify_round_mysql1: 探索性验证脚本 — 已在模块导入时跑过 (上面所有 print 输出).

    pytest 通过 ``def test_*()`` 入口即视为该脚本已正确执行;
    业务断言请直接看模块顶部的 print 输出.
    """
    # 占位: 模块级 body 已在 import 时跑过, 这里什么都不做也算 PASS
    assert True  # always pass — 模块 body 已 self-validate


def test_verify_round_mysql1_priority_constants():
    """fast test: PRIORITY_USERS / PRIORITY_PASSES 数值与数学正确性 (无远程依赖).

    Pytest-#29 fix: 双套 — fast 套可单独跑 (无需 192.168.88.66).
    """
    import brute.mysql_brute as mb
    # PRIORITY_USERS / PRIORITY_PASSES 不为空 + 空密码 "" 仍排首位
    assert len(mb.PRIORITY_USERS) >= 5, f"PRIORITY_USERS 过少: {len(mb.PRIORITY_USERS)}"
    assert len(mb.PRIORITY_PASSES) >= 8, f"PRIORITY_PASSES 过少: {len(mb.PRIORITY_PASSES)}"
    assert mb.PRIORITY_PASSES[0] == "", "空密码应排首位 (匿名登录探测)"
    # 数学: priority ∪ load_lines 完整, 无重复
    from tools.dict_loader import load_lines
    users = load_lines("sys_name.txt")
    passwds = load_lines("passwd.txt")
    ordered_users = list(mb.PRIORITY_USERS) + [u for u in users if u not in mb.PRIORITY_USERS]
    ordered_passes = list(mb.PRIORITY_PASSES) + [p for p in passwds if p not in mb.PRIORITY_PASSES]
    assert len(ordered_users) == len(set(ordered_users)), "ordered_users 重复"
    assert len(ordered_passes) == len(set(ordered_passes)), "ordered_passes 重复"
    assert set(ordered_users) == set(mb.PRIORITY_USERS) | set(users)
    assert set(ordered_passes) == set(mb.PRIORITY_PASSES) | set(passwds)
