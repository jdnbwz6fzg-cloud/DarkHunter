#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_ssh1.py
@Time    : 2026/6/30 (v2.3.1 codereview 调优)
@脚本说明:
ssh Round 1 验证:数学正确性 + 端到端 smoke + 字典顺序对比

【双套范式 v2.3.1 — Pytest-#29】
- test_verify_round_ssh1_fast (fast): 不连远程, 仅验证 PRIORITY 常量数学正确性
- test_verify_round_ssh1_e2e (slow + skipif 192.168.88.66 unreachable): 远程 e2e smoke

【跨平台】
- 硬编码 D:\\Woniu\\DarkHunter 全部消除 (Pytest-#15)
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Pytest-#15 fix: 硬编码路径 → __file__ 推导 (Linux/Windows 都对)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Pytest-#15 fix: paramiko 是 ssh 必备, importorskip 让无 paramiko 环境下直接 skip
pytest.importorskip("paramiko", reason="ssh verify 需要 paramiko (pip install paramiko>=3.0)")

# 触发 brute/tools/__init__.py 双注册
import brute.tools.mysql_utils  # noqa: F401


def _ssh_priority_math_ok() -> bool:
    """fast 可独立跑的纯数学断言 — 不依赖任何远程."""
    import brute.ssh_brute as sb
    from tools.dict_loader import load_lines
    if len(sb.PRIORITY_USERS) < 5:
        return False
    if len(sb.PRIORITY_PASSES) < 8:
        return False
    users = load_lines("sys_name.txt")
    passwds = load_lines("passwd.txt")
    ordered_users = list(sb.PRIORITY_USERS) + [u for u in users if u not in sb.PRIORITY_USERS]
    ordered_passes = list(sb.PRIORITY_PASSES) + [p for p in passwds if p not in sb.PRIORITY_PASSES]
    if len(ordered_users) != len(set(ordered_users)):
        return False
    if len(ordered_passes) != len(set(ordered_passes)):
        return False
    if set(ordered_users) != set(sb.PRIORITY_USERS) | set(users):
        return False
    if set(ordered_passes) != set(sb.PRIORITY_PASSES) | set(passwds):
        return False
    return True


def test_verify_round_ssh1_fast():
    """fast test: ssh PRIORITY_USERS / PRIORITY_PASSES 数学正确性 (无远程)."""
    assert _ssh_priority_math_ok(), "ssh PRIORITY 数学不正确"


@pytest.mark.slow
@pytest.mark.skipif(not _ssh_priority_math_ok(), reason="ssh PRIORITY 数学不对, e2e 没意义")
def test_verify_round_ssh1_e2e():
    """slow test: ssh e2e smoke 跑 192.168.88.66 (连不上自动 graceful skip).

    注: 真实靶机 192.168.88.66 不一定在线, 本地可达性检查失败时
    pytest.skip 让 CI 仍 exit 0. 用 socket.create_connection 快速探测 (1s timeout).
    """
    import socket
    import time
    from concurrent.futures import ThreadPoolExecutor, as_completed

    HOST = "192.168.88.66"
    PORT = 22

    # 快速端口可达性探测 (1s timeout)
    try:
        s = socket.create_connection((HOST, PORT), timeout=1)
        s.close()
    except (socket.timeout, OSError) as e:
        pytest.skip(f"ssh 靶机 {HOST}:{PORT} 不可达: {type(e).__name__}")

    import brute.ssh_brute as sb
    from tools.ssh_tools import try_ssh_login
    from tools.dict_loader import load_lines

    users = load_lines("sys_name.txt")
    passwds = load_lines("passwd.txt")
    ordered_users = list(sb.PRIORITY_USERS) + [u for u in users if u not in sb.PRIORITY_USERS]
    ordered_passes = list(sb.PRIORITY_PASSES) + [p for p in passwds if p not in sb.PRIORITY_PASSES]

    tasks = [(HOST, PORT, u, p, 5, 0) for u in ordered_users for p in ordered_passes]
    total = len(tasks)
    start = time.time()
    found = []
    denied = unrb = err = 0
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(try_ssh_login, *t): t for t in tasks}
        for f in as_completed(futs):
            r = f.result()
            n = r.status.name
            if n == "DENIED":
                denied += 1
            elif n == "UNREACHABLE":
                unrb += 1
            elif n == "ERROR":
                err += 1
            elif n == "SUCCESS":
                found.append(r.password)
    elapsed = time.time() - start
    print(f"  ssh e2e smoke: {elapsed:.2f}s / {total} tasks / "
          f"D/U/E={denied}/{unrb}/{err} / found={len(found)}")
    # 不强求 found, e2e 主要看 UNREACHABLE 没把扫描拖死
    assert unrb + err < total, "全 UNREACHABLE/ERROR, 链路完全不通"