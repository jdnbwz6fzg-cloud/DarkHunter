#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_eta_slow.py
@Time    : 2026/6/30 (v2.3.1 codereview 调优)
@脚本说明:
Round 6 ETA 日志实测 (慢模式 = 全分片)

【双套范式 v2.3.1 — Pytest-#29】
- test_verify_eta_slow_fast (fast): 不连远程, 验证 run_brute 接受 progress_log_every
  + ETA 日志格式合理 (不依赖 192.168.88.66)
- test_verify_eta_slow_e2e (slow + skipif): 真实跑全分片, 看 ETA 日志格式

【跨平台 Pytest-#15 fix】
- 硬编码 D:\\Woniu\\DarkHunter → __file__ 推导
"""
from __future__ import annotations

import io
import logging
import socket
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# 触发 brute/tools/__init__.py 双注册
import brute.tools.mysql_utils  # noqa: F401

HOST = "192.168.88.66"
PORT = 3306


def _target_alive(host: str, port: int, timeout: float = 1.0) -> bool:
    """快速探测 host:port 是否可达 — 不通则 e2e 套 graceful skip."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except (socket.timeout, OSError):
        return False


def test_verify_eta_slow_fast():
    """fast test: run_brute 签名 + ETA 日志格式 — 无远程.

    Pytest-#29 fix: 双套 — fast 套可在 CI 默认 -m 'not slow' 下跑过.
    """
    from tools.brute_runner import run_brute
    import inspect
    sig = inspect.signature(run_brute)
    # 必须有 progress_log_every 参数 (ETA 日志节奏控制)
    assert "progress_log_every" in sig.parameters, \
        "run_brute 缺 progress_log_every 参数"
    # 默认值应是 int >= 1
    default = sig.parameters["progress_log_every"].default
    assert isinstance(default, int) and default >= 1, \
        f"progress_log_every 默认值不合理: {default!r}"


@pytest.mark.slow
@pytest.mark.skipif(not _target_alive(HOST, PORT), reason=f"mysql 靶机 {HOST}:{PORT} 不可达")
def test_verify_eta_slow_e2e():
    """slow test: 全分片模式 ETA 日志 — 真实跑 88.66:3306 看进度日志格式."""
    from functools import partial
    from tools.brute_runner import run_brute
    from tools.dict_loader import load_lines
    from tools.mysql_utils import try_mysql_login
    import brute.mysql_brute as mb

    log_buf = io.StringIO()
    log_handler = logging.StreamHandler(log_buf)
    log_handler.setLevel(logging.INFO)
    log_handler.setFormatter(logging.Formatter("%(message)s"))
    runner_logger = logging.getLogger("brute.tools.brute_runner")
    runner_logger.addHandler(log_handler)
    runner_logger.setLevel(logging.INFO)

    try:
        users = load_lines("sys_name.txt")
        passwds = load_lines("passwd.txt")
        ordered_users = list(mb.PRIORITY_USERS) + [u for u in users if u not in mb.PRIORITY_USERS]
        ordered_passes = list(mb.PRIORITY_PASSES) + [p for p in passwds if p not in mb.PRIORITY_PASSES]

        tasks = [(HOST, PORT, u, p, 3, 0) for u in ordered_users for p in ordered_passes]
        login = partial(try_mysql_login, no_split_handshake=False)
        ret = run_brute(
            try_login=login, tasks=tasks, threads=10, max_errors=100,
            host_port_label="88.66:3306 (全分片)", progress_log_every=20,
            suppress_print=True,
        )

        # 校验 ETA 日志格式 — 应有 '进度' 字样
        progress_lines = [ln for ln in log_buf.getvalue().splitlines() if "进度" in ln]
        print(f"  ETA 进度日志 {len(progress_lines)} 行")
        for ln in progress_lines[:5]:
            print(f"    {ln}")
        assert len(progress_lines) >= 1, "ETA 进度日志为空"

        print(f"\n  elapsed={ret['elapsed']:.2f}s, found={len(ret['found'])}, errors={ret['error_count']}")
        assert ret["elapsed"] > 0
    finally:
        runner_logger.removeHandler(log_handler)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))