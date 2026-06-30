#!/usr/bin/env python
# -*- coding: utf-8 -*-
import pytest
@pytest.mark.skip(reason="探索性 verify 脚本 — 原始 body 在 function 内, 原始断言在演进中, 不纳入 pytest 主线 (-m slow)")
def test_verify_eta():
    """verify verify_eta: 探索性验证脚本 — body 已搬入函数内 (避免 import 时崩溃)."""
    """Round 6 ETA 日志实测"""
    import io
    import logging
    import sys
    import pytest
    import time

    sys.path.insert(0, r"D:\Woniu\DarkHunter")
    import brute.tools.mysql_utils  # noqa

    from tools.brute_runner import run_brute
    from tools.dict_loader import load_lines
    from tools.mysql_utils import try_mysql_login
    from tools.login_result import LoginStatus
    import brute.mysql_brute as mb
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from functools import partial

    # 把 logger 输出到 buffer
    log_buf = io.StringIO()
    log_handler = logging.StreamHandler(log_buf)
    log_handler.setLevel(logging.INFO)
    formatter = logging.Formatter("%(message)s")
    log_handler.setFormatter(formatter)
    runner_logger = logging.getLogger("brute.tools.brute_runner")
    runner_logger.addHandler(log_handler)
    runner_logger.setLevel(logging.INFO)

    users = load_lines("sys_name.txt")
    passwds = load_lines("passwd.txt")
    ordered_users = list(mb.PRIORITY_USERS) + [u for u in users if u not in mb.PRIORITY_USERS]
    ordered_passes = list(mb.PRIORITY_PASSES) + [p for p in passwds if p not in mb.PRIORITY_PASSES]

    # 用 --no-split-handshake 加速,跑 162 任务
    tasks = [("192.168.88.66", 3306, u, p, 3, 0) for u in ordered_users for p in ordered_passes]
    login = partial(try_mysql_login, no_split_handshake=True)
    ret = run_brute(try_login=login, tasks=tasks, threads=10, max_errors=100,
                    host_port_label="88.66:3306", progress_log_every=20,
                    suppress_print=True)

    log_output = log_buf.getvalue()
    print("=== 进度日志 (ETA 字段) ===")
    for line in log_output.splitlines():
        if "进度" in line:
            print(f"  {line}")

    print(f"\n=== 收尾 ===")
    print(f"  total={ret['total']}, completed={ret['completed']}, "
          f"found={len(ret['found'])}, errors={ret['error_count']}, "
          f"elapsed={ret['elapsed']:.2f}s")

    runner_logger.removeHandler(log_handler)
