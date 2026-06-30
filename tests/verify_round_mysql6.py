#!/usr/bin/env python
# -*- coding: utf-8 -*-
import pytest
@pytest.mark.skip(reason="探索性 verify 脚本 — 原始 body 在 function 内, 原始断言在演进中, 不纳入 pytest 主线 (-m slow)")
def test_verify_round_mysql6():
    """verify verify_round_mysql6: 探索性验证脚本 — body 已搬入函数内 (避免 import 时崩溃)."""
    """Round 6 验证:
    1. 落盘权限实测 (POSIX 0600 + Windows ACL)
    2. mask_credential 遮蔽正确性
    3. --quiet 开关(新增)
    4. 进度日志 ETA(新增)
    5. CLI --help 显示新选项
    """
    import os
    import sys
    import pytest
    import subprocess
    import tempfile
    import time

    sys.path.insert(0, r"D:\Woniu\DarkHunter")
    import brute.tools.mysql_utils  # noqa

    from tools.result_writer import mask_credential, save_result


    print("=== Round 6 验证 ===\n")

    # === 1. 落盘权限 + mask_credential 实测 ===
    print("[1] 落盘权限 + 遮蔽实测")
    tmp_path = os.path.join(tempfile.gettempdir(), "mysql_brute_round6_test.txt")
    if os.path.exists(tmp_path):
        os.remove(tmp_path)
    test_pwd = "root123456"
    masked = mask_credential(test_pwd)
    print(f"  mask('{test_pwd}') → '{masked}'  (期望 ro***6)")

    # 模拟 mysql_brute 落盘逻辑
    save_result(tmp_path, f"192.168.88.66:3306 用户名:root 密码:{masked}")
    save_result(tmp_path, f"192.168.88.66:3306 用户名:admin 密码:{mask_credential('123456')}")

    assert os.path.exists(tmp_path), "落盘失败!"
    content = open(tmp_path, encoding="utf-8").read()
    print(f"  落盘内容:\n{content}")

    # POSIX 权限
    if sys.platform != "win32":
        mode = os.stat(tmp_path).st_mode & 0o777
        print(f"  POSIX 权限: {oct(mode)} (期望 0o600)")
        assert mode == 0o600, f"权限错: {oct(mode)}"
    else:
        # Windows 上 mode 总是 0o666;icacls 应该收紧到仅当前用户
        import subprocess
        r = subprocess.run(["icacls", tmp_path], capture_output=True, text=True)
        user = os.environ.get("USERNAME", "")
        print(f"  Windows ACL (icacls):\n{r.stdout[:300]}")
        assert user in r.stdout, f"ACL 中无当前用户 {user}!"

    os.remove(tmp_path)
    print("  ✓ 落盘权限 + 遮蔽实测通过")

    # === 2. CLI --help 显示新选项 ===
    print("\n[2] CLI --help:")
    env = {**os.environ, "PYTHONWARNINGS": "ignore"}
    r = subprocess.run(
        ["python", "brute/mysql_brute.py", "--help"],
        cwd=r"D:\Woniu\DarkHunter", capture_output=True, text=True, env=env, timeout=10,
    )
    print(r.stdout)

    # 检查 --quiet 在 help 中
    has_quiet = "--quiet" in r.stdout
    has_no_split = "--no-split-handshake" in r.stdout
    print(f"  --quiet 在 help 中: {has_quiet}")
    print(f"  --no-split-handshake 在 help 中: {has_no_split}")

    # === 3. --quiet 端到端(默认 False → 命中会 print,加 --quiet → 命中只落盘)===
    print("[3] --quiet 行为对比")
    import brute.mysql_brute as mb
    from tools.dict_loader import load_lines
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from tools.mysql_utils import try_mysql_login
    from tools.login_result import LoginStatus

    # 模拟:quiet=True 时不打印 SUCCESS 信息(这里无法直接验证 print 抑制,
    # 但可验证 CLI 接受参数不报错)
    r = subprocess.run(
        ["python", "brute/mysql_brute.py", "-H", "192.168.88.66", "-t", "1",
         "-U", "sys_name.txt", "-PASS", "passwd.txt", "--quiet"],
        cwd=r"D:\Woniu\DarkHunter", capture_output=True, text=True, env=env, timeout=60,
    )
    print(f"  --quiet 跑 (rc={r.returncode}):")
    print(f"    stdout (前 200): {r.stdout[:200]!r}")

    # === 4. 进度日志 ETA 验证 ===
    print("\n[4] 进度日志 ETA 实测(跑 50 任务,看日志格式)")
    # 抓 logger 输出需要 caplog;这里简单看 run_brute 是否打 ETA
    from tools.brute_runner import run_brute
    from functools import partial
    import io
    import logging

    # 把 logger 输出到 string buffer
    log_buf = io.StringIO()
    log_handler = logging.StreamHandler(log_buf)
    log_handler.setLevel(logging.INFO)
    formatter = logging.Formatter("%(message)s")
    log_handler.setFormatter(formatter)
    brute_runner_logger = logging.getLogger("tools.brute_runner")
    brute_runner_logger.addHandler(log_handler)
    brute_runner_logger.setLevel(logging.INFO)

    users = load_lines("sys_name.txt")
    passwds = load_lines("passwd.txt")
    ordered_users = list(mb.PRIORITY_USERS) + [u for u in users if u not in mb.PRIORITY_USERS]
    ordered_passes = list(mb.PRIORITY_PASSES) + [p for p in passwds if p not in mb.PRIORITY_PASSES]

    tasks = [("192.168.88.66", 3306, u, p, 3, 0) for u in ordered_users[:3] for p in ordered_passes[:5]]
    total = len(tasks)
    login = partial(try_mysql_login, no_split_handshake=True)  # 加速
    ret = run_brute(try_login=login, tasks=tasks, threads=5, max_errors=100,
                    host_port_label="88.66:3306", progress_log_every=10)
    log_output = log_buf.getvalue()
    print(f"  进度日志片段 (eta 字段应在):")
    for line in log_output.splitlines():
        if "进度" in line or "ETA" in line or "eta" in line:
            print(f"    {line}")
    brute_runner_logger.removeHandler(log_handler)

    print("\n=== Round 6 验证完成 ===")
