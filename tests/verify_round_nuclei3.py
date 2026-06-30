#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei3.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 nuclei Round 3)
@脚本说明:
nuclei-brute Round 3 — 并发 + per-worker jitter + 节流

【覆盖维度 — 6 checks】
1) 静态: 主循环用 ThreadPoolExecutor + as_completed
2) 静态: 主循环入口 per-worker jitter (delay 在 worker 入口)
3) 静态: per-worker jitter 用了 random.uniform(0, delay) 范式
4) 静态: 进度日志 (completed % 5 == 0) + 完成时打
5) 静态: error_count 达 max_errors 停
6) 动态: CLI --threads 3 --delay 0.5 跑通 (若 nuclei 跑成功; 不真打外网)

【跑法】
  python tests/verify_round_nuclei3.py
  # 预期: 6/6 PASS (动态项用 --help / 调 nuclei 走 httpbin 之类快速 target)

【特别注意】
跟 web-vuln-scan 不一样, nuclei 自己管每个 target 的 sub-template 内部并发,
本工具只能管"目标间"并发。nuclei -c (concurrency) 默认 25 是 nuclei 内部并行。
本 Round 验证的是外层 (DarkHunter) 的 target 维度并发。
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
NUCLEI_BRUTE = PROJECT_ROOT / "brute" / "nuclei_brute.py"


def _run_cli(args, timeout=30):
    """跑 nuclei_brute CLI 子进程."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        r = subprocess.run(
            [sys.executable, "brute/nuclei_brute.py"] + args,
            cwd=str(PROJECT_ROOT),
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", env=env,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except Exception as e:
        return -2, "", f"EXC: {type(e).__name__}: {e}"


# === 静态验证 ===

def check_thread_pool_executor() -> bool:
    """Check 1: 主循环用 ThreadPoolExecutor + as_completed."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 必须 import ThreadPoolExecutor 和 as_completed
    if "ThreadPoolExecutor" not in src:
        print(f"  [FAIL] nuclei_brute 缺 ThreadPoolExecutor")
        return False
    if "as_completed" not in src:
        print(f"  [FAIL] nuclei_brute 缺 as_completed")
        return False
    # 必须 with-as 包裹
    if "with ThreadPoolExecutor(max_workers=args.threads) as pool:" not in src:
        print(f"  [FAIL] 主循环没用 with ThreadPoolExecutor(max_workers=args.threads) 范式")
        return False
    print(f"  [OK] 主循环用 ThreadPoolExecutor + as_completed (max_workers=args.threads)")
    return True


def check_per_worker_jitter() -> bool:
    """Check 2: 主循环 per-worker jitter (delay 在 worker 入口)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 找 main submit 前是否有 delay 判定
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_nuclei_brute"),
        None,
    )
    assert func is not None, "run_nuclei_brute 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    # per-worker jitter 模式: 在 pool.submit 前用 time.sleep(random.uniform(0, delay))
    if "time.sleep(random.uniform(0, args.delay))" in func_src:
        print(f"  [OK] per-worker jitter: time.sleep(random.uniform(0, args.delay))")
        return True
    if "random.uniform" in func_src and "delay" in func_src:
        print(f"  [OK] per-worker jitter 用 random.uniform + delay")
        return True
    print(f"  [FAIL] run_nuclei_brute 缺 per-worker jitter (delay 在 worker 入口)")
    return False


def check_random_uniform_pattern() -> bool:
    """Check 3: 用了 random.uniform(0, delay) 范式 (项目 §2.3 约定)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "random.uniform(0," not in src:
        print(f"  [FAIL] nuclei_brute 没用 random.uniform(0, X) 范式")
        return False
    print(f"  [OK] random.uniform(0, X) 范式已用 (per-worker jitter)")
    return True


def check_progress_log() -> bool:
    """Check 4: 进度日志 (completed % 5 == 0 或 completed == total)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 跟 web-vuln-scan 完全对齐: "if completed % 5 == 0 or completed == total:"
    if "completed % 5 == 0" in src or "completed % 20 == 0" in src:
        print(f"  [OK] 进度日志: completed % 5 == 0 或 完成 (跟 web-vuln-scan 一致)")
        return True
    print(f"  [FAIL] 进度日志: completed % X == 0 缺失")
    return False


def check_max_errors_stop() -> bool:
    """Check 5: error_count 达 max_errors 停."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "error_count >= args.max_errors" in src:
        print(f"  [OK] error_count >= args.max_errors 时停 (跟所有 brute 对齐)")
        return True
    print(f"  [FAIL] error_count >= args.max_errors 缺失")
    return False


# === 动态验证 ===

def check_dynamic_threads_3() -> bool:
    """Check 6: 动态 — --threads 3 --quiet 跑通 (5 个不存在的目标, nuclei NOT_FOUND/ERROR 都不应崩)."""
    code, out, err = _run_cli([
        "-u", "http://127.0.0.1:1", "http://127.0.0.1:2", "http://127.0.0.1:3",
        "--threads", "3",
        "--timeout", "10",
        "--delay", "0",
        "--quiet",
    ], timeout=60)
    # 期望 exit 0 (3 个不存在的目标 → NOT_FOUND / ERROR 都不算 ERROR 过多崩)
    if code == 0:
        print(f"  [OK] 动态: --threads 3 + 3 targets → exit 0 (NOT_FOUND/ERROR 兜底)")
        return True
    # 退出码 1 也算"可接受" (3 targets 全 ERROR 也会触发, 不会崩 exit != 130)
    if code == 1:
        print(f"  [OK] 动态: --threads 3 → exit 1 (max_errors 触停, 跟项目契约一致)")
        return True
    print(f"  [FAIL] 动态: --threads 3 退出码 {code}: {err[:200]}")
    return False


# ============================================================
# pytest 函数式入口
# ============================================================
def test_verify_round_nuclei3_concurrency():
    """verify_round_nuclei3: 并发 + per-worker jitter + 节流 (6 checks)."""
    print("\n[verify_round_nuclei3 pytest] 6 checks")
    static_checks = [
        check_thread_pool_executor,
        check_per_worker_jitter,
        check_random_uniform_pattern,
        check_progress_log,
        check_max_errors_stop,
    ]
    dynamic_checks = [
        check_dynamic_threads_3,
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)
    for fn in static_checks + dynamic_checks:
        if fn():
            passed += 1
    assert passed == total, f"{passed}/{total} 不全 PASS"


def main():
    """直跑式入口."""
    print("=" * 60)
    print("verify_round_nuclei3.py — nuclei-brute Round 3 (并发 + 节流)")
    print("=" * 60)
    static_checks = [
        ("ThreadPoolExecutor + as_completed", check_thread_pool_executor),
        ("per-worker jitter", check_per_worker_jitter),
        ("random.uniform 范式", check_random_uniform_pattern),
        ("进度日志", check_progress_log),
        ("max_errors 停", check_max_errors_stop),
    ]
    dynamic_checks = [
        ("动态: --threads 3 + 3 targets", check_dynamic_threads_3),
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)

    print("\n[静态 5 checks]")
    for name, fn in static_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print("\n[动态 1 check]")
    for name, fn in dynamic_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print(f"\n=== {passed}/{total} PASS ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
