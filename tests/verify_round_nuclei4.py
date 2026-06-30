#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei4.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 nuclei Round 4)
@脚本说明:
nuclei-brute Round 4 — 异常处理矩阵

【覆盖维度 — 8 checks (7 静态 + 1 动态)】
1) 静态: precheck_nuclei 找不到 → sys.exit(1) (跟 Round 2 一致)
2) 静态: run_nuclei_one 捕 subprocess.TimeoutExpired → 返回 ERROR (-1)
3) 静态: run_nuclei_one 捕 FileNotFoundError → 返回 ERROR (-1)
4) 静态: run_nuclei_one 捕通用 Exception → 返回 ERROR (-1)
5) 静态: 主循环 except KeyboardInterrupt → pool.shutdown(cancel_futures=True) + break
6) 静态: 主循环 except Exception → error_count++ + 错误上限停
7) 静态: build_cmd 缺 nuclei 二进制 → FileNotFoundError 抛出 (跟 precheck 兜底)
8) 动态: --nuclei-path 不存在 → exit 1 (precheck_nuclei 触发)

【跑法】
  python tests/verify_round_nuclei4.py
  # 预期: 8/8 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
NUCLEI_BRUTE = PROJECT_ROOT / "brute" / "nuclei_brute.py"
NUCLEI_UTILS = PROJECT_ROOT / "brute" / "tools" / "nuclei_utils.py"


def _run_cli(args, timeout=15):
    """跑 CLI 子进程."""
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


# === Check 1-7: 静态验证 ===

def check_precheck_exit_1() -> bool:
    """Check 1: precheck_nuclei FileNotFoundError → sys.exit(1)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "precheck_nuclei"),
        None,
    )
    assert func is not None
    func_src = ast.get_source_segment(src, func) or ""
    if "except FileNotFoundError" in func_src and "sys.exit(1)" in func_src:
        print(f"  [OK] precheck_nuclei 捕 FileNotFoundError → sys.exit(1)")
        return True
    print(f"  [FAIL] precheck_nuclei FileNotFoundError → sys.exit(1) 缺失")
    return False


def check_worker_timeout() -> bool:
    """Check 2: run_nuclei_one 捕 subprocess.TimeoutExpired → ERROR."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "except subprocess.TimeoutExpired" not in src:
        print(f"  [FAIL] run_nuclei_one 缺 TimeoutExpired 处理")
        return False
    # 后跟 return "ERROR"
    idx = src.find("except subprocess.TimeoutExpired")
    snippet = src[idx:idx + 200]
    if '"ERROR"' in snippet:
        print(f"  [OK] run_nuclei_one TimeoutExpired → ERROR")
        return True
    print(f"  [FAIL] run_nuclei_one TimeoutExpired 后未返 ERROR")
    return False


def check_worker_filenotfound() -> bool:
    """Check 3: run_nuclei_one 捕 FileNotFoundError → ERROR."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 找 run_nuclei_one 函数体内的 FileNotFoundError (跳过 precheck_nuclei 的)
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_nuclei_one"),
        None,
    )
    assert func is not None, "run_nuclei_one 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    if "except FileNotFoundError" not in func_src:
        print(f"  [FAIL] run_nuclei_one 函数体内缺 FileNotFoundError 处理")
        return False
    # 后跟 return "ERROR"
    idx = func_src.find("except FileNotFoundError")
    snippet = func_src[idx:idx + 250]
    if '"ERROR"' in snippet:
        print(f"  [OK] run_nuclei_one FileNotFoundError → ERROR")
        return True
    print(f"  [FAIL] run_nuclei_one FileNotFoundError 后未返 ERROR")
    return False


def check_worker_general_exception() -> bool:
    """Check 4: run_nuclei_one 兜底通用 Exception → ERROR."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 找 run_nuclei_one 函数体内的 except Exception (跳过主循环的)
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_nuclei_one"),
        None,
    )
    assert func is not None, "run_nuclei_one 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    idx = func_src.find("except Exception")
    if idx < 0:
        print(f"  [FAIL] run_nuclei_one 函数体内缺 except Exception 兜底")
        return False
    snippet = func_src[idx:idx + 350]
    if '"ERROR"' in snippet:
        print(f"  [OK] run_nuclei_one Exception 兜底 → ERROR")
        return True
    print(f"  [FAIL] run_nuclei_one except Exception 后未返 ERROR")
    return False


def check_keyboard_interrupt_clean() -> bool:
    """Check 5: 主循环 KeyboardInterrupt → pool.shutdown(cancel_futures=True) + break."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "except KeyboardInterrupt" in src and "pool.shutdown" in src and "cancel_futures" in src:
        print(f"  [OK] 主循环 KeyboardInterrupt → pool.shutdown(cancel_futures=True) + break")
        return True
    print(f"  [FAIL] 主循环 KeyboardInterrupt 干净关闭缺 (cancel_futures=True)")
    return False


def check_mainloop_exception_count() -> bool:
    """Check 6: 主循环 except Exception → error_count++ + 错误上限停."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 主循环 as_completed 内的 except Exception
    if "except Exception" not in src:
        print(f"  [FAIL] 主循环缺 except Exception 处理")
        return False
    # error_count += 1 在主循环 as_completed 内 (not in run_nuclei_one)
    # 找 as_completed 块
    idx = src.find("for future in as_completed(")
    if idx < 0:
        print(f"  [FAIL] as_completed 块未找到")
        return False
    block = src[idx:idx + 3000]
    if "error_count += 1" in block and "max_errors" in block:
        print(f"  [OK] 主循环 as_completed 内 error_count++ + max_errors 停")
        return True
    print(f"  [FAIL] 主循环 as_completed 内 error_count / max_errors 缺失")
    return False


def check_find_nuclei_raises() -> bool:
    """Check 7: nuclei_utils.find_nuclei 找不带时 raise FileNotFoundError."""
    src = NUCLEI_UTILS.read_text(encoding="utf-8")
    # 找 raise FileNotFoundError (兜底)
    if "raise FileNotFoundError" not in src:
        print(f"  [FAIL] find_nuclei 全找不到时缺 raise FileNotFoundError")
        return False
    # 错误消息包含 "nuclei"
    idx = src.find("raise FileNotFoundError")
    snippet = src[idx:idx + 300]
    if "nuclei" in snippet.lower():
        print(f"  [OK] find_nuclei 兜底 raise FileNotFoundError + 错误消息含 nuclei")
        return True
    print(f"  [FAIL] find_nuclei 错误消息缺 nuclei 标识")
    return False


# === 动态验证 ===

def check_dynamic_bad_nuclei_path() -> bool:
    """Check 8: --nuclei-path 不存在文件 → exit 1 (validate_args 校验)."""
    code, out, err = _run_cli([
        "-u", "http://127.0.0.1:1",
        "--nuclei-path", "D:/no/such/nuclei.exe",
    ])
    if code == 2 and "--nuclei-path 不存在" in err:
        print(f"  [OK] 动态: --nuclei-path 不存在 → exit 2 (validate_args 预检)")
        return True
    if code == 1:
        print(f"  [OK] 动态: --nuclei-path 不存在 → exit 1 (precheck_nuclei 兜底)")
        return True
    print(f"  [FAIL] 动态: --nuclei-path 不存在 退出码 {code}: {err[:200]}")
    return False


# ============================================================
# pytest 函数式入口
# ============================================================
def test_verify_round_nuclei4_exception_matrix():
    """verify_round_nuclei4: 异常处理矩阵 (8 checks)."""
    print("\n[verify_round_nuclei4 pytest] 8 checks")
    static_checks = [
        check_precheck_exit_1,
        check_worker_timeout,
        check_worker_filenotfound,
        check_worker_general_exception,
        check_keyboard_interrupt_clean,
        check_mainloop_exception_count,
        check_find_nuclei_raises,
    ]
    dynamic_checks = [
        check_dynamic_bad_nuclei_path,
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
    print("verify_round_nuclei4.py — nuclei-brute Round 4 (异常处理矩阵)")
    print("=" * 60)
    static_checks = [
        ("precheck FileNotFoundError exit 1", check_precheck_exit_1),
        ("worker TimeoutExpired → ERROR", check_worker_timeout),
        ("worker FileNotFoundError → ERROR", check_worker_filenotfound),
        ("worker Exception 兜底 → ERROR", check_worker_general_exception),
        ("Ctrl+C 干净关闭", check_keyboard_interrupt_clean),
        ("主循环 error_count + max_errors", check_mainloop_exception_count),
        ("find_nuclei raise FileNotFoundError", check_find_nuclei_raises),
    ]
    dynamic_checks = [
        ("动态: --nuclei-path 不存在", check_dynamic_bad_nuclei_path),
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)

    print("\n[静态 7 checks]")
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
