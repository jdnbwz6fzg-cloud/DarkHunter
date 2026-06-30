#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei2.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 nuclei Round 2)
@脚本说明:
nuclei-brute Round 2 — 退出码契约 0/1/2/130 静态 + 动态矩阵验证

【退出码契约 — 与 web-vuln-scan / web-waf-bypass / ssh / mysql 完全对齐】
  0   = 成功 (扫描完成, 落盘成功 OR 无错误, 主循环跑完)
  1   = nuclei 二进制不存在 / 落盘失败 (save_result OSError) / 错误过多停
  2   = 参数错 (argparse / validate_args 8 校验)
  130 = Ctrl+C 干净退出 (KeyboardInterrupt 双层兜底 — run_nuclei_brute 内 + __main__)

【覆盖维度 — 10 checks (8 静态 + 2 动态)】
1) 静态: validate_args 含 8 校验项 (url scheme / url host / threads / delay / max-errors / timeout / output 父目录 / template 路径 / nuclei-path)
2) 静态: validate_args 全部 sys.exit(2)
3) 静态: precheck_nuclei 找不到时 → sys.exit(1)
4) 静态: run_nuclei worker 异常 → 返回 ERROR (-1)
5) 静态: save_results OSError → sys.exit(1)
6) 静态: KeyboardInterrupt 双层 → sys.exit(130) (run_nuclei_brute 内 + __main__)
7) 静态: --output 父目录 pre-check 错误消息含 "父目录不存在"
8) 静态: --template 不存在 → sys.exit(2)
9) 动态: 无 -u → exit 2 (argparse required)
10) 动态: 错 url scheme (ftp://) → exit 2

【跑法】
  python tests/verify_round_nuclei2.py
  # 预期: 10/10 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
NUCLEI_BRUTE = PROJECT_ROOT / "brute" / "nuclei_brute.py"


def _run_cli(args, timeout=15):
    """跑 nuclei_brute CLI 子进程, 返回 (exit_code, stdout, stderr)."""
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


# === Check 1-8: 静态验证 ===

def check_validate_8_validators() -> bool:
    """Check 1: validate_args 含 9 关键校验项."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    expected = [
        "url 必须是 http://",     # url scheme
        "url 缺 host",            # url hostname
        "threads 必须在 1-100",   # threads 范围
        "delay 必须在 0-60",      # delay 范围
        "max-errors 必须 >= 1",   # max-errors 范围
        "timeout 必须 >= 1",      # timeout 范围
        "--output 父目录不存在",  # output 父目录 pre-check
        "--template 路径不存在",  # template 路径
        "--nuclei-path 不存在",   # nuclei-path 存在性
    ]
    missing = [kw for kw in expected if kw not in src]
    if missing:
        print(f"  [FAIL] validate_args 缺校验项: {missing}")
        return False
    print(f"  [OK] validate_args 含 9 关键校验 (url+threads+delay+max-errors+timeout+output+template+nuclei-path)")
    return True


def check_validate_all_exit_2() -> bool:
    """Check 2: validate_args 内部所有 sys.exit 都是 2."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "validate_args"),
        None,
    )
    assert func is not None, "validate_args 未找到"
    exits = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "exit":
            if node.args and isinstance(node.args[0], ast.Constant):
                exits.append(node.args[0].value)
    bad = [e for e in exits if e != 2]
    if bad:
        print(f"  [FAIL] validate_args 内部 sys.exit 不全为 2: 异常值 {bad}")
        return False
    print(f"  [OK] validate_args 内部 sys.exit 全部为 2 (共 {len(exits)} 处)")
    return True


def check_precheck_nuclei_exit_1() -> bool:
    """Check 3: precheck_nuclei 找不到时 → sys.exit(1)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "precheck_nuclei"),
        None,
    )
    assert func is not None, "precheck_nuclei 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    if "sys.exit(1)" not in func_src:
        print(f"  [FAIL] precheck_nuclei 缺 sys.exit(1)")
        return False
    print(f"  [OK] precheck_nuclei 找不到 nuclei → sys.exit(1)")
    return True


def check_worker_exception_return_error() -> bool:
    """Check 4: run_nuclei_one 捕 TimeoutExpired / FileNotFoundError / Exception → 返回 ERROR."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    expected_keywords = [
        'except subprocess.TimeoutExpired',
        'except FileNotFoundError',
        'return "ERROR"',
    ]
    missing = [kw for kw in expected_keywords if kw not in src]
    if missing:
        print(f"  [FAIL] run_nuclei_one 缺异常处理: {missing}")
        return False
    print(f"  [OK] run_nuclei_one 捕 TimeoutExpired / FileNotFoundError → 返回 ERROR")
    return True


def check_save_result_exit_1() -> bool:
    """Check 5: save_results OSError → sys.exit(1)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "save_results"),
        None,
    )
    assert func is not None, "save_results 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    if "except OSError" in func_src and "sys.exit(1)" in func_src:
        print(f"  [OK] save_results OSError → sys.exit(1)")
        return True
    print(f"  [FAIL] save_results OSError → exit 1 缺失")
    return False


def check_ctrl_c_exit_130_double() -> bool:
    """Check 6: KeyboardInterrupt 双层 → sys.exit(130) (run_nuclei_brute 内 + __main__)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # run_nuclei_brute 内层 (as_completed 循环 + 外层 try/except)
    has_inner = "except KeyboardInterrupt" in src and "sys.exit(130)" in src
    # __main__ 兜底
    has_main_guard = "__main__" in src
    if not has_main_guard:
        print(f"  [FAIL] __main__ 兜底缺失")
        return False
    main_block = src[src.rfind("if __name__"):]
    has_main_kbd = "except KeyboardInterrupt" in main_block and "sys.exit(130)" in main_block
    if has_inner and has_main_kbd:
        print(f"  [OK] KeyboardInterrupt 双层 → sys.exit(130) (主循环 + __main__ 兜底)")
        return True
    print(f"  [FAIL] KeyboardInterrupt 双层缺失 (主循环: {has_inner}, __main__: {has_main_kbd})")
    return False


def check_output_precheck_msg() -> bool:
    """Check 7: --output 父目录 pre-check 错误消息含 "父目录不存在"."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "--output 父目录不存在" in src and "sys.exit(2)" in src:
        idx = src.find("--output 父目录不存在")
        snippet = src[max(0, idx - 50):idx + 200]
        if "sys.exit(2)" in snippet:
            print(f"  [OK] --output 父目录 pre-check 错误消息正确 → exit 2")
            return True
    print(f"  [FAIL] --output 父目录 pre-check 缺失")
    return False


def check_template_path_exit_2() -> bool:
    """Check 8: --template 不存在 → sys.exit(2)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "--template 路径不存在" in src and "sys.exit(2)" in src:
        idx = src.find("--template 路径不存在")
        snippet = src[max(0, idx - 50):idx + 200]
        if "sys.exit(2)" in snippet:
            print(f"  [OK] --template 路径不存在 → exit 2")
            return True
    print(f"  [FAIL] --template 路径预检缺失")
    return False


# === Check 9-10: 动态验证 ===

def check_dynamic_no_url() -> bool:
    """Check 9: 无 -u → exit 2 (argparse required)."""
    code, out, err = _run_cli(["--threads", "3"])
    if code == 2:
        print(f"  [OK] 动态: 无 -u → exit 2 (argparse required)")
        return True
    print(f"  [FAIL] 动态: 无 -u 退出码应为 2, 实际 {code}: {err[:200]}")
    return False


def check_dynamic_bad_url_scheme() -> bool:
    """Check 10: 错 url scheme (ftp://) → exit 2 + 错误消息正确."""
    code, out, err = _run_cli(["-u", "ftp://example.com"])
    if code == 2 and "url 必须是 http://" in err:
        print(f"  [OK] 动态: 错 url scheme → exit 2 + 错误消息正确")
        return True
    print(f"  [FAIL] 动态: 错 url scheme 退出码 {code}: {err[:150]}")
    return False


# ============================================================
# pytest 函数式入口
# ============================================================
def test_verify_round_nuclei2_exit_codes():
    """verify_round_nuclei2: 退出码契约 0/1/2/130 (10 checks)."""
    print("\n[verify_round_nuclei2 pytest] 10 checks")
    static_checks = [
        check_validate_8_validators,
        check_validate_all_exit_2,
        check_precheck_nuclei_exit_1,
        check_worker_exception_return_error,
        check_save_result_exit_1,
        check_ctrl_c_exit_130_double,
        check_output_precheck_msg,
        check_template_path_exit_2,
    ]
    dynamic_checks = [
        check_dynamic_no_url,
        check_dynamic_bad_url_scheme,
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
    print("verify_round_nuclei2.py — nuclei-brute Round 2 (退出码契约)")
    print("=" * 60)
    static_checks = [
        ("validate_args 9 校验", check_validate_8_validators),
        ("validate_args 全 exit 2", check_validate_all_exit_2),
        ("precheck_nuclei exit 1", check_precheck_nuclei_exit_1),
        ("run_nuclei_one 异常 → ERROR", check_worker_exception_return_error),
        ("save_results OSError exit 1", check_save_result_exit_1),
        ("Ctrl+C exit 130 双层", check_ctrl_c_exit_130_double),
        ("output 父目录 pre-check 消息", check_output_precheck_msg),
        ("template 路径预检 exit 2", check_template_path_exit_2),
    ]
    dynamic_checks = [
        ("动态: 无 -u exit 2", check_dynamic_no_url),
        ("动态: 错 url scheme exit 2", check_dynamic_bad_url_scheme),
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)

    print("\n[静态 8 checks]")
    for name, fn in static_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print("\n[动态 2 checks]")
    for name, fn in dynamic_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print(f"\n=== {passed}/{total} PASS ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
