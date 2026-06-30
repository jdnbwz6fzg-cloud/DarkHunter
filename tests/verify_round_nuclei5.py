#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei5.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 nuclei Round 5)
@脚本说明:
nuclei-brute Round 5 — 4 件套 + GBK 兜底

【覆盖维度 — 7 checks (6 静态 + 1 动态)】
1) 静态: _ensure_stderr_handler 调用存在 (Windows GBK 兜底)
2) 静态: configure_root_logger 调用存在 (5 件套之 dispatch 兼容)
3) 静态: -v flag → set_log_level(verbose=True) 设 INFO
4) 静态: --quiet flag → set_log_level(quiet=True) 设 CRITICAL
5) 静态: --no-color flag → env_disables_color() + os.environ DARKHUNTER_NO_COLOR
6) 静态: 落盘用 save_result (POSIX 0600 + Win icacls)
7) 动态: NO_COLOR=1 环境变量跑通 (防 GBK 编码错)

【跑法】
  python tests/verify_round_nuclei5.py
  # 预期: 7/7 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
NUCLEI_BRUTE = PROJECT_ROOT / "brute" / "nuclei_brute.py"


def _run_cli(args, timeout=20, env_override=None):
    """跑 CLI 子进程, 支持 env 覆盖 (防 GBK)."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if env_override:
        env.update(env_override)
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

def check_stderr_handler() -> bool:
    """Check 1: _ensure_stderr_handler 顶层调用 (Windows GBK 兜底)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "def _ensure_stderr_handler" not in src:
        print(f"  [FAIL] nuclei_brute 缺 _ensure_stderr_handler")
        return False
    # 顶层调用
    if "sys.stdout.reconfigure(encoding=" not in src:
        print(f"  [FAIL] nuclei_brute 缺 stdout.reconfigure(encoding='utf-8')")
        return False
    if "sys.stderr.reconfigure(encoding=" not in src:
        print(f"  [FAIL] nuclei_brute 缺 stderr.reconfigure(encoding='utf-8')")
        return False
    print(f"  [OK] _ensure_stderr_handler + 顶层调用 (Windows GBK 兜底)")
    return True


def check_configure_root_logger() -> bool:
    """Check 2: configure_root_logger 调用 (5 件套之 dispatch 兼容)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "from darkhunter.logging_setup import configure_root_logger" not in src:
        print(f"  [FAIL] 缺 from darkhunter.logging_setup import configure_root_logger")
        return False
    if "configure_root_logger()" not in src:
        print(f"  [FAIL] 缺 configure_root_logger() 顶层调用")
        return False
    print(f"  [OK] configure_root_logger 顶层调用 (跟 ssh/mysql/web 对齐)")
    return True


def check_v_quiet_log_levels() -> bool:
    """Check 3: set_log_level 同时处理 -v (INFO) 和 --quiet (CRITICAL)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 找 set_log_level 函数
    if "def set_log_level" not in src:
        print(f"  [FAIL] 缺 set_log_level 函数")
        return False
    # 函数体内必须有 3 个分支: quiet / verbose / default
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "set_log_level"),
        None,
    )
    assert func is not None
    func_src = ast.get_source_segment(src, func) or ""
    if "logging.CRITICAL" not in func_src:
        print(f"  [FAIL] set_log_level 缺 CRITICAL 分支 (--quiet)")
        return False
    if "logging.INFO" not in func_src:
        print(f"  [FAIL] set_log_level 缺 INFO 分支 (-v)")
        return False
    if "logging.WARNING" not in func_src:
        print(f"  [FAIL] set_log_level 缺 WARNING 默认分支")
        return False
    print(f"  [OK] set_log_level 三分支: quiet=CRITICAL / -v=INFO / default=WARNING")
    return True


def check_v_quiet_flags() -> bool:
    """Check 4: -v / --quiet / --no-color 三个 flag 都注册."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    flags_missing = []
    if '"-v"' not in src:
        flags_missing.append("-v")
    if '"--quiet"' not in src:
        flags_missing.append("--quiet")
    if '"--no-color"' not in src:
        flags_missing.append("--no-color")
    if flags_missing:
        print(f"  [FAIL] 缺 flag: {flags_missing}")
        return False
    print(f"  [OK] -v / --quiet / --no-color 三个 flag 都注册")
    return True


def check_no_color_env() -> bool:
    """Check 5: --no-color 默认值走 env_disables_color() + DARKHUNTER_NO_COLOR."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "env_disables_color()" not in src:
        print(f"  [FAIL] --no-color default 没用 env_disables_color()")
        return False
    if "DARKHUNTER_NO_COLOR" not in src:
        print(f"  [FAIL] --no-color default 没用 DARKHUNTER_NO_COLOR 环境变量")
        return False
    print(f"  [OK] --no-color 走 env_disables_color() + DARKHUNTER_NO_COLOR 双兜底")
    return True


def check_save_result_used() -> bool:
    """Check 6: 落盘走 save_result (POSIX 0600 + Win icacls)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "from tools.result_writer import save_result" not in src:
        print(f"  [FAIL] 缺 from tools.result_writer import save_result")
        return False
    # save_results 函数体调用 save_result
    if "save_result(output" not in src and "save_result(result" not in src:
        # 走通用模式
        if "save_result(output, content)" not in src:
            print(f"  [FAIL] save_results 函数体没调 save_result(...)")
            return False
    print(f"  [OK] 落盘走 save_result (POSIX 0600 / Win icacls 收紧)")
    return True


# === 动态验证 ===

def check_dynamic_no_color_env() -> bool:
    """Check 7: NO_COLOR=1 + 短流程跑通 (防 GBK 编码错, 跑 -h 也算)."""
    code, out, err = _run_cli(
        ["-h"],
        env_override={"NO_COLOR": "1"},
    )
    # -h 不可能崩; 即便 set_enabled(False) 也不会改 -h 输出
    if code == 0:
        print(f"  [OK] 动态: NO_COLOR=1 + -h 跑通 (防 GBK)")
        return True
    print(f"  [FAIL] 动态: NO_COLOR=1 退出码 {code}: {err[:200]}")
    return False


# ============================================================
# pytest 函数式入口
# ============================================================
def test_verify_round_nuclei5_4件套_gbk():
    """verify_round_nuclei5: 4 件套 + GBK 兜底 (7 checks)."""
    print("\n[verify_round_nuclei5 pytest] 7 checks")
    static_checks = [
        check_stderr_handler,
        check_configure_root_logger,
        check_v_quiet_log_levels,
        check_v_quiet_flags,
        check_no_color_env,
        check_save_result_used,
    ]
    dynamic_checks = [
        check_dynamic_no_color_env,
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
    print("verify_round_nuclei5.py — nuclei-brute Round 5 (4 件套 + GBK)")
    print("=" * 60)
    static_checks = [
        ("stderr handler + 顶层调用", check_stderr_handler),
        ("configure_root_logger 顶层调用", check_configure_root_logger),
        ("set_log_level 三分支", check_v_quiet_log_levels),
        ("-v/--quiet/--no-color 注册", check_v_quiet_flags),
        ("no-color 双兜底", check_no_color_env),
        ("save_result 落盘", check_save_result_used),
    ]
    dynamic_checks = [
        ("动态: NO_COLOR=1 跑通", check_dynamic_no_color_env),
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)

    print("\n[静态 6 checks]")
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
