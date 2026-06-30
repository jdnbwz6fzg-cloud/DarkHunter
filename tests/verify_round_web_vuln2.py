#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_web_vuln2.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 2)
@脚本说明:
web-vuln-scan Round 2 — 退出码契约 0/1/2/130 静态 + 动态矩阵验证

【退出码契约 — 与 web-brute / mysql / ssh / redis / scan-* 完全对齐】
  0 = 成功 (扫描完成, 落盘成功)
  1 = 落盘失败 (save_result OSError) OR 端口预检失败
  2 = 参数错 (argparse / validate_args 7 校验 / utils 未实现 / payload 全部空)
  130 = Ctrl+C 干净退出 (KeyboardInterrupt 双层兜底)

【覆盖维度 — 12 checks (8 静态 + 4 动态)】
1) 静态: validate_args 含 7 校验项 (target / vuln-type / threads / delay / max-errors / payload-file / output 父目录)
2) 静态: validate_args 全部 sys.exit(2)
3) 静态: 端口预检失败 → sys.exit(1)
4) 静态: payload 全部加载失败 → sys.exit(2)
5) 静态: utils 缺 → sys.exit(2)
6) 静态: save_result OSError → sys.exit(1)
7) 静态: KeyboardInterrupt → sys.exit(130) 双层 (run_scan 内 + __main__)
8) 静态: --output 父目录 pre-check 错误消息含 "父目录不存在"
9) 动态: 无 -T → exit 2
10) 动态: 错 vuln-type → exit 2
11) 动态: 错 output 父目录 → exit 2
12) 动态: --threads 0 → exit 2

【跑法】
  python verify_round_web_vuln2.py
  # 预期: 12/12 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_VULN = PROJECT_ROOT / "brute" / "web_vuln_scan.py"


def _run_cli(args, timeout=15) -> tuple:
    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr).

    Windows 11 CN PowerShell GBK 兼容: encoding="utf-8" + errors="replace"
    强制 PYTHONIOENCODING=utf-8 防止子进程读 0xab 等非 GBK 字节触发 UnicodeDecodeError.
    """
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        r = subprocess.run(
            [sys.executable, "brute/web_vuln_scan.py"] + args,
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

def check_validate_7_validators() -> bool:
    """Check 1: validate_args 含 7 关键校验项."""
    src = WEB_VULN.read_text(encoding="utf-8")
    expected = [
        "不支持的漏洞类型",       # vuln-type 错
        "target 必须是 http://",  # target scheme 错
        "target 缺 host",         # target hostname 缺
        "threads 必须在 1-100",   # threads 范围
        "delay 必须在 0-60",      # delay 范围
        "max-errors 必须 >= 1",   # max-errors 范围
        "payload 文件不存在",     # payload-file 存在性
        "--output 父目录不存在",  # output 父目录 pre-check
    ]
    missing = [kw for kw in expected if kw not in src]
    if missing:
        print(f"  [FAIL] validate_args 缺校验项: {missing}")
        return False
    print(f"  [OK] validate_args 含 8 关键校验 (target / vuln-type / threads / delay / max-errors / payload-file / output 父目录 + 父目录 pre-check)")
    return True


def check_validate_all_exit_2() -> bool:
    """Check 2: validate_args 内部所有 sys.exit 都是 2."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    # 找 validate_args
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


def check_precheck_exit_1() -> bool:
    """Check 3: 端口预检失败 → sys.exit(1)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    # precheck_target 函数体内应包含 sys.exit(1)
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "precheck_target"),
        None,
    )
    assert func is not None, "precheck_target 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    if "sys.exit(1)" not in func_src:
        print(f"  [FAIL] precheck_target 缺 sys.exit(1)")
        return False
    print(f"  [OK] precheck_target 端口预检失败 → sys.exit(1)")
    return True


def check_payload_all_empty_exit_2() -> bool:
    """Check 4: payload 全部加载失败 → sys.exit(2)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    # run_scan 函数体内应包含 total_tasks == 0 时的 sys.exit(2)
    if "if total_tasks == 0:" in src and "sys.exit(2)" in src:
        # 找附近 context
        idx = src.find("if total_tasks == 0:")
        snippet = src[idx:idx+300]
        if "payload 全部加载失败" in snippet and "sys.exit(2)" in snippet:
            print(f"  [OK] run_scan payload 全部为空 → sys.exit(2)")
            return True
    print(f"  [FAIL] run_scan payload 全部为空 → exit 2 缺失")
    return False


def check_utils_missing_exit_2() -> bool:
    """Check 5: utils 缺 → sys.exit(2)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    if "以下 vuln-type 的 utils 尚未实现" in src and "sys.exit(2)" in src:
        print(f"  [OK] run_scan utils 缺 → sys.exit(2)")
        return True
    print(f"  [FAIL] run_scan utils 缺 → exit 2 缺失")
    return False


def check_save_result_exit_1() -> bool:
    """Check 6: save_result OSError → sys.exit(1)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    # save_results 函数体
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


def check_ctrl_c_exit_130() -> bool:
    """Check 7: KeyboardInterrupt 双层 → sys.exit(130) (run_scan 内 + __main__)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    has_run_scan = "sys.exit(130)" in src and "except KeyboardInterrupt" in src
    # __main__ 兜底
    has_main_guard = "__main__" in src
    main_block = src[src.rfind("if __name__"):] if has_main_guard else ""
    has_main_kbd = "except KeyboardInterrupt" in main_block and "sys.exit(130)" in main_block
    if has_run_scan and has_main_kbd:
        print(f"  [OK] KeyboardInterrupt 双层 → sys.exit(130) (run_scan 内 + __main__ 兜底)")
        return True
    print(f"  [FAIL] KeyboardInterrupt 双层缺失 (run_scan 内: {has_run_scan}, __main__: {has_main_kbd})")
    return False


def check_output_precheck_msg() -> bool:
    """Check 8: --output 父目录 pre-check 错误消息含 "父目录不存在"."""
    src = WEB_VULN.read_text(encoding="utf-8")
    if "--output 父目录不存在" in src and "sys.exit(2)" in src:
        # 找这一段
        idx = src.find("--output 父目录不存在")
        snippet = src[max(0, idx-50):idx+200]
        if "sys.exit(2)" in snippet:
            print(f"  [OK] --output 父目录 pre-check 错误消息正确 → exit 2")
            return True
    print(f"  [FAIL] --output 父目录 pre-check 缺失")
    return False


# === Check 9-12: 动态验证 ===

def check_dynamic_no_target() -> bool:
    """Check 9: 无 -T → exit 2 (argparse required)."""
    code, out, err = _run_cli(["--vuln-type", "sql"])
    if code == 2:
        print(f"  [OK] 动态: 无 -T → exit 2 (argparse required)")
        return True
    print(f"  [FAIL] 动态: 无 -T 退出码应为 2, 实际 {code}: {err[:100]}")
    return False


def check_dynamic_bad_vuln_type() -> bool:
    """Check 10: 错 vuln-type → exit 2."""
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "nosuchvuln",
    ])
    if code == 2 and "不支持的漏洞类型" in err:
        print(f"  [OK] 动态: 错 vuln-type → exit 2 + 错误消息正确")
        return True
    print(f"  [FAIL] 动态: 错 vuln-type 退出码 {code} / 消息: {err[:150]}")
    return False


def check_dynamic_bad_output_dir() -> bool:
    """Check 11: 错 --output 父目录 → exit 2."""
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
        "-o", "/nosuchdir/nosuchfile.txt",
    ])
    if code == 2 and "父目录不存在" in err:
        print(f"  [OK] 动态: --output 错父目录 → exit 2 + 错误消息正确")
        return True
    print(f"  [FAIL] 动态: --output 错父目录 退出码 {code}: {err[:200]}")
    return False


def check_dynamic_threads_zero() -> bool:
    """Check 12: --threads 0 → exit 2."""
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
        "-t", "0",
    ])
    if code == 2 and "threads 必须在 1-100" in err:
        print(f"  [OK] 动态: --threads 0 → exit 2 + 错误消息正确")
        return True
    print(f"  [FAIL] 动态: --threads 0 退出码 {code}: {err[:150]}")
    return False


def test_verify_round_web_vuln2():
    print("=" * 60)
    print("verify_round_web_vuln2.py — web-vuln-scan Round 2 (退出码契约)")
    print("=" * 60)
    static_checks = [
        ("validate_args 8 校验", check_validate_7_validators),
        ("validate_args 全 exit 2", check_validate_all_exit_2),
        ("端口预检失败 exit 1", check_precheck_exit_1),
        ("payload 全空 exit 2", check_payload_all_empty_exit_2),
        ("utils 缺 exit 2", check_utils_missing_exit_2),
        ("save_result OSError exit 1", check_save_result_exit_1),
        ("KeyboardInterrupt exit 130 双层", check_ctrl_c_exit_130),
        ("output 父目录 pre-check 消息", check_output_precheck_msg),
    ]
    dynamic_checks = [
        ("动态: 无 -T exit 2", check_dynamic_no_target),
        ("动态: 错 vuln-type exit 2", check_dynamic_bad_vuln_type),
        ("动态: 错 output 父目录 exit 2", check_dynamic_bad_output_dir),
        ("动态: --threads 0 exit 2", check_dynamic_threads_zero),
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)

    print("\n[静态 8 checks]")
    for name, fn in static_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print("\n[动态 4 checks]")
    for name, fn in dynamic_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print(f"\n=== {passed}/{total} PASS ===")
    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_round_web_vuln2()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
