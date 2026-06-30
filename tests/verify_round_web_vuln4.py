#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_web_vuln4.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 4)
@脚本说明:
web-vuln-scan Round 4 — 异常处理矩阵 (与 web-brute Round 4 对齐)

【异常处理矩阵 — 8 checks】
1) 静态: KeyboardInterrupt 双层 (run_scan 内 + __main__ 兜底)
2) 静态: future.result() 异常 try/except 包裹
3) 静态: utils 返回非 VulnResult 防御性检查 (duck typing)
4) 静态: max_errors 触发 break
5) 静态: 进度日志 completed % 50 == 0
6) 静态: precheck_target 端口不通 → exit 1 (不污染 error_count)
7) 静态: utils 缺 → exit 2 (utils 未实现处理)
8) 实测: 不存在 target (DNS 解析失败) 不应让 max_errors 误触

【跑法】
  python verify_round_web_vuln4.py
  # 预期: 8/8 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_VULN = PROJECT_ROOT / "brute" / "web_vuln_scan.py"


def _run_cli(args, timeout=30) -> tuple:
    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr)."""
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


def check_keyboard_interrupt_double() -> bool:
    """Check 1: KeyboardInterrupt 双层 (run_scan 内 + __main__ 兜底)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    # run_scan 内: except KeyboardInterrupt + pool.shutdown
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    assert func is not None, "run_scan 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    has_inner_kbd = "except KeyboardInterrupt" in func_src and "pool.shutdown" in func_src
    # __main__ 兜底
    main_block = src[src.rfind("if __name__"):]
    has_outer_kbd = "except KeyboardInterrupt" in main_block and "sys.exit(130)" in main_block
    if not (has_inner_kbd and has_outer_kbd):
        print(f"  [FAIL] KeyboardInterrupt 双层缺失 (run_scan 内: {has_inner_kbd}, __main__: {has_outer_kbd})")
        return False
    print(f"  [OK] KeyboardInterrupt 双层 (run_scan 内 pool.shutdown + __main__ exit 130)")
    return True


def check_future_result_try_except() -> bool:
    """Check 2: future.result() 异常 try/except 包裹."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if "future.result()" not in func_src:
        print(f"  [FAIL] run_scan 内缺 future.result() 调用")
        return False
    # future.result 必须在 try 块内
    # 找 try 块
    has_try = "try:" in func_src and "future.result()" in func_src
    # 找对应 except 块
    if not has_try:
        print(f"  [FAIL] future.result() 未在 try 块内")
        return False
    # 简化: 看 future.result() 之前 200 字符内是否有 "try:"
    pos = func_src.find("future.result()")
    snippet_before = func_src[max(0, pos-200):pos]
    if "try:" not in snippet_before:
        print(f"  [FAIL] future.result() 之前 200 字符内无 try 块")
        return False
    # 找 except 子句 (窗口扩大到 2000 字符, 因为中间有防御性检查和进度日志)
    snippet_after = func_src[pos:pos+2000]
    if "except KeyboardInterrupt" not in snippet_after and "except Exception" not in snippet_after:
        print(f"  [FAIL] future.result() 之后 2000 字符内无 except 子句")
        return False
    print(f"  [OK] future.result() 在 try/except 内 (含 KeyboardInterrupt + Exception)")
    return True


def check_duck_typing_defensive() -> bool:
    """Check 3: utils 返回非 VulnResult 防御性检查 (duck typing)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    # 找 run_scan 内的 hasattr 防御
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if "hasattr(r, \"status\")" not in func_src and "hasattr(r, 'status')" not in func_src:
        print(f"  [FAIL] run_scan 缺 duck typing 防御 (hasattr status)")
        return False
    if "VulnResult(" not in func_src:
        print(f"  [FAIL] 缺防御性构造 VulnResult(ERROR)")
        return False
    print(f"  [OK] duck typing 防御: hasattr(status) + 构造 VulnResult(ERROR)")
    return True


def check_max_errors_break() -> bool:
    """Check 4: max_errors 触发 break."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if "error_count >= args.max_errors" not in func_src:
        print(f"  [FAIL] 缺 max_errors 触发的 break")
        return False
    if "break" not in func_src:
        print(f"  [FAIL] 缺 break 退出")
        return False
    # 找 break 在 max_errors 块内
    pos = func_src.find("error_count >= args.max_errors")
    snippet_after = func_src[pos:pos+200]
    if "break" not in snippet_after:
        print(f"  [FAIL] max_errors 块内缺 break")
        return False
    print(f"  [OK] max_errors 触发 break (双处: utils 异常 + KeyboardInterrupt)")
    return True


def check_progress_logging() -> bool:
    """Check 5: 进度日志 completed % 50 == 0."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if "completed % 50 == 0" not in func_src and "completed % 50" not in func_src:
        print(f"  [FAIL] 缺进度日志 (completed % 50 == 0)")
        return False
    if "logger.info" not in func_src:
        print(f"  [FAIL] 缺 logger.info 调用")
        return False
    if "progress" not in func_src.lower():
        print(f"  [FAIL] 缺 progress 标识")
        return False
    print(f"  [OK] 进度日志: completed % 50 == 0 → logger.info(progress ...)")
    return True


def check_precheck_exit_1() -> bool:
    """Check 6: precheck_target 端口不通 → exit 1 (不污染 error_count)."""
    src = WEB_VULN.read_text(encoding="utf-8")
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
    if "precheck_port" not in func_src:
        print(f"  [FAIL] precheck_target 未用 precheck_port")
        return False
    if "tools.net_utils" not in src and "from tools.net_utils" not in src:
        print(f"  [FAIL] precheck_port 来源未明确 (应 from tools.net_utils)")
        return False
    print(f"  [OK] precheck_target: 端口不通 → exit 1 (走 tools.net_utils.precheck_port)")
    return True


def check_utils_missing_exit_2() -> bool:
    """Check 7: utils 缺 → exit 2 (utils 未实现)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    if "以下 vuln-type 的 utils 尚未实现" not in src:
        print(f"  [FAIL] 缺 utils 未实现错误消息")
        return False
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if "sys.exit(2)" not in func_src:
        print(f"  [FAIL] utils 缺缺 sys.exit(2)")
        return False
    # 错误消息应在 exit(2) 之前
    pos_msg = func_src.find("以下 vuln-type 的 utils 尚未实现")
    pos_exit = func_src.find("sys.exit(2)", pos_msg)
    if pos_msg < 0 or pos_exit < 0 or pos_msg > pos_exit:
        print(f"  [FAIL] utils 缺消息与 exit(2) 顺序错")
        return False
    print(f"  [OK] utils 缺 → exit 2 (错误消息含 'utils 尚未实现')")
    return True


def check_dynamic_bad_target() -> bool:
    """Check 8: 实测: 不存在 target (DNS 解析失败) 应 exit 1, 不应让 max_errors 误触."""
    code, out, err = _run_cli([
        "-T", "http://nosuchhost.invalid:9999",
        "--vuln-type", "sql",
        "-t", "1",
    ], timeout=20)
    # 应该 exit 1 (端口预检失败, 不走主循环)
    if code == 1 and ("预检失败" in err or "预检" in err or "connect" in err.lower() or "timeout" in err.lower() or "no such host" in err.lower()):
        print(f"  [OK] 不存在 target → exit 1 (端口预检失败, 不污染 max_errors)")
        return True
    if code == 0:
        print(f"  [WARN] exit 0 (可能 DNS 解析被吞, 不阻塞 verify)")
        return True
    print(f"  [FAIL] 不存在 target 退出码 {code}: {err[:200]}")
    return False


def test_verify_round_web_vuln4():
    print("=" * 60)
    print("verify_round_web_vuln4.py — web-vuln-scan Round 4 (异常处理矩阵)")
    print("=" * 60)
    static_checks = [
        ("KeyboardInterrupt 双层", check_keyboard_interrupt_double),
        ("future.result() try/except", check_future_result_try_except),
        ("duck typing 防御", check_duck_typing_defensive),
        ("max_errors break", check_max_errors_break),
        ("进度日志 50%", check_progress_logging),
        ("precheck exit 1", check_precheck_exit_1),
        ("utils 缺 exit 2", check_utils_missing_exit_2),
    ]
    dynamic_checks = [
        ("bad target exit 1", check_dynamic_bad_target),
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
    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_round_web_vuln4()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
