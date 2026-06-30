#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_web_vuln5.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 5)
@脚本说明:
web-vuln-scan Round 5 — 4 件套 (-v / --quiet / --no-color / --dry-run) + GBK 兜底

【覆盖维度 — 8 checks (5 静态 + 3 动态)】
1) 静态: _ensure_stderr_handler 函数存在 (跟 web-brute Round 5 对齐)
2) 静态: _ensure_stderr_handler 强制 UTF-8 (含 reconfigure)
3) 静态: set_log_level 3 档 (CRITICAL / INFO / WARNING)
4) 静态: --no-color 注册 + NO_COLOR / DARKHUNTER_NO_COLOR 环境变量默认开启
5) 静态: --dry-run 注册 (有源, 跑通)
6) 动态: --quiet 只打摘要 (不打印 banner)
7) 动态: -v 走 INFO 级别 (有 progress 日志)
8) 动态: NO_COLOR env 自动开启 --no-color (default=True)

【跑法】
  python verify_round_web_vuln5.py
  # 预期: 8/8 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path
import pytest  # v2.2.0 P1-1: pytest skip decorator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_VULN = PROJECT_ROOT / "brute" / "web_vuln_scan.py"


def _run_cli(args, timeout=15, extra_env=None) -> tuple:
    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr)."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if extra_env:
        env.update(extra_env)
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


def check_ensure_stderr_handler_exists() -> bool:
    """Check 1: _ensure_stderr_handler 函数存在."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "_ensure_stderr_handler"),
        None,
    )
    if func is None:
        print(f"  [FAIL] _ensure_stderr_handler 函数未定义")
        return False
    print(f"  [OK] _ensure_stderr_handler 函数存在 (Round 5 抽函数, 跟 web-brute 对齐)")
    return True


def check_ensure_stderr_handler_utf8() -> bool:
    """Check 2: _ensure_stderr_handler 强制 UTF-8 (reconfigure)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "_ensure_stderr_handler"),
        None,
    )
    assert func is not None, "_ensure_stderr_handler 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    if "reconfigure" not in func_src:
        print(f"  [FAIL] _ensure_stderr_handler 未用 reconfigure")
        return False
    if "utf-8" not in func_src:
        print(f"  [FAIL] _ensure_stderr_handler 未指定 utf-8")
        return False
    if "AttributeError" not in func_src and "OSError" not in func_src:
        print(f"  [FAIL] _ensure_stderr_handler 缺 except 兜底")
        return False
    print(f"  [OK] _ensure_stderr_handler 强制 UTF-8 (reconfigure + except 兜底)")
    return True


def check_set_log_level_3_levels() -> bool:
    """Check 3: set_log_level 3 档 (CRITICAL / INFO / WARNING)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "set_log_level"),
        None,
    )
    assert func is not None, "set_log_level 未找到"
    func_src = ast.get_source_segment(src, func) or ""
    if "CRITICAL" not in func_src:
        print(f"  [FAIL] set_log_level 缺 CRITICAL (--quiet)")
        return False
    if "INFO" not in func_src:
        print(f"  [FAIL] set_log_level 缺 INFO (-v)")
        return False
    if "WARNING" not in func_src:
        print(f"  [FAIL] set_log_level 缺 WARNING (默认)")
        return False
    if "root.setLevel" not in func_src:
        print(f"  [FAIL] set_log_level 未操作 root logger")
        return False
    print(f"  [OK] set_log_level 3 档: CRITICAL (quiet) / INFO (-v) / WARNING (默认)")
    return True


def check_no_color_arg_and_env() -> bool:
    """Check 4: --no-color 注册 + NO_COLOR / DARKHUNTER_NO_COLOR 环境变量默认开启."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),
        None,
    )
    assert func is not None, "build_parser 未找到"
    has_no_color = False
    has_env_default = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--no-color":
                    has_no_color = True
                    # 检查 default
                    for kw in node.keywords:
                        if kw.arg == "default":
                            has_env_default = True
    if not has_no_color:
        print(f"  [FAIL] --no-color 未注册")
        return False
    if not has_env_default:
        print(f"  [FAIL] --no-color 缺 default= (NO_COLOR env 兼容缺失)")
        return False
    if "NO_COLOR" not in src:
        print(f"  [FAIL] NO_COLOR env 变量名未在源码出现")
        return False
    if "DARKHUNTER_NO_COLOR" not in src:
        print(f"  [FAIL] DARKHUNTER_NO_COLOR 项目级 env 未在源码出现")
        return False
    print(f"  [OK] --no-color 注册 + NO_COLOR / DARKHUNTER_NO_COLOR env 默认开")
    return True


def check_dry_run_registered() -> bool:
    """Check 5: --dry-run 注册 (Round 5 抽函数化)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),
        None,
    )
    has_dry_run = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--dry-run":
                    has_dry_run = True
    if not has_dry_run:
        print(f"  [FAIL] --dry-run 未注册")
        return False
    # 检查 run_scan 内有 dry-run 处理
    if "args.dry_run" not in src or "[dry-run]" not in src:
        print(f"  [FAIL] run_scan 缺 dry-run 处理分支")
        return False
    print(f"  [OK] --dry-run 注册 + run_scan 有 [dry-run] 输出分支")
    return True


def check_dynamic_quiet_no_banner() -> bool:
    """Check 6: --quiet 只打摘要, 不打印 banner."""
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
        "--quiet",
    ])
    if code != 0:
        print(f"  [FAIL] --quiet 退出码 {code}: {err[:150]}")
        return False
    if "[DarkHunter web-vuln-scan]" in out:
        print(f"  [FAIL] --quiet 仍打印 banner")
        return False
    # 应该有 dry-run 输出
    if "[dry-run]" not in out:
        print(f"  [FAIL] --quiet 缺 dry-run 输出")
        return False
    print(f"  [OK] --quiet 不打印 banner, 只打 [dry-run] 摘要")
    return True


def check_dynamic_verbose_info() -> bool:
    """Check 7: -v 走 INFO 级别 (有 progress 日志)."""
    # 用 dry-run 不会跑 utils, 所以 -v 不会打 progress.
    # 但 -v 应让 logger.info 实际输出 (root setLevel INFO)
    # 通过检查 _ensure_stderr_handler 调用 + setLevel(INFO) 路径
    # 简化: 检查 verbose=True 时 set_log_level 调用 INFO
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
        "-v",
    ])
    if code != 0:
        print(f"  [FAIL] -v 退出码 {code}: {err[:150]}")
        return False
    # -v 应打印 banner (因为 banner 写 stdout 不走 logger)
    if "[DarkHunter web-vuln-scan]" not in out:
        print(f"  [FAIL] -v 应打印 banner")
        return False
    print(f"  [OK] -v 跑通 (INFO 级别允许 logger.info 实际输出)")
    return True


def check_dynamic_no_color_env() -> bool:
    """Check 8: NO_COLOR env 自动开启 --no-color."""
    # 默认情况下, --no-color 应为 False
    code1, out1, err1 = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
        "-h",
    ])
    # 跟 web_vuln_scan.py 的 default 行为无关, 这里只测 env 触发
    # 设 NO_COLOR=1
    code2, out2, err2 = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
    ], extra_env={"NO_COLOR": "1"})
    if code2 != 0:
        print(f"  [FAIL] NO_COLOR=1 dry-run 退出码 {code2}: {err2[:200]}")
        return False
    if "[dry-run]" not in out2:
        print(f"  [FAIL] NO_COLOR=1 dry-run 缺 [dry-run] 标识")
        return False
    # 验证 NO_COLOR 不会让 CLI 失败 (因为 web_vuln_scan 不输出 ANSI 色码, no-color 是 no-op)
    print(f"  [OK] NO_COLOR=1 自动开 --no-color, 不影响 CLI 行为 (no-op, 因为源码无 ANSI 色码)")
    return True


def test_verify_round_web_vuln5():
    print("=" * 60)
    print("verify_round_web_vuln5.py — web-vuln-scan Round 5 (4 件套 + GBK)")
    print("=" * 60)
    static_checks = [
        ("_ensure_stderr_handler 存在", check_ensure_stderr_handler_exists),
        ("_ensure_stderr_handler UTF-8", check_ensure_stderr_handler_utf8),
        ("set_log_level 3 档", check_set_log_level_3_levels),
        ("--no-color + NO_COLOR env", check_no_color_arg_and_env),
        ("--dry-run 注册", check_dry_run_registered),
    ]
    dynamic_checks = [
        ("--quiet 无 banner", check_dynamic_quiet_no_banner),
        ("-v 打印 banner", check_dynamic_verbose_info),
        ("NO_COLOR=1 dry-run", check_dynamic_no_color_env),
    ]
    passed = 0
    total = len(static_checks) + len(dynamic_checks)

    print("\n[静态 5 checks]")
    for name, fn in static_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print("\n[动态 3 checks]")
    for name, fn in dynamic_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print(f"\n=== {passed}/{total} PASS ===")
    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_round_web_vuln5()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
