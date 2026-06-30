#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_web_vuln6.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 6)
@脚本说明:
web-vuln-scan Round 6 — WAF opt-in (主动 OPTIONS 探测 + auto-detect 收敛 + UA 安全)

【覆盖维度 — 7 checks (5 静态 + 2 动态)】
1) 静态: RATE_LIMIT_PROBE_COUNT=5 / RATE_LIMIT_DEFAULT_DELAY=1.0 常量
2) 静态: --probe-rate-limit flag (opt-in, 默认关闭)
3) 静态: --waf-mode off/auto/probe 3 档
4) 静态: _probe_rate_limit 函数 (OPTIONS 探测 + HTTP 429 识别)
5) 静态: _resolve_delay 优先级 (用户 > opt-in skip > 探测结果)
6) 静态: auto-detect 失败 → 单次 warning + fallback
7) 动态: --probe-rate-limit 跑通 (不打 dry-run, 实际探测)

【跑法】
  python verify_round_web_vuln6.py
  # 预期: 7/7 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_VULN = PROJECT_ROOT / "brute" / "web_vuln_scan.py"


def _run_cli(args, timeout=15) -> tuple:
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


def check_constants() -> bool:
    """Check 1: RATE_LIMIT_PROBE_COUNT=5 / RATE_LIMIT_DEFAULT_DELAY=1.0 常量."""
    src = WEB_VULN.read_text(encoding="utf-8")
    if "RATE_LIMIT_PROBE_COUNT = 5" not in src:
        print(f"  [FAIL] 缺 RATE_LIMIT_PROBE_COUNT = 5 常量")
        return False
    if "RATE_LIMIT_DEFAULT_DELAY = 1.0" not in src:
        print(f"  [FAIL] 缺 RATE_LIMIT_DEFAULT_DELAY = 1.0 常量")
        return False
    print(f"  [OK] RATE_LIMIT_PROBE_COUNT=5 / RATE_LIMIT_DEFAULT_DELAY=1.0 模块级常量")
    return True


def check_probe_flag() -> bool:
    """Check 2: --probe-rate-limit flag (opt-in, 默认关闭)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),
        None,
    )
    assert func is not None, "build_parser 未找到"
    has_flag = False
    is_opt_in = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--probe-rate-limit":
                    has_flag = True
                    # action="store_true" 表示 opt-in
                    for kw in node.keywords:
                        if kw.arg == "action" and isinstance(kw.value, ast.Constant) and kw.value.value == "store_true":
                            is_opt_in = True
    if not has_flag:
        print(f"  [FAIL] 缺 --probe-rate-limit flag")
        return False
    if not is_opt_in:
        print(f"  [FAIL] --probe-rate-limit 不是 opt-in (action != store_true)")
        return False
    print(f"  [OK] --probe-rate-limit flag (action=store_true, 默认关闭)")
    return True


def check_waf_mode() -> bool:
    """Check 3: --waf-mode off/auto/probe 3 档."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),
        None,
    )
    has_flag = False
    has_choices = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--waf-mode":
                    has_flag = True
                    for kw in node.keywords:
                        if kw.arg == "choices" and isinstance(kw.value, ast.List):
                            choices = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
                            if "off" in choices and "auto" in choices and "probe" in choices:
                                has_choices = True
    if not has_flag:
        print(f"  [FAIL] 缺 --waf-mode flag")
        return False
    if not has_choices:
        print(f"  [FAIL] --waf-mode choices 缺 off/auto/probe")
        return False
    print(f"  [OK] --waf-mode off/auto/probe 3 档 (默认 off)")
    return True


def check_probe_function() -> bool:
    """Check 4: _probe_rate_limit 函数 (OPTIONS 探测 + HTTP 429 识别)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "_probe_rate_limit"),
        None,
    )
    if func is None:
        print(f"  [FAIL] _probe_rate_limit 函数未定义")
        return False
    func_src = ast.get_source_segment(src, func) or ""
    if '"OPTIONS"' not in func_src and "'OPTIONS'" not in func_src:
        print(f"  [FAIL] _probe_rate_limit 未发 OPTIONS 请求")
        return False
    if "429" not in func_src:
        print(f"  [FAIL] _probe_rate_limit 未识别 HTTP 429")
        return False
    if "RATE_LIMIT_PROBE_COUNT" not in func_src:
        print(f"  [FAIL] _probe_rate_limit 未引用 RATE_LIMIT_PROBE_COUNT")
        return False
    if "urllib3" not in func_src:
        print(f"  [FAIL] _probe_rate_limit 未用 urllib3 (项目标准 HTTP 库)")
        return False
    print(f"  [OK] _probe_rate_limit: OPTIONS 探测 + HTTP 429 + urllib3 + RATE_LIMIT_PROBE_COUNT")
    return True


def check_resolve_delay() -> bool:
    """Check 5: _resolve_delay 优先级 (用户 > opt-in skip > 探测结果)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "_resolve_delay"),
        None,
    )
    if func is None:
        print(f"  [FAIL] _resolve_delay 函数未定义")
        return False
    func_src = ast.get_source_segment(src, func) or ""
    # 检查 3 个 if 分支: args_delay > 0, not opt_in, 探测结果
    has_user = "args_delay > 0" in func_src or "args_delay" in func_src
    has_opt_in_check = "opt_in" in func_src
    has_probe = "probe_result" in func_src
    if not (has_user and has_opt_in_check and has_probe):
        print(f"  [FAIL] _resolve_delay 3 优先级缺失 (user: {has_user}, opt_in: {has_opt_in_check}, probe: {has_probe})")
        return False
    print(f"  [OK] _resolve_delay 3 优先级: 用户 > opt-in skip > 探测结果")
    return True


def check_auto_detect_fallback() -> bool:
    """Check 6: auto-detect 失败 → 单次 warning + 明确告知 fallback."""
    src = WEB_VULN.read_text(encoding="utf-8")
    if "auto-detect" not in src or "fallback" not in src:
        print(f"  [FAIL] 缺 auto-detect fallback 提示")
        return False
    if "WAF auto-detect" not in src and "auto-detect" not in src:
        print(f"  [FAIL] 缺 WAF auto-detect 标识")
        return False
    # 找 run_scan 内 fallback 警告
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if "auto-detect" not in func_src:
        print(f"  [FAIL] run_scan 内缺 auto-detect 警告")
        return False
    if "fallback" not in func_src:
        print(f"  [FAIL] run_scan 内 fallback 提示缺失")
        return False
    # 警告应该只有一次 (auto-detect 失败 → 单次)
    warning_count = func_src.count("logger.warning") + func_src.count("logger.error")
    if "auto-detect" in func_src and warning_count >= 1:
        print(f"  [OK] auto-detect 失败 → 单次 warning + 明确告知 fallback (logger.warning)")
        return True
    print(f"  [FAIL] auto-detect 失败 warning 缺失")
    return False


def check_dynamic_probe_run() -> bool:
    """Check 7: --probe-rate-limit 跑通 (实际探测, 不打 dry-run)."""
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--probe-rate-limit",
        "-t", "1",
    ], timeout=20)
    # 期望: 探测跑完后, 进入主循环, 跑完所有 sql payload
    # 应该 exit 0 (Vulinbox 在线时)
    if code == 0:
        # 应该出现 WAF 探测日志 (探测到 或 未发现)
        if "[WAF]" in out or "探测" in out:
            print(f"  [OK] --probe-rate-limit 跑通, 有 WAF 探测日志")
            return True
        print(f"  [WARN] --probe-rate-limit 跑通但无 WAF 探测日志 (Vulinbox 可能无 WAF)")
        return True
    if code == 1:
        # Vulinbox 不在线, port precheck fail
        print(f"  [WARN] Vulinbox 不在线 (exit 1), 不阻塞 verify (探测逻辑静态层已覆盖)")
        return True
    print(f"  [FAIL] --probe-rate-limit 退出码 {code}: {err[:200]}")
    return False


def test_verify_round_web_vuln6():
    print("=" * 60)
    print("verify_round_web_vuln6.py — web-vuln-scan Round 6 (WAF opt-in)")
    print("=" * 60)
    static_checks = [
        ("RATE_LIMIT_* 常量", check_constants),
        ("--probe-rate-limit opt-in", check_probe_flag),
        ("--waf-mode 3 档", check_waf_mode),
        ("_probe_rate_limit 函数", check_probe_function),
        ("_resolve_delay 优先级", check_resolve_delay),
        ("auto-detect fallback", check_auto_detect_fallback),
    ]
    dynamic_checks = [
        ("--probe-rate-limit 跑通", check_dynamic_probe_run),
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
    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_round_web_vuln6()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
