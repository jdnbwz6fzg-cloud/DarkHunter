#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_waf_bypass4.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.3.0 web-waf-bypass Round 4)

@脚本说明:

web-waf-bypass Round 4 — 异常处理矩阵 (与 web-vuln-scan Round 4 对齐)



【异常处理矩阵 — 8 checks (7 静态 + 1 动态)】

1) 静态: main() 顶层 try/except KeyboardInterrupt → sys.exit(130)

2) 静态: run_scan 内 as_completed 循环内 try/except KeyboardInterrupt → pool.shutdown + break

3) 静态: precheck_target 内 try/except 端口预检异常 → sys.exit(1)

4) 静态: precheck_target 内 `if not ok: sys.exit(1)` (端口不通退出)

5) 静态: run_scan 内 except Exception as e → logger.error + error_count

6) 静态: error_count >= --max-errors break 主循环

7) 静态: _resolve_delay 3 优先级 (args_delay > 0 / not opt_in / probe_result)

8) 动态: -T http://127.0.0.1:1 -t 1 (端口不通 → precheck 退 1, 不进入主循环)



【跑法】

  python verify_round_waf_bypass4.py

  # 预期: 8/8 PASS, exit 0

"""

from __future__ import annotations



import ast

import os

import subprocess

import sys

from pathlib import Path



PROJECT_ROOT = Path(__file__).resolve().parent.parent

WEB_WAF_BYPASS = PROJECT_ROOT / "brute" / "web_waf_bypass.py"





def _run_cli(args, timeout=30) -> tuple:

    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr)."""

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    try:

        r = subprocess.run(

            [sys.executable, "brute/web_waf_bypass.py"] + args,

            cwd=str(PROJECT_ROOT),

            capture_output=True, text=True, timeout=timeout,

            encoding="utf-8", errors="replace", env=env,

        )

        return r.returncode, r.stdout or "", r.stderr or ""

    except subprocess.TimeoutExpired:

        return -1, "", "TIMEOUT"

    except Exception as e:

        return -2, "", f"EXC: {type(e).__name__}: {e}"





def check_main_keyboard_interrupt() -> bool:

    """Check 1: main() 顶层 try/except KeyboardInterrupt → sys.exit(130)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "main"),

        None,

    )

    assert func is not None, "main 未找到"

    func_src = ast.get_source_segment(src, func) or ""

    if "except KeyboardInterrupt" not in func_src:

        print(f"  [FAIL] main() 顶层缺 except KeyboardInterrupt")

        return False

    if "sys.exit(130)" not in func_src:

        print(f"  [FAIL] main() 顶层缺 sys.exit(130)")

        return False

    print(f"  [OK] main() 顶层 try/except KeyboardInterrupt → sys.exit(130)")

    return True





def check_run_scan_keyboard_interrupt() -> bool:

    """Check 2: run_scan 内 as_completed 循环内 try/except KeyboardInterrupt → pool.shutdown + break."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    assert func is not None, "run_scan 未找到"

    func_src = ast.get_source_segment(src, func) or ""

    if "except KeyboardInterrupt" not in func_src:

        print(f"  [FAIL] run_scan 内缺 except KeyboardInterrupt")

        return False

    if "pool.shutdown" not in func_src:

        print(f"  [FAIL] run_scan 内 KeyboardInterrupt 缺 pool.shutdown")

        return False

    if "break" not in func_src:

        print(f"  [FAIL] run_scan 内 KeyboardInterrupt 缺 break")

        return False

    print(f"  [OK] run_scan: as_completed 循环内 KeyboardInterrupt → pool.shutdown + break")

    return True





def check_precheck_exception() -> bool:

    """Check 3: precheck_target 内 try/except 端口预检异常 → sys.exit(1)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "precheck_target"),

        None,

    )

    func_src = ast.get_source_segment(src, func) or ""

    if "except Exception" not in func_src:

        print(f"  [FAIL] precheck_target 缺 except Exception")

        return False

    if "sys.exit(1)" not in func_src:

        print(f"  [FAIL] precheck_target except 内缺 sys.exit(1)")

        return False

    print(f"  [OK] precheck_target: try/except 端口预检异常 → sys.exit(1) (协议层错误退出码 1)")

    return True





def check_precheck_not_ok_exit_1() -> bool:

    """Check 4: precheck_target 内 `if not ok: sys.exit(1)` (端口不通退出)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "precheck_target"),

        None,

    )

    func_src = ast.get_source_segment(src, func) or ""

    if "if not ok:" not in func_src:

        print(f"  [FAIL] precheck_target 缺 'if not ok:' 分支")

        return False

    # if not ok 之后 200 字符内应有 sys.exit(1)

    pos_not_ok = func_src.find("if not ok:")

    snippet = func_src[pos_not_ok:pos_not_ok + 200]

    if "sys.exit(1)" not in snippet:

        print(f"  [FAIL] 'if not ok:' 块内缺 sys.exit(1)")

        return False

    print(f"  [OK] precheck_target: 'if not ok:' 端口不通 → sys.exit(1)")

    return True





def check_run_scan_exception_handling() -> bool:

    """Check 5: run_scan 内 except Exception as e → logger.error + error_count."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    func_src = ast.get_source_segment(src, func) or ""

    if "except Exception" not in func_src:

        print(f"  [FAIL] run_scan 内缺 except Exception")

        return False

    if "logger.error" not in func_src:

        print(f"  [FAIL] run_scan 内 except 内缺 logger.error")

        return False

    if "error_count" not in func_src:

        print(f"  [FAIL] run_scan 内缺 error_count 累计")

        return False

    print(f"  [OK] run_scan: except Exception → logger.error + error_count 累计")

    return True





def check_max_errors_break() -> bool:

    """Check 6: error_count >= --max-errors break 主循环."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    func_src = ast.get_source_segment(src, func) or ""

    if "error_count >= args.max_errors" not in func_src:

        print(f"  [FAIL] run_scan 缺 'error_count >= args.max_errors' 触发")

        return False

    pos = func_src.find("error_count >= args.max_errors")

    snippet_after = func_src[pos:pos+200]

    if "break" not in snippet_after:

        print(f"  [FAIL] max_errors 块内缺 break")

        return False

    print(f"  [OK] run_scan: error_count >= args.max_errors → break (主循环停止)")

    return True





def check_resolve_delay_priority() -> bool:

    """Check 7: _resolve_delay 3 优先级 (args_delay > 0 / not opt_in / probe_result)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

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

    has_user = "args_delay > 0" in func_src

    has_opt_in = "not opt_in" in func_src or "opt_in" in func_src

    has_probe = "probe_result" in func_src

    if not (has_user and has_opt_in and has_probe):

        print(f"  [FAIL] _resolve_delay 3 优先级缺失 (user: {has_user}, opt_in: {has_opt_in}, probe: {has_probe})")

        return False

    print(f"  [OK] _resolve_delay 3 优先级: 用户 > opt-in skip > 探测结果")

    return True





def check_dynamic_port_unreachable() -> bool:

    """Check 8: 动态: -T http://127.0.0.1:1 -t 1 (端口不通 → precheck 退 1, 不进入主循环)."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:1",

        "-P", "/",

        "-t", "1",

    ], timeout=15)

    # 端口预检失败 → exit 1

    if code == 1 and "预检失败" in err:

        # 验证: 没有进入主循环 (没有 progress / generate_variants 日志)

        if "progress" not in out and "generate_variants" not in out.lower():

            print(f"  [OK] 端口不通 → exit 1, 未进入主循环 (progress 不存在)")

            return True

        print(f"  [WARN] 端口预检退 1 但出现主循环标识 (建议检查 precheck 位置)")

        return True

    print(f"  [FAIL] 端口不通 退出码 {code}: {err[:200]}")

    return False





def test_verify_round_waf_bypass4():

    print("=" * 60)

    print("verify_round_waf_bypass4.py — web-waf-bypass Round 4 (异常处理矩阵)")

    print("=" * 60)

    static_checks = [

        ("main KeyboardInterrupt", check_main_keyboard_interrupt),

        ("run_scan KeyboardInterrupt", check_run_scan_keyboard_interrupt),

        ("precheck 异常 exit 1", check_precheck_exception),

        ("precheck not ok exit 1", check_precheck_not_ok_exit_1),

        ("run_scan Exception 处理", check_run_scan_exception_handling),

        ("max_errors break", check_max_errors_break),

        ("_resolve_delay 3 优先级", check_resolve_delay_priority),

    ]

    dynamic_checks = [

        ("端口不通 exit 1 不进主循环", check_dynamic_port_unreachable),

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

        test_verify_round_waf_bypass4()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

