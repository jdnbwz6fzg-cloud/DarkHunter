#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_waf_bypass2.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.3.0 web-waf-bypass Round 2)

@脚本说明:

web-waf-bypass Round 2 — 退出码契约 0/1/2/130 静态 + 动态矩阵验证



【退出码契约 — 与 web-vuln-scan / web-brute / mysql / ssh / redis / scan-* 完全对齐】

  0 = 成功 (扫描完成, 落盘成功)

  1 = 端口预检失败 / 落盘失败 (save_result OSError) / generate_variants 失败

  2 = 参数错 (argparse / validate_args 8 校验)

  130 = Ctrl+C 干净退出 (KeyboardInterrupt 双层: run_scan 内 + __main__)



【覆盖维度 — 12 checks (8 静态 + 4 动态)】

1) 静态: validate_args 含 8 校验项 (target scheme / hostname / path 开头 / mode / threads / delay / max-errors / waf-mode / output 父目录)

2) 静态: validate_args 内 sys.exit(2) >= 8 次

3) 静态: validate_args 内无 sys.exit(0) (正常流程不退出)

4) 静态: precheck_target 函数定义 + sys.exit(1)

5) 静态: save_results OSError → sys.exit(1)

6) 静态: KeyboardInterrupt → sys.exit(130) 双层 (run_scan 内 + __main__)

7) 静态: generate_variants 失败 → sys.exit(1) (run_scan 内)

8) 静态: main() 返回 int (跟 web-vuln-scan 对齐)

9) 动态: -T notaurl → exit 2

10) 动态: -P no-slash → exit 2

11) 动态: -t 0 → exit 2

12) 动态: -T http://127.0.0.1:1 (端口不通) → exit 1



【跑法】

  python verify_round_waf_bypass2.py

  # 预期: 12/12 PASS, exit 0

"""

from __future__ import annotations



import ast

import os

import subprocess

import sys

from pathlib import Path



PROJECT_ROOT = Path(__file__).resolve().parent.parent

WEB_WAF_BYPASS = PROJECT_ROOT / "brute" / "web_waf_bypass.py"





def _run_cli(args, timeout=15) -> tuple:

    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr).



    Windows 11 CN PowerShell GBK 兼容: encoding="utf-8" + errors="replace"

    强制 PYTHONIOENCODING=utf-8 防止子进程读 0xab 等非 GBK 字节触发 UnicodeDecodeError.

    """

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





# === Check 1-8: 静态验证 ===



def check_validate_8_validators() -> bool:

    """Check 1: validate_args 含 8 关键校验项."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    expected = [

        "target 必须是 http://",     # 1. target scheme

        "target 缺 host",            # 2. target hostname

        "--path 必须以 / 开头",       # 3. path 开头

        "--mode 必须在",             # 4. mode

        "threads 必须在 1-100",      # 5. threads

        "delay 必须在 0-60",         # 6. delay

        "max-errors 必须 >= 0",      # 7. max-errors

        "--waf-mode 必须在",         # 8. waf-mode

        "--output 父目录不存在",     # 9. output 父目录

    ]

    missing = [kw for kw in expected if kw not in src]

    if missing:

        print(f"  [FAIL] validate_args 缺校验项: {missing}")

        return False

    print(f"  [OK] validate_args 含 9 关键校验 (target / path / mode / threads / delay / max-errors / waf-mode / output)")

    return True





def check_validate_8_exits() -> bool:

    """Check 2: validate_args 内 sys.exit(2) >= 8 次."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "validate_args"),

        None,

    )

    assert func is not None, "validate_args 未找到"

    exits_2 = 0

    for node in ast.walk(func):

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "exit":

            if node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 2:

                exits_2 += 1

    if exits_2 < 8:

        print(f"  [FAIL] validate_args 内部 sys.exit(2) 应 >= 8, 实际 {exits_2}")

        return False

    print(f"  [OK] validate_args 内部 sys.exit(2) 共 {exits_2} 次 (覆盖 8 项校验)")

    return True





def check_validate_no_exit_0() -> bool:

    """Check 3: validate_args 内无 sys.exit(0) (正常流程不退出)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "validate_args"),

        None,

    )

    assert func is not None, "validate_args 未找到"

    exits_0 = 0

    for node in ast.walk(func):

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "exit":

            if node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 0:

                exits_0 += 1

    if exits_0 > 0:

        print(f"  [FAIL] validate_args 内不应出现 sys.exit(0), 实际 {exits_0} 次")

        return False

    print(f"  [OK] validate_args 内无 sys.exit(0) (校验失败统一 exit 2)")

    return True





def check_precheck_target_exit_1() -> bool:

    """Check 4: precheck_target 函数定义 + sys.exit(1)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "precheck_target"),

        None,

    )

    if func is None:

        print(f"  [FAIL] precheck_target 函数未定义")

        return False

    func_src = ast.get_source_segment(src, func) or ""

    if "sys.exit(1)" not in func_src:

        print(f"  [FAIL] precheck_target 缺 sys.exit(1)")

        return False

    if "precheck_port" not in func_src:

        print(f"  [FAIL] precheck_target 未调 precheck_port")

        return False

    print(f"  [OK] precheck_target 函数 + sys.exit(1) + precheck_port 调用")

    return True





def check_save_results_exit_1() -> bool:

    """Check 5: save_results OSError → sys.exit(1)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "save_results"),

        None,

    )

    if func is None:

        print(f"  [FAIL] save_results 函数未定义")

        return False

    func_src = ast.get_source_segment(src, func) or ""

    if "except OSError" not in func_src:

        print(f"  [FAIL] save_results 缺 except OSError")

        return False

    if "sys.exit(1)" not in func_src:

        print(f"  [FAIL] save_results 缺 sys.exit(1)")

        return False

    print(f"  [OK] save_results: except OSError → sys.exit(1) (落盘失败退出码 1)")

    return True





def check_ctrl_c_exit_130_double() -> bool:

    """Check 6: KeyboardInterrupt → sys.exit(130) 双层 (run_scan 内 + __main__)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    # run_scan 内

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    assert func is not None, "run_scan 未找到"

    func_src = ast.get_source_segment(src, func) or ""

    has_run_scan_kbd = "except KeyboardInterrupt" in func_src and "sys.exit(130)" in func_src

    # __main__ 兜底

    main_block = src[src.rfind("if __name__"):]

    has_main_kbd = "except KeyboardInterrupt" in main_block and "sys.exit(130)" in main_block

    if not (has_run_scan_kbd and has_main_kbd):

        print(f"  [FAIL] KeyboardInterrupt 双层缺失 (run_scan: {has_run_scan_kbd}, __main__: {has_main_kbd})")

        return False

    print(f"  [OK] KeyboardInterrupt 双层 → sys.exit(130) (run_scan 内 + __main__ 兜底)")

    return True





def check_generate_variants_exit_1() -> bool:

    """Check 7: generate_variants 失败 → sys.exit(1) (run_scan 内)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    func_src = ast.get_source_segment(src, func) or ""

    if "generate_variants" not in func_src:

        print(f"  [FAIL] run_scan 未调 generate_variants")

        return False

    if "sys.exit(1)" not in func_src:

        print(f"  [FAIL] run_scan 内缺 sys.exit(1) (generate_variants 失败)")

        return False

    print(f"  [OK] run_scan generate_variants 失败 → sys.exit(1) (协议层错误退出码 1)")

    return True





def check_main_returns_int() -> bool:

    """Check 8: main() 返回 int (跟 web-vuln-scan 对齐)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "main"),

        None,

    )

    if func is None:

        print(f"  [FAIL] main 函数未定义")

        return False

    # main 签名应有 -> int

    if func.returns is None:

        print(f"  [FAIL] main() 缺 -> int 返回注解")

        return False

    if not hasattr(func.returns, "id") or func.returns.id != "int":

        print(f"  [FAIL] main() 返回注解不是 int: {ast.dump(func.returns)}")

        return False

    # 至少有一处 return 0

    has_return_0 = False

    for node in ast.walk(func):

        if isinstance(node, ast.Return) and node.value is not None:

            if isinstance(node.value, ast.Constant) and node.value.value == 0:

                has_return_0 = True

    if not has_return_0:

        print(f"  [FAIL] main() 无 return 0")

        return False

    print(f"  [OK] main() -> int 返回 + return 0 (与 web-vuln-scan 对齐)")

    return True





# === Check 9-12: 动态验证 ===



def check_dynamic_bad_target() -> bool:

    """Check 9: -T notaurl → exit 2 (无 scheme)."""

    code, out, err = _run_cli([

        "-T", "notaurl",

        "-P", "/",

    ])

    if code == 2 and ("target 必须是 http://" in err or "http://" in err):

        print(f"  [OK] 动态: -T notaurl → exit 2 (scheme 校验)")

        return True

    print(f"  [FAIL] 动态: -T notaurl 退出码 {code}: {err[:200]}")

    return False





def check_dynamic_bad_path() -> bool:

    """Check 10: -P no-slash → exit 2 (path 不以 / 开头)."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "-P", "no-slash",

    ])

    if code == 2 and "必须以 / 开头" in err:

        print(f"  [OK] 动态: -P no-slash → exit 2 (path 开头校验)")

        return True

    print(f"  [FAIL] 动态: -P no-slash 退出码 {code}: {err[:200]}")

    return False





def check_dynamic_threads_zero() -> bool:

    """Check 11: -t 0 → exit 2 (threads 范围校验)."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "-P", "/",

        "-t", "0",

    ])

    if code == 2 and "threads 必须在 1-100" in err:

        print(f"  [OK] 动态: -t 0 → exit 2 (threads 范围校验)")

        return True

    print(f"  [FAIL] 动态: -t 0 退出码 {code}: {err[:200]}")

    return False





def check_dynamic_port_unreachable() -> bool:

    """Check 12: -T http://127.0.0.1:1 (端口不通) → exit 1 (端口预检失败)."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:1",

        "-P", "/",

        "-t", "1",

    ], timeout=15)

    # 端口预检失败 → exit 1

    if code == 1:

        print(f"  [OK] 动态: 127.0.0.1:1 端口不通 → exit 1 (端口预检)")

        return True

    print(f"  [FAIL] 动态: 127.0.0.1:1 退出码 {code}: {err[:200]}")

    return False





def test_verify_round_waf_bypass2():

    print("=" * 60)

    print("verify_round_waf_bypass2.py — web-waf-bypass Round 2 (退出码契约)")

    print("=" * 60)

    static_checks = [

        ("validate_args 9 校验", check_validate_8_validators),

        ("validate_args 8+ exit 2", check_validate_8_exits),

        ("validate_args 无 exit 0", check_validate_no_exit_0),

        ("precheck_target exit 1", check_precheck_target_exit_1),

        ("save_results OSError exit 1", check_save_results_exit_1),

        ("KeyboardInterrupt 双层 exit 130", check_ctrl_c_exit_130_double),

        ("generate_variants 失败 exit 1", check_generate_variants_exit_1),

        ("main() -> int", check_main_returns_int),

    ]

    dynamic_checks = [

        ("-T notaurl exit 2", check_dynamic_bad_target),

        ("-P no-slash exit 2", check_dynamic_bad_path),

        ("-t 0 exit 2", check_dynamic_threads_zero),

        ("127.0.0.1:1 端口不通 exit 1", check_dynamic_port_unreachable),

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

        test_verify_round_waf_bypass2()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

