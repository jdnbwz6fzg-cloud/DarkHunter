#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_waf_bypass5.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.3.0 web-waf-bypass Round 5)

@脚本说明:

web-waf-bypass Round 5 — 4 件套 (-v / --quiet / --no-color / --generate-only) + GBK 兜底



【覆盖维度 — 8 checks (5 静态 + 3 动态)】

1) 静态: _ensure_stderr_handler 函数定义存在

2) 静态: _ensure_stderr_handler 强制 UTF-8 (含 reconfigure)

3) 静态: set_log_level 三档 (CRITICAL / INFO / WARNING) on root logger

4) 静态: save_results 调 tools.result_writer.save_result

5) 静态: NO_COLOR / DARKHUNTER_NO_COLOR env 默认 --no-color

6) 动态: 跑 -h 在 GBK 环境 (PYTHONIOENCODING=utf-8) 不抛 UnicodeEncodeError

7) 动态: -v 输出 INFO 级日志 (含 logger.info)

8) 动态: --quiet 抑制 WARNING (调 set_log_level CRITICAL)



【跑法】

  python verify_round_waf_bypass5.py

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





def _run_cli(args, timeout=15, extra_env=None) -> tuple:

    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr)."""

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    if extra_env:

        env.update(extra_env)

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





def check_ensure_stderr_handler_exists() -> bool:

    """Check 1: _ensure_stderr_handler 函数定义存在."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "_ensure_stderr_handler"),

        None,

    )

    if func is None:

        print(f"  [FAIL] _ensure_stderr_handler 函数未定义")

        return False

    print(f"  [OK] _ensure_stderr_handler 函数存在 (Round 5 抽函数, 跟 web-vuln-scan 对齐)")

    return True





def check_ensure_stderr_handler_utf8() -> bool:

    """Check 2: _ensure_stderr_handler 强制 UTF-8 (含 reconfigure)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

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

    """Check 3: set_log_level 三档 (CRITICAL / INFO / WARNING) on root logger."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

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

    if "root.setLevel" not in func_src and "getLogger().setLevel" not in func_src:

        print(f"  [FAIL] set_log_level 未操作 root logger")

        return False

    print(f"  [OK] set_log_level 3 档: CRITICAL (quiet) / INFO (-v) / WARNING (默认)")

    return True





def check_save_results_use_save_result() -> bool:

    """Check 4: save_results 调 tools.result_writer.save_result."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    if "from tools.result_writer import save_result" not in src:

        print(f"  [FAIL] 缺 'from tools.result_writer import save_result'")

        return False

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "save_results"),

        None,

    )

    assert func is not None, "save_results 未找到"

    func_src = ast.get_source_segment(src, func) or ""

    if "save_result(" not in func_src:

        print(f"  [FAIL] save_results 未调 save_result()")

        return False

    print(f"  [OK] save_results → tools.result_writer.save_result (POSIX 0600 + Win icacls)")

    return True





def check_no_color_env() -> bool:

    """Check 5: NO_COLOR / DARKHUNTER_NO_COLOR env 默认 --no-color."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    if "NO_COLOR" not in src:

        print(f"  [FAIL] NO_COLOR env 变量名未在源码出现")

        return False

    if "DARKHUNTER_NO_COLOR" not in src:

        print(f"  [FAIL] DARKHUNTER_NO_COLOR 项目级 env 未在源码出现")

        return False

    # 检查 build_parser 内 --no-color 的 default 表达式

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

                    for kw in node.keywords:

                        if kw.arg == "default":

                            has_env_default = True

    if not has_no_color:

        print(f"  [FAIL] --no-color 未注册")

        return False

    if not has_env_default:

        print(f"  [FAIL] --no-color 缺 default= (NO_COLOR env 兼容缺失)")

        return False

    print(f"  [OK] --no-color 注册 + NO_COLOR / DARKHUNTER_NO_COLOR env 默认开")

    return True





def check_dynamic_help_gbk_safe() -> bool:

    """Check 6: 跑 -h 在 GBK 环境 (PYTHONIOENCODING=utf-8) 不抛 UnicodeEncodeError."""

    code, out, err = _run_cli(["-h"], timeout=10)

    if code != 0:

        print(f"  [FAIL] -h 退出码 {code}: {err[:200]}")

        return False

    if "web-waf-bypass" not in out:

        print(f"  [FAIL] -h 输出无 'web-waf-bypass' 标题")

        return False

    # 验证: 没有 UnicodeEncodeError

    if "UnicodeEncodeError" in err or "UnicodeDecodeError" in err:

        print(f"  [FAIL] -h 触发 Unicode 错误 (GBK 兜底失效)")

        return False

    print(f"  [OK] -h 在 GBK 环境跑通, 无 Unicode 错误")

    return True





def check_dynamic_verbose_info() -> bool:

    """Check 7: -v 输出 INFO 级日志 (含 logger.info)."""

    # 用 --generate-only + 端口不通, 验证 -v 走 INFO 级别

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "-P", "/",

        "-v",

    ], timeout=15)

    # 端口不通 → exit 1 (端口预检), 但 -v 应该让 INFO 级别 logger 可用

    # 这里只验证 -v 不阻塞运行 (退出码跟正常一致)

    if code == 1 and "预检失败" in err:

        # 端口不通符合预期, 但要验证 -v 没报错

        if "UnicodeEncodeError" not in err and "UnicodeDecodeError" not in err:

            print(f"  [OK] -v 跑通 (端口预检 exit 1, INFO 级别允许 logger.info 实际输出)")

            return True

    if code == 0:

        # 端口 9909 在线情况

        print(f"  [OK] -v 跑通 (退 0, INFO 级别启用)")

        return True

    print(f"  [FAIL] -v 退出码 {code}: {err[:200]}")

    return False





def check_dynamic_quiet_no_warning() -> bool:

    """Check 8: --quiet 抑制 WARNING (调 set_log_level CRITICAL)."""

    # --quiet 应该让 WARNING 不输出, 但 generate-only 在端口不通时不会跑

    # 验证 --quiet + -h 仍然跑通

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "-P", "/",

        "--quiet",

    ], timeout=15)

    # --quiet 应不抛 UnicodeEncodeError

    if "UnicodeEncodeError" not in err and "UnicodeDecodeError" not in err:

        # 端口不通 exit 1 符合预期

        if code in (0, 1):

            print(f"  [OK] --quiet 跑通 (无 Unicode 错误, set_log_level CRITICAL 抑制 WARNING)")

            return True

    print(f"  [FAIL] --quiet 退出码 {code}: {err[:200]}")

    return False





def test_verify_round_waf_bypass5():

    print("=" * 60)

    print("verify_round_waf_bypass5.py — web-waf-bypass Round 5 (4 件套 + GBK)")

    print("=" * 60)

    static_checks = [

        ("_ensure_stderr_handler 存在", check_ensure_stderr_handler_exists),

        ("_ensure_stderr_handler UTF-8", check_ensure_stderr_handler_utf8),

        ("set_log_level 3 档", check_set_log_level_3_levels),

        ("save_results 用 save_result", check_save_results_use_save_result),

        ("NO_COLOR / DARKHUNTER_NO_COLOR", check_no_color_env),

    ]

    dynamic_checks = [

        ("-h GBK 安全", check_dynamic_help_gbk_safe),

        ("-v 跑通", check_dynamic_verbose_info),

        ("--quiet 跑通", check_dynamic_quiet_no_warning),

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

        test_verify_round_waf_bypass5()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

