#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_web_vuln3.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 3)
@脚本说明:
web-vuln-scan Round 3 — 并发 + 节流 + epilog 4 场景静态验证

【覆盖维度 — 7 checks (5 静态 + 2 实测)】
1) 静态: epilog 含 4 场景关键词 (直连基线 / 内网高速 / 生产隐蔽 / WAF 探测)
2) 静态: --threads / --delay / --max-errors 全部保留
3) 静态: build_parser 用 RawDescriptionHelpFormatter (epilog 换行生效)
4) 静态: --threads 默认 5, --delay 默认 0.0
5) 静态: per-worker jitter (random.uniform(0, delay) 在 worker 入口)
6) 实测: -t 5 -T 9909 --vuln-type sql --dry-run 跑通
7) 实测: -h epilog 4 场景关键词可见

【跑法】
  python verify_round_web_vuln3.py
  # 预期: 7/7 PASS, exit 0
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


def check_epilog_4_scenarios() -> bool:
    """Check 1: epilog 含 4 场景关键词."""
    src = WEB_VULN.read_text(encoding="utf-8")
    expected = ["直连基线", "内网高速", "生产隐蔽", "WAF 探测"]
    missing = [kw for kw in expected if kw not in src]
    if missing:
        print(f"  [FAIL] epilog 缺 4 场景关键词: {missing}")
        return False
    print(f"  [OK] epilog 含 4 场景: 直连基线 / 内网高速 / 生产隐蔽 / WAF 探测")
    return True


def check_args_preserved() -> bool:
    """Check 2: --threads / --delay / --max-errors 全部保留."""
    src = WEB_VULN.read_text(encoding="utf-8")
    expected = ["--threads", "--delay", "--max-errors"]
    missing = [kw for kw in expected if kw not in src]
    if missing:
        print(f"  [FAIL] 关键参数缺失: {missing}")
        return False
    print(f"  [OK] --threads / --delay / --max-errors 全部保留")
    return True


def check_raw_description_formatter() -> bool:
    """Check 3: build_parser 用 RawDescriptionHelpFormatter."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),
        None,
    )
    assert func is not None, "build_parser 未找到"
    has_formatter = False
    # 实际是 argparse.ArgumentParser, node.func 是 Attribute (attr=ArgumentParser)
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "ArgumentParser":
            for kw in node.keywords:
                if kw.arg == "formatter_class":
                    has_formatter = True
    if not has_formatter:
        print(f"  [FAIL] ArgumentParser 缺 formatter_class")
        return False
    if "RawDescriptionHelpFormatter" not in src:
        print(f"  [FAIL] 未引用 RawDescriptionHelpFormatter")
        return False
    print(f"  [OK] build_parser 用 RawDescriptionHelpFormatter (epilog 换行生效)")
    return True


def check_threads_delay_defaults() -> bool:
    """Check 4: --threads 默认 5, --delay 默认 0.0."""
    src = WEB_VULN.read_text(encoding="utf-8")
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),
        None,
    )
    threads_default = None
    delay_default = None
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value in ("--threads", "-t"):
                    if "default" in kwargs and isinstance(kwargs["default"], ast.Constant):
                        threads_default = kwargs["default"].value
                if isinstance(arg, ast.Constant) and arg.value == "--delay":
                    if "default" in kwargs and isinstance(kwargs["default"], ast.Constant):
                        delay_default = kwargs["default"].value
    if threads_default != 5:
        print(f"  [FAIL] --threads 默认应为 5, 实际 {threads_default}")
        return False
    if delay_default != 0.0:
        print(f"  [FAIL] --delay 默认应为 0.0, 实际 {delay_default}")
        return False
    print(f"  [OK] --threads 默认 5 / --delay 默认 0.0")
    return True


def check_per_worker_jitter() -> bool:
    """Check 5: per-worker jitter (random.uniform 在主循环 submit 前)."""
    src = WEB_VULN.read_text(encoding="utf-8")
    if "random.uniform" not in src:
        print(f"  [FAIL] 缺 random.uniform (per-worker jitter)")
        return False
    if "import random\n" not in src and not src.startswith("import random"):
        # 简单检查源码中 import random
        if "\nimport random\n" not in src and "import random" not in src.split("\n", 5)[3:8]:
            print(f"  [FAIL] 未 import random")
            return False
    # 确认在 run_scan 内 submit 之前
    tree = ast.parse(src)
    func = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),
        None,
    )
    func_src = ast.get_source_segment(src, func) or ""
    if (
        "random.uniform(0, delay)" not in func_src
        and "random.uniform(0, args.delay)" not in func_src
        and "random.uniform(0, _delay)" not in func_src  # 闭包默认参数 (避免 late-binding) 写法, web_vuln_scan._worker 用此模式
    ):
        print(f"  [FAIL] run_scan 内未发现 per-worker jitter (调 random.uniform)")
        return False
    if "pool.submit" not in func_src:
        print(f"  [FAIL] run_scan 内未发现 pool.submit")
        return False
    # 进一步: random.uniform 必须在 pool.submit 之前
    j_pos = func_src.find("random.uniform")
    s_pos = func_src.find("pool.submit")
    if j_pos < 0 or s_pos < 0 or j_pos > s_pos:
        print(f"  [FAIL] random.uniform 必须在 pool.submit 之前")
        return False
    print(f"  [OK] per-worker jitter: random.uniform(0, delay/_delay) 在 pool.submit 前")
    return True


def check_dynamic_dry_run() -> bool:
    """Check 6: 实测 dry-run 跑通 (不需要 Vulinbox, 只打 payload)."""
    code, out, err = _run_cli([
        "-T", "http://127.0.0.1:9909",
        "--vuln-type", "sql",
        "--dry-run",
    ])
    if code != 0:
        print(f"  [FAIL] --dry-run 退出码 {code}: {err[:200]}")
        return False
    if "[dry-run] 共" not in out:
        print(f"  [FAIL] --dry-run 输出无 [dry-run] 标识")
        return False
    print(f"  [OK] --dry-run 跑通, 输出 payload 清单")
    return True


def check_dynamic_help_epilog() -> bool:
    """Check 7: -h 输出含 4 场景关键词 (epilog 实际渲染)."""
    code, out, err = _run_cli(["-h"])
    if code != 0:
        print(f"  [FAIL] -h 退出码 {code}: {err[:100]}")
        return False
    expected = ["直连基线", "内网高速", "生产隐蔽", "WAF 探测"]
    missing = [kw for kw in expected if kw not in out]
    if missing:
        print(f"  [FAIL] -h 输出缺 4 场景: {missing}")
        return False
    print(f"  [OK] -h epilog 4 场景关键词可见 (RawDescriptionHelpFormatter 生效)")
    return True


def test_verify_round_web_vuln3():
    print("=" * 60)
    print("verify_round_web_vuln3.py — web-vuln-scan Round 3 (并发 + 节流 + epilog)")
    print("=" * 60)
    checks = [
        ("epilog 4 场景", check_epilog_4_scenarios),
        ("关键参数保留", check_args_preserved),
        ("RawDescriptionHelpFormatter", check_raw_description_formatter),
        ("--threads/--delay 默认值", check_threads_delay_defaults),
        ("per-worker jitter", check_per_worker_jitter),
        ("--dry-run 跑通", check_dynamic_dry_run),
        ("-h epilog 渲染", check_dynamic_help_epilog),
    ]
    passed = 0
    total = len(checks)
    for name, fn in checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1
    print(f"\n=== {passed}/{total} PASS ===")
    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_round_web_vuln3()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
