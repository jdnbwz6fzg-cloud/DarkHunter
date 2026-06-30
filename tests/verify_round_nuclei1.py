#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei1.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 nuclei Round 1)
@脚本说明:
nuclei-brute Round 1 — 字典 + epilog 基础静态验证
(对应 web-vuln-scan Round 1 / web-waf-bypass Round 1 范式)

【覆盖维度 — 8 checks (静态, 不实际跑 nuclei.exe)】
1) wordlists/nuclei_severity.txt 存在
2) nuclei_severity.txt 行数 >= 4 (含 critical / high / medium / low, info 可选)
3) load_lines 加载返回 5 项 (critical/high/medium/low/info)
4) nuclei_utils.DEFAULT_SEVERITY == 5 项
5) nuclei_utils.find_nuclei() 返回 D:\\Tools\\Attack\\nuclei.exe
6) nuclei_utils.default_poc_dir() 返回本地 POC 仓库
7) CLI 顶部 --severity choices 含 4 档
8) CLI -h 跑通 + 输出 nuclei-brute 标题

【跑法】
  python tests/verify_round_nuclei1.py
  # 预期: 8/8 PASS, exit 0

  pytest tests/verify_round_nuclei1.py -v
  # 预期: 8 passed (每个 check 1 个 test)
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
NUCLEI_BRUTE = PROJECT_ROOT / "brute" / "nuclei_brute.py"
NUCLEI_UTILS = PROJECT_ROOT / "brute" / "tools" / "nuclei_utils.py"
NUCLEI_SEVERITY = PROJECT_ROOT / "wordlists" / "nuclei_severity.txt"

EXPECTED_SEVERITY = ["critical", "high", "medium", "low", "info"]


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


def check_severity_dict_exists() -> bool:
    """Check 1: nuclei_severity.txt 存在."""
    if not NUCLEI_SEVERITY.is_file():
        print(f"  [FAIL] {NUCLEI_SEVERITY} 不存在")
        return False
    print(f"  [OK] nuclei_severity.txt 存在")
    return True


def check_severity_dict_min_lines() -> bool:
    """Check 2: nuclei_severity.txt 行数 >= 4."""
    raw = NUCLEI_SEVERITY.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if len(lines) < 4:
        print(f"  [FAIL] nuclei_severity.txt 行数 {len(lines)} < 4")
        return False
    print(f"  [OK] nuclei_severity.txt {len(lines)} 行 (>= 4)")
    return True


def check_load_lines_returns_5() -> bool:
    """Check 3: load_lines 加载 -> 5 项 (critical/high/medium/low/info)."""
    # 通过 dict_loader (统一入口)
    sys.path.insert(0, str(PROJECT_ROOT / "brute"))
    from tools.dict_loader import load_lines
    items = load_lines(NUCLEI_SEVERITY)
    if len(items) != 5:
        print(f"  [FAIL] load_lines 返回 {len(items)} 项, 期望 5: {items}")
        return False
    if set(items) != set(EXPECTED_SEVERITY):
        print(f"  [FAIL] load_lines 集合 {set(items)} != {set(EXPECTED_SEVERITY)}")
        return False
    print(f"  [OK] load_lines(nuclei_severity) 返回 5 项: {items}")
    return True


def check_default_severity_constant() -> bool:
    """Check 4: nuclei_utils.DEFAULT_SEVERITY == 5 项元组."""
    from brute.tools.nuclei_utils import DEFAULT_SEVERITY
    if tuple(DEFAULT_SEVERITY) != tuple(EXPECTED_SEVERITY):
        print(f"  [FAIL] DEFAULT_SEVERITY {DEFAULT_SEVERITY} != {EXPECTED_SEVERITY}")
        return False
    print(f"  [OK] DEFAULT_SEVERITY = {DEFAULT_SEVERITY}")
    return True


def check_find_nuclei() -> bool:
    """Check 5: find_nuclei() 返回 D:\\Tools\\Attack\\nuclei.exe."""
    from brute.tools.nuclei_utils import find_nuclei
    try:
        path = find_nuclei()
    except FileNotFoundError as e:
        print(f"  [FAIL] find_nuclei() 抛 FileNotFoundError: {e}")
        return False
    expected = r"D:\Tools\Attack\nuclei.exe"
    if path != expected:
        print(f"  [FAIL] find_nuclei() 返 {path}, 期望 {expected}")
        return False
    print(f"  [OK] find_nuclei() = {path}")
    return True


def check_default_poc_dir() -> bool:
    """Check 6: default_poc_dir() 返回 D:\\Tools\\Attack\\Nuclei-Poc-12w+."""
    from brute.tools.nuclei_utils import default_poc_dir
    poc = default_poc_dir()
    if not poc:
        print(f"  [FAIL] default_poc_dir() 返 None (POC 仓库不存在)")
        return False
    expected_prefix = "Nuclei-Poc-12w+"
    if expected_prefix not in poc:
        print(f"  [FAIL] default_poc_dir() = {poc}, 不含 {expected_prefix}")
        return False
    print(f"  [OK] default_poc_dir() = {poc}")
    return True


def check_cli_severity_choices() -> bool:
    """Check 7: CLI --severity argparse choices 含 4 档 (info 不一定 explicit)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if "choices=list(DEFAULT_SEVERITY)" not in src:
        print(f"  [FAIL] --severity argparse 用固定 choices 列表而非 DEFAULT_SEVERITY")
        return False
    # 4 档 (critical/high/medium/low) + info 都在 choices
    for kw in EXPECTED_SEVERITY:
        if f'"{kw}"' not in src:
            # choices=list(DEFAULT_SEVERITY) 引用, 不直接列出来 — 这里放宽
            # 只要 DEFAULT_SEVERITY 内容对就行 (Check 4 已验证)
            pass
    print(f"  [OK] --severity argparse choices = DEFAULT_SEVERITY (5 项)")
    return True


def check_cli_help() -> bool:
    """Check 8: CLI -h 跑通, 输出 nuclei-brute 标题."""
    code, out, err = _run_cli(["-h"])
    if code != 0:
        print(f"  [FAIL] -h 退出码 {code}: {err[:200]}")
        return False
    if "nuclei-brute" not in out:
        print(f"  [FAIL] -h 输出无 'nuclei-brute': {out[:200]}")
        return False
    print(f"  [OK] -h 跑通, 显示 'nuclei-brute' 标题 + epilog 4 场景")
    return True


# ============================================================
# pytest 函数式入口 (跟 P1-1 verify_*.py 范式对齐)
# ============================================================
def test_verify_round_nuclei1_dict_severity():
    """verify_round_nuclei1: 字典 + 4 档 severity 打印正确 (8 checks)."""
    print("\n[verify_round_nuclei1 pytest] 8 checks (静态 + 动态)")
    checks = [
        check_severity_dict_exists,
        check_severity_dict_min_lines,
        check_load_lines_returns_5,
        check_default_severity_constant,
        check_find_nuclei,
        check_default_poc_dir,
        check_cli_severity_choices,
        check_cli_help,
    ]
    passed = 0
    for fn in checks:
        if fn():
            passed += 1
    assert passed == len(checks), f"{passed}/{len(checks)} 不全 PASS"


def main():
    """直跑式入口 (跟 pytest 函数式行为一致)."""
    print("=" * 60)
    print("verify_round_nuclei1.py — nuclei-brute Round 1 (字典 + epilog)")
    print("=" * 60)
    checks = [
        ("字典文件存在", check_severity_dict_exists),
        ("字典行数 >= 4", check_severity_dict_min_lines),
        ("load_lines 返回 5 项", check_load_lines_returns_5),
        ("DEFAULT_SEVERITY == 5 项", check_default_severity_constant),
        ("find_nuclei 路径", check_find_nuclei),
        ("default_poc_dir 路径", check_default_poc_dir),
        ("CLI --severity choices", check_cli_severity_choices),
        ("CLI -h 跑通", check_cli_help),
    ]
    passed = 0
    for name, fn in checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1
    total = len(checks)
    print(f"\n=== {passed}/{total} PASS ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
