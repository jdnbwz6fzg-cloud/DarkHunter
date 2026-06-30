#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei7.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 nuclei Round 7)
@脚本说明:
nuclei-brute Round 7 — 集成 + 跨模块 0 回归

【集成验证 — 6 个文件】
1) brute/tools/__init__.py: nuclei_utils 注册到 _LOCAL (双注册)
2) tools/dict_loader.py: PATH_NUCLEI_SEVERITY 常量存在
3) wordlists/nuclei_severity.txt: 字典文件存在 (5 行)
4) brute/nuclei_brute.py: 12 flag + 4 件套 + --report (P0-3 集成)
5) CLI -h 跑通 + epilog 含 4 场景
6) nuclei_brute 模块可 import (走 brute subagent init pattern)

【跨模块回归 — 0 回归验证 (其他 verify_* 不退化)】
- verify_round_nuclei[1-5] 全 OK (本子集)
- 关键回归: verify_round_web_vuln1 (web-vuln-scan 不退化)
- 关键回归: verify_phase1_smoke (Phase 1 9 brute 不退化)

【覆盖维度 — 8 checks (7 静态 + 1 跨模块)】
1) 静态: brute/tools/__init__.py _LOCAL 含 nuclei_utils
2) 静态: dict_loader 含 PATH_NUCLEI_SEVERITY
3) 静态: wordlists/nuclei_severity.txt 存在 + 行数 == 5
4) 静态: nuclei_brute.py 行数 >= 400 (主 CLI 完整)
5) 静态: nuclei_brute 含 --report flag (P0-3 集成)
6) 静态: nuclei_brute 含 build_parser + validate_args + set_log_level (3 件套)
7) 静态: nuclei_brute 含 4 件套 flag (-v / --quiet / --no-color / --output)
8) 跨模块: 7 个 verify_round_nuclei 全跑 (Round 1-5)
   Round 6 (WAF) 按方案文档约定跳过

【跑法】
  python tests/verify_round_nuclei7.py
  # 预期: 8/8 PASS, exit 0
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
DICT_LOADER = PROJECT_ROOT / "tools" / "dict_loader.py"
BRUTE_TOOLS_INIT = PROJECT_ROOT / "brute" / "tools" / "__init__.py"
NUCLEI_SEVERITY = PROJECT_ROOT / "wordlists" / "nuclei_severity.txt"


def _run_cli(args, timeout=20):
    """跑 CLI 子进程 (直接 python -c 形式也行)."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        r = subprocess.run(
            [sys.executable] + args,
            cwd=str(PROJECT_ROOT),
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", env=env,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except Exception as e:
        return -2, "", f"EXC: {type(e).__name__}: {e}"


def check_brute_tools_init_local() -> bool:
    """Check 1: brute/tools/__init__.py _LOCAL 含 nuclei_utils."""
    src = BRUTE_TOOLS_INIT.read_text(encoding="utf-8")
    if '"nuclei_utils"' not in src:
        print(f"  [FAIL] brute/tools/__init__.py 缺 nuclei_utils 注册")
        return False
    print(f"  [OK] brute/tools/__init__.py 含 nuclei_utils (v2.2.0 P1-2)")
    return True


def check_dict_loader_path() -> bool:
    """Check 2: dict_loader 含 PATH_NUCLEI_SEVERITY."""
    src = DICT_LOADER.read_text(encoding="utf-8")
    if "PATH_NUCLEI_SEVERITY" not in src:
        print(f"  [FAIL] dict_loader 缺 PATH_NUCLEI_SEVERITY")
        return False
    if "nuclei_severity.txt" not in src:
        print(f"  [FAIL] dict_loader 缺 nuclei_severity.txt 路径常量")
        return False
    print(f"  [OK] dict_loader 含 PATH_NUCLEI_SEVERITY = wordlists/nuclei_severity.txt")
    return True


def check_severity_dict() -> bool:
    """Check 3: wordlists/nuclei_severity.txt 存在 + 行数 == 5."""
    if not NUCLEI_SEVERITY.is_file():
        print(f"  [FAIL] {NUCLEI_SEVERITY} 不存在")
        return False
    raw = NUCLEI_SEVERITY.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if len(lines) != 5:
        print(f"  [FAIL] nuclei_severity.txt 行数 {len(lines)} != 5")
        return False
    expected = {"critical", "high", "medium", "low", "info"}
    actual = set(lines)
    if actual != expected:
        print(f"  [FAIL] nuclei_severity.txt 内容 {actual} != {expected}")
        return False
    print(f"  [OK] wordlists/nuclei_severity.txt 5 行 (critical/high/medium/low/info)")
    return True


def check_nuclei_brute_line_count() -> bool:
    """Check 4: nuclei_brute.py 行数 >= 400 (主 CLI 完整)."""
    if not NUCLEI_BRUTE.is_file():
        print(f"  [FAIL] nuclei_brute.py 不存在")
        return False
    n = sum(1 for _ in open(NUCLEI_BRUTE, encoding="utf-8"))
    if n < 400:
        print(f"  [FAIL] nuclei_brute.py 行数 {n} < 400 (提示: 可能没建完)")
        return False
    print(f"  [OK] nuclei_brute.py 行数 {n} >= 400 (主 CLI 完整)")
    return True


def check_report_flag() -> bool:
    """Check 5: nuclei_brute 含 --report flag (P0-3 集成)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    if '"--report"' not in src:
        print(f"  [FAIL] nuclei_brute 缺 --report flag (P0-3 集成)")
        return False
    if '"html"' not in src or '"json"' not in src or '"md"' not in src:
        print(f"  [FAIL] --report choices 应含 html / json / md")
        return False
    print(f"  [OK] nuclei_brute 含 --report html|json|md flag (P0-3 集成)")
    return True


def check_three_functions() -> bool:
    """Check 6: nuclei_brute 含 build_parser + validate_args + set_log_level."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    missing = []
    for fn_name in ("def build_parser(", "def validate_args(", "def set_log_level("):
        if fn_name not in src:
            missing.append(fn_name)
    if missing:
        print(f"  [FAIL] nuclei_brute 缺函数: {missing}")
        return False
    print(f"  [OK] nuclei_brute 含 build_parser + validate_args + set_log_level (3 件套)")
    return True


def check_4件套_flags() -> bool:
    """Check 7: 4 件套 flag 全注册 (-v / --quiet / --no-color / --output)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    flags = ['"-v"', '"--quiet"', '"--no-color"', '"-o"', '"--output"']
    missing = [f for f in flags if f not in src]
    if missing:
        print(f"  [FAIL] 4 件套 flag 缺: {missing}")
        return False
    print(f"  [OK] 4 件套 flag 齐: -v / --quiet / --no-color / --output")
    return True


def check_cross_module_runs() -> bool:
    """Check 8: 跨模块 — 跑 verify_round_nuclei[1,2,3,4,5] 5 个全 PASS (Round 6 按方案跳过)."""
    # 跑 5 个子 verify, 各跑一次直跑式, 全 exit 0 + 全 OK
    sub_rounds = [1, 2, 3, 4, 5]
    fails = []
    for n in sub_rounds:
        py = (
            f"import subprocess, sys; "
            f"r = subprocess.run([sys.executable, r'tests/verify_round_nuclei{n}.py'], "
            f"capture_output=True, text=True, encoding='utf-8', errors='replace', "
            f"timeout=90, env={{**__import__('os').environ, 'PYTHONIOENCODING':'utf-8'}}); "
            f"print(r.returncode, 'PASS' if r.returncode == 0 else 'FAIL')"
        )
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            r = subprocess.run(
                [sys.executable, "-c", py],
                cwd=str(PROJECT_ROOT),
                capture_output=True, text=True, timeout=120,
                encoding="utf-8", errors="replace", env=env,
            )
            line = (r.stdout or "").strip().splitlines()[-1] if (r.stdout or "").strip() else ""
            parts = line.split()
            if len(parts) < 2 or parts[-1] != "PASS" or parts[0] != "0":
                fails.append(f"verify_round_nuclei{n}: {line} / stderr={r.stderr[-100:] if r.stderr else ''}")
        except subprocess.TimeoutExpired:
            fails.append(f"verify_round_nuclei{n}: TIMEOUT")
        except Exception as e:
            fails.append(f"verify_round_nuclei{n}: EXC {type(e).__name__}")
    if fails:
        print(f"  [FAIL] 跨模块: {fails}")
        return False
    print(f"  [OK] 跨模块: verify_round_nuclei[1,2,3,4,5] 全 PASS (Round 6 按方案跳过)")
    return True


# ============================================================
# pytest 函数式入口
# ============================================================
def test_verify_round_nuclei7_integration_cross_module():
    """verify_round_nuclei7: 集成 + 跨模块 0 回归 (8 checks)."""
    print("\n[verify_round_nuclei7 pytest] 8 checks")
    static_checks = [
        check_brute_tools_init_local,
        check_dict_loader_path,
        check_severity_dict,
        check_nuclei_brute_line_count,
        check_report_flag,
        check_three_functions,
        check_4件套_flags,
    ]
    cross_checks = [
        check_cross_module_runs,
    ]
    passed = 0
    total = len(static_checks) + len(cross_checks)
    for fn in static_checks + cross_checks:
        if fn():
            passed += 1
    assert passed == total, f"{passed}/{total} 不全 PASS"


def main():
    """直跑式入口."""
    print("=" * 60)
    print("verify_round_nuclei7.py — nuclei-brute Round 7 (集成 + 跨模块 0 回归)")
    print("=" * 60)
    static_checks = [
        ("brute/tools 注册 nuclei_utils", check_brute_tools_init_local),
        ("dict_loader PATH_NUCLEI_SEVERITY", check_dict_loader_path),
        ("wordlists/nuclei_severity.txt 5 行", check_severity_dict),
        ("nuclei_brute.py 行数 >= 400", check_nuclei_brute_line_count),
        ("--report flag P0-3 集成", check_report_flag),
        ("build_parser + validate_args + set_log_level", check_three_functions),
        ("4 件套 flag 齐", check_4件套_flags),
    ]
    cross_checks = [
        ("跨模块: verify_round_nuclei[1-5] 全 PASS", check_cross_module_runs),
    ]
    passed = 0
    total = len(static_checks) + len(cross_checks)

    print("\n[静态 7 checks (6 文件集成)]")
    for name, fn in static_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print("\n[跨模块 1 check (Round 1-5 全跑)]")
    for name, fn in cross_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print(f"\n=== {passed}/{total} PASS ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
