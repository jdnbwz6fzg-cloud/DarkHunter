#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_web_vuln1.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 1)

@脚本说明:

web-vuln-scan Round 1 — 字典加载 + epilog 静态验证

(对应 web-brute Round 1 范式: 字典 + epilog 4 场景)



【覆盖维度 — 6 checks】

1) 10 个 payload/keys 字典文件存在

2) 每个字典文件行数 >= 阈值 (sqli 30 / xss 25 / ssrf 15 / cmdi 15 /

   ssti 20 / deser 20 / shiro_keys 5 / upload 15 / crypto 5 / sensitive 走内置)

3) load_payload_list helper 能正确加载 (空行 / # 开头跳过)

4) CLI epilog 4 场景: dry-run / 无 vuln-type 错误 / 错 vuln-type 错误 / -h 正常

5) CLI 顶部 12 个 detect 函数都注册到 _DETECT_FUNCTIONS

6) CLI 12 个路径映射 (sql → sqli_utils, authbypass → auth_bypass_utils)



【跑法】

  python verify_round_web_vuln1.py

  # 预期: 6/6 PASS, exit 0

"""

from __future__ import annotations

import re

import subprocess

import sys

from pathlib import Path

import pytest  # v2.2.0 P1-1: pytest skip decorator



PROJECT_ROOT = Path(__file__).resolve().parent.parent



# === 字典文件清单 + 行数下限 ===

DICT_EXPECT = {

    "wordlists/sqli_payloads.txt":   30,

    "wordlists/xss_payloads.txt":    25,

    "wordlists/ssrf_targets.txt":    15,

    "wordlists/cmdi_payloads.txt":   15,

    "wordlists/ssti_payloads.txt":   20,

    "wordlists/deser_payloads.txt":  20,

    "wordlists/shiro_keys.txt":       5,

    "wordlists/upload_payloads.txt": 15,

    "wordlists/crypto_js_libs.txt":   5,

}



# === CLI 顶部 _DETECT_FUNCTIONS 应该包含的 12 个 ===

EXPECTED_DETECT_FUNCTIONS = {

    "sql", "xss", "ssrf", "cmdi", "ssti", "deser",

    "shiro", "jwt", "upload", "authbypass", "crypto", "sensitive",

}



# === CLI 12 个模块映射 ===

EXPECTED_MODULE_MAPPING = {

    "sql":         "sqli_utils",

    "xss":         "xss_utils",

    "ssrf":        "ssrf_utils",

    "cmdi":        "cmdi_utils",

    "ssti":        "ssti_utils",

    "deser":       "deser_utils",

    "shiro":       "shiro_utils",

    "jwt":         "jwt_utils",

    "upload":      "upload_utils",

    "authbypass":  "auth_bypass_utils",  # 注意: 模块名是 auth_bypass_utils 不是 authbypass_utils

    "crypto":      "crypto_utils",

    "sensitive":   "sensitive_utils",

}





def _run_cli(args, timeout=15) -> tuple:

    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr).



    Windows 11 CN PowerShell GBK 兼容: 用 errors="replace" + encoding="utf-8"

    防止 0xab 之类非 GBK 字节触发 UnicodeDecodeError.

    子进程 env 继承父进程 + 强制 PYTHONIOENCODING=utf-8 (SystemRoot 等 Windows

    必要 env 变量不能丢, 否则 Windows API 初始化失败).

    """

    import os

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





def check_dict_files() -> bool:

    """Check 1: 10 个字典文件存在."""

    missing = []

    for rel in DICT_EXPECT:

        if not (PROJECT_ROOT / rel).is_file():

            missing.append(rel)

    if missing:

        print(f"  [FAIL] 字典文件缺失: {missing}")

        return False

    print(f"  [OK] 9 个 payload/keys 字典文件存在 (sensitive 走内置)")

    return True





def check_dict_line_counts() -> bool:

    """Check 2: 每个字典文件行数 >= 阈值."""

    from tools.dict_loader import load_payload_list

    fails = []

    for rel, min_lines in DICT_EXPECT.items():

        try:

            payloads = load_payload_list(PROJECT_ROOT / rel)

            if len(payloads) < min_lines:

                fails.append(f"{rel}={len(payloads)} < {min_lines}")

        except Exception as e:

            fails.append(f"{rel}: 加载失败 {e}")

    if fails:

        print(f"  [FAIL] 字典行数不足: {fails}")

        return False

    print(f"  [OK] 9 个字典行数均 >= 阈值 (sqli 30 / xss 25 / ssrf 15 / cmdi 15 / ssti 20 / deser 20 / shiro 5 / upload 15 / crypto 5)")

    return True





def check_load_payload_list() -> bool:

    """Check 3: load_payload_list 跳过空行 / # 开头."""

    from tools.dict_loader import load_payload_list

    # 用 sqli 字典测

    payloads = load_payload_list(PROJECT_ROOT / "wordlists/sqli_payloads.txt")

    # 验证: 没空字符串 / 没 # 开头

    empty_or_comment = [p for p in payloads if not p or p.startswith("#")]

    if empty_or_comment:

        print(f"  [FAIL] load_payload_list 没过滤空行/#: {empty_or_comment[:3]}")

        return False

    # 验证: 至少包含 1 个 SQL 注入特征

    has_sql = any("'" in p or "--" in p or "OR" in p.upper() for p in payloads)

    if not has_sql:

        print(f"  [FAIL] sqli 字典里没找到 SQL 注入特征 payload")

        return False

    print(f"  [OK] load_payload_list 正确过滤 (跳过空行 + # 开头) + 包含 SQL 特征")

    return True





def check_cli_help() -> bool:

    """Check 4a: -h 跑通."""

    code, out, err = _run_cli(["-h"])

    if code != 0:

        print(f"  [FAIL] -h 退出码 {code}: {err[:100]}")

        return False

    if "web-vuln-scan" not in out:

        print(f"  [FAIL] -h 输出无 'web-vuln-scan': {out[:100]}")

        return False

    print(f"  [OK] -h 跑通, 显示 'web-vuln-scan' 标题")

    return True





def check_cli_dry_run() -> bool:

    """Check 4b: --dry-run 跑通."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "--vuln-type", "sql",

        "--dry-run",

    ])

    if code != 0:

        print(f"  [FAIL] --dry-run 退出码 {code}: {err[:200]}")

        return False

    if "dry-run" not in out:

        print(f"  [FAIL] --dry-run 输出无 'dry-run' 标识")

        return False

    print(f"  [OK] --dry-run 跑通, 显示 payload 清单")

    return True





def check_cli_bad_vuln_type() -> bool:

    """Check 4c: 错 vuln-type 返 exit 2."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "--vuln-type", "nosuchvuln",

    ])

    if code != 2:

        print(f"  [FAIL] 错 vuln-type 退出码应为 2, 实际 {code}")

        return False

    if "不支持的漏洞类型" not in err:

        print(f"  [FAIL] 错 vuln-type 错误消息不在 stderr: {err[:200]}")

        return False

    print(f"  [OK] 错 vuln-type 返 exit 2 + 错误消息正确")

    return True





def check_cli_missing_target() -> bool:

    """Check 4d: 无 -T 返 exit 2 (argparse required)."""

    code, out, err = _run_cli([

        "--vuln-type", "sql",

    ])

    if code != 2:

        print(f"  [FAIL] 无 -T 退出码应为 2, 实际 {code}")

        return False

    print(f"  [OK] 无 -T 返 exit 2 (argparse required=True)")

    return True





def check_detect_functions_registered() -> bool:

    """Check 5: CLI 顶部 _DETECT_FUNCTIONS 包含 12 个."""

    # 读 CLI 源码,正则匹配 _DETECT_FUNCTIONS = { ... }

    cli_path = PROJECT_ROOT / "brute" / "web_vuln_scan.py"

    src = cli_path.read_text(encoding="utf-8")

    # 找 _DETECT_FUNCTIONS 字典

    m = re.search(r"_DETECT_FUNCTIONS\s*=\s*\{([^}]+)\}", src, re.DOTALL)

    if not m:

        print(f"  [FAIL] 没找到 _DETECT_FUNCTIONS 字典")

        return False

    block = m.group(1)

    registered = set(re.findall(r'"(\w+)":', block))

    missing = EXPECTED_DETECT_FUNCTIONS - registered

    if missing:

        print(f"  [FAIL] _DETECT_FUNCTIONS 缺: {missing}")

        return False

    print(f"  [OK] _DETECT_FUNCTIONS 注册 12 个漏洞类型")

    return True





def check_module_mapping() -> bool:

    """Check 6: 12 个模块名映射正确 (含 sql → sqli / authbypass → auth_bypass)."""

    cli_path = PROJECT_ROOT / "brute" / "web_vuln_scan.py"

    src = cli_path.read_text(encoding="utf-8")

    m = re.search(r"_DETECT_FUNCTIONS\s*=\s*\{([^}]+)\}", src, re.DOTALL)

    if not m:

        print(f"  [FAIL] 没找到 _DETECT_FUNCTIONS 字典")

        return False

    block = m.group(1)

    actual_mapping = {}

    for line_match in re.finditer(r'"(\w+)":\s*\("(\w+)",\s*"(\w+)"\)', block):

        vt, mod, fn = line_match.groups()

        actual_mapping[vt] = mod

    if actual_mapping != EXPECTED_MODULE_MAPPING:

        diffs = []

        for vt in EXPECTED_MODULE_MAPPING:

            if actual_mapping.get(vt) != EXPECTED_MODULE_MAPPING[vt]:

                diffs.append(f"{vt}: 实际 {actual_mapping.get(vt)}, 期望 {EXPECTED_MODULE_MAPPING[vt]}")

        print(f"  [FAIL] 模块映射错: {diffs}")

        return False

    print(f"  [OK] 12 个模块名映射正确 (含 sql→sqli_utils / authbypass→auth_bypass_utils)")

    return True





def test_verify_round_web_vuln1():

    print("=" * 60)

    print("verify_round_web_vuln1.py — web-vuln-scan Round 1")

    print("=" * 60)

    checks = [

        ("字典文件存在",        check_dict_files),

        ("字典行数阈值",        check_dict_line_counts),

        ("load_payload_list 过滤", check_load_payload_list),

        ("CLI -h 跑通",         check_cli_help),

        ("CLI --dry-run 跑通",  check_cli_dry_run),

        ("错 vuln-type exit 2", check_cli_bad_vuln_type),

        ("无 -T exit 2",        check_cli_missing_target),

        ("_DETECT_FUNCTIONS 12 个", check_detect_functions_registered),

        ("模块名映射正确",      check_module_mapping),

    ]

    passed = 0

    for name, fn in checks:

        print(f"\n[check] {name}")

        if fn():

            passed += 1

    total = len(checks)

    print(f"\n=== {passed}/{total} PASS ===")

    assert passed == total, f"{passed}/{total} 不全 PASS"





if __name__ == "__main__":

    try:

        test_verify_round_web_vuln1()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

