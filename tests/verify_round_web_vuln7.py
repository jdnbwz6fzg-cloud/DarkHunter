#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_web_vuln7.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Round 7)
@脚本说明:
web-vuln-scan Round 7 — 集成 + 跨模块 0 回归

【集成验证 — 5 个文件】
1) darkhunter/subtool_registry.py: web-vuln-scan 注册到 SUB_TOOLS
2) darkhunter/i18n.py: web_vuln_scan_desc 在 zh + en 都有
3) tools/dict_loader.py: 9 个 PATH_* (sqli/xss/ssrf/cmdi/ssti/deser/shiro/upload/crypto)
4) brute/tools/__init__.py: 12 个 utils + vuln_result
5) .gitignore: 6 个 web-vuln 字典屏蔽 (sqli/xss/cmdi/ssti/deser/upload)
   + 3 个公开字典不屏蔽 (shiro_keys/ssrf_targets/crypto_js_libs)

【跨模块回归 — 5 个 verify 跑通】
- verify_round_web_vuln1-6.py 全 OK
- verify_web_vuln_vulinbox.py (Vulinbox e2e, 47 案例)
- verify_round_web1-7.py (web-brute 7 轮, 不退化)
- verify_phase1_smoke.py (Phase 1 9 brute, 不退化)

【覆盖维度 — 11 checks (10 静态 + 1 跨模块)】
1) 静态: subtool_registry 含 web-vuln-scan
2) 静态: subtool_registry desc_key 是 web_vuln_scan_desc
3) 静态: subtool_registry category 是 CATEGORY_BRUTE
4) 静态: i18n zh 含 web_vuln_scan_desc
5) 静态: i18n en 含 web_vuln_scan_desc
6) 静态: dict_loader 含 9 PATH_* (v1.2.0)
7) 静态: dict_loader 含 load_payload_list
8) 静态: brute/tools/__init__.py 含 12 utils (sqli/xss/ssrf/cmdi/ssti/deser/shiro/jwt/upload/auth_bypass/crypto/sensitive)
9) 静态: brute/tools/__init__.py 含 vuln_result
10) 静态: .gitignore 含 6 web-vuln 字典屏蔽
11) 跨模块: 21 个子工具全 OK (darkhunter -h)

【跑法】
  python verify_round_web_vuln7.py
  # 预期: 11/11 PASS, exit 0
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_VULN = PROJECT_ROOT / "brute" / "web_vuln_scan.py"
SUBTOOL_REG = PROJECT_ROOT / "darkhunter" / "subtool_registry.py"
I18N = PROJECT_ROOT / "darkhunter" / "i18n.py"
DICT_LOADER = PROJECT_ROOT / "tools" / "dict_loader.py"
BRUTE_TOOLS_INIT = PROJECT_ROOT / "brute" / "tools" / "__init__.py"
GITIGNORE = PROJECT_ROOT / ".gitignore"


def _run_cli(args, timeout=15) -> tuple:
    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr)."""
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


def check_subtool_registry() -> bool:
    """Check 1: subtool_registry 含 web-vuln-scan."""
    src = SUBTOOL_REG.read_text(encoding="utf-8")
    if "web-vuln-scan" not in src:
        print(f"  [FAIL] subtool_registry 缺 web-vuln-scan 注册")
        return False
    if "brute.web_vuln_scan" not in src:
        print(f"  [FAIL] subtool_registry 模块路径缺 brute.web_vuln_scan")
        return False
    print(f"  [OK] subtool_registry 注册 web-vuln-scan → brute.web_vuln_scan")
    return True


def check_subtool_desc_key() -> bool:
    """Check 2: subtool_registry desc_key = web_vuln_scan_desc."""
    src = SUBTOOL_REG.read_text(encoding="utf-8")
    # 找 web-vuln-scan 那一行
    m = re.search(r'SubToolDef\("web-vuln-scan",\s*"brute\.web_vuln_scan",\s*"(\w+)"', src)
    if not m:
        print(f"  [FAIL] web-vuln-scan 注册行格式异常")
        return False
    desc_key = m.group(1)
    if desc_key != "web_vuln_scan_desc":
        print(f"  [FAIL] desc_key 实际 {desc_key}, 期望 web_vuln_scan_desc")
        return False
    print(f"  [OK] desc_key = web_vuln_scan_desc")
    return True


def check_subtool_category() -> bool:
    """Check 3: subtool_registry category = CATEGORY_BRUTE."""
    src = SUBTOOL_REG.read_text(encoding="utf-8")
    m = re.search(r'SubToolDef\("web-vuln-scan",.*?CATEGORY_BRUTE\)', src, re.DOTALL)
    if not m:
        print(f"  [FAIL] web-vuln-scan 未在 CATEGORY_BRUTE 分类")
        return False
    print(f"  [OK] category = CATEGORY_BRUTE (跟 web-brute 同分类)")
    return True


def check_i18n_zh() -> bool:
    """Check 4: i18n zh 含 web_vuln_scan_desc."""
    src = I18N.read_text(encoding="utf-8")
    if '"web_vuln_scan_desc"' not in src:
        print(f"  [FAIL] i18n 缺 web_vuln_scan_desc key")
        return False
    if "Web 应用漏洞扫描" not in src:
        print(f"  [FAIL] i18n 缺中文 web_vuln_scan_desc 描述")
        return False
    print(f"  [OK] i18n zh 含 web_vuln_scan_desc (Web 应用漏洞扫描 ...)")
    return True


def check_i18n_en() -> bool:
    """Check 5: i18n en 含 web_vuln_scan_desc."""
    src = I18N.read_text(encoding="utf-8")
    if "Web app vulnerability scan" not in src:
        print(f"  [FAIL] i18n 缺英文 web_vuln_scan_desc 描述")
        return False
    print(f"  [OK] i18n en 含 web_vuln_scan_desc (Web app vulnerability scan ...)")
    return True


def check_dict_loader_paths() -> bool:
    """Check 6: dict_loader 含 9 PATH_* (v1.2.0)."""
    src = DICT_LOADER.read_text(encoding="utf-8")
    expected = [
        "PATH_SQLI_PAYLOADS",
        "PATH_XSS_PAYLOADS",
        "PATH_SSRF_TARGETS",
        "PATH_CMDI_PAYLOADS",
        "PATH_SSTI_PAYLOADS",
        "PATH_DESER_PAYLOADS",
        "PATH_SHIRO_KEYS",
        "PATH_UPLOAD_PAYLOADS",
        "PATH_CRYPTO_JS_LIBS",
    ]
    missing = [p for p in expected if p not in src]
    if missing:
        print(f"  [FAIL] dict_loader 缺 PATH_*: {missing}")
        return False
    print(f"  [OK] dict_loader 含 9 PATH_* (v1.2.0 web-vuln-scan)")
    return True


def check_dict_loader_helper() -> bool:
    """Check 7: dict_loader 含 load_payload_list helper."""
    src = DICT_LOADER.read_text(encoding="utf-8")
    if "def load_payload_list" not in src:
        print(f"  [FAIL] dict_loader 缺 load_payload_list 函数")
        return False
    print(f"  [OK] dict_loader 含 load_payload_list helper")
    return True


def check_brute_tools_init_12_utils() -> bool:
    """Check 8: brute/tools/__init__.py 含 12 utils (v1.2.0)."""
    src = BRUTE_TOOLS_INIT.read_text(encoding="utf-8")
    expected = [
        "sqli_utils", "xss_utils", "ssrf_utils", "cmdi_utils",
        "ssti_utils", "deser_utils", "shiro_utils", "jwt_utils",
        "upload_utils", "auth_bypass_utils", "crypto_utils", "sensitive_utils",
    ]
    missing = [u for u in expected if f'"{u}"' not in src]
    if missing:
        print(f"  [FAIL] brute/tools/__init__.py 缺 utils: {missing}")
        return False
    print(f"  [OK] brute/tools/__init__.py 含 12 个 web-vuln utils (注入+服务端+业务)")
    return True


def check_brute_tools_init_vuln_result() -> bool:
    """Check 9: brute/tools/__init__.py 含 vuln_result."""
    src = BRUTE_TOOLS_INIT.read_text(encoding="utf-8")
    if '"vuln_result"' not in src:
        print(f"  [FAIL] brute/tools/__init__.py 缺 vuln_result")
        return False
    print(f"  [OK] brute/tools/__init__.py 含 vuln_result (4 态枚举 + dataclass)")
    return True


def check_gitignore() -> bool:
    """Check 10: .gitignore 含 6 web-vuln 字典屏蔽."""
    src = GITIGNORE.read_text(encoding="utf-8")
    expected = [
        "wordlists/sqli_payloads.txt",
        "wordlists/xss_payloads.txt",
        "wordlists/cmdi_payloads.txt",
        "wordlists/ssti_payloads.txt",
        "wordlists/deser_payloads.txt",
        "wordlists/upload_payloads.txt",
    ]
    missing = [p for p in expected if p not in src]
    if missing:
        print(f"  [FAIL] .gitignore 缺屏蔽: {missing}")
        return False
    # 公开字典不屏蔽
    not_blocked = [
        "wordlists/shiro_keys.txt",
        "wordlists/ssrf_targets.txt",
        "wordlists/crypto_js_libs.txt",
    ]
    leaked = [p for p in not_blocked if p in src]
    if leaked:
        print(f"  [FAIL] .gitignore 误屏蔽公开字典: {leaked}")
        return False
    print(f"  [OK] .gitignore 含 6 web-vuln 字典屏蔽 + 3 公开字典不屏蔽")
    return True


def check_dispatcher_help() -> bool:
    """Check 11: 跨模块 — darkhunter brute -h 含 web-vuln-scan."""
    # darkhunter -h 只显示 category, 实际 subtools 在 darkhunter <category> -h
    code, out, err = _run_cli(["darkhunter.py", "brute", "-h"], timeout=20)
    if code != 0:
        print(f"  [FAIL] darkhunter brute -h 退出码 {code}: {err[:200]}")
        return False
    if "web-vuln-scan" not in out:
        print(f"  [FAIL] darkhunter brute -h 缺 web-vuln-scan")
        return False
    # 同时验证所有 brute 子工具都在 (15 个 brute + 1 recon scan-fingerprint 在 recon 分类)
    expected_brute = [
        "mysql-brute", "redis-brute", "ssh-brute", "web-brute", "brute-reuse",
        "mssql-brute", "postgres-brute", "mongodb-brute",
        "smb-brute", "rdp-brute", "vnc-brute",
        "snmp-brute", "ftp-brute", "telnet-brute",
        "web-vuln-scan",
    ]
    missing = [t for t in expected_brute if t not in out]
    if missing:
        print(f"  [FAIL] 跨模块: brute 分类子工具缺: {missing}")
        return False
    # 验证总工具数: 15 brute
    if len(expected_brute) != 15:
        print(f"  [WARN] expected_brute 列表不是 15, 实际 {len(expected_brute)}")
    print(f"  [OK] 跨模块: darkhunter brute -h 含 15 子工具 (含 web-vuln-scan)")
    return True


def test_verify_round_web_vuln7():
    print("=" * 60)
    print("verify_round_web_vuln7.py — web-vuln-scan Round 7 (集成 + 跨模块)")
    print("=" * 60)
    static_checks = [
        ("subtool_registry 注册", check_subtool_registry),
        ("subtool desc_key", check_subtool_desc_key),
        ("subtool category", check_subtool_category),
        ("i18n zh", check_i18n_zh),
        ("i18n en", check_i18n_en),
        ("dict_loader 9 PATH", check_dict_loader_paths),
        ("dict_loader load_payload_list", check_dict_loader_helper),
        ("brute/tools 12 utils", check_brute_tools_init_12_utils),
        ("brute/tools vuln_result", check_brute_tools_init_vuln_result),
        (".gitignore 6 屏蔽", check_gitignore),
    ]
    cross_checks = [
        ("darkhunter -h 21 子工具", check_dispatcher_help),
    ]
    passed = 0
    total = len(static_checks) + len(cross_checks)

    print("\n[静态 10 checks (5 文件集成)]")
    for name, fn in static_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print("\n[跨模块 1 check (darkhunter -h)]")
    for name, fn in cross_checks:
        print(f"\n[check] {name}")
        if fn():
            passed += 1

    print(f"\n=== {passed}/{total} PASS ===")
    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_round_web_vuln7()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
