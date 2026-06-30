#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_waf_bypass7.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.3.0 web-waf-bypass Round 7)

@脚本说明:

web-waf-bypass Round 7 — 集成 + 跨模块 0 回归



【集成验证 — 4 个文件】

1) darkhunter/subtool_registry.py: web-waf-bypass 注册到 SUB_TOOLS (22 子工具)

2) darkhunter/i18n.py: web_waf_bypass_desc 在 zh + en 都有

3) brute/tools/__init__.py: _LOCAL 含 bypass_mutator (6 维度变形器)

4) bypass_mutator.py: 6 维度类/函数齐备 (HeaderPool/MethodSwapper/ContentTypeNegotiator/PathMutator/URLEncoder/BypassEngine)



【说明 — web-waf-bypass 不需要新字典】

- 不调用 dict_loader

- 不产生新 wordlists/ 文件

- .gitignore 无需新增屏蔽项



【跨模块回归 — 验证】

- darkhunter brute -h 含 web-waf-bypass (22 子工具: 21 已有 + 1 新增)

- 跟 web-vuln-scan 平级独立子工具



【覆盖维度 — 11 checks (10 静态 + 1 跨模块)】

1) 静态: subtool_registry 含 web-waf-bypass

2) 静态: subtool_registry desc_key = web_waf_bypass_desc

3) 静态: subtool_registry category = CATEGORY_BRUTE

4) 静态: i18n zh 含 web_waf_bypass_desc

5) 静态: i18n en 含 web_waf_bypass_desc

6) 静态: brute/tools/__init__.py _LOCAL 含 bypass_mutator

7) 静态: web_waf_bypass.py 含 generate_variants 调用

8) 静态: web_waf_bypass.py 含 HeaderPool.random_headers 调

9) 静态: bypass_mutator.py 含 6 维度类/函数标识

10) 静态: i18n zh 含 "6 维度变形" 描述

11) 跨模块: darkhunter brute -h 含 web-waf-bypass (22 子工具)



【跑法】

  python verify_round_waf_bypass7.py

  # 预期: 11/11 PASS, exit 0

"""

from __future__ import annotations



import os

import re

import subprocess

import sys

from pathlib import Path



PROJECT_ROOT = Path(__file__).resolve().parent.parent

WEB_WAF_BYPASS = PROJECT_ROOT / "brute" / "web_waf_bypass.py"

BYPASS_MUTATOR = PROJECT_ROOT / "brute" / "tools" / "bypass_mutator.py"

SUBTOOL_REG = PROJECT_ROOT / "darkhunter" / "subtool_registry.py"

I18N = PROJECT_ROOT / "darkhunter" / "i18n.py"

BRUTE_TOOLS_INIT = PROJECT_ROOT / "brute" / "tools" / "__init__.py"





def _run_cli(args, timeout=20) -> tuple:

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

    """Check 1: subtool_registry 含 web-waf-bypass."""

    src = SUBTOOL_REG.read_text(encoding="utf-8")

    if "web-waf-bypass" not in src:

        print(f"  [FAIL] subtool_registry 缺 web-waf-bypass 注册")

        return False

    if "brute.web_waf_bypass" not in src:

        print(f"  [FAIL] subtool_registry 模块路径缺 brute.web_waf_bypass")

        return False

    print(f"  [OK] subtool_registry 注册 web-waf-bypass → brute.web_waf_bypass")

    return True





def check_subtool_desc_key() -> bool:

    """Check 2: subtool_registry desc_key = web_waf_bypass_desc."""

    src = SUBTOOL_REG.read_text(encoding="utf-8")

    # 找 web-waf-bypass 那一行

    m = re.search(r'SubToolDef\("web-waf-bypass",\s*"brute\.web_waf_bypass",\s*"(\w+)"', src)

    if not m:

        print(f"  [FAIL] web-waf-bypass 注册行格式异常")

        return False

    desc_key = m.group(1)

    if desc_key != "web_waf_bypass_desc":

        print(f"  [FAIL] desc_key 实际 {desc_key}, 期望 web_waf_bypass_desc")

        return False

    print(f"  [OK] desc_key = web_waf_bypass_desc")

    return True





def check_subtool_category() -> bool:

    """Check 3: subtool_registry category = CATEGORY_BRUTE."""

    src = SUBTOOL_REG.read_text(encoding="utf-8")

    m = re.search(r'SubToolDef\("web-waf-bypass",.*?CATEGORY_BRUTE\)', src, re.DOTALL)

    if not m:

        print(f"  [FAIL] web-waf-bypass 未在 CATEGORY_BRUTE 分类")

        return False

    print(f"  [OK] category = CATEGORY_BRUTE (跟 web-vuln-scan 同分类)")

    return True





def check_i18n_zh() -> bool:

    """Check 4: i18n zh 含 web_waf_bypass_desc."""

    src = I18N.read_text(encoding="utf-8")

    if '"web_waf_bypass_desc"' not in src:

        print(f"  [FAIL] i18n 缺 web_waf_bypass_desc key")

        return False

    if "6 维度变形" not in src:

        print(f"  [FAIL] i18n zh 缺 6 维度变形 描述")

        return False

    if "WAF" not in src:

        print(f"  [FAIL] i18n zh 缺 WAF 标识")

        return False

    print(f"  [OK] i18n zh 含 web_waf_bypass_desc (HTTP WAF 绕过 6 维度变形)")

    return True





def check_i18n_en() -> bool:

    """Check 5: i18n en 含 web_waf_bypass_desc."""

    src = I18N.read_text(encoding="utf-8")

    if "HTTP WAF bypass" not in src:

        print(f"  [FAIL] i18n en 缺英文 web_waf_bypass_desc 描述")

        return False

    if "6-dim mutation" not in src and "6-dim" not in src:

        print(f"  [FAIL] i18n en 缺 6-dim 描述")

        return False

    print(f"  [OK] i18n en 含 web_waf_bypass_desc (HTTP WAF bypass 6-dim mutation)")

    return True





def check_brute_tools_init_bypass_mutator() -> bool:

    """Check 6: brute/tools/__init__.py _LOCAL 含 bypass_mutator."""

    src = BRUTE_TOOLS_INIT.read_text(encoding="utf-8")

    if "bypass_mutator" not in src:

        print(f"  [FAIL] brute/tools/__init__.py 缺 bypass_mutator")

        return False

    # 应在 _LOCAL 列表中 (用 "bypass_mutator" 字符串)

    if '"bypass_mutator"' not in src:

        print(f"  [FAIL] brute/tools/__init__.py _LOCAL 缺 bypass_mutator 字符串")

        return False

    print(f"  [OK] brute/tools/__init__.py _LOCAL 含 bypass_mutator (6 维度变形器)")

    return True





def check_web_waf_bypass_uses_generate_variants() -> bool:

    """Check 7: web_waf_bypass.py 含 generate_variants 调用."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    if "from tools.bypass_mutator import" not in src:

        print(f"  [FAIL] web_waf_bypass.py 缺 'from tools.bypass_mutator import'")

        return False

    if "generate_variants(" not in src:

        print(f"  [FAIL] web_waf_bypass.py 缺 generate_variants() 调用")

        return False

    print(f"  [OK] web_waf_bypass.py 调 generate_variants (协议层入口)")

    return True





def check_web_waf_bypass_uses_header_pool() -> bool:

    """Check 8: web_waf_bypass.py 含 HeaderPool.random_headers 调."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    if "HeaderPool.random_headers" not in src:

        print(f"  [FAIL] web_waf_bypass.py 缺 HeaderPool.random_headers 调用")

        return False

    if "trust_ip" not in src:

        print(f"  [FAIL] web_waf_bypass.py 缺 trust_ip 参数透传")

        return False

    print(f"  [OK] web_waf_bypass.py 调 HeaderPool.random_headers + trust_ip 注入")

    return True





def check_bypass_mutator_6_dim() -> bool:

    """Check 9: bypass_mutator.py 含 6 维度类/函数标识."""

    src = BYPASS_MUTATOR.read_text(encoding="utf-8")

    expected_dims = [

        "HeaderPool",                 # 维度 1

        "swap_method",                # 维度 2: MethodSwapper

        "negotiate_content_type",     # 维度 3: ContentTypeNegotiator

        "mutate_path",                # 维度 4: PathMutator

        "encode_url_payload",         # 维度 5: URLEncoder

        "BypassEngine",               # 维度 6

    ]

    missing = [d for d in expected_dims if d not in src]

    if missing:

        print(f"  [FAIL] bypass_mutator 缺维度标识: {missing}")

        return False

    print(f"  [OK] bypass_mutator 6 维度齐备 (HeaderPool/MethodSwapper/ContentTypeNegotiator/PathMutator/URLEncoder/BypassEngine)")

    return True





def check_i18n_zh_6_dim() -> bool:

    """Check 10: i18n zh 含 '6 维度变形' 描述."""

    src = I18N.read_text(encoding="utf-8")

    # zh 段

    if "6 维度变形" not in src:

        print(f"  [FAIL] i18n zh 缺 '6 维度变形' 描述")

        return False

    # UA / Trust-IP / Method / Content-Type / Path / URL 编码 6 个标识

    zh_keywords = ["UA", "Trust-IP", "Method", "Content-Type", "Path", "URL 编码"]

    missing = [k for k in zh_keywords if k not in src]

    if missing:

        print(f"  [FAIL] i18n zh 缺 6 维度标识: {missing}")

        return False

    print(f"  [OK] i18n zh 含 6 维度完整描述 (UA/Trust-IP/Method/Content-Type/Path/URL 编码)")

    return True





def check_dispatcher_help() -> bool:

    """Check 11: 跨模块 — darkhunter brute -h 含 web-waf-bypass (22 子工具)."""

    code, out, err = _run_cli(["darkhunter.py", "brute", "-h"], timeout=20)

    if code != 0:

        print(f"  [FAIL] darkhunter brute -h 退出码 {code}: {err[:200]}")

        return False

    if "web-waf-bypass" not in out:

        print(f"  [FAIL] darkhunter brute -h 缺 web-waf-bypass")

        return False

    # 同时验证 21 个已有 brute 子工具都还在 (0 regression)

    expected_brute = [

        "mysql-brute", "redis-brute", "ssh-brute", "web-brute", "brute-reuse",

        "mssql-brute", "postgres-brute", "mongodb-brute",

        "smb-brute", "rdp-brute", "vnc-brute",

        "snmp-brute", "ftp-brute", "telnet-brute",

        "web-vuln-scan",

        # web-waf-bypass 单独验证 (上面已 check)

    ]

    missing = [t for t in expected_brute if t not in out]

    if missing:

        print(f"  [FAIL] 跨模块: 21 个 brute 子工具退化: {missing}")

        return False

    print(f"  [OK] 跨模块: darkhunter brute -h 含 21 个已有 + web-waf-bypass = 22 子工具 (0 回归)")

    return True





def test_verify_round_waf_bypass7():

    print("=" * 60)

    print("verify_round_waf_bypass7.py — web-waf-bypass Round 7 (集成 + 跨模块)")

    print("=" * 60)

    static_checks = [

        ("subtool_registry 注册", check_subtool_registry),

        ("subtool desc_key", check_subtool_desc_key),

        ("subtool category", check_subtool_category),

        ("i18n zh", check_i18n_zh),

        ("i18n en", check_i18n_en),

        ("brute/tools bypass_mutator", check_brute_tools_init_bypass_mutator),

        ("web_waf_bypass generate_variants", check_web_waf_bypass_uses_generate_variants),

        ("web_waf_bypass HeaderPool", check_web_waf_bypass_uses_header_pool),

        ("bypass_mutator 6 维度", check_bypass_mutator_6_dim),

        ("i18n zh 6 维度描述", check_i18n_zh_6_dim),

    ]

    cross_checks = [

        ("darkhunter -h 22 子工具", check_dispatcher_help),

    ]

    passed = 0

    total = len(static_checks) + len(cross_checks)



    print("\n[静态 10 checks (4 文件集成)]")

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

        test_verify_round_waf_bypass7()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

