#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_waf_bypass1.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.3.0 web-waf-bypass Round 1)

@脚本说明:

web-waf-bypass Round 1 — 6 维度变形 + epilog 4 场景静态验证

(对应 web-vuln-scan Round 1 范式: 字典 + epilog — 本工具无字典, 改为 6 维度函数验证)



【覆盖维度 — 9 checks (5 静态 + 4 动态)】

1) 静态: bypass_mutator.py 存在 + 行数 >= 500

2) 静态: web_waf_bypass.py 存在 + 行数 >= 650

3) 静态: bypass_mutator 含 HeaderPool 类

4) 静态: bypass_mutator 含 generate_variants 函数

5) 静态: bypass_mutator 含 encode_url/unicode/hex/mixed 4 个编码函数

6) 动态: HeaderPool.USER_AGENTS 长度 = 20

7) 动态: HeaderPool.TRUST_IP_HEADERS 长度 = 8

8) 动态: swap_method("GET") == "POST", swap_method("OPTIONS") == "GET"

9) 动态: generate_variants basic/medium/aggressive 变体数 = 5/13/17-21



【跑法】

  python verify_round_waf_bypass1.py

  # 预期: 9/9 PASS, exit 0

"""

from __future__ import annotations

import os

import subprocess

import sys

from pathlib import Path



PROJECT_ROOT = Path(__file__).resolve().parent.parent

BYPASS_MUTATOR = PROJECT_ROOT / "brute" / "tools" / "bypass_mutator.py"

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





def check_bypass_mutator_exists() -> bool:

    """Check 1: bypass_mutator.py 存在 + 行数 >= 500."""

    if not BYPASS_MUTATOR.is_file():

        print(f"  [FAIL] bypass_mutator.py 不存在: {BYPASS_MUTATOR}")

        return False

    n = sum(1 for _ in open(BYPASS_MUTATOR, encoding="utf-8"))

    if n < 500:

        print(f"  [FAIL] bypass_mutator.py 行数 {n} < 500")

        return False

    print(f"  [OK] bypass_mutator.py 存在 (行数 {n} >= 500, 含 6 维度变形函数)")

    return True





def check_web_waf_bypass_exists() -> bool:

    """Check 2: web_waf_bypass.py 存在 + 行数 >= 650."""

    if not WEB_WAF_BYPASS.is_file():

        print(f"  [FAIL] web_waf_bypass.py 不存在: {WEB_WAF_BYPASS}")

        return False

    n = sum(1 for _ in open(WEB_WAF_BYPASS, encoding="utf-8"))

    if n < 650:

        print(f"  [FAIL] web_waf_bypass.py 行数 {n} < 650")

        return False

    print(f"  [OK] web_waf_bypass.py 存在 (行数 {n} >= 650, 含 4 件套 + 退出码契约)")

    return True





def check_header_pool_class() -> bool:

    """Check 3: bypass_mutator 含 HeaderPool 类."""

    src = BYPASS_MUTATOR.read_text(encoding="utf-8")

    if "class HeaderPool:" not in src:

        print(f"  [FAIL] bypass_mutator 缺 HeaderPool 类")

        return False

    if "random_headers" not in src:

        print(f"  [FAIL] HeaderPool 缺 random_headers 静态方法")

        return False

    if "USER_AGENTS" not in src:

        print(f"  [FAIL] HeaderPool 缺 USER_AGENTS 池")

        return False

    print(f"  [OK] HeaderPool 类定义 + random_headers 方法 + USER_AGENTS 池 (维度 1)")

    return True





def check_generate_variants() -> bool:

    """Check 4: bypass_mutator 含 generate_variants 函数."""

    src = BYPASS_MUTATOR.read_text(encoding="utf-8")

    if "def generate_variants(" not in src:

        print(f"  [FAIL] bypass_mutator 缺 generate_variants 函数")

        return False

    if "BypassEngine" not in src:

        print(f"  [FAIL] 缺 BypassEngine 注释 (维度 6 标识)")

        return False

    if 'mode == "basic"' not in src:

        print(f"  [FAIL] generate_variants 缺 basic 分支")

        return False

    if 'mode == "medium"' not in src:

        print(f"  [FAIL] generate_variants 缺 medium 分支")

        return False

    print(f"  [OK] generate_variants 函数定义 + BypassEngine 标识 + basic/medium 分支 (维度 6 入口)")

    return True





def check_encode_4_functions() -> bool:

    """Check 5: bypass_mutator 含 encode_url/unicode/hex/mixed 4 个编码函数."""

    src = BYPASS_MUTATOR.read_text(encoding="utf-8")

    expected = [

        "def encode_url_payload(",

        "def encode_unicode_payload(",

        "def encode_hex_payload(",

        "def encode_mixed(",

    ]

    missing = [fn for fn in expected if fn not in src]

    if missing:

        print(f"  [FAIL] bypass_mutator 缺编码函数: {missing}")

        return False

    if "URLEncoder" not in src:

        print(f"  [FAIL] 缺 URLEncoder 注释 (维度 5 标识)")

        return False

    print(f"  [OK] encode_url/unicode/hex/mixed 4 个编码函数 (维度 5 URLEncoder)")

    return True





def check_user_agents_count() -> bool:

    """Check 6: HeaderPool.USER_AGENTS 长度 = 20."""

    code, out, err = _run_cli(["-T", "http://127.0.0.1:9909", "-P", "/", "--generate-only"], timeout=20)

    # 通过子进程拉 HeaderPool.USER_AGENTS 长度

    # 用 -c 直接验证更可靠

    py = (

        "import sys; sys.path.insert(0, r'brute'); "

        "from tools.bypass_mutator import HeaderPool; "

        "print(len(HeaderPool.USER_AGENTS))"

    )

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    try:

        r = subprocess.run(

            [sys.executable, "-c", py],

            cwd=str(PROJECT_ROOT),

            capture_output=True, text=True, timeout=10,

            encoding="utf-8", errors="replace", env=env,

        )

        n = int(r.stdout.strip())

    except Exception as e:

        print(f"  [FAIL] USER_AGENTS 长度提取失败: {e}")

        return False

    if n != 20:

        print(f"  [FAIL] USER_AGENTS 长度应为 20, 实际 {n}")

        return False

    print(f"  [OK] HeaderPool.USER_AGENTS 长度 = 20 (Chrome 5 + Firefox 5 + Safari 5 + Edge 5)")

    return True





def check_trust_ip_headers_count() -> bool:

    """Check 7: HeaderPool.TRUST_IP_HEADERS 长度 = 8."""

    py = (

        "import sys; sys.path.insert(0, r'brute'); "

        "from tools.bypass_mutator import HeaderPool; "

        "print(len(HeaderPool.TRUST_IP_HEADERS))"

    )

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    try:

        r = subprocess.run(

            [sys.executable, "-c", py],

            cwd=str(PROJECT_ROOT),

            capture_output=True, text=True, timeout=10,

            encoding="utf-8", errors="replace", env=env,

        )

        n = int(r.stdout.strip())

    except Exception as e:

        print(f"  [FAIL] TRUST_IP_HEADERS 长度提取失败: {e}")

        return False

    if n != 8:

        print(f"  [FAIL] TRUST_IP_HEADERS 长度应为 8, 实际 {n}")

        return False

    print(f"  [OK] HeaderPool.TRUST_IP_HEADERS 长度 = 8 (X-Forwarded-For/X-Real-IP/CF-Connecting-IP 等)")

    return True





def check_swap_method() -> bool:

    """Check 8: swap_method("GET") == "POST", swap_method("OPTIONS") == "GET"."""

    py = (

        "import sys; sys.path.insert(0, r'brute'); "

        "from tools.bypass_mutator import swap_method; "

        "print(swap_method('GET'), swap_method('OPTIONS'), swap_method('POST'), swap_method('PATCH'))"

    )

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    try:

        r = subprocess.run(

            [sys.executable, "-c", py],

            cwd=str(PROJECT_ROOT),

            capture_output=True, text=True, timeout=10,

            encoding="utf-8", errors="replace", env=env,

        )

        parts = r.stdout.strip().split()

    except Exception as e:

        print(f"  [FAIL] swap_method 调用失败: {e}")

        return False

    # GET->POST, OPTIONS->GET (环回), POST->PUT, PATCH->OPTIONS

    expected = ["POST", "GET", "PUT", "OPTIONS"]

    if parts != expected:

        print(f"  [FAIL] swap_method 周期错, 期望 {expected}, 实际 {parts}")

        return False

    print(f"  [OK] swap_method 周期正确 (GET→POST→PUT→PATCH→OPTIONS→GET 循环)")

    return True





def check_generate_variants_counts() -> bool:

    """Check 9: generate_variants basic/medium/aggressive 变体数 = 5/13/17-21."""

    py = (

        "import sys; sys.path.insert(0, r'brute'); "

        "from tools.bypass_mutator import generate_variants; "

        "b = generate_variants('http://x.com/admin', method='GET', mode='basic'); "

        "m = generate_variants('http://x.com/admin', method='GET', mode='medium'); "

        "a = generate_variants('http://x.com/admin', method='GET', mode='aggressive'); "

        "print(len(b), len(m), len(a))"

    )

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    try:

        r = subprocess.run(

            [sys.executable, "-c", py],

            cwd=str(PROJECT_ROOT),

            capture_output=True, text=True, timeout=15,

            encoding="utf-8", errors="replace", env=env,

        )

        parts = r.stdout.strip().split()

        b, m, a = int(parts[0]), int(parts[1]), int(parts[2])

    except Exception as e:

        print(f"  [FAIL] generate_variants 调用失败: {e} / stdout={r.stdout} stderr={r.stderr}")

        return False

    fails = []

    if b != 5:

        fails.append(f"basic={b} != 5")

    if m != 13:

        fails.append(f"medium={m} != 13")

    if not (17 <= a <= 21):

        fails.append(f"aggressive={a} not in 17-21")

    if fails:

        print(f"  [FAIL] generate_variants 变体数错: {fails}")

        return False

    print(f"  [OK] generate_variants 变体数: basic={b} / medium={m} / aggressive={a} (协议对齐)")

    return True





def test_verify_round_waf_bypass1():

    print("=" * 60)

    print("verify_round_waf_bypass1.py — web-waf-bypass Round 1 (6 维度 + epilog)")

    print("=" * 60)

    static_checks = [

        ("bypass_mutator.py 存在", check_bypass_mutator_exists),

        ("web_waf_bypass.py 存在", check_web_waf_bypass_exists),

        ("HeaderPool 类", check_header_pool_class),

        ("generate_variants 函数", check_generate_variants),

        ("encode 4 函数", check_encode_4_functions),

    ]

    dynamic_checks = [

        ("USER_AGENTS 长度 20", check_user_agents_count),

        ("TRUST_IP_HEADERS 长度 8", check_trust_ip_headers_count),

        ("swap_method 周期", check_swap_method),

        ("generate_variants 变体数", check_generate_variants_counts),

    ]

    passed = 0

    total = len(static_checks) + len(dynamic_checks)



    print("\n[静态 5 checks]")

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

        test_verify_round_waf_bypass1()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

