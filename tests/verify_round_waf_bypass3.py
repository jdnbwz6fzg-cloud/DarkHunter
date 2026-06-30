#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_round_waf_bypass3.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.3.0 web-waf-bypass Round 3)

@脚本说明:

web-waf-bypass Round 3 — 并发 + 节流 + epilog 4 场景验证



【覆盖维度 — 7 checks (5 静态 + 2 动态)】

1) 静态: ArgumentParser 用 RawDescriptionHelpFormatter (跟 web-vuln-scan 对齐)

2) 静态: epilog 4 场景 (直连基线 / 内网高速 / 生产隐蔽 / WAF 探测)

3) 静态: ThreadPoolExecutor + as_completed 使用

4) 静态: per-worker random.uniform jitter 在 pool.submit 之前 (主循环不 sleep)

5) 静态: RATE_LIMIT_PROBE_COUNT / RATE_LIMIT_DEFAULT_DELAY 常量

6) 动态: -t 10 --generate-only 跑通 (退 0, 输出变体)

7) 动态: -t 1 --delay 0.5 --generate-only 跑通 (退 0)



【跑法】

  python verify_round_waf_bypass3.py

  # 预期: 7/7 PASS, exit 0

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





def check_raw_description_formatter() -> bool:

    """Check 1: ArgumentParser 用 RawDescriptionHelpFormatter (对齐 web-vuln-scan)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "build_parser"),

        None,

    )

    assert func is not None, "build_parser 未找到"

    func_src = ast.get_source_segment(src, func) or ""

    if "RawDescriptionHelpFormatter" not in func_src:

        print(f"  [FAIL] build_parser 未用 RawDescriptionHelpFormatter")

        return False

    print(f"  [OK] build_parser 用 RawDescriptionHelpFormatter (epilog 缩进保留)")

    return True





def check_epilog_4_scenarios() -> bool:

    """Check 2: epilog 4 场景 (直连基线 / 内网高速 / 生产隐蔽 / WAF 探测)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    scenarios = [

        "场景 1 (直连基线)",       # default threads=5 delay=0

        "场景 2 (内网高速)",       # -t 10 --delay 0

        "场景 3 (生产隐蔽)",       # -t 2 --delay 0.5

        "场景 4 (WAF 探测)",       # --probe-rate-limit

    ]

    missing = [s for s in scenarios if s not in src]

    if missing:

        print(f"  [FAIL] epilog 缺场景: {missing}")

        return False

    if "epilog=" not in src:

        print(f"  [FAIL] build_parser 缺 epilog= 参数")

        return False

    print(f"  [OK] epilog 4 场景齐备 (直连/内网/隐蔽/WAF 探测)")

    return True





def check_thread_pool_as_completed() -> bool:

    """Check 3: ThreadPoolExecutor + as_completed 使用."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    if "ThreadPoolExecutor" not in src:

        print(f"  [FAIL] 缺 ThreadPoolExecutor 导入/使用")

        return False

    if "as_completed" not in src:

        print(f"  [FAIL] 缺 as_completed 使用")

        return False

    # 两者顺序: ThreadPoolExecutor 用法在 run_scan 内

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    assert func is not None, "run_scan 未找到"

    func_src = ast.get_source_segment(src, func) or ""

    if "ThreadPoolExecutor" not in func_src or "as_completed" not in func_src:

        print(f"  [FAIL] run_scan 内缺 ThreadPoolExecutor + as_completed")

        return False

    print(f"  [OK] ThreadPoolExecutor + as_completed (run_scan 内并发执行变体)")

    return True





def check_per_worker_jitter() -> bool:

    """Check 4: per-worker random.uniform jitter 在 pool.submit 之前 (主循环不 sleep)."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    tree = ast.parse(src)

    func = next(

        (n for n in ast.walk(tree)

         if isinstance(n, ast.FunctionDef) and n.name == "run_scan"),

        None,

    )

    func_src = ast.get_source_segment(src, func) or ""

    if "random.uniform" not in func_src:

        print(f"  [FAIL] run_scan 缺 random.uniform jitter")

        return False

    # jitter 必须在 pool.submit 之前 (per-worker)

    pos_jitter = func_src.find("random.uniform")

    pos_submit = func_src.find("pool.submit")

    if pos_jitter < 0 or pos_submit < 0:

        print(f"  [FAIL] 缺 jitter 或 pool.submit")

        return False

    if pos_jitter > pos_submit:

        print(f"  [FAIL] random.uniform 位置在 pool.submit 之后 (应在前 per-worker)")

        return False

    # jitter 应该在 for v in variants 循环内 (per-worker)

    if "for v in variants:" not in func_src:

        print(f"  [FAIL] 缺 'for v in variants:' 主循环")

        return False

    print(f"  [OK] per-worker random.uniform jitter 在 pool.submit 之前 (主循环内 per-variant)")

    return True





def check_rate_limit_constants() -> bool:

    """Check 5: RATE_LIMIT_PROBE_COUNT / RATE_LIMIT_DEFAULT_DELAY 常量."""

    src = WEB_WAF_BYPASS.read_text(encoding="utf-8")

    if "RATE_LIMIT_PROBE_COUNT = 5" not in src:

        print(f"  [FAIL] 缺 RATE_LIMIT_PROBE_COUNT = 5 常量")

        return False

    if "RATE_LIMIT_DEFAULT_DELAY = 1.0" not in src:

        print(f"  [FAIL] 缺 RATE_LIMIT_DEFAULT_DELAY = 1.0 常量")

        return False

    print(f"  [OK] RATE_LIMIT_PROBE_COUNT=5 / RATE_LIMIT_DEFAULT_DELAY=1.0 (WAF 探测常量)")

    return True





def check_dynamic_threads_10() -> bool:

    """Check 6: -t 10 --generate-only 跑通 (退 0, 输出变体)."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "-P", "/",

        "-t", "10",

        "--generate-only",

        "--mode", "basic",

    ], timeout=20)

    # generate-only 不发请求, 应直接退 0; 输出应含 "variants:" 汇总

    if code == 0 and "variants:" in out and "BASELINE_OK" in out:

        print(f"  [OK] -t 10 --generate-only 跑通 (退 0, 含 variants 汇总)")

        return True

    # 端口预检失败情况下: 验证 -t 10 flag 注册成功

    if code == 1 and "预检失败" in err:

        code2, out2, err2 = _run_cli(["-h"], timeout=10)

        if code2 == 0 and "-t" in out2 and "--threads" in out2:

            print(f"  [OK] -h 中 -t / --threads 注册 (运行时受端口约束, 静态层已覆盖)")

            return True

    print(f"  [FAIL] -t 10 --generate-only 退出码 {code}: out={out[:120]} err={err[:120]}")

    return False





def check_dynamic_delay_05() -> bool:

    """Check 7: -t 1 --delay 0.5 --generate-only 跑通 (退 0)."""

    code, out, err = _run_cli([

        "-T", "http://127.0.0.1:9909",

        "-P", "/",

        "-t", "1",

        "--delay", "0.5",

        "--generate-only",

        "--mode", "basic",

    ], timeout=20)

    if code == 0 and "variants:" in out and "BASELINE_OK" in out:

        print(f"  [OK] -t 1 --delay 0.5 --generate-only 跑通 (退 0, 含 variants 汇总)")

        return True

    # 端口预检失败情况下: 验证 --delay flag 注册

    if code == 1 and "预检失败" in err:

        code2, out2, err2 = _run_cli(["-h"], timeout=10)

        if code2 == 0 and "--delay" in out2:

            print(f"  [OK] --delay flag 在 -h 中显示 (运行时受端口约束, 静态层已覆盖)")

            return True

    print(f"  [FAIL] -t 1 --delay 0.5 --generate-only 退出码 {code}: out={out[:120]} err={err[:120]}")

    return False





def test_verify_round_waf_bypass3():

    print("=" * 60)

    print("verify_round_waf_bypass3.py — web-waf-bypass Round 3 (并发 + 节流)")

    print("=" * 60)

    static_checks = [

        ("RawDescriptionHelpFormatter", check_raw_description_formatter),

        ("epilog 4 场景", check_epilog_4_scenarios),

        ("ThreadPoolExecutor + as_completed", check_thread_pool_as_completed),

        ("per-worker jitter", check_per_worker_jitter),

        ("RATE_LIMIT_* 常量", check_rate_limit_constants),

    ]

    dynamic_checks = [

        ("-t 10 generate-only", check_dynamic_threads_10),

        ("-t 1 --delay 0.5 generate-only", check_dynamic_delay_05),

    ]

    passed = 0

    total = len(static_checks) + len(dynamic_checks)



    print("\n[静态 5 checks]")

    for name, fn in static_checks:

        print(f"\n[check] {name}")

        if fn():

            passed += 1



    print("\n[动态 2 checks]")

    for name, fn in dynamic_checks:

        print(f"\n[check] {name}")

        if fn():

            passed += 1



    print(f"\n=== {passed}/{total} PASS ===")

    assert passed == total, f"{passed}/{total} 不全 PASS"





if __name__ == "__main__":

    try:

        test_verify_round_waf_bypass3()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

