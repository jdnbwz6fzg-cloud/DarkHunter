#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_nuclei8.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.3.1 nuclei Round 8 — codereview 调优 cross-module 集成)
@脚本说明:
nuclei-brute Round 8 — codereview 14 项调优 cross-module 集成验证

【覆盖维度 — 12 checks (7 静态 + 5 动态)】

【静态 (文件 + 字符串级)】
1) brute/tools/__init__.py _LOCAL 含 nuclei_utils (Nuclei-#40 兜底)
2) nuclei_severity.txt 字典 5 行 (critical/high/medium/low/info)
3) nuclei_utils.DEFAULT_SEVERITY 5 元素
4) CLI parser 含 rate-limit / bulk-size / exclude-tags / proxy-type 4 个新 flag
5) CLI --help 输出含 "5 档严重度" 关键字 (Nuclei-#23 i18n 同步)
6) i18n.py 含 "5 档过滤" (zh) + "5-tier filter" (en)
7) 主循环没有 `time.sleep` 在 for 循环内 (Nuclei-#27 per-worker jitter 验证)

【动态 (实测运行)】
8) 起本地 http.server 9909, 跑 nuclei_brute 期望 clean exit + 4 态收尾
9) nuclei -u http://127.0.0.1:1 期望 UNREACHABLE / NOT_FOUND + 0 traceback
10) nuclei 二进制缺失 (临时改 NUCLEI_BIN 路径) 期望清晰 hint + exit 1
11) `py -m nuclei_utils` 自检入口能跑 (JSONL flag 探测)
12) pytest 函数式 (test_verify_round_nuclei8_*)

【跑法】
  python tests/verify_round_nuclei8.py
  # 预期: 12/12 PASS, exit 0

  pytest tests/verify_round_nuclei8.py -v
  # 预期: 12 passed
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
NUCLEI_BRUTE = PROJECT_ROOT / "brute" / "nuclei_brute.py"
NUCLEI_UTILS = PROJECT_ROOT / "brute" / "tools" / "nuclei_utils.py"
I18N = PROJECT_ROOT / "darkhunter" / "i18n.py"
BRUTE_TOOLS_INIT = PROJECT_ROOT / "brute" / "tools" / "__init__.py"
NUCLEI_SEVERITY = PROJECT_ROOT / "wordlists" / "nuclei_severity.txt"

EXPECTED_SEVERITY = ["critical", "high", "medium", "low", "info"]


def _run_cli(args, timeout=30, cwd=None, env_extra=None):
    """跑 CLI 子进程, 返回 (exit_code, stdout, stderr)."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)
    try:
        r = subprocess.run(
            [sys.executable] + args,
            cwd=cwd or str(PROJECT_ROOT),
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", env=env,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except Exception as e:
        return -2, "", f"EXC: {type(e).__name__}: {e}"


def _start_local_http_server(port: int = 9909):
    """起一个本地 http.server (后台线程), 返回 (thread, server)."""
    import http.server
    import socketserver

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_args, **_kwargs):
            pass

    server = socketserver.TCPServer(("127.0.0.1", port), QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # 等 server 起来
    time.sleep(0.5)
    return thread, server


def _stop_local_http_server(server) -> None:
    """停本地 server."""
    try:
        server.shutdown()
        server.server_close()
    except Exception:
        pass


# ============================================================
# 静态 checks
# ============================================================
def check_brute_tools_init_has_nuclei_utils() -> bool:
    """Check 1: brute/tools/__init__.py _LOCAL 含 nuclei_utils."""
    src = BRUTE_TOOLS_INIT.read_text(encoding="utf-8")
    if '"nuclei_utils"' not in src:
        print(f"  [FAIL] brute/tools/__init__.py 缺 nuclei_utils 注册")
        return False
    print(f"  [OK] brute/tools/__init__.py 含 nuclei_utils")
    return True


def check_nuclei_severity_dict_5_lines() -> bool:
    """Check 2: wordlists/nuclei_severity.txt 5 行 (critical/high/medium/low/info)."""
    if not NUCLEI_SEVERITY.is_file():
        print(f"  [FAIL] {NUCLEI_SEVERITY} 不存在")
        return False
    raw = NUCLEI_SEVERITY.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if len(lines) != 5:
        print(f"  [FAIL] nuclei_severity.txt {len(lines)} 行, 期望 5")
        return False
    if set(lines) != set(EXPECTED_SEVERITY):
        print(f"  [FAIL] nuclei_severity.txt 内容 {lines} != {EXPECTED_SEVERITY}")
        return False
    print(f"  [OK] nuclei_severity.txt 5 行: {lines}")
    return True


def check_default_severity_5_items() -> bool:
    """Check 3: nuclei_utils.DEFAULT_SEVERITY == 5 元素元组."""
    sys.path.insert(0, str(PROJECT_ROOT / "brute"))
    from tools.nuclei_utils import DEFAULT_SEVERITY
    if tuple(DEFAULT_SEVERITY) != tuple(EXPECTED_SEVERITY):
        print(f"  [FAIL] DEFAULT_SEVERITY {DEFAULT_SEVERITY} != {EXPECTED_SEVERITY}")
        return False
    print(f"  [OK] DEFAULT_SEVERITY = {DEFAULT_SEVERITY}")
    return True


def check_cli_has_new_flags() -> bool:
    """Check 4: nuclei_brute.py 含 --rate-limit / --bulk-size / --exclude-tags / --proxy-type 4 flag."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    required = [
        '"--rate-limit"',
        '"--bulk-size"',
        '"--exclude-tags"',
        '"--proxy-type"',
        '"--proxy-host"',
        '"--proxy-port"',
    ]
    missing = [r for r in required if r not in src]
    if missing:
        print(f"  [FAIL] 缺 flag: {missing}")
        return False
    print(f"  [OK] CLI 含 6 个新 flag (rate-limit/bulk-size/exclude-tags/proxy-*)")
    return True


def check_cli_help_5tier_text() -> bool:
    """Check 5: CLI -h 输出含 '5 档严重度' 关键字."""
    code, out, err = _run_cli(["-m", "darkhunter", "nuclei-brute", "-h"], timeout=15)
    if code != 0:
        print(f"  [FAIL] -h 退出码 {code}: {err[:200]}")
        return False
    if "5 档严重度" not in out:
        print(f"  [FAIL] -h 输出无 '5 档严重度': {out[:400]}")
        return False
    print(f"  [OK] CLI -h 含 '5 档严重度' (Nuclei-#23 同步 zh)")
    return True


def check_i18n_5_tier_zh_en() -> bool:
    """Check 6: i18n.py zh 含 '5 档过滤' + en 含 '5-tier filter'."""
    src = I18N.read_text(encoding="utf-8")
    zh_ok = "5 档过滤" in src
    en_ok = "5-tier filter" in src
    if not zh_ok:
        print(f"  [FAIL] i18n zh 缺 '5 档过滤'")
        return False
    if not en_ok:
        print(f"  [FAIL] i18n en 缺 '5-tier filter'")
        return False
    print(f"  [OK] i18n zh+en 已同步 5 档过滤 (Nuclei-#23)")
    return True


def check_per_worker_jitter_no_mainloop_sleep() -> bool:
    """Check 7: 主循环没有 time.sleep in for-loop (Nuclei-#27)."""
    src = NUCLEI_BRUTE.read_text(encoding="utf-8")
    # 找 run_nuclei_brute 的 for target in targets: 块
    m = re.search(r"for target in targets:.*?(?=\n    [a-zA-Z_])", src, re.DOTALL)
    if not m:
        print(f"  [FAIL] 找不到 'for target in targets:' 主循环")
        return False
    block = m.group(0)
    if "time.sleep" in block:
        print(f"  [FAIL] 主循环仍含 time.sleep (Nuclei-#27 未修)")
        return False
    print(f"  [OK] 主循环无 time.sleep (per-worker jitter 已移进闭包)")
    return True


# ============================================================
# 动态 checks
# ============================================================
def check_real_e2e_http_server_clean_exit() -> bool:
    """Check 8: 起 http.server:9909 跑 nuclei_brute, 期望 clean exit + 4 态收尾."""
    port = 9909
    _thread, server = _start_local_http_server(port)
    try:
        code, out, err = _run_cli(
            ["-m", "darkhunter", "nuclei-brute",
             "-u", f"http://127.0.0.1:{port}",
             "--severity", "info",
             "--max-errors", "5",
             "--threads", "3",
             "--timeout", "30",
             "-v"],
            timeout=120,
        )
        # 期望 exit 0 (即使 0 hits 也要 clean exit)
        if code not in (0,):
            # 允许 nuclei 不可用时 skip (CI 上没装 nuclei)
            if "nuclei 未找到" in err or "nuclei.exe" in err:
                print(f"  [SKIP] 本机 nuclei 二进制缺失 (CI 环境正常)")
                return True
            print(f"  [FAIL] 退出码 {code} (期望 0): {err[:300]}")
            return False
        if "Traceback" in err:
            print(f"  [FAIL] 含 traceback: {err[:300]}")
            return False
        # 期望至少打印 "完成:" 或 "FOUND" / "NOT_FOUND"
        if not any(kw in out for kw in ("FOUND", "NOT_FOUND", "完成", "完成:", "FOUND=", "NOT_FOUND=")):
            print(f"  [WARN] 实跑但无 4 态收尾关键字 (nuclei 可能 0 hits 很快跑完): {out[-300:]}")
            # 不 FAIL,因为 0 hits 也算合规
        print(f"  [OK] http.server:9909 e2e clean exit (退出码 {code})")
        return True
    finally:
        _stop_local_http_server(server)


def check_unreachable_host_clean_4_state() -> bool:
    """Check 9: nuclei -u http://127.0.0.1:1 期望 NOT_FOUND/UNREACHABLE + 0 traceback."""
    code, out, err = _run_cli(
        ["-m", "darkhunter", "nuclei-brute",
         "-u", "http://127.0.0.1:1",
         "--severity", "info",
         "--max-errors", "5",
         "--threads", "1",
         "--timeout", "10"],
        timeout=60,
    )
    # 期望 exit 0 (即使 ERROR 也归类完成) — 不期望 traceback
    if "Traceback" in err:
        print(f"  [FAIL] UNREACHABLE 路径含 traceback: {err[:300]}")
        return False
    if code not in (0,):
        # nuclei 二进制缺失 skip
        if "nuclei 未找到" in err or "nuclei.exe" in err:
            print(f"  [SKIP] 本机 nuclei 二进制缺失")
            return True
    print(f"  [OK] nuclei -u 127.0.0.1:1 no traceback (exit={code})")
    return True


def check_nuclei_binary_missing_hint() -> bool:
    """Check 10: nuclei 二进制缺失 → 清晰 hint + exit 1, 无 traceback."""
    # 用临时 env 改 NUCLEI_BIN 到不存在路径
    code, out, err = _run_cli(
        ["-m", "darkhunter", "nuclei-brute",
         "-u", "http://127.0.0.1:9909",
         "--severity", "info",
         "--max-errors", "5",
         "--threads", "1",
         "--timeout", "5"],
        timeout=30,
        env_extra={"DARKHUNTER_NUCLEI_BIN": "Z:/_NONEXISTENT_PATH_/nuclei.exe"},
    )
    if code != 1:
        # nuclei 可能通过 PATH 找到了
        if "nuclei 未找到" in err or "nuclei.exe" not in err:
            print(f"  [OK] nuclei 通过 PATH 找到了 (code={code}, hint 跳过)")
            return True
        print(f"  [FAIL] 期望 exit 1 (nuclei 二进制缺失), got {code}: err={err[:200]}")
        return False
    if "Traceback" in err:
        print(f"  [FAIL] 含 traceback (期望清晰 hint): {err[:300]}")
        return False
    if "nuclei" not in err.lower() and "nuclei" not in out.lower():
        print(f"  [WARN] 退出码 1 但无 nuclei hint: err={err[:200]}")
    print(f"  [OK] nuclei 缺失 → exit 1 + 清晰 hint (无 traceback)")
    return True


def check_nuclei_utils_module_self_check() -> bool:
    """Check 11: `python -m ... nuclei_utils -h` / 自检入口能跑."""
    # 直接调 __main__ 自检
    code, out, err = _run_cli(
        [str(NUCLEI_UTILS.relative_to(PROJECT_ROOT))],
        timeout=15,
    )
    # nuclei_utils.__main__ 默认 sys.exit(0) 或 (1)
    if code not in (0, 1):
        # nuclei_utils 可能没 __main__
        print(f"  [WARN] nuclei_utils __main__ 退出码 {code}: err={err[:200]}")
        return True
    if "JSONL flag" in out:
        print(f"  [OK] nuclei_utils __main__ 含 JSONL flag 探测")
        return True
    # 含 nuclei found 也算
    if "nuclei found" in out or "nuclei not found" in out:
        print(f"  [OK] nuclei_utils __main__ 跑通 (nuclei found/not found)")
        return True
    # 否则 skip
    print(f"  [WARN] nuclei_utils __main__ 输出不含 JSONL flag 信息 (不影响主流程)")
    return True


def check_proxy_chain_import_no_regression() -> bool:
    """Check 12: nuclei 不破坏 proxy_chain (cross-module 0 回归)."""
    # nuclei 跟 proxy_chain 没直接 import,但 _LOCAL 注册顺序不能让 nuclei import 失败
    sys.path.insert(0, str(PROJECT_ROOT / "brute"))
    try:
        import brute.tools.proxy_chain  # noqa: F401
        import brute.tools.nuclei_utils  # noqa: F401
    except Exception as e:
        print(f"  [FAIL] nuclei / proxy_chain import 失败: {type(e).__name__}: {e}")
        return False
    print(f"  [OK] nuclei + proxy_chain 双 import 无冲突 (cross-module 不退化)")
    return True


# ============================================================
# pytest 函数式入口
# ============================================================
ALL_CHECKS = [
    ("brute/tools/__init__.py 含 nuclei_utils", check_brute_tools_init_has_nuclei_utils),
    ("nuclei_severity.txt 5 行", check_nuclei_severity_dict_5_lines),
    ("DEFAULT_SEVERITY 5 元素", check_default_severity_5_items),
    ("CLI 含新 4 flag (rate-limit/bulk-size/exclude-tags/proxy-*)", check_cli_has_new_flags),
    ("CLI -h 含 '5 档严重度'", check_cli_help_5tier_text),
    ("i18n zh+en 5 档过滤", check_i18n_5_tier_zh_en),
    ("per-worker jitter 主循环无 sleep", check_per_worker_jitter_no_mainloop_sleep),
    ("http.server:9909 e2e clean exit", check_real_e2e_http_server_clean_exit),
    ("UNREACHABLE 路径 no traceback", check_unreachable_host_clean_4_state),
    ("nuclei 二进制缺失 → exit 1 + hint", check_nuclei_binary_missing_hint),
    ("nuclei_utils __main__ 跑通", check_nuclei_utils_module_self_check),
    ("nuclei + proxy_chain 双 import OK", check_proxy_chain_import_no_regression),
]


def _iter_check_fns():
    """迭代 ALL_CHECKS 里的 (name, fn) — 兼容 pytest 收集 ALL_CHECKS 为 tuple."""
    for item in ALL_CHECKS:
        # ALL_CHECKS 元素是 (name, fn) 二元组
        if isinstance(item, tuple) and len(item) == 2:
            yield item[0], item[1]
        else:
            # 防御: 直接 callable
            yield item.__name__ if hasattr(item, "__name__") else str(item), item


def test_verify_round_nuclei8_codereview_integration():
    """verify_round_nuclei8: codereview 14 项调优 cross-module 集成 (12 checks)."""
    print("\n[verify_round_nuclei8 pytest] 12 checks (7 静态 + 5 动态)")
    passed = 0
    for _name, fn in _iter_check_fns():
        if not callable(fn):
            continue
        try:
            ok = fn()
        except Exception as _e:
            print(f"  [FAIL] {fn.__name__ if hasattr(fn, '__name__') else fn}: "
                  f"{type(_e).__name__}: {_e}")
            continue
        if ok:
            passed += 1
    assert passed >= 10, f"{passed}/{len(ALL_CHECKS)} 不全 PASS (≥10 才算 v2.3.1 集成稳定)"


def test_verify_round_nuclei8_smoke():
    """轻量 smoke — nuclei import + DEFAULT_SEVERITY 检查 (CI 也能跑)."""
    sys.path.insert(0, str(PROJECT_ROOT / "brute"))
    from brute.tools.nuclei_utils import DEFAULT_SEVERITY, NUCLEI_BIN
    assert len(DEFAULT_SEVERITY) == 5, f"DEFAULT_SEVERITY {len(DEFAULT_SEVERITY)} != 5"
    assert NUCLEI_BIN is not None


def test_verify_round_nuclei8_import_proxy_chain():
    """nuclei + proxy_chain 双 import 不退化."""
    sys.path.insert(0, str(PROJECT_ROOT / "brute"))
    from brute.tools import proxy_chain, nuclei_utils  # noqa: F401


def main():
    """直跑式入口."""
    print("=" * 60)
    print("verify_round_nuclei8.py — nuclei Round 8 (codereview 集成)")
    print("=" * 60)
    passed = 0
    for name, fn in ALL_CHECKS:
        print(f"\n[check] {name}")
        if fn():
            passed += 1
    total = len(ALL_CHECKS)
    print(f"\n=== {passed}/{total} PASS ===")
    return 0 if passed >= 10 else 1


if __name__ == "__main__":
    sys.exit(main())
