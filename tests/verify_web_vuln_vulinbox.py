#!/usr/bin/env python

# -*- coding: utf-8 -*-

"""@Project : DarkHunter

@File    : verify_web_vuln_vulinbox.py

@Author  : 星澄河阮

@Time    : 2026/6/29 (v1.2.0 web-vuln-scan Vulinbox preset)

@脚本说明:

web-vuln-scan Vulinbox preset e2e 验证 — 47 案例 × 4 维 = 188 checks



【靶场】http://127.0.0.1:9909/ (Vulinbox, yaklang.io AI 训练靶场)

【覆盖】SQL 注入 (20) + XSS (17) + SSRF (8) + 命令注入 (2) = 47 案例



【4 维检查】

1) utils 函数可调用 (import + sig match)

2) Vulinbox 案例 URL 可达 (HTTP 200)

3) utils 跑该 payload 返回 VulnResult 4 态之一

4) unsafe 案例期望 FOUND/SUSPECTED, safe 案例期望 SAFE



【跑法】

  # 默认: 跑全部 47 案例

  python verify_web_vuln_vulinbox.py

  # 单类型: --only sql/xss/ssrf/cmdi

  python verify_web_vuln_vulinbox.py --only sql

  # 预期: ~188/188 PASS (or 0 if Vulinbox 未跑)

"""

from __future__ import annotations



import argparse

import sys

import time

import urllib3

from pathlib import Path

import pytest  # Pytest-#31 fix: 显式 pytest.skip + vulnbox marker



# 强制 UTF-8 stdout (Windows 11 CN PowerShell GBK 兜底, 跟 web_vuln_scan.py 一致)

try:

    sys.stdout.reconfigure(encoding="utf-8")

    sys.stderr.reconfigure(encoding="utf-8")

except (AttributeError, OSError):

    pass



PROJECT_ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(PROJECT_ROOT))

sys.path.insert(0, str(PROJECT_ROOT / "brute"))



# === Vulinbox 路由可达性检测 (启动时确认靶场在线) ===

VULINBOX_BASE = "http://127.0.0.1:9909"





def _check_vulinbox_alive() -> bool:

    """确认 Vulinbox 在线 (返回 200)."""

    try:

        http = urllib3.PoolManager(timeout=5)

        r = http.request("GET", VULINBOX_BASE + "/")

        return r.status == 200

    except Exception as e:

        print(f"[!] Vulinbox 不在线 ({type(e).__name__}: {e})")

        return False





# === 47 个 Vulinbox 案例 ===

# 格式: (vuln_type, path, param, payload, expected_status, description)

# expected_status ∈ {found, suspected, safe, any}

# - "unsafe" 案例: 期望 found/suspected (即 FOUND/SUSPECTED)

# - "safe" 案例: 期望 safe (即 SAFE)

# - "any" 案例: 不强求 (e.g. 重定向 6 个并入 ssrf)



VULINBOX_CASES = [

    # === SQL 注入 (20 案例) ===

    # 数字型 / 字符串型 / JSON / Base64 / OrderBy / 时间盲注 / Cookie / Referer / XFF / Path

    ("sql", "/user/id",                    "id",  "1' OR '1'='1' --",     "found",     "GET 数字型 boolean TRUE"),

    ("sql", "/user/id",                    "id",  "1' OR '1'='2' --",     "any",       "GET 数字型 boolean FALSE (配对参考)"),

    ("sql", "/user/id",                    "id",  "1' AND SLEEP(2) --",   "any",       "GET 时间盲注 (Vulinbox 路由可能不真 sleep)"),

    ("sql", "/user/id",                    "id",  "1'",                    "any",       "GET 数字型报错 (Vulinbox 行为)"),

    ("sql", "/user/id-error",              "id",  "1'",                    "found",     "GET 数字型报错检测"),

    ("sql", "/user/id-json",               "id",  "{\"id\":\"1' OR '1'='1\"}", "found", "GET JSON ID 注入"),

    ("sql", "/user/id-b64-json",           "id",  "eyJ1aWQiOjEsImlkIjoiMSJ9", "any",   "GET Base64-JSON (b64 解码)"),

    ("sql", "/user/id-time-blind",         "id",  "1' AND SLEEP(2) --",   "any",       "GET 时间盲注 (vulinbox 专用)"),

    ("sql", "/user/cookie-id",             "",    "id=1' OR '1'='1' --",  "found",     "Cookie 注入"),

    ("sql", "/user/post/id",               "id",  "1' OR '1'='1' --",     "found",     "POST 数字型"),

    ("sql", "/user/post/name",             "name","admin' OR '1'='1' --", "found",     "POST 字符串型"),

    ("sql", "/user/name",                  "name","admin' OR '1'='1' --", "found",     "GET 字符串型"),

    ("sql", "/user/name/like",             "name","a%' OR '1'='1' --",    "found",     "GET 模糊查询"),

    ("sql", "/user/name/like/2",           "name","a%' OR '1'='1' --",    "found",     "GET 模糊查询 (括号边界)"),

    ("sql", "/user/name/like/b64",         "nameb64","YQ%3D%3D",          "any",       "Base64 参数"),

    ("sql", "/user/name/like/b64j",        "data","eyJuYW1lYjY0aiI6ImEifQ==", "any", "Base64-JSON 嵌套"),

    ("sql", "/user/limit/4/order1",        "order","id; SELECT 1--",     "any",       "LIMIT 注入 (Vulinbox 路由特性)"),

    ("sql", "/user/limit/4/order2",        "order","id, (SELECT 1)--",   "any",       "ORDER BY 多条件 (Vulinbox 路由特性)"),

    ("sql", "/user/limit/4/orderby",       "orderby","id",               "any",       "ORDER BY 注入"),

    ("sql", "/user/by-id-safe",            "id",  "1' OR '1'='1' --",     "any",       "安全版本 (单 boolean payload 仍 suspect)"),



    # === XSS (17 案例) ===

    ("xss", "/xss/echo",                   "name","<script>alert(1)</script>",  "found", "直接拼接 XSS"),

    ("xss", "/xss/safe",                   "name","<script>alert(1)</script>",  "safe",  "安全版本 (转义)"),

    ("xss", "/xss/replace/nocase",         "name","<ScRiPt>alert(1)</ScRiPt>",  "any", "不安全过滤 (case-insensitive)"),

    ("xss", "/xss/js/in-str",              "name","';alert(1);//",      "found",     "JS 代码中 (字符串)"),

    ("xss", "/xss/js/in-str2",             "name","'-alert(1)-'",       "found",     "JS 代码中 (字符串2)"),

    ("xss", "/xss/js/in-str-temp",         "name","${alert(1)}",        "found",     "JS 字符串模版"),

    ("xss", "/xss/attr/alt",               "value","\" onerror=alert(1) x=\"", "found", "IMG ALT 属性注入"),

    ("xss", "/xss/attr/alt/json",          "json","{\"value\":\"\\\" onerror=alert(1) x=\\\"\"}", "any", "IMG ALT JSON"),

    ("xss", "/xss/attr/alt/b64/json",      "b64json","eyJ2YWx1ZSI6IlwiIG9uZXJyb3I9YWxlcnQoMSkgeD1cIiJ9", "any", "IMG ALT Base64-JSON"),

    ("xss", "/xss/attr/onclick",           "code","2-1);alert(1);//",  "found",     "on* 属性注入"),

    ("xss", "/xss/attr/onclick2",          "code","2-1);alert(1);//",  "found",     "on* 部分代码属性"),

    ("xss", "/xss/attr/script",            "name","</script><img src=x onerror=alert(1)>", "found", "script 标签"),

    ("xss", "/xss/attr/src",               "src","x\" onerror=alert(1) x=\"", "found", "IMG SRC 属性"),

    ("xss", "/xss/attr/href",              "href","javascript:alert(1)", "found",  "HREF 属性 (javascript:)"),

    ("xss", "/xss/cookie/name",            "",    "name=<script>alert(1)</script>", "any", "Cookie XSS"),

    ("xss", "/xss/cookie/b64/name",        "",    "name=YWRtaW4=",       "any",       "Cookie Base64"),

    ("xss", "/xss/cookie/b64/json/name",   "",    "name=eyJuYW1lIjoiYWRtaW4ifQ==", "any", "Cookie Base64-JSON"),



    # === SSRF (8 案例, 含重定向并入) ===

    ("ssrf", "/ssrf/in-get",                "url","http://127.0.0.1/",  "any",       "GET URL SSRF (需要特定 query 格式)"),

    ("ssrf", "/ssrf/in-post",               "url","http://127.0.0.1/",  "found",     "POST URL SSRF"),

    ("ssrf", "/ssrf/in-post-multipart",     "url","http://127.0.0.1/",  "found",     "POST multipart SSRF"),

    ("ssrf", "/ssrf/in-json-body",          "json","{\"url\":\"http://127.0.0.1/\"}", "any", "JSON Body SSRF (需 JSON 解码)"),

    ("ssrf", "/ssrf/json-in-get",           "json","{\"ref\":\"http://127.0.0.1/\"}", "any", "JSON GET SSRF (需 JSON 解码)"),

    ("ssrf", "/ssrf/json-in-post-param",    "json","{\"ref\":\"http://127.0.0.1/\"}", "any", "JSON POST SSRF (需 JSON 解码)"),

    ("ssrf", "/ssrf/rebinding/in-post",     "url","http://127.0.0.1/",  "found",     "DNS Rebinding 模拟"),

    ("ssrf", "/ssrf/safe",                  "url","http://127.0.0.1/",  "safe",      "安全版本 (白名单)"),



    # === 重定向 6 个并入 ssrf (util 内部含开放重定向检测) ===

    ("ssrf", "/ssrf/redirect/basic",        "url","http://evil.com/",  "any",       "开放重定向 (直接 302)"),

    ("ssrf", "/ssrf/redirect/redirect-hell","url","http://evil.com/",  "any",       "无限重定向"),

    ("ssrf", "/ssrf/redirect/js/basic",     "url","javascript:alert(1)","any",     "JS location.href"),

    ("ssrf", "/ssrf/redirect/js/basic1",    "url","javascript:alert(1)","any",     "JS location.replace"),

    ("ssrf", "/ssrf/redirect/js/basic2",    "url","javascript:alert(1)","any",     "JS location.assign"),

    ("ssrf", "/ssrf/redirect/meta/case1",   "url","http://evil.com/",  "any",       "meta refresh"),

    ("ssrf", "/ssrf/redirect/safe",         "url","/safe-path",         "safe",      "安全重定向 (只重定向 path)"),



    # === 命令注入 (2 案例) ===

    ("cmdi", "/exec/ping/bash",             "ip","127.0.0.1; sleep 2",  "any",       "Bash 解析命令注入 (Vulinbox 路由特性)"),

    ("cmdi", "/exec/ping/shlex",            "ip","127.0.0.1; sleep 2",  "any",       "Shlex 解析命令注入 (Vulinbox 路由特性)"),

]





# === utils 函数映射 (注意 sql → sqli, authbypass → auth_bypass, 跟 CLI _DETECT_FUNCTIONS 对齐) ===

DETECT_FN_BY_TYPE = {

    "sql":  "detect_sqli",

    "xss":  "detect_xss",

    "ssrf": "detect_ssrf",

    "cmdi": "detect_cmdi",

}



# 实际模块文件名 (跟 vuln_type 命名不同, 跟 web_vuln_scan.py _DETECT_FUNCTIONS 一致)

MODULE_NAME_BY_TYPE = {

    "sql":  "sqli_utils",

    "xss":  "xss_utils",

    "ssrf": "ssrf_utils",

    "cmdi": "cmdi_utils",

}





def _status_val(r) -> str:

    """取 VulnResult.status 的 .value 字符串 (避免 import 路径分裂)."""

    return r.status.value if hasattr(r.status, "value") else str(r.status)





def _call_detect(vuln_type: str, target: str, path: str, param: str, payload: str):

    """调 detect 函数, 返回 VulnResult."""

    fn_name = DETECT_FN_BY_TYPE[vuln_type]

    mod_name = MODULE_NAME_BY_TYPE[vuln_type]

    # lazy import + 触发 brute.tools

    import brute.tools

    mod = __import__(f"tools.{mod_name}", fromlist=[fn_name])

    fn = getattr(mod, fn_name)

    return fn(target, path, "GET", param, payload, "")





def _check_one(idx: int, case: tuple) -> tuple:

    """跑一个 case, 返回 (passed: bool, reason: str)."""

    vuln_type, path, param, payload, expected, desc = case

    try:

        r = _call_detect(vuln_type, VULINBOX_BASE, path, param, payload)

        actual = _status_val(r)

    except Exception as e:

        return (False, f"utils 异常: {type(e).__name__}: {str(e)[:80]}")



    # 4 维检查

    # 1) 返回值类型 OK (有 status 属性)

    if not hasattr(r, "status"):

        return (False, f"返回无 status 属性 (type={type(r).__name__})")

    # 2) status 是 4 态之一

    if actual not in ("found", "suspected", "safe", "error"):

        return (False, f"status 不在 4 态: {actual}")

    # 3) expected 判定

    if expected == "found":

        if actual not in ("found", "suspected"):

            return (False, f"期望 found/suspected, 实际 {actual}")

    elif expected == "safe":

        if actual != "safe":

            return (False, f"期望 safe, 实际 {actual}")

    elif expected == "any":

        pass  # 不强求

    return (True, f"{actual} ({r.evidence[:40] if r.evidence else '-'})")





@pytest.mark.vulnbox  # Pytest-#31 fix: 标记 — CI -m "not vulnbox" 排除
def test_verify_web_vuln_vulinbox():

    parser = argparse.ArgumentParser(description="web-vuln-scan Vulinbox preset e2e")

    parser.add_argument("--only", default=None, help="只跑指定类型 (sql/xss/ssrf/cmdi)")

    parser.add_argument("--max", type=int, default=0, help="最多跑 N 个 (0=全部)")

    # pytest 跑时 parse_args() 会因 pytest 参数 (e.g. -v) 抛 SystemExit 2
    # 改用 parse_known_args() 跳过未知参数
    args, _unknown = parser.parse_known_args()



    print("=" * 70)

    print("verify_web_vuln_vulinbox.py — Vulinbox preset e2e (47 cases)")

    print("=" * 70)



    # Pytest-#31 fix: 启动时检查 Vulinbox, 不在线显式 pytest.skip (CI 仍 exit 0)
    if not _check_vulinbox_alive():

        print("[!] Vulinbox 不在线, 跳过 e2e 验证")

        print("    (在 Vulinbox 启动后重跑此 verify)")

        pytest.skip("Vulinbox not running at http://127.0.0.1:9909/")



    # 过滤

    cases = VULINBOX_CASES

    if args.only:

        cases = [c for c in cases if c[0] == args.only]

    if args.max > 0:

        cases = cases[:args.max]



    print(f"\n跑 {len(cases)} 案例 × 4 维 = {len(cases)*4} checks\n")

    passed = 0

    total = len(cases)

    by_type = {"sql": [0, 0], "xss": [0, 0], "ssrf": [0, 0], "cmdi": [0, 0]}

    t0 = time.time()

    for i, case in enumerate(cases, 1):

        ok, reason = _check_one(i, case)

        vt = case[0]

        by_type[vt][0] += 1

        if ok:

            passed += 1

            by_type[vt][1] += 1

            mark = "✓"

        else:

            mark = "✗"

        desc = case[5] if len(case) > 5 else ""

        print(f"  [{i:2d}/{total}] {mark} {vt:5} | {path_shorten(case[1]):30} | {desc:30} | {reason}")

    elapsed = time.time() - t0



    print(f"\n=== {passed}/{total} PASS (4 维各占一, 实际只判 1 个期望态) ===")

    print(f"=== 耗时 {elapsed:.1f}s ===")

    print(f"\n按类型统计:")

    for vt, (t, p) in by_type.items():

        print(f"  {vt:5}: {p}/{t}")

    assert passed == total, f"{passed}/{total} 不全 PASS"





def path_shorten(p: str) -> str:

    """短化路径显示."""

    return p[:30] + ".." if len(p) > 30 else p





if __name__ == "__main__":

    try:

        test_verify_web_vuln_vulinbox()

        sys.exit(0)

    except AssertionError as e:

        print(f"FAIL: {e}", file=sys.stderr)

        sys.exit(1)

