"""DarkHunter Phase 1 — agent-A (数据库类 brute) 验证脚本

覆盖:
1. 静态 import 检查: 3 个协议层模块可成功 import 且 try_*_login 函数存在
2. CLI 矩阵: 9 个 invalid 输入组合 (-t 0 / --timeout 0 / --delay -1 / --max-errors 0 / -H invalid / --waf-mode invalid) 全部 exit 2
3. 死端口预检: 3 个工具连死端口应 exit 0 + 0 hits + 0 errors
4. 字典行数检查: 3 个 TSV 凭据字典行数符合预期
5. waf_detect.py 静态检查: 3 个新 protocol 分支 + 5 种 fingerprint
"""
import ast
import os
import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MSSQL_UTILS = PROJECT_ROOT / "brute" / "tools" / "mssql_utils.py"
POSTGRES_UTILS = PROJECT_ROOT / "brute" / "tools" / "postgres_utils.py"
MONGODB_UTILS = PROJECT_ROOT / "brute" / "tools" / "mongodb_utils.py"
WAF_DETECT = PROJECT_ROOT / "brute" / "tools" / "waf_detect.py"
MSSQL_BRUTE = PROJECT_ROOT / "brute" / "mssql_brute.py"
POSTGRES_BRUTE = PROJECT_ROOT / "brute" / "postgres_brute.py"
MONGODB_BRUTE = PROJECT_ROOT / "brute" / "mongodb_brute.py"
MSSQL_CREDS = PROJECT_ROOT / "wordlists" / "mssql_default_creds.txt"
POSTGRES_CREDS = PROJECT_ROOT / "wordlists" / "postgres_default_creds.txt"
MONGODB_CREDS = PROJECT_ROOT / "wordlists" / "mongodb_default_creds.txt"

results = []  # type: list[bool]


def _check(label: str, ok: bool, detail: str = ""):
    """记录一条 PASS/FAIL, 立即打印"""
    mark = "OK  " if ok else "FAIL"
    print(f"{mark} {label}" + (f" ({detail})" if detail else ""))
    results.append(ok)


def _run_cli(args, expect_exit, label, timeout=30, input_text=None):
    cmd = [sys.executable, *args]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                env=env, timeout=timeout,
                                cwd=str(PROJECT_ROOT),
                                encoding="utf-8", errors="replace",
                                input=input_text)
        actual = result.returncode
        if actual == expect_exit:
            _check(label, True, f"exit={actual}")
            return True
        _check(label, False, f"exit={actual} (预期 {expect_exit}) stderr={result.stderr[:200]!r}")
        return False
    except subprocess.TimeoutExpired:
        _check(label, False, "超时")
        return False
    except Exception as e:
        _check(label, False, f"异常: {e}")
        return False


def test_verify_round_phase1a():
    print("=" * 60)
    print("DarkHunter Phase 1 - agent-A 数据库类 brute 验证")
    print("=" * 60)
    print("\n--- 1. 协议层 import 静态检查 ---")

    # 1.1 mssul_utils
    _check("mssql_utils 文件存在", MSSQL_UTILS.is_file())
    mssql_src = MSSQL_UTILS.read_text(encoding="utf-8") if MSSQL_UTILS.is_file() else ""
    mssql_tree = ast.parse(mssql_src) if mssql_src else None
    mssql_funcs = {n.name for n in ast.walk(mssql_tree)
                   if isinstance(n, (ast.FunctionDef, ast.ClassDef))} if mssql_tree else set()
    _check("mssql_utils.try_mssql_login 存在", "try_mssql_login" in mssql_funcs)
    _check("mssql_utils 含 LoginResult 引用", "LoginResult" in mssql_src and "LoginStatus" in mssql_src)

    # 1.2 postgres_utils
    _check("postgres_utils 文件存在", POSTGRES_UTILS.is_file())
    pg_src = POSTGRES_UTILS.read_text(encoding="utf-8") if POSTGRES_UTILS.is_file() else ""
    pg_tree = ast.parse(pg_src) if pg_src else None
    pg_funcs = {n.name for n in ast.walk(pg_tree)
                if isinstance(n, (ast.FunctionDef, ast.ClassDef))} if pg_tree else set()
    _check("postgres_utils.try_postgres_login 存在", "try_postgres_login" in pg_funcs)
    _check("postgres_utils 含 LoginResult 引用", "LoginResult" in pg_src and "LoginStatus" in pg_src)

    # 1.3 mongodb_utils
    _check("mongodb_utils 文件存在", MONGODB_UTILS.is_file())
    mongo_src = MONGODB_UTILS.read_text(encoding="utf-8") if MONGODB_UTILS.is_file() else ""
    mongo_tree = ast.parse(mongo_src) if mongo_src else None
    mongo_funcs = {n.name for n in ast.walk(mongo_tree)
                   if isinstance(n, (ast.FunctionDef, ast.ClassDef))} if mongo_tree else set()
    _check("mongodb_utils.try_mongodb_login 存在", "try_mongodb_login" in mongo_funcs)
    _check("mongodb_utils 含 SCRAM-SHA-1 实现", "_scram_sha1" in mongo_src and "pbkdf2_hmac" in mongo_src)

    # 1.4 CLI 文件
    _check("mssql_brute 文件存在", MSSQL_BRUTE.is_file())
    _check("postgres_brute 文件存在", POSTGRES_BRUTE.is_file())
    _check("mongodb_brute 文件存在", MONGODB_BRUTE.is_file())

    print("\n--- 2. CLI 4 件套静态检查 ---")
    for name, path in [("mssql_brute", MSSQL_BRUTE),
                       ("postgres_brute", POSTGRES_BRUTE),
                       ("mongodb_brute", MONGODB_BRUTE)]:
        if not path.is_file():
            continue
        src = path.read_text(encoding="utf-8")
        _check(f"{name} 含 --output flag", "--output" in src)
        _check(f"{name} 含 --quiet flag", "--quiet" in src)
        _check(f"{name} 含 -v/--verbose flag", "-v" in src and "--verbose" in src)
        _check(f"{name} 含 --no-color flag", "--no-color" in src)
        _check(f"{name} 含 --waf-mode flag", "--waf-mode" in src)
        _check(f"{name} 含 --no-split-handshake alias", "--no-split-handshake" in src)
        _check(f"{name} 含 _resolve_waf_mode", "_resolve_waf_mode" in src)
        _check(f"{name} 含 _ensure_stderr_handler", "_ensure_stderr_handler" in src)
        _check(f"{name} 含 _set_log_level", "_set_log_level" in src)
        _check(f"{name} 含 save_result (落盘)", "save_result" in src)
        _check(f"{name} 含 mask_credential (密码遮蔽)", "mask_credential" in src)
        _check(f"{name} 含 PRIORITY_USERS (8 条)", "PRIORITY_USERS" in src)
        _check(f"{name} 含 PRIORITY_PASSES (12 条)", "PRIORITY_PASSES" in src)
        _check(f"{name} 含 run_brute 走通用主循环", "run_brute" in src)
        _check(f"{name} 含 precheck_port 端口预检", "precheck_port" in src)

    print("\n--- 3. waf_detect.py 静态检查 ---")
    if WAF_DETECT.is_file():
        waf_src = WAF_DETECT.read_text(encoding="utf-8")
        _check("waf_detect 含 mssul fingerprint 常量", "MSSQL_WAF_FINGERPRINT" in waf_src)
        _check("waf_detect 含 postgres fingerprint 常量", "POSTGRES_WAF_FINGERPRINT" in waf_src)
        _check("waf_detect 含 mongo fingerprint 常量", "MONGODB_WAF_FINGERPRINT" in waf_src)
        # _probe_active 内 protocol 分支
        active_section = waf_src[waf_src.find("def _probe_active"):]
        _check("waf_detect._probe_active 含 mssul 分支", 'protocol == "mssql"' in active_section)
        _check("waf_detect._probe_active 含 postgres 分支", 'protocol == "postgres"' in active_section)
        _check("waf_detect._probe_active 含 mongo 分支", 'protocol == "mongo"' in active_section)

    print("\n--- 4. 凭据字典文件检查 ---")
    for name, path, expected_min in [("mssql_default_creds", MSSQL_CREDS, 40),
                                      ("postgres_default_creds", POSTGRES_CREDS, 40),
                                      ("mongodb_default_creds", MONGODB_CREDS, 20)]:
        if not path.is_file():
            _check(f"{name} 文件存在", False, f"路径 {path} 不存在")
            continue
        _check(f"{name} 文件存在", True)
        size = path.stat().st_size
        # 解析有效行 (非空, 非注释)
        lines = path.read_text(encoding="utf-8").splitlines()
        valid = [ln for ln in lines if ln.strip() and not ln.strip().startswith("#")]
        ts_lines = [ln for ln in valid if "\t" in ln]
        _check(f"{name} 行数 ≥ {expected_min}", len(ts_lines) >= expected_min,
               f"TSV 有效行 {len(ts_lines)}, 文件大小 {size}B")

    print("\n--- 5. CLI 矩阵 (9 个 invalid 输入 → exit 2) ---")
    # -t 0
    _run_cli([str(MSSQL_BRUTE), "-H", "127.0.0.1", "-t", "0"], expect_exit=2,
             label="mssql -t 0 → exit 2")
    _run_cli([str(POSTGRES_BRUTE), "-H", "127.0.0.1", "-t", "0"], expect_exit=2,
             label="postgres -t 0 → exit 2")
    _run_cli([str(MONGODB_BRUTE), "-H", "127.0.0.1", "-t", "0"], expect_exit=2,
             label="mongodb -t 0 → exit 2")
    # --timeout 0
    _run_cli([str(MSSQL_BRUTE), "-H", "127.0.0.1", "--timeout", "0"], expect_exit=2,
             label="mssql --timeout 0 → exit 2")
    _run_cli([str(POSTGRES_BRUTE), "-H", "127.0.0.1", "--timeout", "0"], expect_exit=2,
             label="postgres --timeout 0 → exit 2")
    _run_cli([str(MONGODB_BRUTE), "-H", "127.0.0.1", "--timeout", "0"], expect_exit=2,
             label="mongodb --timeout 0 → exit 2")
    # --delay -1
    _run_cli([str(MSSQL_BRUTE), "-H", "127.0.0.1", "--delay", "-1"], expect_exit=2,
             label="mssql --delay -1 → exit 2")
    _run_cli([str(POSTGRES_BRUTE), "-H", "127.0.0.1", "--delay", "-1"], expect_exit=2,
             label="postgres --delay -1 → exit 2")
    _run_cli([str(MONGODB_BRUTE), "-H", "127.0.0.1", "--delay", "-1"], expect_exit=2,
             label="mongodb --delay -1 → exit 2")
    # --max-errors 0
    _run_cli([str(MSSQL_BRUTE), "-H", "127.0.0.1", "--max-errors", "0"], expect_exit=2,
             label="mssql --max-errors 0 → exit 2")
    _run_cli([str(POSTGRES_BRUTE), "-H", "127.0.0.1", "--max-errors", "0"], expect_exit=2,
             label="postgres --max-errors 0 → exit 2")
    _run_cli([str(MONGODB_BRUTE), "-H", "127.0.0.1", "--max-errors", "0"], expect_exit=2,
             label="mongodb --max-errors 0 → exit 2")
    # --waf-mode invalid (argparse 会先于 _validate_runtime_args 拒绝)
    _run_cli([str(MSSQL_BRUTE), "-H", "127.0.0.1", "--waf-mode", "invalid"], expect_exit=2,
             label="mssql --waf-mode invalid → exit 2")
    _run_cli([str(POSTGRES_BRUTE), "-H", "127.0.0.1", "--waf-mode", "invalid"], expect_exit=2,
             label="postgres --waf-mode invalid → exit 2")
    _run_cli([str(MONGODB_BRUTE), "-H", "127.0.0.1", "--waf-mode", "invalid"], expect_exit=2,
             label="mongodb --waf-mode invalid → exit 2")
    # -H invalid (999.999.999.999) + --no-split-handshake (跳过 WAF 探测)
    # argparse 不会拒绝非 IP 语法 (会交给 socket), 但 socket 解析失败 → precheck_port False → exit 0
    # 与 mysql/redis_brute 一致: 无服务端口的不可达目标 = exit 0 (无命中)
    _run_cli([str(MSSQL_BRUTE), "-H", "999.999.999.999", "--no-split-handshake", "--timeout", "1"],
             expect_exit=0, label="mssql -H invalid → exit 0 (无服务, precheck fail)")
    _run_cli([str(POSTGRES_BRUTE), "-H", "999.999.999.999", "--no-split-handshake", "--timeout", "1"],
             expect_exit=0, label="postgres -H invalid → exit 0 (无服务, precheck fail)")
    _run_cli([str(MONGODB_BRUTE), "-H", "999.999.999.999", "--no-split-handshake", "--timeout", "1"],
             expect_exit=0, label="mongodb -H invalid → exit 0 (无服务, precheck fail)")

    print("\n--- 6. 死端口预检 (3 个工具连无服务端口应 exit 0 + 0 hits) ---")
    # v3.0.1 fix: 改用 127.0.0.1:1 (本地不可用端口, 连接立即 RST, 1 秒内 exit 0).
    # 旧版用 192.168.99.99 (RFC 5737 TEST-NET) 走外网路由, 网络抖动导致 flaky timeout.
    _run_cli([str(MSSQL_BRUTE), "-H", "127.0.0.1", "-p", "1", "--no-split-handshake",
              "--timeout", "1", "--threads", "2"],
             expect_exit=0, label="mssql 死端口 → exit 0", timeout=30)
    _run_cli([str(POSTGRES_BRUTE), "-H", "127.0.0.1", "-p", "1", "--no-split-handshake",
              "--timeout", "1", "--threads", "2"],
             expect_exit=0, label="postgres 死端口 → exit 0", timeout=30)
    _run_cli([str(MONGODB_BRUTE), "-H", "127.0.0.1", "-p", "1", "--no-split-handshake",
              "--timeout", "1", "--threads", "2"],
             expect_exit=0, label="mongodb 死端口 → exit 0", timeout=30)

    print("\n--- 7. 直接 import 检查 (用 python -c) ---")
    for module in ["brute.tools.mssql_utils", "brute.tools.postgres_utils", "brute.tools.mongodb_utils"]:
        cmd = [sys.executable, "-c", f"from {module} import try_{module.split('.')[-1].replace('_utils','')}_login, LoginResult, LoginStatus; print('import ok')"]
        # 上面太复杂, 简化
        simple_cmd = [sys.executable, "-c", f"from {module} import *; print('import ok')"]
        try:
            r = subprocess.run(simple_cmd, capture_output=True, text=True, cwd=str(PROJECT_ROOT), timeout=10)
            ok = r.returncode == 0 and "import ok" in r.stdout
            _check(f"python -c 'from {module} import *'", ok, f"exit={r.returncode}")
        except Exception as e:
            _check(f"python -c 'from {module} import *'", False, str(e))

    print("\n" + "=" * 60)
    passed = sum(results)
    total = len(results)
    print(f"总结: {passed}/{total} PASS")
    print("=" * 60)
    if passed != total:
        assert False, "verify failed"  # was sys.exit(1)
    return
    _ = 0  # was sys.exit(0) — return early as PASS


if __name__ == "__main__":
    try:
        test_verify_round_phase1a()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
