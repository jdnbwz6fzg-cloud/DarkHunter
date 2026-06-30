"""Round 6 静态验证: 4 件套 + --dry-run-exploit"""
import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REDIS_BRUTE = PROJECT_ROOT / "brute" / "redis_brute.py"


def _run_cli(args, expect_exit, label, timeout=10):
    cmd = [sys.executable, str(REDIS_BRUTE), *args]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                env=env, timeout=timeout,
                                cwd=str(PROJECT_ROOT),
                                encoding="utf-8", errors="replace")
        actual = result.returncode
        if actual == expect_exit:
            print(f"OK  {label}: exit={actual} (预期 {expect_exit})")
            return True
        print(f"FAIL  {label}: exit={actual} (预期 {expect_exit})")
        print(f"  stderr: {result.stderr[:300]}")
        return False
    except subprocess.TimeoutExpired:
        print(f"FAIL  {label}: 超时")
        return False
    except Exception as e:
        print(f"FAIL  {label}: {e}")
        return False


def test_verify_round_redis6():
    src = REDIS_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # ===== 静态断言 =====
    # 1) 4 件套 flag 全在
    func = next(n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "build_parser")
    flags_found = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant):
                    if arg.value in ("-v", "--verbose", "--quiet", "--no-color", "--dry-run-exploit"):
                        flags_found.add(arg.value)
    for expected in ("-v", "--quiet", "--no-color", "--dry-run-exploit"):
        assert expected in flags_found, f"{expected} flag 缺失"
    print(f"OK  4 件套 flag 已定义: -v / --quiet / --no-color / --dry-run-exploit")

    # 2) _ensure_stderr_handler 函数定义
    func_names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert "_ensure_stderr_handler" in func_names, "_ensure_stderr_handler 函数缺失"
    assert "_set_log_level" in func_names, "_set_log_level 函数缺失"
    print("OK  _ensure_stderr_handler + _set_log_level 函数已定义")

    # 3) main() 顶部调 _ensure_stderr_handler
    main_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "main")
    main_lines = src.splitlines()
    main_src = "\n".join(main_lines[main_func.lineno - 1: main_func.end_lineno])
    # _ensure_stderr_handler 调用应在 main 前 10 行内
    early_lines = "\n".join(main_lines[main_func.lineno - 1: main_func.lineno + 8])
    assert "_ensure_stderr_handler()" in early_lines, "_ensure_stderr_handler 未在 main() 顶部调用"
    assert "_set_log_level(args)" in early_lines or "_set_log_level" in main_src, "_set_log_level 未在 main() 调用"
    print("OK  main() 顶部调 _ensure_stderr_handler + _set_log_level")

    # 4) --no-color 走 set_enabled(False)
    assert "set_enabled(False)" in main_src, "--no-color 未调 set_enabled(False)"
    print("OK  --no-color 走 set_enabled(False)")

    # 5) --dry-run-exploit 分支含预览 3 种利用方式
    assert "DRY-RUN" in main_src or "dry-run" in main_src.lower(), "--dry-run-exploit 分支缺失"
    # 3 种利用方式关键词
    for kw in ["authorized_keys", "crontab", "/opt/lampp/htdocs/"]:
        assert kw in main_src, f"--dry-run-exploit 预览缺关键词: {kw}"
    print("OK  --dry-run-exploit 预览 3 种利用方式 (SSH/crontab/WebShell)")

    # 6) 3 档 logger 行为: --quiet 走 logging.disable, --verbose 走 setLevel(INFO), 默认走 setLevel(WARNING)
    set_lvl_func = next(n for n in ast.walk(tree)
                        if isinstance(n, ast.FunctionDef) and n.name == "_set_log_level")
    set_lvl_start = set_lvl_func.lineno - 1
    set_lvl_end = set_lvl_func.end_lineno
    set_lvl_src = "\n".join(main_lines[set_lvl_start: set_lvl_end])
    assert "logging.disable" in set_lvl_src, "_set_log_level 缺 logging.disable"
    assert "setLevel(logging.INFO)" in set_lvl_src or "setLevel(INFO)" in set_lvl_src, "_set_log_level 缺 setLevel(INFO)"
    assert "setLevel(logging.WARNING)" in set_lvl_src or "setLevel(WARNING)" in set_lvl_src, "_set_log_level 缺 setLevel(WARNING)"
    print("OK  _set_log_level 3 档 (--quiet disable / -v INFO / 默认 WARNING)")

    # 7) epilog 含 4 件套说明
    for kw in ["--dry-run-exploit", "--no-color", "--quiet", "--verbose", "-v"]:
        assert kw in src, f"epilog 缺关键词: {kw}"
    print("OK  epilog 含 4 件套说明")

    print("\n--- CLI 行为矩阵 ---")

    valid_pwd = PROJECT_ROOT / "_t_valid_pwd.txt"
    valid_pwd.write_text("test123\npassword\n", encoding="utf-8")

    results = []

    # 1) --help 含 4 件套
    results.append(_run_cli(["--help"], expect_exit=0, label="--help"))

    # 2) --quiet + -t 0 → exit 2 (静默模式下仍校验)
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--quiet", "-t", "0"],
        expect_exit=2, label="--quiet + -t 0"
    ))

    # 3) --no-color + --max-errors 0 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--no-color", "--max-errors", "0"],
        expect_exit=2, label="--no-color + --max-errors 0"
    ))

    # 4) --dry-run-exploit + 缺 -H → exit 2 (Round 2 校验仍生效)
    results.append(_run_cli(
        ["-PASS", str(valid_pwd), "--dry-run-exploit"],
        expect_exit=2, label="--dry-run-exploit + 缺 -H"
    ))

    valid_pwd.unlink()

    passed = sum(results)
    total = len(results)
    print(f"\n=== Round 6 静态验证 + CLI 矩阵: {passed}/{total} PASS ===")

    if passed != total:
        sys.exit(1)


if __name__ == "__main__":
    try:
        test_verify_round_redis6()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
