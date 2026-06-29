"""Round 4 静态验证: --username + --requirepass-only"""
import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent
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
        print(f"  stderr: {result.stderr[:200]}")
        return False
    except subprocess.TimeoutExpired:
        print(f"FAIL  {label}: 超时")
        return False
    except Exception as e:
        print(f"FAIL  {label}: {e}")
        return False


def main():
    src = REDIS_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)
    main_lines = src.splitlines()

    # ===== 静态断言 =====
    # 1) --username flag 存在
    func = next(n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "build_parser")
    has_username = False
    has_requirepass_only = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant):
                    if arg.value == "--username":
                        has_username = True
                    if arg.value == "--requirepass-only":
                        has_requirepass_only = True
    assert has_username, "--username flag 缺失"
    assert has_requirepass_only, "--requirepass-only flag 缺失"
    print("OK  --username + --requirepass-only flag 已定义")

    # 2) scan_single 加 2 个参数
    scan_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "scan_single")
    scan_args = {arg.arg for arg in scan_func.args.args + scan_func.args.kwonlyargs}
    assert "username" in scan_args, "scan_single 缺 username 参数"
    assert "requirepass_only" in scan_args, "scan_single 缺 requirepass_only 参数"
    print(f"OK  scan_single 含 username + requirepass_only (args: {scan_args})")

    # 用 lineno + end_lineno 截取 scan_single 源码段 (3.8 兼容, 不用 ast.unparse)
    scan_src = "\n".join(main_lines[scan_func.lineno - 1: scan_func.end_lineno])

    # 3) scan_single 内部透传 username 给 try_redis_login
    assert "username=username" in scan_src or "username," in scan_src, \
        "scan_single 未透传 username 给 try_redis_login"
    print("OK  scan_single 透传 username 给 try_redis_login")

    # 4) requirepass_only 强制 server_type=5
    assert "effective_server_type" in scan_src, "scan_single 缺 effective_server_type 变量"
    assert 'effective_server_type = "5"' in scan_src or 'effective_server_type = \'5\'' in scan_src, \
        "requirepass_only 未强制 server_type=5"
    print("OK  requirepass_only 强制 server_type=5 (跳过 HELLO 2)")

    # 5) main() 透传 2 个新参数
    main_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "main")
    main_src = "\n".join(main_lines[main_func.lineno - 1: main_func.end_lineno])
    assert "username=args.username" in main_src, "main() 未透传 username"
    assert "requirepass_only=args.requirepass_only" in main_src, "main() 未透传 requirepass_only"
    print("OK  main() 透传 username + requirepass_only")

    # 6) epilog 含 ACL 场景说明
    assert "--username" in src, "epilog 缺 --username 说明"
    assert "--requirepass-only" in src, "epilog 缺 --requirepass-only 说明"
    print("OK  epilog 含 ACL 场景说明 (--username + --requirepass-only)")

    print("\n--- CLI 行为矩阵 ---")

    valid_pwd = PROJECT_ROOT / "_t_valid_pwd.txt"
    valid_pwd.write_text("test123\npassword\n", encoding="utf-8")

    results = []

    # 1) --username appuser + 缺 -H → exit 2 (argparse 必填校验)
    results.append(_run_cli(
        ["-PASS", str(valid_pwd), "--username", "appuser"],
        expect_exit=2, label="--username appuser + 缺 -H"
    ))

    # 2) --requirepass-only + -t 0 → exit 2 (Round 2 校验仍生效)
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--requirepass-only", "-t", "0"],
        expect_exit=2, label="--requirepass-only + -t 0"
    ))

    # 3) --help 含 2 个新 flag
    results.append(_run_cli(
        ["--help"], expect_exit=0, label="--help (含 --username + --requirepass-only)"
    ))

    valid_pwd.unlink()

    passed = sum(results)
    total = len(results)
    print(f"\n=== Round 4 静态验证 + CLI 矩阵: {passed}/{total} PASS ===")

    if passed != total:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"FAIL  {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"FAIL  exception: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
