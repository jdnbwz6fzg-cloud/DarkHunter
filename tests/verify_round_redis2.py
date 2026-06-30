"""Round 2 静态验证 + 异常输入矩阵: startup 校验 + 退出码统一"""
import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REDIS_BRUTE = PROJECT_ROOT / "brute" / "redis_brute.py"
REDIS_BRUTE_IO = PROJECT_ROOT / "tools" / "redis_brute_io.py"


def _run_cli(args, expect_exit, label):
    """调用 redis_brute CLI 跑一次, 校验退出码"""
    cmd = [sys.executable, str(REDIS_BRUTE), *args]
    # GBK 终端兼容:设 UTF-8 输出 (env + encoding 双保险)
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            env=env, timeout=10, cwd=str(PROJECT_ROOT),
            encoding="utf-8", errors="replace",
        )
        actual = result.returncode
        if actual == expect_exit:
            print(f"OK  {label}: exit={actual} (预期 {expect_exit})")
            return True
        print(f"FAIL  {label}: exit={actual} (预期 {expect_exit})")
        print(f"  stdout: {result.stdout[:200]}")
        print(f"  stderr: {result.stderr[:200]}")
        return False
    except subprocess.TimeoutExpired:
        print(f"FAIL  {label}: 超时")
        return False
    except Exception as e:
        print(f"FAIL  {label}: {e}")
        return False


def test_verify_round_redis2():
    src = REDIS_BRUTE.read_text(encoding="utf-8")
    io_src = REDIS_BRUTE_IO.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # ===== 静态断言 =====
    # 1) _validate_runtime_args 函数存在
    func = next((n for n in ast.walk(tree)
                 if isinstance(n, ast.FunctionDef) and n.name == "_validate_runtime_args"), None)
    assert func is not None, "_validate_runtime_args 未找到"
    print("OK  _validate_runtime_args 函数已定义")

    # 2) _validate_output_path 函数存在
    func = next((n for n in ast.walk(tree)
                 if isinstance(n, ast.FunctionDef) and n.name == "_validate_output_path"), None)
    assert func is not None, "_validate_output_path 未找到"
    print("OK  _validate_output_path 函数已定义")

    # 3) main() 内含 _validate_runtime_args / _validate_output_path 调用
    main_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "main")
    calls = [n.func.id for n in ast.walk(main_func)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
    assert "_validate_runtime_args" in calls, "main() 未调用 _validate_runtime_args"
    assert "_validate_output_path" in calls, "main() 未调用 _validate_output_path"
    print("OK  main() 调用 _validate_runtime_args + _validate_output_path")

    # 4) 退出码契约: 字典文件不存在 + 字典为空 都改 exit 2 (搜 sys.exit 调用)
    exit_codes = []
    for node in ast.walk(main_func):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "exit":
                if node.args and isinstance(node.args[0], ast.Constant):
                    exit_codes.append(node.args[0].value)
    # 期望至少出现 2 次 exit(2) (字典文件不存在 + 字典为空)
    assert exit_codes.count(2) >= 2, f"exit(2) 出现次数应 ≥ 2, 实际 {exit_codes.count(2)}, 全部: {exit_codes}"
    print(f"OK  main() 含 ≥ 2 次 exit(2): {exit_codes}")

    # 5) save_result 包了 try/except OSError
    # 用字符串搜更可靠
    assert "except OSError" in src, "save_result 未包 try/except OSError"
    print("OK  save_result 包 try/except OSError (落盘失败归 exit 1)")

    # 6) tools/redis_brute_io.py 改 utf-8-sig
    assert "utf-8-sig" in io_src, "tools/redis_brute_io.py 未改 utf-8-sig"
    print("OK  tools/redis_brute_io.py 改 utf-8-sig (BOM 安全)")

    print("\n--- 异常输入矩阵 (9 类) ---")

    # ===== 异常输入矩阵 =====
    # 准备一个临时字典文件 (空)
    empty_pwd = PROJECT_ROOT / "_t_empty_pwd.txt"
    empty_pwd.write_text("", encoding="utf-8")

    # 准备一个非空字典
    valid_pwd = PROJECT_ROOT / "_t_valid_pwd.txt"
    valid_pwd.write_text("test123\npassword\n", encoding="utf-8")

    results = []

    # 1) -t 0 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "-t", "0"],
        expect_exit=2, label="-t 0 (threads=0)"
    ))

    # 2) --timeout 0 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--timeout", "0"],
        expect_exit=2, label="--timeout 0"
    ))

    # 3) --delay -1 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--delay", "-1"],
        expect_exit=2, label="--delay -1"
    ))

    # 4) --max-errors 0 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--max-errors", "0"],
        expect_exit=2, label="--max-errors 0"
    ))

    # 5) --output 父目录不存在 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--output", "nonexistent_dir/x.txt"],
        expect_exit=2, label="--output 父目录不存在"
    ))

    # 6) 字典文件不存在 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", "nonexistent_passwd.txt"],
        expect_exit=2, label="-PASS nonexistent_passwd.txt"
    ))

    # 7) 字典为空 → exit 2
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(empty_pwd)],
        expect_exit=2, label="-PASS 空字典"
    ))

    # 8) --help → exit 0 (argparse 默认行为)
    results.append(_run_cli(
        ["--help"],
        expect_exit=0, label="--help"
    ))

    # 9) 缺 -H (argparse 缺必填参数) → exit 2
    results.append(_run_cli(
        ["-PASS", str(valid_pwd)],
        expect_exit=2, label="缺 -H (必填参数)"
    ))

    # 清理
    empty_pwd.unlink()
    valid_pwd.unlink()

    passed = sum(results)
    total = len(results)
    print(f"\n=== Round 2 静态验证 + 异常矩阵: {passed}/{total} PASS ===")

    if passed != total:
        assert False, "verification failed"


if __name__ == "__main__":
    try:
        test_verify_round_redis2()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
