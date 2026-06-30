"""Round 7 静态验证脚本:参数校验完整 + exit 2 矩阵 + 退出码契约

锁死 _validate_args 校验完整性,防止后续重构引入遗漏。
"""
import ast
import subprocess
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"


def test_verify_round_web7():
    src = WEB_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 1) _validate_args 必须含 --success-status 100-599 范围校验
    validate_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_validate_args"), None)
    assert validate_func is not None, "_validate_args 未找到"
    validate_src = ast.get_source_segment(src, validate_func) or ""
    assert "100 <= args.success_status" in validate_src or "100 <= args.success_status <= 599" in validate_src, \
        "_validate_args 缺 --success-status 100-599 范围校验 (Round 7 新增)"
    print("OK  _validate_args 含 --success-status 100-599 范围校验 (Round 7 新增)")

    # 2) _validate_args 仍全部 sys.exit(2) (Round 2 不退化)
    exits_in_validate = []
    for node in ast.walk(validate_func):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "exit":
                if node.args and isinstance(node.args[0], ast.Constant):
                    exits_in_validate.append(node.args[0].value)
    assert all(e == 2 for e in exits_in_validate), \
        f"_validate_args 应全部 sys.exit(2), 实际 {exits_in_validate}"
    assert len(exits_in_validate) >= 23, \
        f"_validate_args 应 >= 23 处 sys.exit(2) (Round 2 22 处 + Round 7 新增 1), 实际 {len(exits_in_validate)}"
    print(f"OK  _validate_args 全部 sys.exit(2): {len(exits_in_validate)} 处")

    # 3) _validate_args 含 11 关键校验项
    keywords = [
        "用户字典不存在",
        "密码字典不存在",
        "代理池文件不存在",
        "success-string 或 --success-status",
        "100 <= args.success_status",     # Round 7 新增
        "必须以 / 开头",
        "疑似 SSRF",
        "threads 必须",
        "timeout 必须",
        "delay 必须",
        "max-errors 必须",
        "vcode-retry 必须",
        "vcode-length 必须",
        "fetch-proxies 必须",
        "max-proxy-file-size 必须",
        "raw 必须传 --body-template",
        "--output 父目录不存在",
    ]
    for kw in keywords:
        assert kw in validate_src, f"_validate_args 缺校验项: {kw!r}"
    print(f"OK  _validate_args 含 {len(keywords)} 关键校验项")

    # 4) argparse choices 自动校验 (5 个 choices 参数)
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    choices_args = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for kw in node.keywords:
                if kw.arg == "choices":
                    # arg name 在 node.args[0]
                    if node.args and isinstance(node.args[0], ast.Constant):
                        choices_args.append(node.args[0].value)
    assert len(choices_args) >= 5, f"应 >= 5 choices 参数, 实际 {len(choices_args)}: {choices_args}"
    print(f"OK  argparse 含 {len(choices_args)} 个 choices 参数: {choices_args}")

    # 5) argparse required=True (--host)
    host_required = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value in ("-H", "--host"):
                    for kw in node.keywords:
                        if kw.arg == "required" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            host_required = True
    assert host_required, "--host 缺 required=True"
    print("OK  --host required=True (argparse 自动 reject 缺参)")

    # 6) CLI 异常矩阵 32 类测试 (Round 7 新增)
    print("\n--- 6) CLI 异常矩阵 32 类测试 ---")
    matrix = [
        # 数字参数
        (["-H", "1.1.1.1", "-t", "0"], 2, "-t 0"),
        (["-H", "1.1.1.1", "--timeout", "0"], 2, "--timeout 0"),
        (["-H", "1.1.1.1", "--delay", "-1"], 2, "--delay -1"),
        (["-H", "1.1.1.1", "--max-errors", "0"], 2, "--max-errors 0"),
        (["-H", "1.1.1.1", "--vcode-retry", "0"], 2, "--vcode-retry 0"),
        (["-H", "1.1.1.1", "--vcode-length", "0"], 2, "--vcode-length 0"),
        (["-H", "1.1.1.1", "--fetch-proxies", "-1"], 2, "--fetch-proxies -1"),
        (["-H", "1.1.1.1", "--max-proxy-file-size", "-1"], 2, "--max-proxy-file-size -1"),
        # port 范围
        (["-H", "1.1.1.1", "--port", "65536"], 2, "--port 65536"),
        (["-H", "1.1.1.1", "--port", "100000"], 2, "--port 100000"),
        # choices
        (["-H", "1.1.1.1", "--scheme", "ftp"], 2, "--scheme ftp"),
        (["-H", "1.1.1.1", "--method", "INVALID"], 2, "--method INVALID"),
        (["-H", "1.1.1.1", "--body-format", "xml"], 2, "--body-format xml"),
        (["-H", "1.1.1.1", "--vcode-model", "gamma"], 2, "--vcode-model gamma"),
        (["-H", "1.1.1.1", "--password-transform", "rot13"], 2, "--password-transform rot13"),
        # 字典文件
        (["-H", "1.1.1.1", "-U", "nonexistent.txt"], 2, "-U nonexistent.txt"),
        (["-H", "1.1.1.1", "-PASS", "nonexistent.txt"], 2, "-PASS nonexistent.txt"),
        (["-H", "1.1.1.1", "--proxy-file", "nonexistent.txt"], 2, "--proxy-file nonexistent.txt"),
        # success-status (Round 7 新增)
        (["-H", "1.1.1.1", "--success-status", "0"], 2, "--success-status 0"),
        (["-H", "1.1.1.1", "--success-status", "99"], 2, "--success-status 99"),
        (["-H", "1.1.1.1", "--success-status", "600"], 2, "--success-status 600"),
        (["-H", "1.1.1.1", "--success-status", "1000"], 2, "--success-status 1000"),
        # path
        (["-H", "1.1.1.1", "--path", "no-slash"], 2, "--path 无 /"),
        (["-H", "1.1.1.1", "--path", "/login?next=http://evil"], 2, "--path 含 ://"),
        (["-H", "1.1.1.1", "--vcode-url", "no-slash"], 2, "--vcode-url 无 /"),
        (["-H", "1.1.1.1", "--vcode-url", "/has://"], 2, "--vcode-url 含 ://"),
        (["-H", "1.1.1.1", "--get-path", "no-slash"], 2, "--get-path 无 /"),
        # raw
        (["-H", "1.1.1.1", "--body-format", "raw"], 2, "--body-format=raw 缺 template"),
        (["-H", "1.1.1.1", "--body-format", "raw", "--body-template", "no-placeholder"], 2, "--body-template 无占位符"),
        # 缺参 / unknown
        (["-t", "5"], 2, "缺 -H"),
        (["-H", "1.1.1.1", "--unknown-flag"], 2, "--unknown-flag"),
        # help (exit 0)
        (["--help"], 0, "--help"),
    ]

    passes = 0
    failures = []
    for args, expected, desc in matrix:
        try:
            r = subprocess.run(
                ["python", "brute/web_brute.py"] + args,
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            if r.returncode == expected:
                passes += 1
            else:
                failures.append((desc, expected, r.returncode))
        except subprocess.TimeoutExpired:
            failures.append((desc, expected, "TIMEOUT"))

    print(f"  CLI 矩阵: {passes}/{len(matrix)} PASS")
    if failures:
        for desc, expected, actual in failures:
            print(f"    FAIL {desc}: expected={expected}, got={actual}")
    assert passes == len(matrix), f"CLI 矩阵 {passes}/{len(matrix)} PASS, 失败: {failures}"

    print("\n--- Round 7 决策依据 ---")
    print("  用户原话 '每个参数是否全部校验没有任何问题'")
    print("  → 完整审计 40 个 CLI 参数 + 32 类异常矩阵测试")
    print("  Round 7 新增: --success-status 100-599 范围校验 (避免 --success-status 700 静默)")
    print("  Round 7 新增: verify_round_web7.py 锁死校验完整性,防止后续重构引入遗漏")
    print("  锁入: 23 处 sys.exit(2) + 5 个 argparse choices + --host required=True")

    print("\n=== Round 7 静态验证 + CLI 矩阵: 6/6 + 32/32 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web7()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
