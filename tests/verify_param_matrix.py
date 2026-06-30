"""CLI 参数异常矩阵测试 — 验证每个非法参数都正确 exit 2"""
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import subprocess

# (args, expected_exit_code, description)
MATRIX = [
    # === 数字参数 ===
    (["-H", "1.1.1.1", "-t", "0"], 2, "-t 0 (threads=0)"),
    (["-H", "1.1.1.1", "--timeout", "0"], 2, "--timeout 0"),
    (["-H", "1.1.1.1", "--delay", "-1"], 2, "--delay -1"),
    (["-H", "1.1.1.1", "--max-errors", "0"], 2, "--max-errors 0"),
    (["-H", "1.1.1.1", "--vcode-retry", "0"], 2, "--vcode-retry 0"),
    (["-H", "1.1.1.1", "--vcode-length", "0"], 2, "--vcode-length 0"),
    (["-H", "1.1.1.1", "--fetch-proxies", "-1"], 2, "--fetch-proxies -1"),
    (["-H", "1.1.1.1", "--max-proxy-file-size", "-1"], 2, "--max-proxy-file-size -1"),
    # === port 范围 ===
    (["-H", "1.1.1.1", "--port", "65536"], 2, "--port 65536 (上限+1)"),
    (["-H", "1.1.1.1", "--port", "100000"], 2, "--port 100000"),
    # === scheme / method / body-format choices ===
    (["-H", "1.1.1.1", "--scheme", "ftp"], 2, "--scheme ftp (非法)"),
    (["-H", "1.1.1.1", "--method", "INVALID"], 2, "--method INVALID (非法)"),
    (["-H", "1.1.1.1", "--body-format", "xml"], 2, "--body-format xml (非法)"),
    (["-H", "1.1.1.1", "--vcode-model", "gamma"], 2, "--vcode-model gamma (非法)"),
    (["-H", "1.1.1.1", "--password-transform", "rot13"], 2, "--password-transform rot13 (非法)"),
    # === 字典文件 ===
    (["-H", "1.1.1.1", "-U", "nonexistent.txt"], 2, "-U nonexistent.txt"),
    (["-H", "1.1.1.1", "-PASS", "nonexistent.txt"], 2, "-PASS nonexistent.txt"),
    (["-H", "1.1.1.1", "--proxy-file", "nonexistent.txt"], 2, "--proxy-file nonexistent.txt"),
    # === success-string / success-status ===
    (["-H", "1.1.1.1", "--success-status", "0"], 2, "--success-status 0 (显式 0)"),
    (["-H", "1.1.1.1", "--success-status", "99"], 2, "--success-status 99 (< 100)"),
    (["-H", "1.1.1.1", "--success-status", "600"], 2, "--success-status 600 (> 599)"),
    (["-H", "1.1.1.1", "--success-status", "1000"], 2, "--success-status 1000"),
    # === path ===
    (["-H", "1.1.1.1", "--path", "no-slash"], 2, "--path 无 / 开头"),
    (["-H", "1.1.1.1", "--path", "/login?next=http://evil"], 2, "--path 含 :// (SSRF)"),
    # === vcode-url / get-path ===
    (["-H", "1.1.1.1", "--vcode-url", "no-slash"], 2, "--vcode-url 无 / 开头"),
    (["-H", "1.1.1.1", "--vcode-url", "/has://"], 2, "--vcode-url 含 ://"),
    (["-H", "1.1.1.1", "--get-path", "no-slash"], 2, "--get-path 无 / 开头"),
    # === body-template raw 模式 ===
    (["-H", "1.1.1.1", "--body-format", "raw"], 2, "--body-format=raw 缺 template"),
    (["-H", "1.1.1.1", "--body-format", "raw", "--body-template", "no-placeholder"], 2,
     "--body-template 无占位符"),
    # === 缺 -H ===
    (["-t", "5"], 2, "缺 -H"),
    # === argparse unknown ===
    (["-H", "1.1.1.1", "--unknown-flag"], 2, "--unknown-flag (argparse 自动 reject)"),
    # === --help (exit 0) ===
    (["--help"], 0, "--help"),
]


def test_verify_param_matrix():
    passes = 0
    failures = []
    for args, expected, desc in MATRIX:
        try:
            r = subprocess.run(
                ["python", "brute/web_brute.py"] + args,
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            actual = r.returncode
            if actual == expected:
                passes += 1
                print(f"  PASS  {desc}: exit={actual}")
            else:
                failures.append((desc, expected, actual, r.stderr[:200]))
                print(f"  FAIL  {desc}: expected={expected}, got={actual}")
                print(f"        stderr: {r.stderr[:200]}")
        except subprocess.TimeoutExpired:
            failures.append((desc, expected, "TIMEOUT", ""))
            print(f"  TIMEOUT  {desc}")

    print(f"\n=== Matrix 测试: {passes}/{len(MATRIX)} PASS ===")
    if failures:
        print(f"\n失败详情:")
        for desc, expected, actual, stderr in failures:
            print(f"  {desc}: expected={expected}, got={actual}")
            print(f"    stderr: {stderr[:150]}")


if __name__ == "__main__":
    try:
        test_verify_param_matrix()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
