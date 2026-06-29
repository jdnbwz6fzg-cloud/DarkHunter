#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""临时辅助: 测 --tier / --wordlist 各种边界."""
import os
import subprocess
import sys


def run(label, args, timeout=60):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [sys.executable, "-u", "darkhunter.py", "recon", "scan-subdomain"] + args
    p = subprocess.run(
        cmd, cwd=r"D:\Woniu\DarkHunter", env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
    )
    out = p.stdout.decode("utf-8", errors="replace")
    err = p.stderr.decode("utf-8", errors="replace")
    print(f"=== {label} (exit={p.returncode}) ===")
    # 只显示 stderr (因为这是诊断), stdout 截前 5 命中
    for ln in (err + out).splitlines():
        if not ln.strip():
            continue
        if ln.startswith("[+]"):
            # stdout 命中行只显示前 5
            pass
        print(f"  {ln}")
    print()


def main():
    # 1. --tier 非法值
    run("--tier bogus", ["-H", "baidu.com", "--tier", "bogus", "-t", "10", "--timeout", "1"])
    # 2. --tier wydomain3000 (已有基线, 但 short timeout 重跑快速确认)
    run("--tier wydomain3000 fast", ["-H", "baidu.com", "--tier", "wydomain3000", "-t", "50", "--timeout", "1", "--max-errors", "10"])
    # 3. --wordlist 不存在
    run("--wordlist nonexistent.txt", ["-H", "baidu.com", "--wordlist", "nonexistent.txt", "-t", "10"])
    # 4. --wordlist 空文件
    open(r"D:\Woniu\DarkHunter\tests\empty_wordlist.txt", "w").close()
    run("--wordlist empty.txt", ["-H", "baidu.com", "--wordlist", "tests/empty_wordlist.txt", "-t", "10"])
    # 5. --wordlist + --tier 同时给, --wordlist 应优先
    run("--wordlist + --tier (wordlist should win)",
        ["-H", "baidu.com", "--wordlist", "wordlists/subdomains_top200.txt", "--tier", "wydomain3000",
         "-t", "50", "--timeout", "1", "--max-errors", "10"])
    # 6. 自带 5 条短字典
    with open(r"D:\Woniu\DarkHunter\tests\tiny_wordlist.txt", "w", encoding="utf-8") as f:
        f.write("www\nm\nmail\nadmin\nshop\n")
    run("--wordlist tiny 5 entries",
        ["-H", "baidu.com", "--wordlist", "tests/tiny_wordlist.txt", "-t", "10"])


if __name__ == "__main__":
    main()