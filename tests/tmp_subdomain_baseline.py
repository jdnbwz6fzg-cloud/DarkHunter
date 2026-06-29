#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""临时辅助: 跑 scan-subdomain, 输出命中数 + 耗时 + ERROR/NOT_FOUND 计数."""
import os
import re
import subprocess
import sys
import time


def run(args, label, timeout=600):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [sys.executable, "-u", "darkhunter.py", "recon", "scan-subdomain"] + args
    t0 = time.time()
    p = subprocess.run(
        cmd, cwd=r"D:\Woniu\DarkHunter", env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
    )
    dt = time.time() - t0
    out = p.stdout.decode("utf-8", errors="replace")
    err = p.stderr.decode("utf-8", errors="replace")
    full = out + err
    hits = [ln for ln in out.splitlines() if ln.startswith("[+]")]
    n_hits = len(hits)
    n_err = len(re.findall(r"ERROR|protocol error|Traceback", err))
    n_warn = len(re.findall(r"WARNING|warn", err))
    n_not_found = len(re.findall(r"gaierror|not_found|NOT_FOUND|NXDOMAIN", full, re.I))
    print(f"=== {label} (exit={p.returncode}, {dt:.1f}s) ===")
    print(f"  hits   : {n_hits}")
    print(f"  err    : {n_err}")
    print(f"  warn   : {n_warn}")
    print(f"  nxdom  : {n_not_found}")
    # 显示前 5 + 后 5 命中
    if hits:
        print("  first 5:")
        for h in hits[:5]:
            print(f"    {h}")
        if len(hits) > 10:
            print(f"  ... ({len(hits)-10} more)")
            print("  last 5:")
            for h in hits[-5:]:
                print(f"    {h}")
    # 显示 stderr 全部 (检查是否有错误漏报)
    if err.strip():
        print("  STDERR:")
        for ln in err.splitlines():
            if ln.strip():
                print(f"    {ln}")
    return p, out, err


def main():
    # 基线: wydomain3000 默认
    run(["-H", "baidu.com", "-t", "100"], "baseline wydomain3000 baidu.com")
    # 对照: top200
    run(["-H", "baidu.com", "--tier", "top200", "-t", "100"], "top200 baidu.com")


if __name__ == "__main__":
    main()