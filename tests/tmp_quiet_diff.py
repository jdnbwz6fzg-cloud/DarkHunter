#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""diff --quiet 和 非 --quiet 的 stderr, 找出哪些 logger 行被静默."""
import os
import subprocess
import sys


def capture(label, args):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [sys.executable, "-u", "darkhunter.py", "recon", "scan-subdomain"] + args
    p = subprocess.run(cmd, cwd=r"D:\Woniu\DarkHunter", env=env,
                       stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, timeout=120)
    err = p.stderr.decode("utf-8", errors="replace")
    print(f"=== {label} stderr ({len(err)} bytes) ===")
    for ln in err.splitlines():
        if ln.strip():
            print(f"  {ln[:200]}")
    print()


print("--- quiet ---")
capture("quiet", ["-H", "baidu.com", "-t", "50", "--tier", "top200",
                  "--timeout", "1", "--max-errors", "10", "--quiet"])
print("--- noisy ---")
capture("noisy", ["-H", "baidu.com", "-t", "50", "--tier", "top200",
                  "--timeout", "1", "--max-errors", "10"])