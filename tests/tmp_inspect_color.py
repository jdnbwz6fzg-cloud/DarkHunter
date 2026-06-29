#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""临时辅助: 把 scan-host 命中行的原始字节写到文件, 用来检查 ANSI 转义码."""
import os
import subprocess
import sys


def run(label, args, env_extra=None):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)
    cmd = [sys.executable, "-u", "darkhunter.py", "recon", "scan-host"] + args
    p = subprocess.run(
        cmd,
        cwd=r"D:\Woniu\DarkHunter",
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out = p.stdout.decode("utf-8", errors="replace")
    print(f"=== {label} (exit={p.returncode}) ===")
    for line in out.splitlines():
        if line.startswith("[+]"):
            raw = line.encode("utf-8")
            print(f"  HIT TEXT: {line!r}")
            print(f"  HIT HEX : {raw.hex(' ')}")
            has_ansi = b"\x1b[" in raw
            print(f"  HAS ANSI: {has_ansi}")


def main():
    base = ["-H", "192.168.3.1", "--probe", "icmp",
            "--max-errors", "5", "--timeout", "1", "-t", "10"]
    # 1) 默认 (无 --no-color, 无 NO_COLOR)
    run("default", base)
    # 2) NO_COLOR=1
    run("NO_COLOR=1", base, {"NO_COLOR": "1"})
    # 3) --no-color flag
    run("--no-color flag", base + ["--no-color"])
    # 4) FORCE_COLOR=1 + no flag (模拟真 TTY 环境)
    run("FORCE_COLOR=1 no flag", base, {"FORCE_COLOR": "1"})
    # 5) FORCE_COLOR=1 + --no-color (flag 应该覆盖 env)
    run("FORCE_COLOR=1 + --no-color", base + ["--no-color"], {"FORCE_COLOR": "1"})


if __name__ == "__main__":
    main()