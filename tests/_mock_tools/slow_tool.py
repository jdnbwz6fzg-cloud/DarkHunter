#!/usr/bin/env python
"""@Project : DarkHunter
@File    : tests/_mock_tools/slow_tool.py
@Author  : darkhunter-team (P2 Cancel verify)
@Time    : 2026-07-01
@脚本说明: 测试用 mock 子进程 — sleep 120s 让 cancel 能验证真停.
"""
from __future__ import annotations

import os
import signal
import sys
import time


def main() -> int:
    # 把 PID 写到 args[1] 指定的文件, 方便 verify 验证 kill
    pid_file = sys.argv[1] if len(sys.argv) > 1 else None
    if pid_file:
        try:
            with open(pid_file, "w", encoding="utf-8") as f:
                f.write(str(os.getpid()))
        except OSError:
            pass

    # 接受 SIGTERM / SIGBREAK 优雅退出
    if sys.platform == "win32":
        try:
            signal.signal(signal.SIGBREAK, lambda *_: sys.exit(143))
            signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
        except (ValueError, AttributeError):
            pass
    else:
        try:
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
            signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
        except (ValueError, AttributeError):
            pass

    # 跑 120s, 期间每 1s 输出一行进度
    for i in range(120):
        print(f"mock progress {i}/120", flush=True)
        try:
            time.sleep(1.0)
        except InterruptedError:
            sys.exit(143)
    return 0


if __name__ == "__main__":
    sys.exit(main())
