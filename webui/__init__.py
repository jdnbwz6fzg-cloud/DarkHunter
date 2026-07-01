"""@Project : DarkHunter
@File    : webui/__init__.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI 子项目包初始化.

设计要点:
    - 触发 webui.models 副作用 (re-export 全部 Pydantic schemas),
      供 agent-B (api/) 与 agent-C (templates/) 走 ``from webui.models import ...`` 直达.
    - 本子项目仅追加, 不修改 recon / brute / darkhunter.py 等已有模块
      (AGENTS.md §4 landmines).
    - 子进程化调 CLI (recon.scan_*) 而非 importlib, 保证 sys.argv 隔离 + Ctrl+C 干净退出.
"""

from __future__ import annotations

from . import models  # noqa: F401  side-effect: re-export Pydantic schemas