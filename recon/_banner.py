#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Shared banner module (recon / darkhunter 都会引用).

Why a separate file:
  - darkhunter.py 是顶层入口, 子包 recon/* 不应该反向 import 顶层入口.
  - 抽到 recon/_banner.py 后, 顶层 darkhunter.py 和子工具 run_scan 都能
    直接 import, 无循环依赖.
  - 通过模块级 _printed 标志保证一次进程最多只打一次, 避免子工具里
    run_scan 被多次调用时重复打印.

Brand rename (2026-06-27):
  - 项目名从 `drakhunter` 改为 `darkhunter` (去 k).
  - banner art 从 7 行 Unicode block 改为 6 行 ASCII block (spelling DARKHUNTER),
    原因是 (a) Windows GBK 终端无编码风险; (b) 字符集统一, 复制粘贴友好.
"""
from __future__ import annotations

from setting.color import Colors, cprint


# 6-row ASCII block art, DARKHUNTER word mark.
# Each row ~75 chars wide. Uses only ASCII chars so it renders identically
# across UTF-8/GBK/cp936 terminals (no Unicode block alignment issues).
_BANNER_LINES = (
    "  ____             _    _   _            _   _             _              ",
    " |  _ \\ __ _ _ __| | _| | | | __ _ _ __| |_| |__  _ __ ___| |__  _   _   ",
    " | | | |/ _` | '__| |/ / |_| |/ _` | '__| __| '_ \\| '__/ _ \\ '_ \\| | | |  ",
    " | |_| | (_| | |  |   <|  _  | (_| | |  | |_| | | | | |  __/ | | | |_| |  ",
    " |____/ \\__,_|_|  |_|_\\_\\_| |_|\\__,_|_|   \\__|_| |_|_|  \\___|_| |_|\\__, |  ",
    "                                                                   |___/   ",
)

_BANNER_VERSION = "3.0.1"
_BANNER_SUBTITLE = "漏扫探测+弱口令爆破一体化安全工具"  # 与 darkhunter.py i18n[zh] 一致

# Process-wide once-only guard.
# 顶层 darkhunter.py / run_scan 可能各调一次, 必须去重.
_printed = False


def print_banner() -> None:
    """打印 6 行 ASCII art + 副标题, 每个进程最多一次."""
    global _printed
    if _printed:
        return
    _printed = True
    for line in _BANNER_LINES:
        cprint(line, Colors.CYAN + Colors.BOLD)
    cprint(
        "  DarkHunter v" + _BANNER_VERSION + " - " + _BANNER_SUBTITLE,
        Colors.MAGENTA + Colors.BOLD,
    )
    print()