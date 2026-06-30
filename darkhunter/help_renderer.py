#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/help_renderer.py
@脚本说明: 顶层入口的所有帮助 / banner 渲染.
          设计要点:
            - banner 实际渲染抽到 ``recon._banner``, 这里只做延迟 import —
              避免 darkhunter 顶层 import 期强制加载整个 recon 子包
              (recon/__init__.py 会触发 tools 自举, 比较重).
            - 分类 / 顶级菜单按 i18n 当前语言渲染, 文案全走 ``i18n.t()``.
            - 颜色是否启用由 ``is_no_color_requested`` 单点判断, 不再内联
              ``--no-color in sys.argv`` 这种逻辑.
            - ``_print_colored_help`` 解析 argparse help 时, 对 ``-x, --xxx``
              这种选项做正则切片并染色 (匹配则整段加粗亮白), 让深色终端
              下更容易扫读.
"""
from __future__ import annotations

import os
import re
import sys

from setting import color
from setting.color import Colors, cprint

from darkhunter.categories import (
    CATEGORY_BRUTE,
    CATEGORY_COLORS,
    CATEGORY_DESC_KEY,
    CATEGORY_RECON,
)
from darkhunter.color_flags import is_no_color_requested
from darkhunter.i18n import get_lang, t
from darkhunter.subtool_registry import SUB_TOOLS


# 当前 darkhunter 版本号 (与 pyproject.toml 一致, 也用于 banner 副标题)
__version__ = "3.0.1"


def _print_banner() -> None:
    """打印 DARKHUNTER ASCII art + 副标题.

    实际渲染逻辑抽到 ``recon._banner.print_banner``, 这里仅做延迟 import
    (避免 darkhunter.py import 期就强制加载整个 recon 子包).
    """
    from recon._banner import print_banner
    print_banner()


def _print_top_level() -> None:
    """渲染顶层菜单: 用法 / 分类列表 / 试试 / 选项 / 兼容行.

    调用方负责先打 ``_print_banner()`` (ASCII art + 副标题); 本函数不再
    重复打印 "DarkHunter v..." 副标题, 保持单一来源.
    """
    print()
    cprint("  " + t("usage"), Colors.BOLD + Colors.CYAN)
    print("    darkhunter -h                          " + t("top_help"))
    print("    darkhunter <category> -h               " + t("list_cat_tools"))
    print("    darkhunter <category> <tool> [args...] " + t("run_subtool"))
    print()
    cprint("  " + t("categories"), Colors.BOLD + Colors.CYAN)
    for cat in (CATEGORY_RECON, CATEGORY_BRUTE):
        n = sum(1 for tool in SUB_TOOLS if tool.category == cat)
        cprint("    " + cat, CATEGORY_COLORS[cat], end="")
        print("    " + t(CATEGORY_DESC_KEY[cat]) + " " + t("tools_n", n))
    print()
    cprint("  " + t("try_it"), Colors.BOLD + Colors.CYAN)
    print("    darkhunter recon -h                          # " + t("see_recon_tools"))
    print("    darkhunter recon scan-host -H 192.168.1.0/24   # default: only [+] hits")
    print("    darkhunter brute web-brute -H target.com --port 8080 --path /login")
    print()
    cprint("  " + t("options"), Colors.BRIGHT_BLACK)
    print("    -V, --version         " + t("show_version"))
    print("    --no-color            " + t("disable_color"))
    print("    --lang {zh,en}        " + t("lang_switch") + get_lang() + ")")
    print()
    cprint("  " + t("compat_line"), Colors.BRIGHT_BLACK)


def _print_category_help(cat: str) -> None:
    """渲染某个分类下的子工具列表 + 用法 + 试试.

    :param cat: 分类 ID, 取值 ``CATEGORY_RECON`` / ``CATEGORY_BRUTE``.
    """
    cprint(
        "  " + cat + " - " + t(CATEGORY_DESC_KEY[cat]),
        CATEGORY_COLORS[cat] + Colors.BOLD,
    )
    print()
    cprint("  " + t("tools"), Colors.BOLD + Colors.CYAN)
    for tool in SUB_TOOLS:
        if tool.category != cat:
            continue
        cprint("    " + tool.name.ljust(15), Colors.YELLOW + Colors.BOLD, end="")
        print("  " + t(tool.desc_key))
    print()
    cprint("  " + t("usage"), Colors.BOLD + Colors.CYAN)
    print("    darkhunter " + cat + " <tool> [args...]     # " + t("run"))
    print("    darkhunter " + cat + " <tool> -h            # " + t("see_full_params"))
    print()
    cprint("  " + t("try_it"), Colors.BRIGHT_BLACK)
    first = next(tool.name for tool in SUB_TOOLS if tool.category == cat)
    print("    darkhunter " + cat + " " + first + " -h")


def _print_colored_help(parser, sub_name: str, cat) -> None:
    """渲染 argparse 风格的帮助 (深色终端美化版).

    行为:
      - 检测 ``--no-color`` / ``--nocolor`` / ``--mono`` / ``NO_COLOR``, 命中则
        全程不染色 (一过性恢复, 函数返回前还原 ``color.enabled`` 原值).
      - 否则若 ``color.enabled == False`` (用户主动关过), 临时打开, 渲染完
        再关回去.
      - 对每行做语法分类着色: ``usage:`` / 段标题(冒号结尾) / 选项行 / 普通行.

    :param parser: ``argparse.ArgumentParser`` 实例, 渲染其 ``format_help()``.
    :param sub_name: 子工具 CLI 名, 出现在 dispatch 提示里.
    :param cat: 分类 ID, ``None`` 表示不带分类的直调.
    """
    no_color_requested = is_no_color_requested(sys.argv, os.environ)
    _restore_color = None
    if not no_color_requested and not color.enabled:
        _restore_color = False
        color.set_enabled(True)
    elif no_color_requested:
        # --no-color / NO_COLOR env 命中时, 强制关掉 color.enabled (覆盖
        # TTY auto-detect 留下的 True), 防止上游某段代码 enable 后这里
        # 不强制 disable 导致 cprint 仍然染色.
        # C-003 fix (v3.0): 原版只 `_restore_color = color.enabled` 后判
        # ``is False`` 才恢复, 丢失了原本 True 的情况 — 现在用 sentinel
        # 'no_color_disabled' 表示"原本 True, 临时 disable, 退出时需恢复".
        _restore_color = "no_color_disabled" if color.enabled else False
        if color.enabled:
            color.set_enabled(False)

    help_text = parser.format_help()
    for line in help_text.splitlines():
        stripped = line.rstrip()
        if not stripped:
            print()
            continue
        if line.startswith("usage:"):
            cprint(line, Colors.BRIGHT_CYAN + Colors.BOLD)
            continue
        if stripped.endswith(":") and not line.startswith(" "):
            cprint(line, Colors.BRIGHT_YELLOW + Colors.BOLD)
            continue
        if line.lstrip().startswith("-"):
            m = re.match(r"^(\s+)(-\S[^,]*?(?:,\s+--\S[^,]*?)?)(\s{2,}.*)$", line)
            if m and color.enabled:
                cprint(m.group(1), end="")
                cprint(m.group(2), Colors.BRIGHT_WHITE + Colors.BOLD)
                cprint(m.group(3))
            else:
                cprint(line)
            continue
        cprint(line, Colors.BRIGHT_WHITE)
    print()
    cprint(
        "  " + t("tip_dispatch", cat if cat else "recon", sub_name),
        Colors.BRIGHT_BLACK,
    )
    if _restore_color == "no_color_disabled":
        # C-003 fix: --no-color 命中且原本 enabled=True, 退出时恢复.
        color.set_enabled(True)
    elif _restore_color is False:
        color.set_enabled(False)
