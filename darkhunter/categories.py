#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/categories.py
@脚本说明: 顶层 CLI 的分类常量 + 别名归一化.
          设计要点:
            - 类别 ID 只用 ``recon`` / ``brute`` 两个 ASCII 串, 内部 dict key
              / 帮助文本 / 子工具注册都引用常量, 不写死字符串.
            - 类别名对用户支持多语别名: 英文 + 拼音 + 中文 (UTF-8 终端).
            - 中文别名也走 lower() 归一, 拼音下划线也算同一类 (兼容
              "tan_ce" / "tancha" / "探测" 都映射到 recon).
"""
from __future__ import annotations

from setting.color import Colors


# === category constants ===
CATEGORY_RECON = "recon"
CATEGORY_BRUTE = "brute"

# 分类在帮助文本里使用的颜色 (recon=亮青, brute=亮红)
CATEGORY_COLORS = {
    CATEGORY_RECON: Colors.BRIGHT_CYAN + Colors.BOLD,
    CATEGORY_BRUTE: Colors.BRIGHT_RED + Colors.BOLD,
}

# 分类描述用的 i18n key (描述文本由 i18n.t() 渲染)
CATEGORY_DESC_KEY = {
    CATEGORY_RECON: "recon_desc",
    CATEGORY_BRUTE: "brute_desc",
}

# Category aliases: English + pinyin + Chinese (works on UTF-8 terminals)
_CATEGORY_ALIASES = {
    CATEGORY_RECON: [
        "recon", "scan", "scanner",
        "tan_ce", "tancha", "sao_miao", "saomiao",
        "xinxishouji", "zhencha", "lousao",
        "探测", "探查", "扫描", "信息收集", "侦察", "漏扫",
    ],
    CATEGORY_BRUTE: [
        "brute", "crack", "fuzz",
        "bao_po", "baopo", "ruokouling", "mima", "kouling",
        "爆破", "暴破", "弱口令", "密码", "口令",
    ],
}


def _normalize_category(arg):
    """把用户输入的类别字符串归一到 ``CATEGORY_RECON`` / ``CATEGORY_BRUTE``.

    匹配表见模块级 ``_CATEGORY_ALIASES``.

    :param arg: 用户在 CLI 上输入的类别名 (任意大小写 / 拼音 / 中文都可).
    :return: 命中别名返回类别 ID (``"recon"`` / ``"brute"``); 空串或未命中返回 ``None``.
    """
    if not arg:
        return None
    lower = arg.lower()
    for cat_id, aliases in _CATEGORY_ALIASES.items():
        if lower in [a.lower() for a in aliases]:
            return cat_id
    return None
