#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/color_flags.py
@脚本说明: --no-color / --nocolor / --mono / NO_COLOR 的单点入口.
          设计要点:
            - 三个 flag 等价 (兼容不同用户习惯), 由 ``_NO_COLOR_KEYS`` 集中维护.
            - ``is_no_color_requested`` 纯判断, 不副作用, 给帮助渲染判断
              当前是否需要禁色.
            - ``apply_no_color`` 副作用入口: 命中 flag 后关掉 ``setting.color``
              并把 flag 从 argv 里剥掉, dispatch 不需要再处理它.
"""
from __future__ import annotations

import os
from typing import Optional


# --no-color / --nocolor / --mono 三个等价 flag, 任何位置出现都生效.
_NO_COLOR_KEYS = ("--no-color", "--nocolor", "--mono")


def is_no_color_requested(args, env: Optional[dict] = None) -> bool:
    """单点判断: args 中有 --no-color / --nocolor / --mono, 或 env NO_COLOR 已设.

    :param args: argv 列表 (任意切片, 函数只做成员判断不修改).
    :param env: 环境变量 dict, 默认 ``os.environ``.
    :return: 是否应禁色.
    """
    if env is None:
        env = os.environ
    if any(a in _NO_COLOR_KEYS for a in args):
        return True
    # NO_COLOR 非空才禁色 (空串视为未设, 遵循 no-color.org; 2026-06-29 X3).
    return bool(env.get("NO_COLOR"))


def apply_no_color(args) -> list:
    """如果请求关 color, 关掉并把 flag 从 args 里剥掉.

    :param args: argv 列表.
    :return: 没有命中 flag 时原样返回; 命中时返回 ``[a for a in args if a not in _NO_COLOR_KEYS]``
             且 ``setting.color.enabled`` 已被设为 ``False``.
    """
    if not any(a in _NO_COLOR_KEYS for a in args):
        return args
    from setting import color
    color.set_enabled(False)
    return [a for a in args if a not in _NO_COLOR_KEYS]
