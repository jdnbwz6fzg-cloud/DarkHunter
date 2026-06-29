#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""DarkHunter setting package - 颜色、配置、运行时开关.

包含:
    color   ANSI 颜色常量 (Colors) + 包装函数 (cstr / cprint) + 自动 TTY 检测
"""
from __future__ import annotations
from setting import color  # noqa: F401  re-export color module
from setting.color import Colors, cstr, cprint, set_enabled  # noqa: F401