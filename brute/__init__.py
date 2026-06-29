#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""DarkHunter brute subpackage - weak-password brute force.

包含 4 个 CLI 工具 (mysql-brute / redis-brute / ssh-brute / web-brute).
本子包 import 时会触发 brute.tools.__init__ 的副作用:
  - 双注册所有 brute/tools/*.py 到 brute.tools.<name> 和 tools.<name> 命名空间
  - 注册父级 tools/ 的 3 个共享模块到 tools.<name> 命名空间
从而让 brute/*_brute.py 中的 `from tools.mysql_utils import ...` 等导入语句能命中。

直接运行兼容由 `brute/tools/__init__.py` 顶部 sys.path 注入处理(本 __init__
在 `python brute/<sub>.py` 时不会被自动加载)。
"""
from __future__ import annotations
from . import tools  # noqa: F401  side-effect: register tools.<name>