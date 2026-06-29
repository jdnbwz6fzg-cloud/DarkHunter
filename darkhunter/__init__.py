#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/__init__.py
@脚本说明: darkhunter 子包 (拆分自原 darkhunter.py 单文件).
          作为包标识, 内部具体职责由子模块承担.

          本地开发 (python darkhunter.py 从源码) 时, 顶层 darkhunter.py
          与本包同名, Python 的导入系统会优先选包 — 为此 ``__init__`` 里
          用 importlib 把顶层 darkhunter.py 当成 ``_darkhunter_top`` 模块
          加载, 把它的 ``main`` 函数 re-export 成 ``darkhunter.main``,
          使 ``import darkhunter; darkhunter.main`` 拿到的是函数本身
          (``__name__ == "main"``) 而非包内的子模块.
"""
from __future__ import annotations

import importlib.util as _importlib_util
import sys as _sys
from pathlib import Path as _Path

# Re-export main from the top-level darkhunter.py so that local-source
# ``import darkhunter; darkhunter.main()`` works as expected.  In installed
# mode the darkhunter/ package does not exist (only darkhunter.py is shipped
# via py-modules), so this branch is never executed; the console_scripts
# entry ``darkhunter:main`` resolves to the function in darkhunter.py directly.
_dh_py = _Path(__file__).resolve().parent.parent / "darkhunter.py"
if _dh_py.is_file():
    _spec = _importlib_util.spec_from_file_location("_darkhunter_top", _dh_py)
    if _spec is not None and _spec.loader is not None:
        _top = _importlib_util.module_from_spec(_spec)
        _sys.modules.setdefault("_darkhunter_top", _top)
        _spec.loader.exec_module(_top)
        main = _top.main
        __version__ = _top.__version__
