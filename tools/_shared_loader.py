#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : _shared_loader.py
@Author : 星澄河阮
@Time : 2026/6/26
@脚本说明 : 跨子项目共享模块加载器(R2 — recon/tools 与 brute/tools/__init__ 复用)

本模块放在顶层 tools/ 下,被 recon/tools/__init__.py 和 brute/tools/__init__.py 调用。
子包 __init__ 不能直接 `from tools._shared_loader import`(子包初始化时自身就是
tools 包,会产生循环),所以通过 importlib.util 直接 load 这个文件。

调用方式(子包 __init__.py 末尾):
    from importlib.util import module_from_spec, spec_from_file_location
    from pathlib import Path
    _spec = spec_from_file_location("_shared_loader", Path(__file__).parents[2] / "tools" / "_shared_loader.py")
    _mod = module_from_spec(_spec); _spec.loader.exec_module(_mod)
    _mod.install_shared_tools(__file__, __name__)
"""
from __future__ import annotations

import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


# 跨类共享 3 模块(原本硬编码在两个 __init__.py 里)
SHARED_TOOLS = ("result_writer", "dict_loader", "redis_brute_io")


def install_shared_tools(init_file: str, package_name: str) -> None:
    """在子包 __init__.py 末尾调用,挂载父目录共享模块

    Args:
        init_file: __init__.py 的 __file__ 路径(通常传 __file__)
        package_name: 包名(通常传 __name__,如 "tools")

    效果:
        - sys.modules[f"{package_name}.<name>"] = module    ← 让 from <package>.<name> import 找到
        - 当前 globals()["<name>"] = module                   ← 让 from <package> import <name> 也找到
    """
    root = Path(init_file).resolve().parents[2]
    parent_tools = root / "tools"

    for name in SHARED_TOOLS:
        spec = spec_from_file_location(
            f"{package_name}.{name}",
            parent_tools / f"{name}.py",
        )
        mod = module_from_spec(spec)
        sys.modules[f"{package_name}.{name}"] = mod
        spec.loader.exec_module(mod)
        current_pkg = sys.modules[package_name]
        setattr(current_pkg, name, mod)
