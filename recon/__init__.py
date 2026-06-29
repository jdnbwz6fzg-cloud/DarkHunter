#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""DarkHunter recon subpackage - network reconnaissance.

包含 5 个 CLI 工具 (scan-host / scan-port / scan-dir / scan-subdomain / scan-ip2domain).
本子包 import 时会触发 recon.tools.__init__ 的副作用:
  - 双注册所有 recon/tools/*.py 到 recon.tools.<name> 和 tools.<name> 命名空间
  - 注册父级 tools/ 的 3 个共享模块到 tools.<name> 命名空间
从而让 recon/scan_*.py 中的 `from tools.address_tool import ...` 等导入语句能命中。
"""
from __future__ import annotations
from . import tools  # noqa: F401  side-effect: register tools.<name>