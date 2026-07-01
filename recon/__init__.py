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
import sys as _sys
# Bug #24 修 (2026-07-01, 用户验收批次 1): 子进程 stdout/stderr 在 pipe 模式
# 是 block-buffered (POSIX + Windows 都是, 默认攒满 4KB-8KB 才 flush). 254 主机
# 扫 /24, 200 个 [+] 命中行 (~6KB) 子进程扫完前不 flush, webui process_runner
# 的 readline() 等不到数据, 详情页"实时日志"前 6.91s 空白, 然后死时一次性
# 灌进 200 行. line_buffering=True 仍受 OS-level pipe 缓冲 (4KB) 影响, 真正稳
# 的修法是包一层 AutoFlushWriter: 每次 write 都调底层 flush, 不依赖 pipe
# 缓冲阈值. 放在 recon 包 import 顶部 (webui 不 import recon 子包, 仅子工具
# 主进程会触发, 不影响 webui 进程自身 stdout).
class _AutoFlushWriter:
    """包装 stdout/stderr, 每次 write 后立即 flush. 抗 OS pipe 缓冲.

    Python stdlib 的 line_buffering=True 仅在 TextIOWrapper 用户态缓冲层
    生效, 底层 WriteFile 仍走 OS pipe 缓冲 (Windows 默认 4KB). 在
    webui 这种 readline-by-readline 实时场景下, OS pipe 缓冲必须被
    立即推过去. AutoFlushWriter 强制每次 write 后调底层 flush, 哪怕
    牺牲点吞吐. 200 行 [+] ~6KB, 0.01s 推到 pipe, 父 process_runner
    readline() 立即拿到, 详情页"实时日志"逐行流出.
    """
    def __init__(self, wrapped):
        self._w = wrapped
    def write(self, s):
        n = self._w.write(s)
        try:
            self._w.flush()
        except (AttributeError, OSError):
            pass
        return n
    def flush(self):
        try:
            self._w.flush()
        except (AttributeError, OSError):
            pass
    def __getattr__(self, name):
        # 透传其他属性 (isatty / encoding / reconfigure 等), 避免子工具代码崩.
        return getattr(self._w, name)

for _name in ("stdout", "stderr"):
    _orig = getattr(_sys, _name)
    if not isinstance(_orig, _AutoFlushWriter):
        try:
            # 1) reconfigure line_buffering (用户态缓冲立即 flush)
            _orig.reconfigure(line_buffering=True)
        except (AttributeError, OSError):
            pass
        # 2) 包一层 AutoFlushWriter 强制 OS pipe 立即 flush
        _sys.__dict__[_name] = _AutoFlushWriter(_orig)
from . import tools  # noqa: F401  side-effect: register tools.<name>