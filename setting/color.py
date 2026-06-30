#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
ANSI 颜色 + 样式 + TTY 自动检测

提供:
    Colors      ANSI 转义码常量 (前景/背景/样式)
    cstr(text, color)   把 text 用 color 包裹, 自动追加 RESET
    cprint(text, color) print 的彩色版本
    enabled     全局开关 (默认根据 TTY + NO_COLOR 环境变量决定)

参考: https://no-color.org/
"""
from __future__ import annotations
import os
import sys


class Colors:
    """ANSI escape code constants.

    用法:
        print(f"{Colors.RED}error{Colors.RESET}")
        print(f"{Colors.RED}{Colors.BOLD}text{Colors.RESET}")
    """
    RESET = "\033[0m"

    # 前景色 (标准 8)
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    # 亮前景色 (高强度 8)
    BRIGHT_BLACK = "\033[90m"
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"
    BRIGHT_WHITE = "\033[97m"

    # 背景色
    BG_BLACK = "\033[40m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"
    BG_WHITE = "\033[47m"

    # 样式
    BOLD = "\033[1m"
    DIM = "\033[2m"
    ITALIC = "\033[3m"
    UNDERLINE = "\033[4m"
    BLINK = "\033[5m"
    REVERSE = "\033[7m"


# 全局开关: 默认根据 TTY + NO_COLOR 决定, 运行时可被 set_enabled() 修改
enabled: bool = True


def _detect() -> bool:
    """检测是否应该输出颜色.

    优先级 (高 -> 低):
      1. 环境变量 NO_COLOR 非空 -> 关 (空串视为未设, 遵循 no-color.org)
      2. stdout 不是 TTY (如重定向到文件/管道) -> 关
      3. 否则开
    """
    if env_disables_color():
        return False
    if not hasattr(sys.stdout, "isatty"):
        return False
    try:
        return bool(sys.stdout.isatty())
    except (ValueError, OSError):
        return False


def env_disables_color() -> bool:
    """NO_COLOR 环境变量是否要求关闭颜色.

    遵循 https://no-color.org/ : 仅当 NO_COLOR **存在且非空** 时关色;
    空串 (``NO_COLOR=``) 视为未设, 不关色。统一供 ``_detect`` 与各
    子工具/调度入口的 ``--no-color`` 门控复用, 避免各处 inline
    ``os.environ.get("NO_COLOR") is not None`` 把空串误判为关
    (2026-06-29 codereview X3 修)。

    :return: True=应关色; False=不因 NO_COLOR 关色
    """
    return bool(os.environ.get("NO_COLOR"))


def set_enabled(value: bool) -> None:
    """手动开启/关闭颜色 (覆盖自动检测结果)."""
    global enabled
    enabled = bool(value)


# 启动时初始化
enabled = _detect()


def cstr(text: str, color: str = "") -> str:
    """用 color 包裹 text, 自动追加 RESET.

    Args:
        text: 要着色的文本
        color: 颜色码 (Colors.RED / Colors.RED + Colors.BOLD 等)

    Returns:
        enabled=False 或 color 为空时返回原 text;
        否则返回 ``f"{color}{text}{Colors.RESET}"`` 形式的字符串
    """
    if not enabled or not color:
        return text
    return f"{color}{text}{Colors.RESET}"


def cprint(
    text: str,
    color: str = "",
    *,
    file=None,
    end: str = "\n",
    flush: bool = False,
) -> None:
    """print 的彩色版本 (启用颜色时自动包裹 + RESET).

    Args:
        text: 要打印的文本
        color: 颜色码 (Colors.RED 等)
        file: 输出流 (默认 sys.stdout)
        end: 行尾 (默认换行)
        flush: 是否立即 flush
    """
    if color and enabled:
        text = cstr(text, color)
    try:
        print(text, file=file, end=end, flush=flush)
    except UnicodeEncodeError:
        # Fallback: encode with errors="replace" (e.g. Windows GBK terminal with Unicode banner).
        # Replaces un-encodable chars with ? so dispatcher does not crash.
        if file is None:
            import sys as _sys
            file = _sys.stdout
        try:
            enc = getattr(file, "encoding", None) or "utf-8"
            safe = text.encode(enc, errors="replace").decode(enc, errors="replace")
            print(safe, file=file, end=end, flush=flush)
        except Exception:
            print(text.encode("ascii", errors="replace").decode("ascii"), file=file, end=end, flush=flush)
