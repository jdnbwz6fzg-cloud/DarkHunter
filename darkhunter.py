#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter.py
@脚本说明: DarkHunter 顶层 CLI 入口 (薄壳).
          把 ``--no-color`` / ``--lang`` 等早期 flag 剥掉, 然后 dispatch 到
          ``darkhunter.help_renderer`` / ``darkhunter.i18n`` 等子模块. 实际
          业务实现全部抽到 ``darkhunter/`` 子包, 本文件只保留:

            1. ``sys.path`` 自举 (保证 ``python darkhunter.py`` 任何 CWD 可跑).
            2. ``main()`` 顶层 dispatch (参数解析 + 5 步路由).
            3. ``__version__`` (供 banner / pyproject 共用).

          为什么 ``main()`` 不挪到子包: pyproject.toml 里
          ``console_scripts`` = ``darkhunter = "darkhunter:main"``,
          ``py-modules = ["darkhunter"]`` 强制要求 ``darkhunter.py`` 必须在
          根目录, ``main`` 必须能在该模块直接 import 到 — 这是一处明显"违反
          分层"的点, 但受打包约束不可挪.

          CLI 行为 100% 与拆分前等价: 子工具菜单顺序 / 帮助文本格式 / banner /
          I18N 字符串 / 退出码 都不变.
"""
from __future__ import annotations

# Make `python darkhunter.py` directly runnable (any CWD) so it can import
# setting / recon / brute. Must be set BEFORE `from setting.*`.
import sys
from pathlib import Path as _Path
_SCRIPT_DIR = _Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import importlib  # noqa: E402
import warnings  # noqa: E402

from setting.color import Colors, cprint  # noqa: E402

from darkhunter.categories import _normalize_category  # noqa: E402
from darkhunter.color_flags import apply_no_color  # noqa: E402
from darkhunter.help_renderer import (  # noqa: E402
    _print_banner,
    _print_category_help,
    _print_colored_help,
    _print_top_level,
    __version__,
)
from darkhunter.i18n import detect_lang, set_lang, strip_lang_flag, t  # noqa: E402
from darkhunter.logging_setup import configure_root_logger  # noqa: E402
from darkhunter.subtool_registry import SUB_TOOLS  # noqa: E402

warnings.filterwarnings("ignore", category=UserWarning, module="cryptography.*")  # noqa: E402
warnings.filterwarnings("ignore", message=".*Python 3.8 is no longer supported.*", category=UserWarning)  # noqa: E402


def _dispatch(sub_name, sub_args, cat=None) -> int:
    """加载子工具模块并执行 ``main()``.

    若 sub_args 里有 ``-h`` / ``--help`` 且子工具导出 ``build_parser``,
    走 ``_print_colored_help`` 渲染; 否则透传 argparse 退出码.

    :param sub_name: 子工具 CLI 名 (例 ``scan-host``).
    :param sub_args: 用户在 ``darkhunter <cat> <tool> [args...]`` 之后剩下的 argv.
    :param cat: 分类 ID (``"recon"`` / ``"brute"``), ``None`` 表示不带分类的直调.
    :return: 退出码 (0 成功, 2 未知子工具, 其它透传子工具).
    """
    if cat is not None:
        sub_map = {
            tool.name: tool.module
            for tool in SUB_TOOLS
            if tool.category == cat
        }
        if sub_name not in sub_map:
            cprint(
                t("error_cat_no_subtool", cat, sub_name),
                Colors.RED + Colors.BOLD,
                file=sys.stderr,
            )
            print("  " + t("try_cat_help", cat), file=sys.stderr)
            return 2
    else:
        sub_map = {tool.name: tool.module for tool in SUB_TOOLS}
        if sub_name not in sub_map:
            cprint(
                t("error_unknown_subtool", sub_name),
                Colors.RED + Colors.BOLD,
                file=sys.stderr,
            )
            print("  " + t("try_help"), file=sys.stderr)
            return 2

    if any(a in ("-h", "--help") for a in sub_args):
        try:
            mod = importlib.import_module(sub_map[sub_name])
        except Exception:
            return _run_subprocess(sub_name, sub_args, sub_map)
        if hasattr(mod, "build_parser"):
            _print_colored_help(mod.build_parser(), sub_name, cat)
            return 0
        return _run_subprocess(sub_name, sub_args, sub_map)

    return _run_subprocess(sub_name, sub_args, sub_map)


def _run_subprocess(sub_name, sub_args, sub_map) -> int:
    """导入子工具模块并以 ``mod.main()`` 形式执行, 透传 sys.argv.

    :param sub_name: 子工具 CLI 名.
    :param sub_args: 透传给子工具的 argv (不含子工具名本身).
    :param sub_map: ``{name: module_path}`` 字典.
    :return: 子工具 main() 的退出码; 0 默认, ``SystemExit.code`` 为 int 时原样透传.
    """
    mod = importlib.import_module(sub_map[sub_name])
    # Bug #24 (2026-07-01): line-buffer reconfigure 在 ``recon/__init__.py`` /
    # ``brute/__init__.py`` 模块顶部 import 期执行 (覆盖 console_script 直接
    # import 子工具的场景, dispatcher 路径下被包 import 顺带触发). 此处不重复.
    old_argv = sys.argv
    try:
        sys.argv = [old_argv[0]] + sub_args
        mod.main()
        return 0
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else 1
    finally:
        sys.argv = old_argv


def main() -> int:
    """DarkHunter 顶层 CLI 入口.

    路由顺序:
        1) 无参 / ``-h`` / ``--help`` / ``--list`` / ``-l`` -> 顶级菜单.
        2) ``-V`` / ``--version`` -> banner.
        3) ``--about`` -> banner + 顶级菜单.
        4) 类别 (``recon`` / ``brute`` + 别名) -> 分类菜单 / 分类下子工具 dispatch.
        5) 直接子工具名 (back-compat) -> dispatch.
        6) 其它 -> 错误 + 退出码 2.

    :return: 退出码 (0 成功, 2 未知命令).
    """
    # Set language EARLY (before any user-visible string)
    raw_args = sys.argv[1:]
    set_lang(detect_lang(raw_args))
    args = strip_lang_flag(raw_args)
    args = apply_no_color(args)

    # Configure root logger so recon/brute sub-tool logger.info/warning
    # actually reaches the user. Without this, all 5 scan_* tools' progress
    # and warning messages are silently dropped (Python default behavior
    # when no handler is attached is to emit nothing for INFO+WARNING).
    # 解析 -V/--version/--about 之前就配置, 这样 -V 自身可以显示版本日志.
    configure_root_logger()

    # 1) no args / -h / --help / --list -> top-level
    if not args or args[0] in ("-h", "--help", "--list", "-l"):
        _print_banner()
        _print_top_level()
        return 0

    # 2) --version
    if args[0] in ("-V", "--version"):
        _print_banner()
        return 0

    # 3) --about
    if args[0] == "--about":
        _print_banner()
        _print_top_level()
        return 0

    # 4) category (recon / brute / etc.)
    cat = _normalize_category(args[0])
    if cat is not None:
        rest = args[1:]
        if not rest or rest[0] in ("-h", "--help"):
            _print_category_help(cat)
            return 0
        return _dispatch(rest[0], rest[1:], cat=cat)

    # 5) direct sub-tool (backward compat)
    sub_map = {tool.name: tool.module for tool in SUB_TOOLS}
    if args[0] in sub_map:
        return _dispatch(args[0], args[1:])

    # 6) unknown
    cprint(t("error_unknown_cmd", args[0]),
           Colors.RED + Colors.BOLD, file=sys.stderr)
    print("  " + t("try_help"), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
