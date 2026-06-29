#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : tools/redis_brute_io.py / @Author : 星澄河阮 / @Time : 2026/6/24 / @脚本说明 : redis_brute 工具的本地 IO helpers(字典加载 BOM 安全)
- precheck_port 已下沉到 tools.net_utils(L1: 统一来源)
- load_passwords 走 utf-8-sig (Round 2: BOM 兼容, 与 dict_loader 对齐)
"""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def load_passwords(filepath: str) -> list[str]:
    """加载密码字典:去空行、去重、保序 + 自动剥 BOM (utf-8-sig)

    BOM 剥除避免 Windows Notepad 另存的字典文件首条密码首字符变成 \\ufeff (0xEF 0xBB 0xBF),
    Redis AUTH 命令会把 \\ufeff 当字面字符, 与字典预期密码不匹配,导致假 DENIED。
    """
    try:
        # Round 2: 改 utf-8 → utf-8-sig (BOM 兼容),与 tools/dict_loader 一致
        with open(filepath, 'r', encoding='utf-8-sig', errors='replace') as f:
            return list(dict.fromkeys(
                line.strip() for line in f if line.strip()
            ))
    except FileNotFoundError:
        logger.error(f"字典文件不存在: {filepath}")
        return []
    except Exception as e:
        logger.error(f"读取字典失败: {e}")
        return []