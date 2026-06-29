#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/logging_setup.py
@脚本说明: 顶层入口的 root logger 初始化.
          设计要点:
            - 幂等: ``logging.getLogger().handlers`` 已存在就跳过, 避免重复
              attach handler 把同一行日志打两遍 (main() 多次进入时尤其重要).
            - 输出到 stderr, 不污染 stdout 子工具的解析输出.
            - 时间格式 ``HH:MM:SS`` (不要日期, 跟用户预期一致).
"""
from __future__ import annotations

import logging
import sys


def configure_root_logger() -> None:
    """幂等地给 root logger 配 basicConfig (INFO -> stderr).

    副作用: 第一次调用会 attach 一个 ``StreamHandler(sys.stderr)``;
    后续调用 no-op.
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
