#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/subtool_registry.py
@脚本说明: 子工具注册表 (顶层 CLI dispatch 用).
          设计要点:
            - 用 ``SubToolDef`` NamedTuple 表达一条注册记录 (name / module /
              desc_key / category), 替换原 4-tuple, 避免调用点用 ``_n, _m, _d, c``
              这种意义不明的下划线变量.
            - ``SUB_TOOLS`` 顺序就是 ``darkhunter -h`` 顶级菜单里展示的顺序,
              帮助渲染按 ``category`` 分组并保持原顺序.
            - ``get_subtool_map`` 按 category 过滤, 给 dispatch / 帮助渲染用.
"""
from __future__ import annotations

from typing import NamedTuple

from darkhunter.categories import CATEGORY_BRUTE, CATEGORY_RECON


class SubToolDef(NamedTuple):
    """单个子工具的注册信息.

    :param name: CLI 名 (例 "scan-host"), 同时是 dispatch 的 key.
    :param module: 导入路径 (例 "recon.scan_host"), ``importlib.import_module`` 用.
    :param desc_key: 描述文案的 i18n key, 由 ``i18n.t()`` 渲染.
    :param category: 所属分类 ID, 取值 ``CATEGORY_RECON`` / ``CATEGORY_BRUTE``.
    """
    name: str
    module: str
    desc_key: str
    category: str


# (subtool CLI name, module path, i18n desc key, category)
# 顺序: 先 recon (5) 再 brute (4), 跟 ``darkhunter -h`` 顶级菜单一致.
SUB_TOOLS: tuple[SubToolDef, ...] = (
    SubToolDef("scan-host",      "recon.scan_host",      "scan_host_desc",      CATEGORY_RECON),
    SubToolDef("scan-port",      "recon.scan_port",      "scan_port_desc",      CATEGORY_RECON),
    SubToolDef("scan-dir",       "recon.scan_dir",       "scan_dir_desc",       CATEGORY_RECON),
    SubToolDef("scan-subdomain", "recon.scan_subdomain", "scan_subdomain_desc", CATEGORY_RECON),
    SubToolDef("scan-ip2domain", "recon.scan_ip2domain", "scan_ip2domain_desc", CATEGORY_RECON),
    SubToolDef("scan-fingerprint","recon.scan_fingerprint","scan_fingerprint_desc", CATEGORY_RECON),
    SubToolDef("mysql-brute",    "brute.mysql_brute",    "mysql_brute_desc",    CATEGORY_BRUTE),
    SubToolDef("redis-brute",    "brute.redis_brute",    "redis_brute_desc",    CATEGORY_BRUTE),
    SubToolDef("ssh-brute",      "brute.ssh_brute",      "ssh_brute_desc",      CATEGORY_BRUTE),
    SubToolDef("web-brute",      "brute.web_brute",      "web_brute_desc",      CATEGORY_BRUTE),
    SubToolDef("brute-reuse",    "brute.brute_reuse",    "brute_reuse_desc",    CATEGORY_BRUTE),
)


def get_subtool_map(category=None) -> dict:
    """把 ``SUB_TOOLS`` 摊平成 ``{name: module_path}`` 字典.

    :param category: 可选, 只保留该分类的条目 (``CATEGORY_RECON`` / ``CATEGORY_BRUTE``).
                     传 ``None`` 则返回所有 9 个.
    :return: ``{cli_name: module_path}``, 顺序与 ``SUB_TOOLS`` 一致.
    """
    if category is None:
        return {tool.name: tool.module for tool in SUB_TOOLS}
    return {tool.name: tool.module for tool in SUB_TOOLS if tool.category == category}
