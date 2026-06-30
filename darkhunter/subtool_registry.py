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
    # === Phase 1 (2026-06-29) 内网爆破协议补全, 9 个新 brute ===
    # 数据库类 (agent-A)
    SubToolDef("mssql-brute",     "brute.mssql_brute",     "mssql_brute_desc",     CATEGORY_BRUTE),
    SubToolDef("postgres-brute",  "brute.postgres_brute",  "postgres_brute_desc",  CATEGORY_BRUTE),
    SubToolDef("mongodb-brute",   "brute.mongodb_brute",   "mongodb_brute_desc",   CATEGORY_BRUTE),
    # Windows 远程类 (agent-B)
    SubToolDef("smb-brute",       "brute.smb_brute",       "smb_brute_desc",       CATEGORY_BRUTE),
    SubToolDef("rdp-brute",       "brute.rdp_brute",       "rdp_brute_desc",       CATEGORY_BRUTE),
    SubToolDef("vnc-brute",       "brute.vnc_brute",       "vnc_brute_desc",       CATEGORY_BRUTE),
    # 旧协议类 (agent-C)
    SubToolDef("snmp-brute",      "brute.snmp_brute",      "snmp_brute_desc",      CATEGORY_BRUTE),
    SubToolDef("ftp-brute",       "brute.ftp_brute",       "ftp_brute_desc",       CATEGORY_BRUTE),
    SubToolDef("telnet-brute",    "brute.telnet_brute",    "telnet_brute_desc",    CATEGORY_BRUTE),
    # === v1.2.0 (2026-06-29) web 应用漏洞扫描 ===
    SubToolDef("web-vuln-scan",   "brute.web_vuln_scan",   "web_vuln_scan_desc",   CATEGORY_BRUTE),
    # === v1.3.0 (2026-06-29) WAF 绕过 payload 变形器 (独立子工具, 跟 web-vuln-scan 平级) ===
    SubToolDef("web-waf-bypass",  "brute.web_waf_bypass",  "web_waf_bypass_desc",  CATEGORY_BRUTE),
    # === v1.4.0 (2026-06-29) scapy 融合升级 — 2 个新 recon 探测子工具 ===
    SubToolDef("scan-udp",        "recon.scan_udp",        "scan_udp_desc",        CATEGORY_RECON),
    SubToolDef("scan-stealth",    "recon.scan_stealth",    "scan_stealth_desc",    CATEGORY_RECON),
    # === v1.5.0 (2026-06-29) 应急响应实时抓包 + 恶意流量检测 ===
    SubToolDef("sniff-alert",     "recon.sniff_alert",     "sniff_alert_desc",     CATEGORY_RECON),
    # === v2.1.0 (2026-06-30) 未授权配置探测 + 报告生成器 (P0-1 / P0-3) ===
    SubToolDef("scan-unauth",     "recon.scan_unauth",     "scan_unauth_desc",     CATEGORY_RECON),
    SubToolDef("report",          "tools.report_generator","report_desc",          CATEGORY_RECON),
    # === v2.2.0 (2026-06-30) Nuclei 集成 (P1-2) ===
    SubToolDef("nuclei-brute",    "brute.nuclei_brute",    "nuclei_brute_desc",    CATEGORY_BRUTE),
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
