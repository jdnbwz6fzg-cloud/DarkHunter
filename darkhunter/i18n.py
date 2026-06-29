#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : darkhunter/i18n.py
@脚本说明: DarkHunter CLI 顶层入口的国际化文案.
          提供默认中文 / 英文备份两套字典 + 运行时语言切换.
          设计要点:
            - 默认中文 (我们的用户群体以中文为主).
            - 切换优先级: --lang > DARKHUNTER_LANG > LC_ALL > LANG > 默认.
            - t() 内部容错: format 失败 (KeyError/IndexError/ValueError) 时
              不抛异常, 直接返回原模板字符串, 保证帮助文本总能渲染.

依赖: setting / os / sys (顶层 dispatch 调用).
"""
from __future__ import annotations

import os


# === i18n: Chinese default, English backup ===
DEFAULT_LANG = "zh"

I18N = {
    "zh": {
        "banner_subtitle": "漏扫探测+弱口令爆破一体化安全工具",
        "top_help": "顶级帮助 (本菜单)",
        "list_cat_tools": "列出该分类下的子工具",
        "run_subtool": "执行某个子工具 (参数透传)",
        "usage": "用法:",
        "categories": "分类:",
        "tools": "子工具:",
        "try_it": "试试:",
        "options": "选项:",
        "compat_line": "兼容: 也可直接 darkhunter <子工具> [args...] 跳过分类前缀",
        "show_version": "显示版本",
        "disable_color": "关闭 ANSI 颜色 (适合 piping / 落盘)",
        "lang_switch": "切换语言 (zh=中文, en=English, 当前=",
        "see_recon_tools": "查看探测类工具",
        "see_full_params": "查看子工具的完整参数",
        "run": "执行",
        "tools_n": "(共 {} 个工具)",
        "error_unknown_cmd": "错误: 未知命令 '{}'",
        "error_unknown_subtool": "错误: 未知子工具 '{}'",
        "error_cat_no_subtool": "错误: '{}' 分类下没有子工具 '{}'",
        "try_help": "试试 darkhunter -h",
        "try_cat_help": "试试 darkhunter {} -h  查看该分类下所有子工具",
        "tip_dispatch": "提示: 实际调用时 darkhunter 透传参数给子工具 (例: darkhunter {} {} -H 8.8.8.8)",
        "recon_desc": "信息收集 (主机/端口/目录/子域/IP反查)",
        "brute_desc": "弱口令爆破 (MySQL/Redis/SSH/Web)",
        "scan_host_desc": "内网主机存活扫描 (ICMP/TCP/auto 探活)",
        "scan_port_desc": "TCP 端口扫描 (真实 connect 三次握手)",
        "scan_dir_desc": "HTTP 目录/路径扫描 (urllib 标准库)",
        "scan_subdomain_desc": "子域+DNS 解析扫描 (标准库 gethostbyname)",
        "scan_ip2domain_desc": "IP 反查域名 (PTR + 可选 crt.sh)",
        "scan_fingerprint_desc": "Web 应用指纹识别 (CMS/框架/版本 + CVE 匹配)",
        "mysql_brute_desc": "MySQL 弱口令爆破 (自写 v10 协议, 全随机)",
        "redis_brute_desc": "Redis 弱口令爆破 (自写 RESP2 协议)",
        "ssh_brute_desc": "SSH 弱口令爆破 (paramiko)",
        "web_brute_desc": "Web 表单登录爆破 (urllib3 + UA + 89ip 代理)",
        "brute_reuse_desc": "凭据横移复用 (一个命中凭据, 自动投到目标网段所有支持端口)",
    },
    "en": {
        "banner_subtitle": "recon + brute-force security toolkit",
        "top_help": "top-level help (this menu)",
        "list_cat_tools": "list tools in a category",
        "run_subtool": "run a sub-tool (args forwarded)",
        "usage": "Usage:",
        "categories": "Categories:",
        "tools": "Tools:",
        "try_it": "Try:",
        "options": "Options:",
        "compat_line": "Compat: darkhunter <tool> [args...] also works without category prefix",
        "show_version": "show version",
        "disable_color": "disable ANSI colors (NO_COLOR=1 also works)",
        "lang_switch": "switch language (zh=Chinese, en=English, current=",
        "see_recon_tools": "see recon tools",
        "see_full_params": "see full params",
        "run": "run",
        "tools_n": "({} tools)",
        "error_unknown_cmd": "Error: unknown command '{}'",
        "error_unknown_subtool": "Error: unknown sub-tool '{}'",
        "error_cat_no_subtool": "Error: category '{}' has no sub-tool '{}'",
        "try_help": "Try darkhunter -h",
        "try_cat_help": "Try darkhunter {} -h  to see all sub-tools in this category",
        "tip_dispatch": "Tip: dispatch forwards args to the sub-tool (e.g. darkhunter {} {} -H 8.8.8.8)",
        "recon_desc": "Information gathering (host/port/dir/subdomain/ip-reverse)",
        "brute_desc": "Weak-password brute force (MySQL/Redis/SSH/Web)",
        "scan_host_desc": "LAN host aliveness (ICMP/TCP/auto probe)",
        "scan_port_desc": "TCP port scan (real connect, 3-way handshake)",
        "scan_dir_desc": "HTTP directory/path scan (urllib stdlib)",
        "scan_subdomain_desc": "Subdomain + DNS resolve scan (stdlib)",
        "scan_ip2domain_desc": "IP reverse lookup (PTR + optional crt.sh)",
        "scan_fingerprint_desc": "Web app fingerprint (CMS/framework/version + CVE match)",
        "mysql_brute_desc": "MySQL weak-password brute (custom v10 protocol)",
        "redis_brute_desc": "Redis weak-password brute (custom RESP2)",
        "ssh_brute_desc": "SSH weak-password brute (paramiko)",
        "web_brute_desc": "Web form login brute (urllib3 + UA + 89ip)",
        "brute_reuse_desc": "Credential lateral reuse (a hit cred, auto-fire to all supported ports in target range)",
    },
}

# Module-level state (当前语言). 默认中文.
_lang = DEFAULT_LANG


def set_lang(new_lang: str) -> None:
    """切换当前语言.

    :param new_lang: 语言 code, 仅 I18N 字典里有的 key 才会被采纳 (如 "zh" / "en").
                     其它值静默忽略, 保持当前语言不变.
    """
    global _lang
    if new_lang in I18N:
        _lang = new_lang


def get_lang() -> str:
    """:return: 当前生效的语言 code (默认 "zh")."""
    return _lang


def t(key: str, *args, **kwargs) -> str:
    """取一条 i18n 文案 (无 key 时原样返回 key, format 失败时返回模板).

    :param key: 文案 key.
    :param args: 传给 str.format 的位置参数.
    :param kwargs: 传给 str.format 的关键字参数.
    :return: 渲染后的字符串; 缺 key 返回 key, format 异常返回模板.
    """
    text = I18N.get(_lang, I18N[DEFAULT_LANG]).get(key, key)
    if args or kwargs:
        try:
            text = text.format(*args, **kwargs)
        except (KeyError, IndexError, ValueError):
            pass
    return text


def detect_lang(argv) -> str:
    """从 argv + 环境变量推断应使用的语言.

    优先级 (高 -> 低):
        1. ``--lang xx`` (argv 里紧随其后的 token)
        2. ``DARKHUNTER_LANG`` / ``LC_ALL`` / ``LANG`` 环境变量
        3. ``DEFAULT_LANG`` (zh)

    :param argv: 完整命令行参数列表 (含 ``--lang xx`` 段).
    :return: ``"zh"`` 或 ``"en"``.
    """
    if "--lang" in argv:
        idx = argv.index("--lang")
        if idx + 1 < len(argv):
            cand = argv[idx + 1].lower()
            if cand in I18N:
                return cand
    for var in ("DARKHUNTER_LANG", "LC_ALL", "LANG"):
        v = os.environ.get(var, "").lower()
        if not v:
            continue
        if v.startswith("zh"):
            return "zh"
        if v.startswith("en"):
            return "en"
    return DEFAULT_LANG


def strip_lang_flag(argv) -> list:
    """从 argv 中去掉 ``--lang xx`` 这一对 flag (dispatch 不需要再处理).

    :param argv: 原始 argv 列表.
    :return: 新的 argv 列表 (copy + 已剥掉 --lang xx).
    """
    if "--lang" not in argv:
        return list(argv)
    idx = argv.index("--lang")
    out = list(argv[:idx])
    if idx + 1 < len(argv):
        out += argv[idx + 2:]
    return out
