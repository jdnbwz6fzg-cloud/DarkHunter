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
        "scan_host_desc": "内网主机存活扫描 (ICMP/TCP/ARP 探活, ARP 需 Npcap/root)",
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
        # === Phase 1 (2026-06-29) 内网爆破 9 个新子工具 ===
        "mssql_brute_desc":     "MSSQL 弱口令爆破 (自写 TDS 7.x 协议, opt-in WAF 分片)",
        "postgres_brute_desc":  "PostgreSQL 弱口令爆破 (自写 PG 3.0 协议, MD5 auth, opt-in WAF 分片)",
        "mongodb_brute_desc":   "MongoDB 弱口令爆破 (自写 OP_MSG + SCRAM-SHA-1, opt-in WAF 分片)",
        "smb_brute_desc":       "SMB 弱口令爆破 (pysmb 库, NTLMv2, opt-in WAF 分片)",
        "rdp_brute_desc":       "RDP 弱口令爆破 (rdpy 库 + NLA + NTLM, 仅限授权测试)",
        "vnc_brute_desc":       "VNC 弱口令爆破 (自写 RFB 3.8 协议 + DES challenge)",
        "snmp_brute_desc":      "SNMP community 爆破 (自写 SNMPv2c GET, UDP 161)",
        "ftp_brute_desc":       "FTP 弱口令爆破 (stdlib ftplib, 支持 --anonymous 匿名)",
        "telnet_brute_desc":    "Telnet 弱口令爆破 (自写 socket 流, 提示符匹配)",
        # === v1.2.0 (2026-06-29) web 应用漏洞扫描 ===
        "web_vuln_scan_desc":   "Web 应用漏洞扫描 (SQL/XSS/SSRF/命令注入/SSTI/反序列化/Shiro/JWT/上传/认证绕过/加密表单/敏感信息泄漏)",
        # === v1.3.0 (2026-06-29) WAF 绕过 payload 变形器 ===
        "web_waf_bypass_desc":  "HTTP WAF 绕过 (6 维度变形: UA/Trust-IP 头/Method/Content-Type/Path/URL 编码, generate + test 双模式)",
        # === v1.4.0 (2026-06-29) scapy 融合升级 — 2 个新探测子工具 ===
        "scan_udp_desc":        "UDP 端口扫描 + 服务识别 + SNMP community 探测 (scapy, 需 Npcap/root)",
        "scan_stealth_desc":    "SYN 半开隐身扫描 (scapy, bypass 连接日志, 需 Npcap/root, 仅限授权测试)",
        # === v1.5.0 (2026-06-29) 应急响应实时抓包 + 恶意流量检测 ===
        "sniff_alert_desc":     "应急响应实时抓包 + 恶意流量检测 (scapy, 4 类规则启发式: 端口/内容/行为/编码, BPF 预过滤, 60s 桶分批落盘, 需 Npcap/root)",
        # === v2.1.0 (2026-06-30) 未授权配置探测 + 报告生成器 ===
        "scan_unauth_desc":     "未授权配置探测 (11 服务: Redis/MongoDB/ES/Memcached/CouchDB/Docker/K8s/Jenkins/YARN/RabbitMQ/ZooKeeper, 内网高频入口, 落最小证据)",
        "report_desc":          "报告生成器 (HTML/JSON/MD 汇总 25 个 CLI 落盘, 5 段: 摘要/资产/漏洞/凭据/工单, 走 mask_credential 凭据遮蔽)",
        # === v2.2.0 (2026-06-30) Nuclei 集成 (P1-2) ===
        "nuclei_brute_desc":    "Nuclei 模板扫描 (封装 ProjectDiscovery nuclei v3.x, --severity 5 档过滤 (critical/high/medium/low/info) + --tags/-t 模板, 默认走内置 templates; **Windows 注意**: 全 POC 仓库 ~12w yaml 会触发 Go runtime panic, 用 -t <子目录> 指定, e.g. -t D:\\Tools\\Attack\\Nuclei-Poc-12w+\\default)",  # Nuclei-#23 fix: 4 → 5 档 filter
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
        "scan_host_desc": "LAN host aliveness (ICMP/TCP/ARP probe, ARP needs Npcap/root)",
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
        # === Phase 1 (2026-06-29) 9 new internal-network brute sub-tools ===
        "mssql_brute_desc":     "MSSQL weak-password brute (custom TDS 7.x, opt-in WAF split)",
        "postgres_brute_desc":  "PostgreSQL weak-password brute (custom PG 3.0, MD5 auth, opt-in WAF split)",
        "mongodb_brute_desc":   "MongoDB weak-password brute (custom OP_MSG + SCRAM-SHA-1, opt-in WAF split)",
        "smb_brute_desc":       "SMB weak-password brute (pysmb lib, NTLMv2, opt-in WAF split)",
        "rdp_brute_desc":       "RDP weak-password brute (rdpy lib + NLA + NTLM, authorized testing only)",
        "vnc_brute_desc":       "VNC weak-password brute (custom RFB 3.8 + DES challenge)",
        "snmp_brute_desc":      "SNMP community brute (custom SNMPv2c GET, UDP 161)",
        "ftp_brute_desc":       "FTP weak-password brute (stdlib ftplib, --anonymous supported)",
        "telnet_brute_desc":    "Telnet weak-password brute (custom socket stream, prompt match)",
        # === v1.2.0 (2026-06-29) web 应用漏洞扫描 ===
        "web_vuln_scan_desc":   "Web app vulnerability scan (SQL/XSS/SSRF/CMDi/SSTI/deserialization/Shiro/JWT/upload/auth-bypass/crypto-form/sensitive-leak)",
        # === v1.3.0 (2026-06-29) WAF bypass payload mutator ===
        "web_waf_bypass_desc":  "HTTP WAF bypass (6-dim mutation: UA/Trust-IP headers/Method/Content-Type/Path/URL encoding, generate + test dual-mode)",
        # === v1.4.0 (2026-06-29) scapy fusion upgrade — 2 new recon sub-tools ===
        "scan_udp_desc":        "UDP port scan + service fingerprint + SNMP community probe (scapy, Npcap/root required)",
        "scan_stealth_desc":    "SYN half-open stealth scan (scapy, bypass connection logs, Npcap/root required, authorized testing only)",
        # === v1.5.0 (2026-06-29) IR real-time sniff + malicious flow detection ===
        "sniff_alert_desc":     "IR real-time sniff + malicious flow detection (scapy, 4 rule classes: port/content/behavior/encode, BPF pre-filter, 60s buckets, Npcap/root required)",
        # === v2.1.0 (2026-06-30) unauthorized config probe + report generator ===
        "scan_unauth_desc":     "Unauthorized config probe (11 services: Redis/MongoDB/ES/Memcached/CouchDB/Docker/K8s/Jenkins/YARN/RabbitMQ/ZooKeeper, internal-net high-freq entry, dump minimal evidence)",
        "report_desc":          "Report generator (HTML/JSON/MD aggregate 25 CLI outputs, 5 sections: summary/assets/vulns/creds/tickets, mask_credential based)",
        # === v2.2.0 (2026-06-30) Nuclei integration (P1-2) ===
        "nuclei_brute_desc":    "Nuclei template scan (wraps ProjectDiscovery nuclei v3.x, --severity 5-tier filter (critical/high/medium/low/info) + --tags/-t templates, defaults to bundled templates; **Windows note**: full POC repo ~12w yaml triggers Go runtime panic, use -t <subdir>, e.g. -t D:\\Tools\\Attack\\Nuclei-Poc-12w+\\default)",  # Nuclei-#23 fix: 4-tier → 5-tier filter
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
