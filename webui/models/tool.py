"""@Project : DarkHunter
@File    : webui/models/tool.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 子工具元数据 + 批次 1 注册表 (4 个 recon 工具).

设计要点:
    - ``BATCH1_TOOLS`` 是批次 1 接入的 4 个 recon CLI 注册表, 由 ``GET /api/v1/tools`` 暴露给前端;
      批次 2 加 scan-subdomain / scan-ip2domain, 批次 3 加 9 brute + brute-reuse, 全部 append 即可.
    - ToolParam 的 type 字段 (``'int' | 'str' | 'bool' | 'list[str]'``) 是 UI 渲染契约;
      前端按 type 决定渲染 input / select / checkbox.
    - 这里只列批次 1 用得上的最常用参数 (避免把 12+ 个 argparse flag 全列, 让 UI 表单变巨型);
      完整参数由子工具 ``build_parser()`` 透传, 留 ``raw_args`` 给高级用户.
    - ``default`` 用 ``str`` 是为 JSON 序列化干净 (避免 ``True`` / ``100`` 在不同 type 之间判断),
      前端再 eval 到对应类型.
"""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel


class ToolParam(BaseModel):
    """单个 CLI 参数的 UI 元数据.

    :param name: argparse 目标名 (短 / 长都可, UI 决定渲染), 例 ``'H'`` / ``'top'``.
    :param type: 参数类型, 取值 ``'int' | 'str' | 'bool' | 'list[str]'``;
        决定前端表单控件.
    :param required: 是否必填 (对应 argparse ``required=True``).
    :param default: 默认值的字符串形式; None = 无默认.
    :param help: 帮助文案 (来自 argparse help, 简化版).
    """

    name: str
    type: str  # 'int' | 'str' | 'bool' | 'list[str]'
    required: bool = False
    default: Optional[str] = None
    help: str = ""


class ToolMetadata(BaseModel):
    """单个子工具的元数据 (UI 注册表项).

    :param name: CLI 名 (跟 ``pyproject.toml [project.scripts]`` 对齐), 例 ``'scan-port'``.
    :param category: 分类 ``'recon' | 'brute' | 'utility'``, 决定 UI 卡片分区.
    :param description: 工具功能简介 (来自 ``--help`` 首段).
    :param params: 参数列表 (按 CLI 顺序).
    """

    name: str
    category: str  # 'recon' | 'brute' | 'utility'
    description: str
    params: List[ToolParam]


# 批次 1 注册表: 4 个 recon 工具
# ToolMetadata 由 inspect 现有 CLI (recon/scan_*.py) 的 argparse add_argument 提取
# 注意: 这里只列最常用参数, 完整参数由子工具 build_parser() 二次校验透传
# Bug #15 + 参数对齐: 字段名 / 类型 / 默认值 / required 跟实际 CLI 完全对齐
BATCH1_TOOLS: List[ToolMetadata] = [
    ToolMetadata(
        name="scan-host",
        category="recon",
        description="内网主机存活扫描 (ICMP/TCP/ARP)",
        params=[
            ToolParam(name="H", type="str", required=True, help="目标 CIDR/范围/单 IP/逗号列表"),
            ToolParam(name="t", type="int", default="100", help="并发线程 (CLI 默认 100)"),
            ToolParam(name="timeout", type="float", default="2.0", help="单次探测超时秒 (CLI 默认 2.0, float)"),
            ToolParam(name="probe", type="str", default="icmp", help="探测方式 icmp/tcp/auto/arp (默认 icmp)"),
            ToolParam(name="output", type="str", help="落盘 TXT 路径"),
        ],
    ),
    ToolMetadata(
        name="scan-port",
        category="recon",
        description="TCP 端口扫描 (真实 connect)",
        params=[
            ToolParam(name="H", type="str", required=True, help="目标 IP/域名/CIDR"),
            ToolParam(name="p", type="str", help="端口规格: 单端口 80 | 范围 1-1024 | 列表 22,80,443 | 全部 all"),
            ToolParam(name="top", type="int", help="Top N 端口档位 (CLI 默认不传, 走内置档)"),
            ToolParam(name="service", type="bool", default="False", help="命中后抓 banner 解析服务/版本"),
            ToolParam(name="cve", type="bool", default="False", help="在 --service 基础上查 CVE 静态规则"),
            ToolParam(name="t", type="int", default="200", help="并发线程 (CLI 默认 200)"),
            ToolParam(name="output", type="str", help="落盘 TXT 路径"),
        ],
    ),
    ToolMetadata(
        name="scan-fingerprint",
        category="recon",
        description="Web 应用指纹识别 (CMS/框架/版本)",
        params=[
            # Bug #15: CLI --host 不 required (有 -F/--host-file 替代), webui 别强行 required
            ToolParam(name="H", type="str", help="目标 URL/域名/CIDR (不传则改用 -F 批量文件)"),
            ToolParam(name="port", type="int", default="80", help="目标端口 (默认 80)"),
            ToolParam(name="scheme", type="str", default="http", help="URL scheme http/https (默认 http)"),
            ToolParam(name="cve", type="bool", default="False", help="命中 CMS 框架后查 CVE"),
            ToolParam(name="t", type="int", default="50", help="并发线程 (CLI 默认 50, urllib 串行)"),
            ToolParam(name="output", type="str", help="落盘 TXT 路径"),
        ],
    ),
    ToolMetadata(
        name="scan-dir",
        category="recon",
        description="HTTP 目录/路径扫描 (urllib)",
        params=[
            ToolParam(name="H", type="str", required=True, help="目标主机 (IP 或域名)"),
            # Bug #15: 真实 CLI 是 --wordlist, 原 -d 不存在
            ToolParam(name="wordlist", type="str", help="路径字典文件 (每行一个 /path, 覆盖 --profile)"),
            # Bug #15: 原 status-codes CLI 不存在, 已删
            ToolParam(name="port", type="int", default="0", help="目标端口 (默认 0 按 scheme 推断)"),
            ToolParam(name="scheme", type="str", default="http", help="URL scheme http/https (默认按端口推断)"),
            ToolParam(name="profile", type="str", default="all", help="字典场景预设 web/api/springboot/all (默认 all)"),
            ToolParam(name="t", type="int", default="50", help="并发线程 (CLI 默认 50, urllib 串行)"),
            ToolParam(name="no-401-as-found", type="bool", default="False", help="401/403 不当 FOUND (降噪)"),
            ToolParam(name="output", type="str", help="落盘 TXT 路径"),
        ],
    ),
]