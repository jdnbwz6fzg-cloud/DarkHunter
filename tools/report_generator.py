#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tools/report_generator.py
@Author  : darkhunter-team
@Time    : 2026-06-30
@脚本说明: TXT 落盘汇总成 HTML / JSON / MD 报告 (P0-3 报告生成器).

设计要点:
    - 复用 ``tools.result_writer.mask_credential`` 凭据遮蔽 (跟所有 brute_* 对齐,
      符合本项目 §2.4 输出规范).
    - HTML 模板全部 inline CSS, self-contained, 不依赖外部资源
      (浏览器直接打开能看, 便于甲方交付 + 邮件附件).
    - 不引入第三方依赖 (jinja2 / markdown / weasyprint): 全部 stdlib
      (html.escape + string.Template + json + pathlib + datetime).
    - XSS 防护: 所有动态内容走 ``html.escape``, 不构造未转义的 HTML 片段.
    - 跨 Python 兼容: ``from __future__ import annotations`` + Union/Optional
      不用 ``X | Y`` (PEP 604, 3.10+).
    - Phase II (agent-B): ``render_json`` / ``render_markdown`` + ``load_scan_results``
      完整解析逻辑. 本文件 (agent-A) 只完成 HTML 部分 + 骨架 + ``NotImplementedError``
      占位.

落点: ``tools/report_generator.py`` (本文件) -- 只此 1 个文件.
"""
from __future__ import annotations

import argparse
import html
import json
import logging
import os
import re  # v2.3.0 codereview B-026: 选择性遮蔽 password token
import string
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from tools.result_writer import mask_credential

logger = logging.getLogger(__name__)

# === 风险评级 5 档 (方案 §2.1) ===

RISK_LEVELS: Dict[str, Dict[str, object]] = {
    "CRITICAL": {
        # FOUND + 命中关键字 (rce / 远程命令执行类) → 最高风险
        "threshold": lambda r: (
            str(r.get("status", "")).upper() == "FOUND"
            and ("rce" in str(r.get("detail", "")).lower()
                 or "remote code" in str(r.get("detail", "")).lower())
        ),
        "color": "#dc3545",
        "css_class": "critical",
        "description": "严重: 远程命令执行 / 一键 getshell",
    },
    "HIGH": {
        # FOUND 命中 (凭据爆破成功 / 漏洞利用成功 / 弱口令)
        "threshold": lambda r: str(r.get("status", "")).upper() == "FOUND",
        "color": "#fd7e14",
        "css_class": "high",
        "description": "高危: 凭据命中 / 漏洞利用成功",
    },
    "MEDIUM": {
        # SUSPECTED 可疑命中 (WAF 拦截但行为可疑 / 弱特征)
        "threshold": lambda r: str(r.get("status", "")).upper() == "SUSPECTED",
        "color": "#ffc107",
        "css_class": "medium",
        "description": "中危: 可疑命中 / WAF 拦截但行为可疑",
    },
    "LOW": {
        # NOT_FOUND / UNREACHABLE / 资产扫描但无漏洞
        "threshold": lambda r: str(r.get("status", "")).upper() in ("NOT_FOUND", "UNREACHABLE"),
        "color": "#28a745",
        "css_class": "low",
        "description": "低危: 未命中 / 资产存在但无漏洞",
    },
    "INFO": {
        # 默认: 其它所有 (含 ERROR 协议错 / 未分类)
        "threshold": lambda r: True,
        "color": "#6c757d",
        "css_class": "info",
        "description": "信息: 协议错误 / 探测未分类",
    },
}

# 风险等级排序 (渲染顺序)
RISK_ORDER: Tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


# === 读取落盘 ===

def load_scan_results(results_dir: Path) -> List[dict]:
    """从 ``tools.result_writer`` 落盘的 TXT 目录读所有结果 (骨架实现).

    Phase I (agent-A) 简化版:
        - 遍历 ``results_dir`` 下 ``*.txt`` 文件, 逐行解析.
        - 解析格式: ``host:port [协议/工具信息]`` 一行一条.
        - 凭据命中行 (含 ``密码:`` / ``用户名:``) 走 ``mask_credential``
          在 evidence 字段统一遮蔽, 避免落盘明文二次泄露.

    Phase II (agent-B) 完善:
        - 读 .json 落盘 (如存在).
        - 解析工具专属格式 (e.g. redis_brute: ``host:port 密码: xxx``).
        - 解析 web_brute HTML / status_code / 命中字段.

    :param results_dir: 25 CLI 落盘的 TXT 目录 (默认 ``./results/``).
    :return: list of dict, 每条形如::

        {
            "tool": "scan_port" | "redis_brute" | ...,
            "host": "192.168.88.66",
            "port": 6379,
            "protocol": "redis" | "ssh" | ...,
            "status": "FOUND" | "NOT_FOUND" | "UNREACHABLE" | "ERROR" | "SUSPECTED" | "INFO",
            "detail": "弱口令命中" | "open" | ...,
            "evidence": "192.168.88.66:6379 密码: 666888" (masked),
            "timestamp": "2026-06-30 09:50:43",
            "source_file": "results/redis_brute_20260630.txt",
        }
    """
    results: List[dict] = []
    if not results_dir or not results_dir.exists():
        logger.warning(f"落盘目录不存在: {results_dir} (返回空 list)")
        return results
    if not results_dir.is_dir():
        logger.warning(f"落盘路径不是目录: {results_dir} (返回空 list)")
        return results

    for txt_file in sorted(results_dir.glob("*.txt")):
        # 工具名从文件名提取 (e.g. "scan_port_20260630.txt" -> "scan_port")
        tool_name = txt_file.stem.split("_")[0] if "_" in txt_file.stem else txt_file.stem

        try:
            with open(txt_file, "r", encoding="utf-8", errors="replace") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    record = _parse_落盘_line(line, tool_name, txt_file, line_no)
                    if record is not None:
                        results.append(record)
        except OSError as e:
            logger.warning(f"读取落盘文件失败 (跳过): {txt_file}: {type(e).__name__}: {e}")
            continue

    logger.info(f"load_scan_results: 从 {results_dir} 读到 {len(results)} 条记录")
    return results


def _parse_落盘_line(line: str, tool_name: str, source: Path, line_no: int) -> Optional[dict]:
    """解析一行落盘内容成 dict (Phase I 简化版).

    支持格式 (按优先级):
        1. ``host:port 密码: xxx`` / ``host:port 用户名: x 密码: y`` (brute_*)
        2. ``host:port open`` / ``host:port closed`` (scan_port)
        3. ``host alive (icmp)`` (scan_host)
        4. ``host:port 命中 xxx`` (其它)

    :return: dict 或 None (解析失败返 None, 不计入结果)
    """
    # 凭据命中行: 只对密码 token 走 mask_credential,保留 host:port / user 等上下文
    has_credential = ("密码:" in line or "password:" in line.lower()
                      or "用户名:" in line or "username:" in line.lower())
    evidence = line
    if has_credential:
        # v2.3.0 codereview B-026: 之前对整行 mask_credential,对 len<=3 的 password (e.g. "666")
        # 会把整行替换成 "***",丢失 host:port / username 等上下文。改为只遮蔽密码 token:
        # re.sub 找 "密码: <token>" / "password: <token>" / "pwd: <token>",
        # 替换 token 为 mask_credential(token),其它上下文 (host:port / user) 保留。
        _pw_token_re = re.compile(
            r'(密码:|password:|pwd:)(\s*)(\S+)', re.IGNORECASE
        )
        evidence = _pw_token_re.sub(
            lambda m: f"{m.group(1)}{m.group(2)}{mask_credential(m.group(3))}",
            line,
        )

    # 解析 host:port
    host = ""
    port = 0
    detail = line

    # 尝试匹配 host:port 开头
    tokens = line.split()
    first_token = tokens[0] if tokens else ""
    if ":" in first_token and not first_token.startswith("["):
        # IPv4:port 或 host:port
        parts = first_token.rsplit(":", 1)
        if len(parts) == 2:
            host_part, port_part = parts[0], parts[1]
            if port_part.isdigit():
                host = host_part
                port = int(port_part)
                detail = " ".join(tokens[1:]) if len(tokens) > 1 else ""

    # 状态推断
    detail_lower = detail.lower()
    if has_credential or "命中" in detail or "found" in detail_lower or "open" in detail_lower:
        status = "FOUND"
    elif "alive" in detail_lower or "up" in detail_lower:
        status = "INFO"
    elif "closed" in detail_lower or "filtered" in detail_lower or "denied" in detail_lower:
        status = "NOT_FOUND"
    elif "unreachable" in detail_lower or "timeout" in detail_lower:
        status = "UNREACHABLE"
    elif "error" in detail_lower:
        status = "ERROR"
    else:
        status = "INFO"

    if not host:
        return None

    return {
        "tool": tool_name,
        "host": host,
        "port": port,
        "protocol": "",
        "status": status,
        "detail": detail,
        "evidence": evidence,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_file": str(source),
        "line_no": line_no,
    }


# === 风险评级 ===

def compute_risk_levels(results: List[dict]) -> Dict[str, List[dict]]:
    """按 5 档评级分组.

    规则 (按 RISK_ORDER 倒序检查, 命中即落入该档, 不重复):
        - CRITICAL: FOUND + rce/remote code
        - HIGH:     FOUND (非 CRITICAL)
        - MEDIUM:   SUSPECTED
        - LOW:      NOT_FOUND / UNREACHABLE
        - INFO:     其它 (含 ERROR)

    :param results: ``load_scan_results()`` 的产物.
    :return: dict 形如 ``{"CRITICAL": [...], "HIGH": [...], "MEDIUM": [...],
                          "LOW": [...], "INFO": [...]}``. 任何档无命中为空 list.
    """
    grouped: Dict[str, List[dict]] = {level: [] for level in RISK_ORDER}
    for r in results:
        assigned = False
        for level in RISK_ORDER:
            cfg = RISK_LEVELS[level]
            threshold = cfg.get("threshold")  # type: ignore[arg-type]
            if callable(threshold) and threshold(r):
                grouped[level].append(r)
                assigned = True
                break
        if not assigned:
            grouped["INFO"].append(r)
    return grouped


# === HTML 渲染 ===

# inline CSS (self-contained, 无外链)
_HTML_CSS = """
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif; margin: 20px; color: #333; background: #fafafa; }
h1 { color: #222; border-bottom: 2px solid #ddd; padding-bottom: 8px; }
h2 { color: #444; margin-top: 24px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 12px 0; }
.summary-card { background: white; border: 1px solid #ddd; border-radius: 6px; padding: 12px; }
.summary-card .label { color: #777; font-size: 12px; text-transform: uppercase; }
.summary-card .value { font-size: 22px; font-weight: bold; color: #333; margin-top: 4px; }
.critical { background: #dc3545; color: white; padding: 4px 8px; border-radius: 4px; display: inline-block; font-weight: bold; }
.high { background: #fd7e14; color: white; padding: 4px 8px; border-radius: 4px; display: inline-block; font-weight: bold; }
.medium { background: #ffc107; color: #333; padding: 4px 8px; border-radius: 4px; display: inline-block; font-weight: bold; }
.low { background: #28a745; color: white; padding: 4px 8px; border-radius: 4px; display: inline-block; font-weight: bold; }
.info { background: #6c757d; color: white; padding: 4px 8px; border-radius: 4px; display: inline-block; font-weight: bold; }
table { border-collapse: collapse; width: 100%; margin: 12px 0; background: white; }
th, td { border: 1px solid #ddd; padding: 8px; text-align: left; vertical-align: top; word-break: break-all; }
th { background: #f4f4f4; font-weight: bold; }
tbody tr:nth-child(even) { background: #f9f9f9; }
details { margin: 12px 0; background: white; border: 1px solid #ddd; border-radius: 6px; padding: 8px 12px; }
summary { cursor: pointer; font-weight: bold; color: #444; padding: 4px 0; }
.empty-note { color: #888; font-style: italic; padding: 8px; }
.masked-credential { font-family: "Courier New", monospace; background: #f0f0f0; padding: 2px 4px; border-radius: 3px; }
.metadata-block { background: #f4f4f4; padding: 12px; border-left: 4px solid #007bff; margin: 12px 0; border-radius: 4px; }
"""


def _esc(value: object) -> str:
    """``html.escape`` 的薄封装, None -> ''."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _render_risk_badge(level: str) -> str:
    """渲染风险等级染色 badge."""
    css_class = RISK_LEVELS.get(level, {}).get("css_class", "info")  # type: ignore[arg-type]
    return f'<span class="{_esc(css_class)}">{_esc(level)}</span>'


def _render_section_summary(metadata: dict, totals: dict, risk_counts: dict) -> str:
    """段 1: 执行摘要 (默认 open)."""
    target_range = _esc(metadata.get("target_range", "N/A"))
    operator = _esc(metadata.get("operator", os.environ.get("USERNAME") or "unknown"))
    scan_start = _esc(metadata.get("scan_start_time", "N/A"))
    scan_end = _esc(metadata.get("scan_end_time", "N/A"))
    tool = _esc(metadata.get("tool", ""))

    cards = [
        ("总目标", totals.get("total_targets", 0)),
        ("命中", totals.get("found_count", 0)),
        ("漏洞/异常", totals.get("vuln_count", 0)),
        ("CRITICAL", risk_counts.get("CRITICAL", 0)),
        ("HIGH", risk_counts.get("HIGH", 0)),
        ("MEDIUM", risk_counts.get("MEDIUM", 0)),
        ("LOW", risk_counts.get("LOW", 0)),
        ("INFO", risk_counts.get("INFO", 0)),
    ]
    cards_html = "".join(
        f'<div class="summary-card"><div class="label">{_esc(label)}</div>'
        f'<div class="value">{_esc(value)}</div></div>'
        for label, value in cards
    )

    return f"""
<details open>
<summary>1. 执行摘要</summary>
<div class="metadata-block">
<p><strong>扫描时间:</strong> {scan_start} ~ {scan_end}</p>
<p><strong>操作员:</strong> {operator}</p>
<p><strong>目标范围:</strong> {target_range}</p>
<p><strong>工具来源:</strong> {tool}</p>
</div>
<div class="summary-grid">{cards_html}</div>
</details>
"""


def _render_section_risk_distribution(risk_counts: dict) -> str:
    """段 2: 风险评级分布 (默认折叠)."""
    rows = []
    for level in RISK_ORDER:
        count = risk_counts.get(level, 0)
        desc = RISK_LEVELS[level].get("description", "")  # type: ignore[arg-type]
        rows.append(
            f"<tr><td>{_render_risk_badge(level)}</td>"
            f"<td>{_esc(count)}</td>"
            f"<td>{_esc(desc)}</td></tr>"
        )
    rows_html = "".join(rows) if rows else '<tr><td colspan="3"><span class="empty-note">无数据</span></td></tr>'

    return f"""
<details>
<summary>2. 风险评级分布</summary>
<table>
<thead><tr><th>等级</th><th>数量</th><th>说明</th></tr></thead>
<tbody>{rows_html}</tbody>
</table>
</details>
"""


def _render_section_assets(results: List[dict]) -> str:
    """段 3: 资产清单 (按 host:port 去重, 默认折叠)."""
    seen: set = set()
    assets: List[Tuple[str, int, str, str]] = []
    for r in results:
        host = str(r.get("host", ""))
        port = r.get("port", 0)
        key = f"{host}:{port}"
        if key in seen or not host:
            continue
        seen.add(key)
        assets.append((
            host,
            port if isinstance(port, int) else 0,
            str(r.get("tool", "")),
            str(r.get("status", "")),
        ))
    # 按 host 排序, 同 host 按 port
    assets.sort(key=lambda a: (a[0], a[1]))

    if not assets:
        rows_html = '<tr><td colspan="4"><span class="empty-note">无资产数据</span></td></tr>'
    else:
        rows_html = "".join(
            f"<tr><td>{_esc(host)}</td><td>{_esc(port)}</td>"
            f"<td>{_esc(tool)}</td><td>{_esc(status)}</td></tr>"
            for host, port, tool, status in assets
        )

    return f"""
<details>
<summary>3. 资产清单 ({len(assets)} 条)</summary>
<table>
<thead><tr><th>IP / 主机</th><th>端口</th><th>来源工具</th><th>状态</th></tr></thead>
<tbody>{rows_html}</tbody>
</table>
</details>
"""


def _render_section_vulns(risk_grouped: Dict[str, List[dict]]) -> str:
    """段 4: 漏洞列表 (按风险等级降序, 默认折叠).

    排序: CRITICAL → HIGH → MEDIUM → LOW → INFO, 同等级按 host 升序.
    """
    rows: List[str] = []
    counter = 0
    for level in RISK_ORDER:
        items = risk_grouped.get(level, [])
        # 同等级按 host 排序 (Phase I 简化: 不去重, 重复显示便于定位)
        items_sorted = sorted(items, key=lambda r: str(r.get("host", "")))
        for r in items_sorted:
            counter += 1
            detail = str(r.get("detail", ""))
            evidence = str(r.get("evidence", ""))
            host = str(r.get("host", ""))
            port = r.get("port", 0)
            tool = str(r.get("tool", ""))
            target = f"{host}:{port}" if port else host
            rows.append(
                f"<tr><td>{counter}</td>"
                f"<td>{_render_risk_badge(level)}</td>"
                f"<td>{_esc(tool)}</td>"
                f"<td>{_esc(target)}</td>"
                f"<td>{_esc(detail)}</td>"
                f"<td>{_esc(evidence)}</td></tr>"
            )
    rows_html = "".join(rows) if rows else '<tr><td colspan="6"><span class="empty-note">无漏洞数据</span></td></tr>'

    return f"""
<details>
<summary>4. 漏洞列表 ({counter} 条)</summary>
<table>
<thead><tr><th>#</th><th>等级</th><th>来源工具</th><th>目标</th><th>详情</th><th>证据</th></tr></thead>
<tbody>{rows_html}</tbody>
</table>
</details>
"""


def _render_section_credentials(results: List[dict]) -> str:
    """段 5: 凭据命中列表 (FOUND + 含凭据字段, 默认折叠).

    凭据字段全部走 ``mask_credential`` 遮蔽, 不显示明文.
    """
    cred_rows: List[str] = []
    for r in results:
        status = str(r.get("status", "")).upper()
        evidence = str(r.get("evidence", ""))
        if status == "FOUND" and ("密码" in evidence or "password" in evidence.lower()):
            host = str(r.get("host", ""))
            port = r.get("port", 0)
            tool = str(r.get("tool", ""))
            target = f"{host}:{port}" if port else host
            cred_rows.append(
                f"<tr><td>{_esc(target)}</td>"
                f"<td>{_esc(tool)}</td>"
                f"<td><span class='masked-credential'>{_esc(evidence)}</span></td></tr>"
            )
    rows_html = "".join(cred_rows) if cred_rows else '<tr><td colspan="3"><span class="empty-note">无凭据命中</span></td></tr>'

    return f"""
<details>
<summary>5. 凭据命中列表 ({len(cred_rows)} 条)</summary>
<table>
<thead><tr><th>目标</th><th>协议/工具</th><th>凭据 (已遮蔽)</th></tr></thead>
<tbody>{rows_html}</tbody>
</table>
</details>
"""


def render_html(results: List[dict], metadata: dict) -> str:
    """HTML 模板 — stdlib ``html.escape`` + inline CSS (避免 jinja2 依赖).

    输出 5 段内容 (方案 §1.2):
        1. 执行摘要 (默认 open)
        2. 风险评级分布 (默认折叠)
        3. 资产清单 (默认折叠)
        4. 漏洞列表 (默认折叠)
        5. 凭据命中列表 (默认折叠)

    安全:
        - 所有动态字段走 ``html.escape``, 无 XSS 风险.
        - 凭据字段走 ``mask_credential``, 不显示明文.
        - ``<!DOCTYPE html>`` + ``<meta charset="UTF-8">`` + ``<html lang="zh-CN">``.
        - self-contained: 无外链 CSS / JS, 浏览器直接打开.

    :param results: ``load_scan_results()`` 的产物.
    :param metadata: dict 含 ``target_range`` / ``operator`` / ``scan_start_time``
                     / ``scan_end_time`` / ``tool``. 缺字段用 ``N/A`` 兜底.
    :return: 完整 HTML 字符串 (含 DOCTYPE).
    """
    metadata = metadata or {}
    risk_grouped = compute_risk_levels(results)
    risk_counts = {level: len(items) for level, items in risk_grouped.items()}

    # 总数 / 命中 / 漏洞
    # FOUND 状态走 RISK_LEVELS 映射到 HIGH/CRITICAL (CRITICAL=含 rce/remote code 的 FOUND,
    # HIGH=其它 FOUND). 这里 found_count = CRITICAL + HIGH (跟 render_json / render_markdown
    # 对齐). 旧实现 risk_counts.get("FOUND-related", 0) 总是 0 (该 key 不存在), 行为上等同
    # 0 + HIGH + CRITICAL = HIGH + CRITICAL, 但写法误导. v3.0 codereview 清理.
    total_targets = len({f"{r.get('host', '')}:{r.get('port', 0)}" for r in results})
    found_count = risk_counts.get("CRITICAL", 0) + risk_counts.get("HIGH", 0)
    vuln_count = sum(risk_counts.get(lvl, 0) for lvl in ("CRITICAL", "HIGH", "MEDIUM"))
    totals = {
        "total_targets": total_targets,
        "found_count": found_count,
        "vuln_count": vuln_count,
    }

    target_range = metadata.get("target_range", "N/A")
    title = f"DarkHunter 扫描报告 - {target_range}"

    body = "".join([
        _render_section_summary(metadata, totals, risk_counts),
        _render_section_risk_distribution(risk_counts),
        _render_section_assets(results),
        _render_section_vulns(risk_grouped),
        _render_section_credentials(results),
    ])

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>{_HTML_CSS}</style>
</head>
<body>
<h1>{_esc(title)}</h1>
{body}
<hr>
<p style="color:#888; font-size:12px;">
报告生成时间: {_esc(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))} |
DarkHunter v2.1 P0-3 |
报告生成器: tools/report_generator.py
</p>
</body>
</html>
"""


# === JSON / Markdown 渲染 (Phase II agent-B 实装) ===

# JSON schema URL (供下游 jsonschema 库验证, 不强制存在性, 纯 URI sentinel).
JSON_SCHEMA_URI = "https://darkhunter.local/report-v1.json"

# Markdown 模板 — ``string.Template`` 占位符 ``${var}`` 风格 (跟 HTML 的 f-string 不同,
# Template 可读性更好, 不需要转义 { / }), 直接渲染中文 (UTF-8).
# 5 段模板通过 ``_render_*_md()`` 函数逐段拼装, 避免一个巨型 Template 难维护.

_MD_HEADER_TPL = string.Template(
    "# DarkHunter 扫描报告\n"
    "\n"
    "> 生成时间: ${generated_at}  \n"
    "> 操作员: ${operator}  \n"
    "> 目标范围: ${target_range}  \n"
    "> 工具来源: ${tool}\n"
    "\n"
    "---\n"
    "\n"
)


def render_json(results: List[dict], metadata: dict) -> str:
    """JSON 结构化输出 — stdlib ``json.dumps(..., ensure_ascii=False, indent=2)``.

    输出 schema (方案 §2.1 / §二.1):
        ::

            {
                "$schema": "https://darkhunter.local/report-v1.json",
                "version": "1.0",
                "generator": "tools/report_generator.py",
                "metadata": {
                    "scan_start_time": ...,
                    "scan_end_time": ...,
                    "operator": ...,
                    "target_range": ...,
                    "tool": ...,
                },
                "summary": {
                    "total_records": <int>,
                    "total_targets": <int>,
                    "found_count": <int>,
                    "vuln_count": <int>,
                },
                "risk_levels": {
                    "CRITICAL": <count>,
                    "HIGH":     <count>,
                    "MEDIUM":   <count>,
                    "LOW":      <count>,
                    "INFO":     <count>,
                },
                "results": [
                    {
                        "tool": ...,
                        "host": ...,
                        "port": <int>,
                        "protocol": ...,
                        "status": ...,
                        "risk_level": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
                        "detail": ...,
                        "evidence": ... (masked),
                        "timestamp": ...,
                        "source_file": ...,
                    },
                    ...
                ],
            }

    设计要点:
        - **JSON schema**: ``$schema`` 字段用项目内 sentinel URL, 便于下游 jsonschema
          库验证 (verify 阶段可临时装).
        - **确保中文不转义**: ``ensure_ascii=False``, 写盘时 ``encoding="utf-8"``.
        - **evidence 走 mask_credential**: 复用 ``tools.result_writer.mask_credential``
          (跟 HTML / load_scan_results 一致), 防落盘明文二次泄露.
        - **risk_level 字段冗余**: 调用 ``compute_risk_levels()`` 给每条 result 加
          ``risk_level`` 标签, 下游按等级筛选无需重新计算.
        - **异常 raise**: 该函数只序列化, 不静默吞; 异常由主 Agent 接 exit 1.

    :param results: ``load_scan_results()`` 的产物.
    :param metadata: dict 含 ``target_range`` / ``operator`` / ``scan_start_time``
                     / ``scan_end_time`` / ``tool``. 缺字段用 ``N/A`` 兜底.
    :return: 格式化的 JSON 字符串 (含 $schema + 5 段: metadata / summary /
             risk_levels / results + $schema+version+generator 头).
    :raises TypeError: results 含 json 不可序列化对象 (datetime / Path 等) 时抛出.
    :raises ValueError: json 编码失败时 (极少见, 通常由 ensure_ascii 引发).
    """
    metadata = metadata or {}
    risk_grouped = compute_risk_levels(results)

    # 反向索引: record -> risk_level (给每条结果冗余一个标签)
    record_to_level: Dict[int, str] = {}
    for level in RISK_ORDER:
        for rec in risk_grouped.get(level, []):
            record_to_level[id(rec)] = level

    # 序列化 results: evidence / detail 都再过一道 mask_credential (Phase I
    # load_scan_results 只遮蔽 evidence, 不遮蔽 detail; 这里二次保险防泄漏).
    # 满足全局约束 §6 "不记录敏感信息" + 本项目 §2.4 "业务敏感字段走 mask_credential".
    results_serialized: List[dict] = []
    for r in results:
        rec = dict(r)  # 浅拷贝, 不动 caller 的原 list
        for field in ("evidence", "detail"):
            value = rec.get(field, "")
            if value:
                rec[field] = mask_credential(str(value))
        # 补 risk_level 字段
        rec["risk_level"] = record_to_level.get(id(r), "INFO")
        # port 类型规范化 (json 不挑 int, 但 Path 不能序列化, 提前 str)
        if "port" in rec and not isinstance(rec["port"], (int, float)):
            try:
                rec["port"] = int(rec["port"]) if rec["port"] else 0
            except (TypeError, ValueError):
                rec["port"] = 0
        # 删内部字段 (line_no 等只是中间量, 不进入产物)
        rec.pop("line_no", None)
        results_serialized.append(rec)

    # summary
    risk_counts = {level: len(items) for level, items in risk_grouped.items()}
    total_targets = len({f"{r.get('host', '')}:{r.get('port', 0)}" for r in results})
    summary = {
        "total_records": len(results),
        "total_targets": total_targets,
        "found_count": risk_counts.get("CRITICAL", 0) + risk_counts.get("HIGH", 0),
        "vuln_count": sum(risk_counts.get(lvl, 0) for lvl in ("CRITICAL", "HIGH", "MEDIUM")),
        "credential_hits": sum(
            1 for r in results
            if str(r.get("status", "")).upper() == "FOUND"
            and ("密码" in str(r.get("evidence", "")) or "password" in str(r.get("evidence", "")).lower())
        ),
    }

    payload = {
        "$schema": JSON_SCHEMA_URI,
        "version": "1.0",
        "generator": "tools/report_generator.py",
        "metadata": {
            "scan_start_time": metadata.get("scan_start_time", "N/A"),
            "scan_end_time": metadata.get("scan_end_time", "N/A"),
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "operator": metadata.get("operator", os.environ.get("USERNAME") or "unknown"),
            "target_range": metadata.get("target_range", "N/A"),
            "tool": metadata.get("tool", "darkhunter"),
        },
        "summary": summary,
        "risk_levels": {level: risk_counts.get(level, 0) for level in RISK_ORDER},
        "results": results_serialized,
    }

    try:
        return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)
    except (TypeError, ValueError) as e:
        logger.error(f"JSON 序列化失败: {type(e).__name__}: {e}")
        raise


def _render_md_summary(metadata: dict, totals: dict, risk_counts: dict) -> str:
    """段 1: 执行摘要 (Markdown)."""
    scan_start = metadata.get("scan_start_time", "N/A")
    scan_end = metadata.get("scan_end_time", "N/A")
    operator = metadata.get("operator", os.environ.get("USERNAME") or "unknown")
    target_range = metadata.get("target_range", "N/A")
    tool = metadata.get("tool", "darkhunter")

    lines = [
        "## 1. 执行摘要",
        "",
        f"- 扫描时间: {scan_start} ~ {scan_end}",
        f"- 操作员: {operator}",
        f"- 目标范围: {target_range}",
        f"- 工具来源: {tool}",
        "",
        "| 指标 | 数量 |",
        "| --- | --- |",
        f"| 总记录数 | {totals.get('total_records', 0)} |",
        f"| 总目标数 (host:port 去重) | {totals.get('total_targets', 0)} |",
        f"| 命中 (FOUND-related) | {totals.get('found_count', 0)} |",
        f"| 漏洞/异常 (CRITICAL+HIGH+MEDIUM) | {totals.get('vuln_count', 0)} |",
        f"| CRITICAL | {risk_counts.get('CRITICAL', 0)} |",
        f"| HIGH | {risk_counts.get('HIGH', 0)} |",
        f"| MEDIUM | {risk_counts.get('MEDIUM', 0)} |",
        f"| LOW | {risk_counts.get('LOW', 0)} |",
        f"| INFO | {risk_counts.get('INFO', 0)} |",
        f"| 凭据命中 | {totals.get('credential_hits', 0)} |",
        "",
    ]
    return "\n".join(lines)


def _render_md_risk_distribution(risk_counts: dict) -> str:
    """段 2: 风险评级分布 (Markdown 表格)."""
    lines = [
        "## 2. 风险评级分布",
        "",
        "| 等级 | 数量 | 说明 |",
        "| --- | --- | --- |",
    ]
    for level in RISK_ORDER:
        count = risk_counts.get(level, 0)
        desc = RISK_LEVELS[level].get("description", "")  # type: ignore[arg-type]
        lines.append(f"| {level} | {count} | {desc} |")
    lines.append("")
    return "\n".join(lines)


def _render_md_assets(results: List[dict]) -> str:
    """段 3: 资产清单 (Markdown 表格, host:port 去重)."""
    seen: set = set()
    assets: List[Tuple[str, int, str, str]] = []
    for r in results:
        host = str(r.get("host", ""))
        port = r.get("port", 0) if isinstance(r.get("port"), int) else 0
        key = f"{host}:{port}"
        if key in seen or not host:
            continue
        seen.add(key)
        assets.append((
            host,
            port,
            str(r.get("tool", "")),
            str(r.get("status", "")),
        ))
    assets.sort(key=lambda a: (a[0], a[1]))

    lines = [
        f"## 3. 资产清单 ({len(assets)} 条)",
        "",
        "| IP / 主机 | 端口 | 来源工具 | 状态 |",
        "| --- | --- | --- | --- |",
    ]
    if not assets:
        lines.append("| _(无数据)_ | | | |")
    else:
        for host, port, tool, status in assets:
            lines.append(f"| {host} | {port} | {tool} | {status} |")
    lines.append("")
    return "\n".join(lines)


def _render_md_vulns(risk_grouped: Dict[str, List[dict]]) -> str:
    """段 4: 漏洞列表 (Markdown 表格, 按 RISK_ORDER 降序, 同等级按 host 升序).

    detail / evidence 都走 ``mask_credential`` 防落盘明文二次泄露 (跟 JSON 对齐).
    """
    rows: List[List[str]] = []
    counter = 0
    for level in RISK_ORDER:
        items = sorted(risk_grouped.get(level, []), key=lambda r: str(r.get("host", "")))
        for r in items:
            counter += 1
            host = str(r.get("host", ""))
            port = r.get("port", 0) if isinstance(r.get("port"), int) else 0
            target = f"{host}:{port}" if port else host
            tool = str(r.get("tool", ""))
            # detail / evidence 都过 mask_credential 防泄漏
            detail_raw = mask_credential(str(r.get("detail", "")))
            evidence_raw = mask_credential(str(r.get("evidence", "")))
            detail = detail_raw.replace("|", "\\|").replace("\n", " ")
            evidence = evidence_raw.replace("|", "\\|").replace("\n", " ")
            rows.append([str(counter), level, tool, target, detail, evidence])

    lines = [
        f"## 4. 漏洞列表 ({counter} 条)",
        "",
        "| # | 等级 | 来源工具 | 目标 | 详情 | 证据 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    if not rows:
        lines.append("| _(无数据)_ | | | | | |")
    else:
        for r in rows:
            lines.append("| " + " | ".join(r) + " |")
    lines.append("")
    return "\n".join(lines)


def _render_md_credentials(results: List[dict]) -> str:
    """段 5: 凭据命中列表 (Markdown, evidence 走 mask_credential)."""
    cred_rows: List[List[str]] = []
    for r in results:
        status = str(r.get("status", "")).upper()
        evidence_raw = str(r.get("evidence", ""))
        if status == "FOUND" and ("密码" in evidence_raw or "password" in evidence_raw.lower()):
            host = str(r.get("host", ""))
            port = r.get("port", 0) if isinstance(r.get("port"), int) else 0
            target = f"{host}:{port}" if port else host
            tool = str(r.get("tool", ""))
            # markdown 表格内的 | 必须转义, 多行展平
            evidence_safe = evidence_raw.replace("|", "\\|").replace("\n", " ")
            cred_rows.append([target, tool, evidence_safe])

    lines = [
        f"## 5. 凭据命中列表 ({len(cred_rows)} 条, 已遮蔽)",
        "",
        "> 凭据字段均经 ``mask_credential`` 遮蔽, 不显示明文.",
        "",
        "| 目标 | 协议/工具 | 凭据 (已遮蔽) |",
        "| --- | --- | --- |",
    ]
    if not cred_rows:
        lines.append("| _(无凭据命中)_ | | |")
    else:
        for r in cred_rows:
            lines.append("| " + " | ".join(r) + " |")
    lines.append("")
    return "\n".join(lines)


def render_markdown(results: List[dict], metadata: dict) -> str:
    """Markdown 模板 — stdlib ``string.Template`` + GitHub-flavored 表格.

    输出 5 段内容 (方案 §1.2):
        1. 执行摘要 — 表格化指标
        2. 风险评级分布 — 等级 + 数量 + 说明
        3. 资产清单 — host:port 去重, 按网段(简化: host 升序)排序
        4. 漏洞列表 — 按风险等级降序, 同等级按 host 升序, 表格
        5. 凭据命中列表 — 表格, evidence 走 ``mask_credential``

    设计要点:
        - **string.Template**: 头信息 (header 部分) 用 ``${var}`` 占位符,
          段函数直接 f-string 拼 (表格多列, Template 不直观).
        - **GitHub-flavored Markdown**: ``| col | col |`` + ``| --- |`` 风格,
          兼容 GitHub / Gitee / GitLab / Notion / Obsidian.
        - **中文 UTF-8 直出**: 不转义, 跟 HTML 一样走 ``encoding="utf-8"``
          (Windows GBK 环境无 UnicodeEncodeError).
        - **表格内特殊字符**: ``|`` 转义成 ``\\|``, 换行展平成空格, 防止
          Markdown 渲染破坏表格结构.
        - **异常 raise**: 该函数纯渲染, 异常外抛 (主 Agent 接 exit 1).

    :param results: ``load_scan_results()`` 的产物.
    :param metadata: dict 含 ``target_range`` / ``operator`` / ``scan_start_time``
                     / ``scan_end_time`` / ``tool``. 缺字段用 ``N/A`` 兜底.
    :return: 完整 Markdown 字符串 (含标题 + 5 段内容 + footer).
    """
    metadata = metadata or {}
    risk_grouped = compute_risk_levels(results)
    risk_counts = {level: len(items) for level, items in risk_grouped.items()}

    total_targets = len({f"{r.get('host', '')}:{r.get('port', 0)}" for r in results})
    found_count = risk_counts.get("CRITICAL", 0) + risk_counts.get("HIGH", 0)
    vuln_count = sum(risk_counts.get(lvl, 0) for lvl in ("CRITICAL", "HIGH", "MEDIUM"))
    credential_hits = sum(
        1 for r in results
        if str(r.get("status", "")).upper() == "FOUND"
        and ("密码" in str(r.get("evidence", "")) or "password" in str(r.get("evidence", "")).lower())
    )
    totals = {
        "total_records": len(results),
        "total_targets": total_targets,
        "found_count": found_count,
        "vuln_count": vuln_count,
        "credential_hits": credential_hits,
    }

    header = _MD_HEADER_TPL.safe_substitute(
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        operator=str(metadata.get("operator", os.environ.get("USERNAME") or "unknown")),
        target_range=str(metadata.get("target_range", "N/A")),
        tool=str(metadata.get("tool", "darkhunter")),
    )

    body = "\n".join([
        _render_md_summary(metadata, totals, risk_counts),
        _render_md_risk_distribution(risk_counts),
        _render_md_assets(results),
        _render_md_vulns(risk_grouped),
        _render_md_credentials(results),
    ])

    footer = (
        "\n---\n\n"
        f"报告生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  \n"
        "DarkHunter v2.1 P0-3 | 报告生成器: tools/report_generator.py\n"
    )

    return header + body + footer


# === 主入口 ===

def generate_report(results_dir: Path,
                    output_path: Path,
                    fmt: str = "html",
                    metadata: Optional[dict] = None) -> Path:
    """统一入口 (Phase I 只支持 html).

    :param results_dir: 25 CLI 落盘的 TXT 目录 (默认 ``./results/``).
    :param output_path: 报告输出路径.
    :param fmt: ``'html'`` (Phase I) / ``'json'`` / ``'md'`` (Phase II).
    :param metadata: dict 含 ``scan_start_time`` / ``scan_end_time`` / ``operator``
                     / ``target_range`` / ``tool``. 缺字段用 ``N/A`` 兜底.
    :return: 实际写入的 ``Path`` (跟 ``output_path`` 一致, 便于调用方验证).
    :raises ValueError: ``fmt`` 不是 ``html`` / ``json`` / ``md`` 之一.
    :raises NotImplementedError: ``fmt='json'`` 或 ``fmt='md'`` (Phase II 未实装).
    :raises OSError: 落盘失败 (记录日志后抛出, 调用方接 exit 1).
    """
    fmt_normalized = (fmt or "html").lower().strip()
    if fmt_normalized not in ("html", "json", "md"):
        raise ValueError(
            f"fmt must be html|json|md, got {fmt!r}"
        )

    metadata = metadata or {}
    # 默认 metadata 兜底
    metadata.setdefault("scan_start_time", "N/A")
    metadata.setdefault("scan_end_time", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    metadata.setdefault("operator", os.environ.get("USERNAME") or os.environ.get("USER") or "unknown")
    metadata.setdefault("target_range", "N/A")
    metadata.setdefault("tool", "darkhunter")

    # 读落盘 → 渲染 → 写盘
    results = load_scan_results(results_dir)

    if fmt_normalized == "html":
        content = render_html(results, metadata)
    elif fmt_normalized == "json":
        # Phase II (agent-B) 实装, Phase I 占位
        content = render_json(results, metadata)
    elif fmt_normalized == "md":
        # Phase II (agent-B) 实装, Phase I 占位
        content = render_markdown(results, metadata)
    else:
        # 不应到达 (上面已校验)
        raise ValueError(f"fmt must be html|json|md, got {fmt!r}")  # pragma: no cover

    # 落盘 (Phase I 只走 utf-8, 不走 result_writer.save_result (单行追加); 这里整体替换)
    output_path = Path(output_path)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        logger.error(f"创建输出目录失败: {output_path.parent}: {type(e).__name__}: {e}")
        raise

    try:
        output_path.write_text(content, encoding="utf-8")
    except OSError as e:
        logger.error(f"写入报告失败: {output_path}: {type(e).__name__}: {e}")
        raise

    logger.info(
        f"generate_report: fmt={fmt_normalized} results={len(results)} → {output_path} "
        f"({len(content)} bytes)"
    )
    return output_path


def build_parser() -> argparse.ArgumentParser:
    """构造 ``report`` CLI 参数解析器.

    :return: ``argparse.ArgumentParser`` 实例.
    """
    parser = argparse.ArgumentParser(
        prog="report",
        description="DarkHunter 报告生成器 (汇总 results/*.txt 为 HTML/JSON/MD)",
    )
    parser.add_argument(
        "--results-dir",
        default="./results",
        help="扫描结果目录 (默认 ./results, 读取 *.txt 落盘)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["html", "json", "md"],
        default="html",
        help="报告格式 (默认 html)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="输出路径 (默认 <results-dir>/darkhunter_report_<ts>.<fmt>)",
    )
    parser.add_argument(
        "--target-range",
        default="N/A",
        help="元信息: 目标范围 (默认 N/A)",
    )
    parser.add_argument(
        "--operator",
        default=None,
        help="元信息: 操作员 (默认当前用户)",
    )
    parser.add_argument(
        "--tool",
        default="darkhunter",
        help="元信息: 工具来源 (默认 darkhunter)",
    )
    parser.add_argument(
        "--scan-start-time",
        default="N/A",
        help="元信息: 扫描开始时间 (默认 N/A)",
    )
    parser.add_argument(
        "--scan-end-time",
        default=None,
        help="元信息: 扫描结束时间 (默认当前时间)",
    )
    return parser


def _default_output_path(results_dir: Path, fmt: str) -> Path:
    """根据结果目录和格式生成默认输出路径.

    :param results_dir: 扫描结果目录.
    :param fmt: 目标格式 (html/json/md).
    :return: 默认输出路径.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return results_dir / f"darkhunter_report_{timestamp}.{fmt}"


def main() -> None:
    """``report`` CLI 入口.

    :return: None. 失败时 ``sys.exit(1)``.
    """
    parser = build_parser()
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    output_path = Path(args.output) if args.output else _default_output_path(
        results_dir,
        args.format,
    )
    metadata = {
        "scan_start_time": args.scan_start_time,
        "scan_end_time": args.scan_end_time or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "operator": args.operator or os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
        "target_range": args.target_range,
        "tool": args.tool,
    }

    try:
        written_path = generate_report(
            results_dir=results_dir,
            output_path=output_path,
            fmt=args.format,
            metadata=metadata,
        )
    except Exception as e:
        print(
            f"[report] failed: {type(e).__name__}: {e}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[report] generated: {written_path}")


if __name__ == "__main__":
    main()
