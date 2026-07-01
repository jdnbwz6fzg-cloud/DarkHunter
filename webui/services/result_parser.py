"""@Project : DarkHunter
@File    : webui/services/result_parser.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: CLI 落盘 TXT → list[ResultItem] 启发式解析.

设计要点:
    - 批次 1 的 4 个 recon 工具 (scan-host / scan-port / scan-fingerprint / scan-dir)
      落盘格式略有差异, 本模块走按 tool 分发的正则匹配 + 通用 fallback.
    - 解析出的 ResultItem 立刻走 ``mask_result_evidence`` 遮蔽 (开发规范 §2.4).
    - 解析失败 / 不命中正则的行不丢弃, 兜底 ``ResultItem(status=NOT_FOUND, detail=<原行>)``
      让前端仍能看到原始证据 (开发规范 §2.5: NOT_FOUND 不计入 error_count).
    - 不重写 4 态语义, 直接用 ``webui.models.result.ScanStatus`` (开发规范 §2.5).
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional

from webui.models.result import ResultItem, ScanStatus
from webui.services.credential_mask import mask_result_evidence


# === 按 tool 分发的正则 (host 必抓, port 可选) ===

# scan-port: "[+] 192.168.88.66:22 hit (service: OpenSSH version: 8.2)"  / "[+] 192.168.88.66:80"
_RE_SCAN_PORT = re.compile(
    r"^\[\+\]\s+(?P<host>\S+):(?P<port>\d+)(?:\s+hit(?:\s*\(.*\))?)?(?:\s+(?P<detail>.+))?$"
)
# scan-host: "[+] 192.168.88.66 alive (tcp:80)"  / "[+] 192.168.88.1 alive"
_RE_SCAN_HOST = re.compile(
    r"^\[\+\]\s+(?P<host>\S+)\s+alive(?:\s*\((?P<detail>[^)]+)\))?$"
)
# scan-fingerprint: "[+] http://192.168.88.66 CMS detected: Apache httpd 2.4.49"
_RE_SCAN_FINGERPRINT = re.compile(
    r"^\[\+\]\s+(?P<host>\S+)\s+CMS detected:\s+(?P<detail>.+)$"
)
# scan-dir: "[+] http://192.168.88.66/admin -> 200 (len=1234)"
_RE_SCAN_DIR = re.compile(
    r"^\[\+\]\s+(?P<host>\S+)(?P<path>\S+)\s+->\s+(?P<status_code>\d+)(?:\s+\((?P<detail>[^)]+)\))?$"
)

# 暴力破解 (Phase 1 不打, 留 Phase 3): "192.168.88.66:22 用户名:root 密码:ro***t"
# 这种行被 [+] 之外格式落盘; 走通用 fallback 透传原文.

_PARSERS: dict = {
    "scan-port": _RE_SCAN_PORT,
    "scan-host": _RE_SCAN_HOST,
    "scan-fingerprint": _RE_SCAN_FINGERPRINT,
    "scan-dir": _RE_SCAN_DIR,
}


def parse_cli_output(
    txt_path: Path,
    tool: str,
    *,
    timestamp: Optional[str] = None,
) -> List[ResultItem]:
    """解析 CLI 落盘 TXT 文件 → list[ResultItem] (已 mask 凭据).

    :param txt_path: CLI 工具 ``--output`` 指定的 TXT 路径; 不存在返空 list.
    :param tool: 子工具名, 用于选正则; 未知工具走通用 fallback (整行作 detail).
    :param timestamp: 注入到每条 ``ResultItem.timestamp`` 字段; None = 用解析时刻 UTC.
    :return: 解析结果列表, 每条都已走 ``mask_result_evidence``.
    """
    if not txt_path.exists():
        return []

    ts = timestamp or _now_iso()
    parser = _PARSERS.get(tool)

    items: List[ResultItem] = []
    try:
        with txt_path.open("r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.rstrip("\r\n")
                if not line.strip():
                    continue
                item = _parse_line(line, tool, parser, ts)
                items.append(mask_result_evidence(item))
    except OSError:
        # 落盘文件读失败 (可能被另一进程 truncate) — 不阻断, 返已解析部分.
        return items
    return items


def parse_cli_line(
    line: str,
    tool: str,
    *,
    timestamp: Optional[str] = None,
) -> ResultItem:
    """解析单行 (供 ProcessRunner.on_log 实时调用).

    :param line: 单行 stdout / 日志内容 (不含换行).
    :param tool: 子工具名.
    :param timestamp: 注入时间戳; None = 解析时刻 UTC.
    :return: 单条 ``ResultItem`` (已 mask).
    """
    ts = timestamp or _now_iso()
    parser = _PARSERS.get(tool)
    item = _parse_line(line, tool, parser, ts)
    return mask_result_evidence(item)


def _parse_line(
    line: str,
    tool: str,
    parser: Optional["re.Pattern[str]"],
    timestamp: str,
) -> ResultItem:
    """单行解析: 命中正则 → 结构化; 未命中 → 通用 fallback (整行作 detail).

    :param line: 已去换行的单行内容.
    :param tool: 子工具名 (影响 fallback detail 文本).
    :param parser: 工具对应正则; None = 走 fallback.
    :param timestamp: 注入时间戳.
    :return: 未 mask 的 ``ResultItem`` (mask 在上层统一做).
    """
    if parser is not None:
        m = parser.match(line)
        if m:
            return _build_item_from_match(tool, m, timestamp)
    # 通用 fallback: 整行作 detail, 状态 NOT_FOUND (不计入 error_count).
    return ResultItem(
        tool=tool,
        host="",
        port=None,
        status=ScanStatus.NOT_FOUND,
        detail=line,
        evidence="",
        timestamp=timestamp,
    )


def _build_item_from_match(
    tool: str,
    m: "re.Match[str]",
    timestamp: str,
) -> ResultItem:
    """根据 tool 名从 ``re.Match`` 构造 ``ResultItem``.

    :param tool: 子工具名 (决定 host / port / detail / evidence 取值).
    :param m: 正则 match 对象.
    :param timestamp: 注入时间戳.
    :return: 未 mask 的 ``ResultItem``.
    """
    gd = m.groupdict()
    if tool == "scan-port":
        return ResultItem(
            tool=tool,
            host=gd.get("host", ""),
            port=int(gd["port"]) if gd.get("port") else None,
            status=ScanStatus.FOUND,
            detail=gd.get("detail") or "",
            evidence="",
            timestamp=timestamp,
        )
    if tool == "scan-host":
        return ResultItem(
            tool=tool,
            host=gd.get("host", ""),
            port=None,
            status=ScanStatus.FOUND,
            detail=gd.get("detail") or "alive",
            evidence="",
            timestamp=timestamp,
        )
    if tool == "scan-fingerprint":
        return ResultItem(
            tool=tool,
            host=gd.get("host", ""),
            port=None,
            status=ScanStatus.FOUND,
            detail=gd.get("detail", ""),
            evidence="",
            timestamp=timestamp,
        )
    if tool == "scan-dir":
        # 命中状态码 2xx/3xx 算 FOUND, 4xx 算 DENIED, 5xx 算 ERROR
        try:
            code = int(gd.get("status_code", "0"))
        except ValueError:
            code = 0
        if 200 <= code < 400:
            status = ScanStatus.FOUND
        elif 400 <= code < 500:
            status = ScanStatus.DENIED
        elif code >= 500:
            status = ScanStatus.ERROR
        else:
            status = ScanStatus.NOT_FOUND
        return ResultItem(
            tool=tool,
            host=gd.get("host", ""),
            port=None,
            status=status,
            detail=gd.get("detail") or f"HTTP {code}",
            evidence=f"{gd.get('path', '')} -> {code}",
            timestamp=timestamp,
        )
    # 兜底 (理论上 _PARSERS 已覆盖, 防御性)
    return ResultItem(
        tool=tool,
        host=gd.get("host", ""),
        port=None,
        status=ScanStatus.NOT_FOUND,
        detail=line_for_match(m),
        evidence="",
        timestamp=timestamp,
    )


def _now_iso() -> str:
    """返回 UTC ISO 8601 时间戳字符串 (秒级精度).

    :return: 形如 ``2026-07-01T12:34:56`` 的字符串.
    """
    return datetime.utcnow().replace(microsecond=0).isoformat()


# === 给上层用的回调类型 ===
# (避免引入额外依赖 / 类型; Callable[[str], None] 足够).
LogCallback = Callable[[str], None]