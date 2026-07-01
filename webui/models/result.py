"""@Project : DarkHunter
@File    : webui/models/result.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 扫描结果行 Pydantic schema + 4/6 态枚举.

设计要点:
    - ScanStatus 扩展自开发规范 §2.5 的 4 态 (FOUND / SUCCESS / NOT_FOUND / DENIED / UNREACHABLE / ERROR),
      把 FOUND + SUCCESS 当"命中"语义合并, NOT_FOUND + DENIED 当"未命中", UNREACHABLE 网络错, ERROR 协议错.
    - 复用项目 ``recon.tools.scan_result.ScanStatus`` 4 态语义, 但**不直接 import** 以免循环依赖;
      字段值 (大写字符串) 对齐, services 层做 enum 互转.
    - ResultItem.evidence 已经 ``tools.result_writer.mask_credential`` 遮蔽,
      避免 web 端泄露密码 / token.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel


class ScanStatus(str, Enum):
    """复用项目 4 态语义 (开发规范 §2.5).

    :cvar FOUND: 命中 (端口开放 / 子域存在 / 目录存在).
    :cvar SUCCESS: 登录成功 (brute 工具用).
    :cvar NOT_FOUND: 名字解析失败 / 目录 404.
    :cvar DENIED: 登录被拒 / 端口 filtered.
    :cvar UNREACHABLE: 网络层错 (目标不通 / 代理挂); **不计入 error_count**.
    :cvar ERROR: 协议错 / 未知异常; 计入 error_count.
    """

    FOUND = "FOUND"
    SUCCESS = "SUCCESS"
    NOT_FOUND = "NOT_FOUND"
    DENIED = "DENIED"
    UNREACHABLE = "UNREACHABLE"
    ERROR = "ERROR"


class ResultItem(BaseModel):
    """结果行 (从 CLI 落盘 TXT 由 services.result_parser 解析).

    :param tool: 子工具名, 例 ``'scan-port'``.
    :param host: 目标主机 (IP / 域名 / URL).
    :param port: 端口; brute / port-scan 用, 非端口扫描类 (scan-host / scan-dir) 为 None.
    :param status: 本行的 ScanStatus.
    :param detail: 命中详情, 例 ``'Apache httpd 2.4.49'`` / ``'admin:admin123'``; 已 mask.
    :param evidence: 命中证据 (响应头 / body 摘要 / CVE); 已 mask.
    :param timestamp: 行产生时间 (ISO 8601 str, 跟 CLI 落盘格式对齐).
    """

    tool: str
    host: str
    port: Optional[int] = None
    status: ScanStatus
    detail: str = ""
    evidence: str = ""
    timestamp: str