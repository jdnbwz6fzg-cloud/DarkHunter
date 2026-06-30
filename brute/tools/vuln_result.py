#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/vuln_result.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: Web 漏洞扫描的 4 态结果类型 (VulnStatus enum + VulnResult dataclass).

跟 LoginResult 4 态 (SUCCESS/DENIED/UNREACHABLE/ERROR) 区别:
- 爆破:  凭证对错 → SUCCESS/DENIED (布尔, 可继续)
- 漏洞:  漏洞存在性 → FOUND/SUSPECTED/SAFE (3 态 + ERROR, 不是布尔)

4 态精确分类:
- FOUND     : 漏洞确认 (报错回显 / 时间盲注精确触发 / 默认 KEY 命中 / SSRF OOB)
- SUSPECTED : 漏洞疑似 (响应含弱信号但未确认 / 部分 payload 命中 / 反射但已转义)
- SAFE      : 未发现漏洞 (响应正常, 无可疑模式)
- ERROR     : 协议/未知错误 (HTTP 000 / socket.timeout / SSL 等)

12 个 utils (sqli/xss/ssrf/cmdi/ssti/deser/shiro/jwt/upload/authbypass/crypto/sensitive)
全部走 VulnResult 4 态返回, 与 LoginResult 模式对齐 (is_continuable / is_vuln)。
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Optional


class VulnStatus(enum.Enum):
    """漏洞扫描结果状态分类"""
    FOUND = "found"             # 漏洞确认
    SUSPECTED = "suspected"     # 漏洞疑似 (弱信号, 待人工 review)
    SAFE = "safe"               # 未发现漏洞
    ERROR = "error"             # 网络/协议错误


@dataclass
class VulnResult:
    """漏洞扫描的统一返回类型 (web_vuln_scan 12 个 utils 共用).

    :param status: 4 态之一
    :param vuln_type: 漏洞类型 (sql / xss / ssrf / cmdi / ssti / deser / shiro /
                      jwt / upload / authbypass / crypto / sensitive)
    :param url: 检测目标 URL
    :param payload: 触发的 payload (留空 = 未实际发 payload, 例如认证绕过)
    :param evidence: 命中证据 (报错关键字 / 时间差 / 默认 KEY 等, 空 = 无)
    :param response_size: 响应体大小 (字节)
    :param response_status: HTTP 状态码 (0 = 协议错未拿到响应)
    :param error_msg: 错误信息 (仅 ERROR 态有)
    """
    status: VulnStatus
    vuln_type: str = ""
    url: str = ""
    payload: str = ""
    evidence: str = ""
    response_size: int = 0
    response_status: int = 0
    error_msg: Optional[str] = None

    @property
    def is_continuable(self) -> bool:
        """是否计入连续错误计数 (与 LoginResult 对齐, 只有 ERROR 计入)."""
        return self.status is VulnStatus.ERROR

    @property
    def is_vuln(self) -> bool:
        """是否漏洞命中 (FOUND 或 SUSPECTED 都算, 用于统计和落盘)."""
        return self.status in (VulnStatus.FOUND, VulnStatus.SUSPECTED)