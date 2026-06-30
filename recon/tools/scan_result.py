#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Unified scan result type (host alive / port open / URL exists / sub resolved).

Sibling of login_result but with different semantics: scanning has no
SUCCESS/DENIED — only FOUND (hit) / NOT_FOUND (target reachable but no
response) / UNREACHABLE / ERROR.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Optional


class ScanStatus(enum.Enum):
    """4-state scan result enum."""
    FOUND = "found"            # 命中 (主机存活/端口开放/URL 存在/子域解析成功)
    NOT_FOUND = "not_found"    # 未命中 (网络通但目标无响应, 如 404/closed)
    UNREACHABLE = "unreachable"  # 网络层错误 (socket.timeout / ConnectionRefusedError / OSError)
    ERROR = "error"             # 协议错 / 未知异常 (计入 error_count)


@dataclass
class ScanResult:
    """Single scan result (shared by all scan_* tools; breaks reverse deps)."""
    status: ScanStatus
    target: Optional[str] = None      # 具体目标 (用于日志 / 落盘)
    detail: Optional[str] = None     # 命中时附加信息 (端口号 / HTTP 状态码 / 解析 IP)
    error_msg: Optional[str] = None  # 错误描述 (UNREACHABLE/ERROR 用)
    evidence: Optional[str] = None   # 证据 (str 跟 VulnResult 对齐, P0-1 unauth 容器列表等
                                      # 复杂结构由 caller 走 json.dumps 序列化; 落盘 / 报告
                                      # 统一当 str 处理; 默认 None 保持向后兼容)

    @property
    def is_continuable(self) -> bool:
        """Whether to count toward consecutive-error total.
        Only ERROR counts; UNREACHABLE / NOT_FOUND do not.
        """
        return self.status is ScanStatus.ERROR

    @property
    def is_found(self) -> bool:
        """Whether the probe succeeded."""
        return self.status is ScanStatus.FOUND