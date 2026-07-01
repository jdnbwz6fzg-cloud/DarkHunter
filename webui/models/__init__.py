"""@Project : DarkHunter
@File    : webui/models/__init__.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI Pydantic schemas 聚合 re-export.

设计要点:
    - 一次性 import 触发 webui.models.{job,result,tool} 的 schema 定义装载,
      上层 (api/ ws/ services/ templates/) 直接 ``from webui.models import ...`` 即可.
    - BATCH1_TOOLS 暴露给 app.py ``GET /api/v1/tools`` 路由用.
"""

from __future__ import annotations

from .job import JobCreate, JobResponse, JobStatus, JobSummary, ProgressEvent
from .result import ResultItem, ScanStatus
from .tool import BATCH1_TOOLS, ToolMetadata, ToolParam

__all__ = [
    # job
    "JobCreate",
    "JobResponse",
    "JobStatus",
    "JobSummary",
    "ProgressEvent",
    # result
    "ResultItem",
    "ScanStatus",
    # tool
    "BATCH1_TOOLS",
    "ToolMetadata",
    "ToolParam",
]