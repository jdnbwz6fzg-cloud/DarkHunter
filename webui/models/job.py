"""@Project : DarkHunter
@File    : webui/models/job.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI 任务相关 Pydantic schemas.

设计要点:
    - JobStatus 5 态 (PENDING / RUNNING / SUCCESS / FAILED / TIMEOUT) 扩展自项目 4 态 ScanStatus
      (开发规范 §2.5); TIMEOUT Phase 1 不实现, 留 P2.
    - JobCreate 是 POST /api/v1/jobs 入参; ``args`` 透传给子工具 argv,
      校验在 services.job_manager 层做 (白名单 + 子工具 build_parser 二次校验).
    - JobResponse 是 GET /api/v1/jobs/{id} 出参; ``progress`` 是 dict 让前端 HTMX
      灵活展示 {completed, total, errors} 等键.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    """任务生命周期 7 态 (扩展自 5 态加 CANCELLING / CANCELLED).

    :cvar PENDING: 已创建, 子进程未启动.
    :cvar RUNNING: 子进程在跑, 正在流式推送 progress.
    :cvar SUCCESS: 退出码 0.
    :cvar FAILED: 退出码非 0 (含 130 = Ctrl+C 强杀).
    :cvar TIMEOUT: 超时强杀 (Phase 1 不实现, 留 P2).
    :cvar CANCELLING: 已请求停止, 子进程 SIGTERM 中 (中间态).
    :cvar CANCELLED: 子进程已 kill (用户主动取消).
    """

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLING = "CANCELLING"
    CANCELLED = "CANCELLED"


class JobCreate(BaseModel):
    """POST /api/v1/jobs 入参.

    :param tool: 子工具 CLI 名, 例 ``'scan-port'``; 必填 1-64 字符.
    :param args: 透传给子工具的 argv 列表, 例 ``['-H', '88.66', '--top', '100']``;
        默认空列表. 校验在 services 层调子工具 build_parser 二次过.
    """

    tool: str = Field(..., min_length=1, max_length=64)
    args: List[str] = Field(default_factory=list)


class JobResponse(BaseModel):
    """GET /api/v1/jobs/{id} 出参 — 任务完整快照.

    :param id: UUID4 hex (str), 由 services.job_manager 分配.
    :param tool: 子工具名.
    :param args: 透传给子工具的 argv.
    :param status: 当前 JobStatus.
    :param created_at: 任务创建时间 (UTC, ISO 8601).
    :param started_at: 子进程启动时间; PENDING 时为 None.
    :param finished_at: 子进程退出时间; 未结束时为 None.
    :param exit_code: 子进程退出码; 未结束时为 None.
    :param progress: 进度 dict, 例 ``{'completed': 50, 'total': 100, 'errors': 0}``.
    :param output_file: 落盘 TXT 路径 (从 --output 提取); 无则 None.
    """

    id: str
    tool: str
    args: List[str]
    status: JobStatus
    created_at: datetime
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    exit_code: Optional[int] = None
    progress: Optional[dict] = None
    output_file: Optional[str] = None


class JobSummary(BaseModel):
    """GET /api/v1/jobs 列表项 (轻量, 排除 progress / args 等大字段)."""

    id: str
    tool: str
    status: JobStatus
    created_at: datetime
    finished_at: Optional[datetime] = None


class ProgressEvent(BaseModel):
    """WebSocket /ws/jobs/{id} 单条帧.

    :param type: 事件类型, 例 ``'progress'`` / ``'log'`` / ``'done'`` / ``'error'``.
    :param timestamp: 帧产生时间.
    :param data: 事件负载 dict; 形状由 type 决定 (见 services.process_runner 注释).
    """

    type: str
    timestamp: datetime
    data: dict