"""@Project : DarkHunter
@File    : webui/api/results.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: GET /api/v1/jobs/{id}/results — 任务结果查询路由.

设计要点:
    - 任务未完成 (PENDING / RUNNING) 返 409 (SPEC §4.1).
    - 已完成任务但 output_file 不存在 → 空 list (避免 500).
    - 输出已走 ``mask_result_evidence`` 遮蔽 (services.result_parser 内部).
    - 不重写分页逻辑, 走纯 list 切片 (Pydantic 模型化由 FastAPI 完成).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request, status

from webui.models.job import JobStatus
from webui.models.result import ResultItem, ScanStatus
from webui.services.job_manager import JobManager
from webui.services.result_parser import parse_cli_output

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["results"])


@router.get(
    "/jobs/{job_id}/results",
    response_model=list,
    summary="任务结果列表 (已 mask 凭据)",
)
async def list_results(
    request: Request,
    job_id: str,
    status_filter: Optional[ScanStatus] = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=500),
) -> list:
    """列出任务命中行 (从 CLI 落盘 TXT 解析 + mask_credential).

    :param request: FastAPI Request.
    :param job_id: 任务 id.
    :param status_filter: ScanStatus 过滤; None = 全部.
    :param page: 1-based 页码 (默认 1).
    :param size: 每页大小 (默认 50, 上限 500).
    :return: ``list[ResultItem]`` 形式 (已 mask).
    :raises HTTPException:
        - 404 (id 不存在)
        - 409 (任务未完成: PENDING / RUNNING)
    """
    manager: Optional[JobManager] = getattr(
        request.app.state, "job_manager", None,
    )
    if manager is None:
        raise HTTPException(status_code=500, detail="JobManager 未初始化")

    record = manager.get(job_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"job not found: {job_id}")

    if record.status in (JobStatus.PENDING, JobStatus.RUNNING):
        raise HTTPException(
            status_code=409,
            detail=f"job 未完成 (status={record.status.value}), 请等任务结束",
        )

    # 解析落盘 TXT
    items: list = []
    if record.output_file:
        txt_path = Path(record.output_file)
        items = parse_cli_output(txt_path, record.tool)

    # 过滤 + 分页
    if status_filter is not None:
        items = [it for it in items if it.status == status_filter]
    start = (page - 1) * size
    return items[start:start + size]