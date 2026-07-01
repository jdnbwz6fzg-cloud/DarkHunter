"""@Project : DarkHunter
@File    : webui/api/jobs.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 任务生命周期 REST 路由.

设计要点:
    - POST /api/v1/jobs → JobCreate 入参 → 201 JobResponse / 422 / 400 / 409.
    - GET  /api/v1/jobs → query status / tool / page / size → 200 list[JobSummary].
    - GET  /api/v1/jobs/{id} → 200 JobResponse / 404.
    - 通过 ``request.app.state.job_manager`` 取全局 JobManager (FastAPI 惯例).
    - 不在 router 内部抛裸 ValueError, 走 HTTPException 映射 (400 / 404 / 409).
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request, status

from webui.models.job import (
    JobCreate,
    JobResponse,
    JobStatus,
    JobSummary,
)
from webui.services.job_manager import JobManager, to_job_response, to_job_summary

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["jobs"])


def _get_manager(request: Request) -> JobManager:
    """从 ``app.state.job_manager`` 拿 JobManager (lifespan 已挂上).

    :param request: FastAPI Request.
    :return: JobManager 实例.
    :raises HTTPException: 500 (lifespan 未挂或被 OOM).
    """
    manager: Optional[JobManager] = getattr(request.app.state, "job_manager", None)
    if manager is None:
        raise HTTPException(status_code=500, detail="JobManager 未初始化")
    return manager


@router.post(
    "/jobs",
    response_model=JobResponse,
    status_code=status.HTTP_201_CREATED,
    summary="启动新任务",
)
async def create_job(request: Request, payload: JobCreate) -> JobResponse:
    """启动一个新任务 (异步, 不等待子进程完成).

    :param request: FastAPI Request.
    :param payload: ``JobCreate`` (tool + args).
    :return: ``JobResponse`` (status 已翻 RUNNING, 字段含 started_at / exit_code=None).
    :raises HTTPException:
        - 422: Pydantic 自动校验 (tool 空 / 超过 64 字符 / args 非字符串).
        - 400: tool 不在批次 1 注册表 / args 含非字符串.
        - 500: JobManager 未初始化 (lifespan 未挂).
    """
    manager = _get_manager(request)
    try:
        record = await manager.create(payload.tool, list(payload.args))
    except ValueError as e:
        # tool 不在白名单 / 参数非法
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))

    return JobResponse(**to_job_response(record))


@router.get(
    "/jobs",
    response_model=list,
    summary="任务列表 (分页 + 过滤)",
)
async def list_jobs(
    request: Request,
    status_filter: Optional[JobStatus] = Query(None, alias="status"),
    tool: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=200),
) -> list:
    """分页列出任务 (按 created_at 降序).

    :param request: FastAPI Request.
    :param status_filter: 状态过滤; None = 全部.
    :param tool: 工具名过滤; None = 全部.
    :param page: 1-based 页码 (默认 1).
    :param size: 每页大小 (默认 20, 上限 200).
    :return: ``list[JobSummary]`` 形式 (dict 列表, Pydantic 模型化由 FastAPI 完成).
    :raises HTTPException: 422 (status 取值非法 — 由 Pydantic Query 校验).
    """
    manager = _get_manager(request)
    items = manager.list_jobs(
        status=status_filter, tool=tool, page=page, size=size,
    )
    return [to_job_summary(r) for r in items]


@router.get(
    "/jobs/{job_id}",
    response_model=JobResponse,
    summary="单任务详情",
)
async def get_job(request: Request, job_id: str) -> JobResponse:
    """按 id 查任务.

    :param request: FastAPI Request.
    :param job_id: UUID4 hex.
    :return: ``JobResponse``.
    :raises HTTPException: 404 (id 不存在).
    """
    manager = _get_manager(request)
    record = manager.get(job_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"job not found: {job_id}")
    return JobResponse(**to_job_response(record))