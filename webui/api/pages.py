"""@Project : DarkHunter
@File    : webui/api/pages.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: HTML 页面路由 (Jinja2 模板渲染) — agent-C 批次 1 前端层.

设计要点:
    - 6 个 GET 路由: ``/`` 首页 / ``/jobs`` 列表 / ``/jobs/new`` 表单 /
      ``/jobs/{id}`` 详情 / ``/jobs/{id}/results`` 结果 / ``/credentials`` 凭据面板 (Phase 3 stub).
    - 不注册到 ``/api/v1`` 前缀 (HTML 走根路径, 跟 agent-B 的 REST API 隔离).
    - 模板走 ``Jinja2Templates(directory=...)`` + ``TemplateResponse`` (FastAPI 标准).
    - 静态文件走 ``/static/{path:path}`` catchall (避免改 app.py 加 StaticFiles mount);
      限制白名单 ``.css`` / ``.js`` / ``.svg`` 防路径遍历 (开发规范: 边界校验).
    - 不引入 htmx / WS 逻辑 — 模板内 htmx attribute + ``static/js/jobs_ws.js`` 即可.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates

from webui.models.job import JobStatus
from webui.models.tool import BATCH1_TOOLS, ToolMetadata
from webui.services.job_manager import JobManager
from webui.services.credential_mask import mask_argv

logger = logging.getLogger(__name__)

# Jinja2 模板目录: webui/templates/ (跟本文件平级上两级).
_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))

# 静态目录: webui/static/.
_STATIC_DIR = _TEMPLATE_DIR.parent / "static"

# 不挂 /api/v1 前缀 — HTML 页面在根路径.
router = APIRouter(tags=["pages"])


def _get_manager(request: Request) -> Optional[JobManager]:
    """从 ``app.state.job_manager`` 拿 JobManager (lifespan 已挂上).

    :param request: FastAPI Request.
    :return: JobManager 实例或 None (lifespan 未挂时).
    """
    return getattr(request.app.state, "job_manager", None)


def _tool_lookup(name: str) -> Optional[ToolMetadata]:
    """按 CLI 名查 ToolMetadata; 不存在返 None.

    :param name: 工具名 (例 ``'scan-port'``).
    :return: ToolMetadata 或 None.
    """
    for t in BATCH1_TOOLS:
        if t.name == name:
            return t
    return None


def _render(request: Request, template_name: str, **context) -> HTMLResponse:
    """包一层 ``TemplateResponse`` — 注入 ``request`` + 当前年.

    :param request: FastAPI Request (Jinja2 模板靠它生成 URL).
    :param template_name: 模板路径, 例 ``'index.html'`` 或 ``'jobs/list.html'``.
    :param context: 传给模板的额外变量.
    :return: HTMLResponse.
    """
    return templates.TemplateResponse(
        request,
        template_name,
        context,
    )


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
async def page_index(request: Request) -> HTMLResponse:
    """首页 — 4 个 recon 工具卡片 + 状态灯.

    :param request: FastAPI Request.
    :return: HTML 首页.
    """
    manager = _get_manager(request)
    running_count = 0
    if manager is not None:
        running = manager.list_jobs(status=JobStatus.RUNNING, page=1, size=200)
        running_count = len(running)

    return _render(
        request,
        "index.html",
        tools=BATCH1_TOOLS,
        running_count=running_count,
    )


@router.get("/jobs", response_class=HTMLResponse, include_in_schema=False)
async def page_jobs(
    request: Request,
    status_filter: Optional[str] = Query(None, alias="status"),
    tool: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=200),
) -> HTMLResponse:
    """任务列表 — 表格 + status/tool 过滤 + 分页.

    :param request: FastAPI Request.
    :param status_filter: JobStatus 字符串过滤 (PENDING / RUNNING / SUCCESS / FAILED / TIMEOUT).
    :param tool: 工具名过滤.
    :param page: 1-based 页码.
    :param size: 每页大小.
    :return: HTML 列表页.
    """
    manager = _get_manager(request)

    # 把字符串 status 转 JobStatus (非法值忽略, 显示全部).
    status_enum: Optional[JobStatus] = None
    if status_filter:
        try:
            status_enum = JobStatus(status_filter)
        except ValueError:
            status_enum = None

    items = []
    if manager is not None:
        records = manager.list_jobs(
            status=status_enum, tool=tool, page=page, size=size,
        )
        # 把 JobRecord 拍平成模板友好的 dict.
        for r in records:
            items.append({
                "id": r.id,
                "tool": r.tool,
                "status": r.status.value if hasattr(r.status, "value") else str(r.status),
                "created_at": _fmt_dt(r.created_at),
                "finished_at": _fmt_dt(r.finished_at),
                "exit_code": r.exit_code,
            })

    return _render(
        request,
        "jobs/list.html",
        jobs=items,
        status_filter=status_filter or "",
        tool_filter=tool or "",
        tools=BATCH1_TOOLS,
        statuses=[s.value for s in JobStatus],
        page=page,
        size=size,
        # 清空按钮显示控制 (P2 UX batch, 2026-07-02): 只在有终态任务时显示按钮,
        # 避免用户点击 "清空" 后 0 删除的尴尬反馈. 走 JobManager.count_terminal()
        # 公开方法, 走 in-memory 索引全量统计 (size 限制只影响分页, 不影响索引),
        # 4 态过滤一次 O(N).
        terminal_count=(manager.count_terminal() if manager is not None else 0),
    )


@router.get("/jobs/new", response_class=HTMLResponse, include_in_schema=False)
async def page_jobs_new(
    request: Request,
    tool: Optional[str] = Query(None),
) -> HTMLResponse:
    """新建任务表单 — 按 tool 名动态渲染表单字段.

    :param request: FastAPI Request.
    :param tool: 工具名 (例 ``'scan-port'``); None 或非法 → 默认 scan-port (批次 1 最常用).
    :return: HTML 表单页.
    """
    chosen = _tool_lookup(tool) if tool else None
    if chosen is None:
        # 默认走 scan-port; tool 非法也给表单 + 顶部 warning (不抛 404, 保持页面可达).
        chosen = _tool_lookup("scan-port")

    return _render(
        request,
        "jobs/new.html",
        tool=chosen,
        tools=BATCH1_TOOLS,
        tool_warning=(tool is not None and _tool_lookup(tool) is None),
    )


@router.get("/jobs/{job_id}", response_class=HTMLResponse, include_in_schema=False)
async def page_job_detail(request: Request, job_id: str) -> HTMLResponse:
    """单任务详情 — 进度条 + 实时 stdout tail (WS) + 操作按钮.

    :param request: FastAPI Request.
    :param job_id: 任务 id.
    :return: HTML 详情页.
    :raises HTTPException: 404 (任务不存在).
    """
    manager = _get_manager(request)
    if manager is None:
        raise HTTPException(status_code=500, detail="JobManager 未初始化")
    record = manager.get(job_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"job not found: {job_id}")

    payload = {
        "id": record.id,
        "tool": record.tool,
        "args": mask_argv(record.args),
        "status": record.status.value if hasattr(record.status, "value") else str(record.status),
        "created_at": _fmt_dt(record.created_at),
        "started_at": _fmt_dt(record.started_at),
        "finished_at": _fmt_dt(record.finished_at),
        "exit_code": record.exit_code,
        "progress": dict(record.progress) if record.progress else {"completed": 0, "total": 0, "errors": 0},
        "output_file": record.output_file or "",
    }
    return _render(request, "jobs/detail.html", job=payload)


@router.get("/jobs/{job_id}/results", response_class=HTMLResponse, include_in_schema=False)
async def page_job_results(
    request: Request,
    job_id: str,
    status_filter: Optional[str] = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=500),
) -> HTMLResponse:
    """结果表格页 — 命中行 + mask 后凭据显示.

    :param request: FastAPI Request.
    :param job_id: 任务 id.
    :param status_filter: ScanStatus 字符串过滤.
    :param page: 1-based 页码.
    :param size: 每页大小.
    :return: HTML 结果页.
    :raises HTTPException: 404 / 409 (任务不存在 / 未完成).
    """
    from pathlib import Path  # 局部 import 避免循环依赖 (services 引用 models).

    from webui.models.result import ScanStatus
    from webui.services.result_parser import parse_cli_output

    manager = _get_manager(request)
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

    items = []
    if record.output_file:
        items = parse_cli_output(Path(record.output_file), record.tool)

    # 过滤
    if status_filter:
        try:
            sf = ScanStatus(status_filter)
            items = [it for it in items if it.status == sf]
        except ValueError:
            pass

    # 分页
    start = (page - 1) * size
    paged = items[start:start + size]

    # 转模板友好 dict
    rows = [
        {
            "tool": it.tool,
            "host": it.host,
            "port": it.port,
            "status": it.status.value if hasattr(it.status, "value") else str(it.status),
            "detail": it.detail,
            "evidence": it.evidence,
            "timestamp": it.timestamp,
        }
        for it in paged
    ]

    return _render(
        request,
        "results/view.html",
        job_id=job_id,
        rows=rows,
        total=len(items),
        status_filter=status_filter or "",
        page=page,
        size=size,
        statuses=[s.value for s in ScanStatus],
    )


@router.get("/credentials", response_class=HTMLResponse, include_in_schema=False)
async def page_credentials(request: Request) -> HTMLResponse:
    """凭据面板 — 批次 1 stub, 批次 3 接入 brute 工具后实装.

    :param request: FastAPI Request.
    :return: HTML 占位页.
    """
    return _render(request, "credentials/list.html")


# 静态文件白名单 (防路径遍历, 限定常见 web 静态类型).
_STATIC_ALLOWED_EXTS = frozenset({".css", ".js", ".svg", ".png", ".ico"})


@router.get("/static/{file_path:path}", include_in_schema=False)
async def page_static(file_path: str) -> FileResponse:
    """``/static/...`` catchall — 替代 ``app.mount('/static', StaticFiles(...))``,
    因为 agent-A/B 已稳定 app.py 不再改动, 本路由提供最小静态文件服务.

    :param file_path: 相对 ``webui/static/`` 的路径, 例 ``css/main.css`` / ``js/jobs_ws.js``.
    :return: 文件响应.
    :raises HTTPException: 404 (路径不存在 / 越界 / 类型不在白名单).
    """
    # 防御路径遍历: 拒绝绝对路径 / 父级引用 / 隐藏文件.
    if file_path.startswith(("/", "\\")) or ".." in Path(file_path).parts:
        raise HTTPException(status_code=404, detail="static file not found")

    full = (_STATIC_DIR / file_path).resolve()
    try:
        full.relative_to(_STATIC_DIR.resolve())  # 必须仍在 static 目录下
    except ValueError:
        raise HTTPException(status_code=404, detail="static file not found")

    if not full.is_file():
        raise HTTPException(status_code=404, detail="static file not found")

    ext = full.suffix.lower()
    if ext not in _STATIC_ALLOWED_EXTS:
        raise HTTPException(status_code=404, detail="static file type not allowed")

    # MIME 按扩展名推断 (避免引入 mimetypes).
    mime = {
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".ico": "image/x-icon",
    }.get(ext, "application/octet-stream")

    return FileResponse(str(full), media_type=mime)


# === 工具函数 ===

def _fmt_dt(value) -> str:
    """datetime → 短字符串 (ISO 8601 秒级); None → ``-``.

    :param value: datetime 或 None.
    :return: 形如 ``2026-07-01 12:34:56`` 或 ``-``.
    """
    if value is None:
        return "-"
    try:
        return value.strftime("%Y-%m-%d %H:%M:%S")
    except AttributeError:
        return str(value)
