"""@Project : DarkHunter
@File    : webui/api/__init__.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI REST + HTML 路由聚合.

设计要点:
    - ``register_routers(app)`` 由 ``app.py`` 调用, 一行注册 4 个 APIRouter
      (jobs / results / tools + agent-C 追加的 pages HTML 路由).
    - WebSocket 路由不在此处, 走 ``ws/jobs.py::ws_jobs_route`` + app.add_api_websocket_route.
    - 路由前缀 ``/api/v1``, tags 用于 OpenAPI 分组; pages 路由在根路径 (HTML 页面).
"""

from __future__ import annotations

from fastapi import FastAPI

from webui.api.jobs import router as jobs_router
from webui.api.pages import router as pages_router
from webui.api.results import router as results_router
from webui.api.tools import router as tools_router


def register_routers(app: FastAPI) -> None:
    """把 jobs / results / tools + pages 4 个 APIRouter 挂到 ``app``.

    :param app: FastAPI 实例.
    :return: 无.
    """
    app.include_router(jobs_router)
    app.include_router(results_router)
    app.include_router(tools_router)
    # agent-C: HTML 页面路由 (首页 / 列表 / 详情 / 表单 / 结果 / 凭据 stub).
    app.include_router(pages_router)


__all__ = ["register_routers"]