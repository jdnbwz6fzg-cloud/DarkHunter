"""@Project : DarkHunter
@File    : webui/app.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI FastAPI 入口 (console_script: darkhunter-webui).

设计要点:
    - 工厂模式 ``create_app`` 让 ``verify_webui_startup.py`` 可注入任意 config 而不依赖真实 argv.
    - 路由仅暴露批次 1 必需: ``/health`` (健康) + 由 ``api/`` 子模块注册 4 个 REST
      端点 + ``ws/jobs`` 1 个 WebSocket 端点; 模板由 agent-C 追加.
    - 鉴权走可选 Bearer Token middleware (默认关, --token 启用后强制);
      不引入依赖, 用 FastAPI 自带 ``@app.middleware('http')``.
    - 任务并发上限 ``max_concurrent`` 由 ``app.state.config`` 暴露给 services.job_manager
      走 ``asyncio.Semaphore`` (实现由 services.job_manager 补).
    - ``app.state.job_manager`` 是全局 JobManager 单例 (lifespan 创建 + 销毁).
"""

from __future__ import annotations

import argparse
import logging
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from webui.api import register_routers
from webui.api.pages import templates
from webui.config import WebUIConfig
from webui.models.tool import BATCH1_TOOLS
from webui.services.job_manager import JobManager
from webui.ws.jobs import ws_jobs_route

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """FastAPI lifespan — 启动建 jobs-dir + 初始化 JobManager, 关闭清理.

    :param app: FastAPI 实例.
    :yields: 控制权交给 uvicorn (应用处理请求).
    """
    config: WebUIConfig = app.state.config
    try:
        config.jobs_dir_path.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        # 开发规范 §1.3: 资源清理失败走 logger.debug 而非 swallow
        logger.debug("jobs_dir 创建失败 (可能权限不足): %s: %s", type(e).__name__, e)
        raise
    # JobManager 已在 create_app 阶段 new; lifespan 启动期做 startup (扫 jobs_dir + 标孤儿).
    manager: JobManager = app.state.job_manager
    try:
        await manager.startup()
    except Exception as e:
        logger.error("JobManager.startup 失败: %s: %s", type(e).__name__, e)
        raise
    logger.info(
        "WebUI started: host=%s port=%d jobs_dir=%s max_concurrent=%d",
        config.host,
        config.port,
        config.jobs_dir_path,
        config.max_concurrent,
    )
    try:
        yield
    finally:
        try:
            await manager.shutdown()
        except Exception as e:
            logger.debug("JobManager.shutdown 失败: %s: %s", type(e).__name__, e)
        logger.info("WebUI stopped")


def create_app(config: WebUIConfig | None = None) -> FastAPI:
    """工厂模式构造 FastAPI app (便于测试注入 config).

    :param config: ``WebUIConfig``; None = 走 ``WebUIConfig.from_argv()`` 解析真实 sys.argv.
    :return: 装配好的 FastAPI 实例 (含 /health + /api/v1/{jobs,results,tools} + ws/jobs/{id} +
        可选鉴权 middleware + app.state.job_manager 单例).
    """
    cfg = config or WebUIConfig.from_argv()
    app = FastAPI(
        title="DarkHunter WebUI",
        description="浏览器触发扫描 + 实时进度 + 结果展示 (批次 1: 4 recon 工具)",
        version="3.1.0",
        lifespan=lifespan,
    )
    app.state.config = cfg
    # JobManager 单例 (lifespan.startup 内调 startup(); shutdown 内 cleanup)
    app.state.job_manager = JobManager(cfg)

    # 可选 Bearer Token 鉴权 (--token 启用后强制, /health 仍可匿名访问)
    if cfg.auth_token:

        @app.middleware("http")
        async def verify_token(request, call_next):
            """所有请求校验 ``Authorization: Bearer <token>``; 不匹配返 401."""
            expected = "Bearer " + cfg.auth_token  # type: ignore[operator]
            if request.headers.get("Authorization") != expected:
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)
            return await call_next(request)

    @app.get("/health")
    async def health():
        """健康检查 — 永远匿名可访问, 用于 Docker / k8s readinessProbe.

        :return: ``{status, version, tools}`` 固定键 JSON.
        """
        return {"status": "ok", "version": "3.1.0", "tools": len(BATCH1_TOOLS)}

    # 注册 REST 路由 (jobs / results / tools)
    register_routers(app)
    # 注册 WebSocket 路由 (/ws/jobs/{id})
    app.add_api_websocket_route("/ws/jobs/{id}", ws_jobs_route)

    # Bug #16: HTML 路由 404 兜底 → 渲染 errors/404.html 而非 raw JSON.
    # JSON 客户端 (curl / API caller) 仍走标准 JSON 响应, 通过 Accept 头区分.
    @app.exception_handler(StarletteHTTPException)
    async def _html_404_handler(request: Request, exc: StarletteHTTPException) -> object:
        accept = request.headers.get("accept", "")
        # 浏览器或 text/html 客户端 → 返 HTML 404 页
        if "text/html" in accept and exc.status_code == 404:
            return templates.TemplateResponse(
                request,
                "errors/404.html",
                {"path": request.url.path},
                status_code=404,
            )
        # 其余 (curl / API / 其它 4xx/5xx) → 返 JSON
        return JSONResponse(
            {"detail": exc.detail},
            status_code=exc.status_code,
        )

    return app


def main() -> None:
    """``darkhunter-webui`` console_script 入口 — 解析 CLI flag + 启动 uvicorn.

    与 ``WebUIConfig.from_argv`` 重复解析参数是有意的: main 拿 flag 后,
    仍走 ``create_app`` 工厂保持单一构造路径 (便于 agent-B 测试覆盖).
    """
    parser = argparse.ArgumentParser(
        prog="darkhunter-webui",
        description="DarkHunter WebUI 控制台 (批次 1: 4 个 recon 工具)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址 (默认 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="端口 (默认 8765)")
    parser.add_argument("--token", default=None, help="鉴权 Bearer Token (启用后强制)")
    parser.add_argument("--jobs-dir", default="./data/webui_jobs/", help="任务状态持久化目录")
    parser.add_argument("--max-concurrent", type=int, default=3, help="最大并发任务数")
    parser.add_argument("--reload", action="store_true", help="uvicorn 开发模式 (代码改动自动重启)")
    args = parser.parse_args()

    cfg = WebUIConfig(
        host=args.host,
        port=args.port,
        auth_token=args.token,
        jobs_dir=args.jobs_dir,
        max_concurrent=args.max_concurrent,
    )
    app = create_app(cfg)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info", reload=args.reload)


if __name__ == "__main__":
    main()