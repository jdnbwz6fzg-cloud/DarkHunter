"""@Project : DarkHunter
@File    : webui/app.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI FastAPI 入口 (console_script: darkhunter-webui).

设计要点:
    - 工厂模式 ``create_app`` 让 ``verify_webui_startup.py`` 可注入任意 config 而不依赖真实 argv.
    - 路由仅暴露批次 1 必需: ``/health`` (健康) + 由 ``api/`` 子模块注册 4 个 REST
      端点 + ``ws/jobs`` 1 个 WebSocket 端点; 模板由 agent-C 追加.
    - 鉴权走 ``webui.auth`` 统一 helper: API 支持 Bearer Token, 浏览器支持签名 cookie;
      ``/health`` / ``/login`` / 登录所需静态资源匿名.
    - 任务并发上限 ``max_concurrent`` 由 ``app.state.config`` 暴露给 services.job_manager
      走 ``asyncio.Semaphore`` (实现由 services.job_manager 补).
    - ``app.state.job_manager`` 是全局 JobManager 单例 (lifespan 创建 + 销毁).
"""

from __future__ import annotations

import argparse
import logging
from contextlib import asynccontextmanager
from typing import Optional
from urllib.parse import parse_qs, quote

import uvicorn
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from webui.api import register_routers
from webui.api.pages import templates
from webui.auth import (
    AUTH_COOKIE_MAX_AGE_SECONDS,
    AUTH_COOKIE_NAME,
    LOGIN_BODY_LIMIT_BYTES,
    is_anonymous_path,
    is_authorized,
    make_auth_cookie_value,
    safe_next_path,
    token_value_valid,
)
from webui.config import WebUIConfig
from webui.models.tool import BATCH1_TOOLS
from webui.services.job_manager import JobManager
from webui.ws.jobs import ws_jobs_route

logger = logging.getLogger(__name__)


def _request_next_path(request: Request) -> str:
    """从当前请求构造登录成功后的站内跳转路径.

    :param request: FastAPI Request.
    :return: 带 query string 的站内路径.
    """
    path = request.url.path
    if request.url.query:
        path += "?" + request.url.query
    return safe_next_path(path)


def _wants_html_login(request: Request) -> bool:
    """判断未授权请求是否应重定向到 HTML 登录页.

    :param request: FastAPI Request.
    :return: True 表示返回 303 /login; False 表示返回 JSON 401.
    """
    if request.url.path.startswith("/api/"):
        return False
    accept = request.headers.get("accept", "")
    return "text/html" in accept or accept == "" or accept == "*/*"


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


def create_app(config: Optional[WebUIConfig] = None) -> FastAPI:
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

    # 可选 Token 鉴权 (--token 启用后强制; /health /login /static 匿名)
    if cfg.auth_token:

        @app.middleware("http")
        async def verify_webui_auth(request: Request, call_next) -> object:
            """统一校验 Bearer header 或浏览器签名 cookie.

            :param request: FastAPI Request.
            :param call_next: Starlette 下一个 HTTP handler.
            :return: 下游响应 / JSON 401 / HTML 登录跳转.
            """
            path = request.url.path
            if is_anonymous_path(path):
                return await call_next(request)
            if is_authorized(request.headers, request.cookies, cfg.auth_token):
                return await call_next(request)
            if _wants_html_login(request):
                next_path = quote(_request_next_path(request), safe="")
                return RedirectResponse("/login?next=" + next_path, status_code=303)
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    async def login_page(
        request: Request,
        next_path: str = Query("/", alias="next"),
    ) -> object:
        """浏览器登录页; token 验证成功后写 HttpOnly 签名 cookie.

        :param request: FastAPI Request.
        :param next_path: 登录成功后跳回的站内路径.
        :return: 登录 HTML 或 303 跳转.
        """
        safe_next = safe_next_path(next_path)
        if not cfg.auth_token or is_authorized(request.headers, request.cookies, cfg.auth_token):
            return RedirectResponse(safe_next, status_code=303)
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "", "next_path": safe_next},
        )

    @app.post("/login", include_in_schema=False)
    async def login_submit(request: Request) -> object:
        """处理浏览器登录表单, 成功后写签名 cookie 并跳回 next.

        :param request: FastAPI Request.
        :return: 303 Redirect 或带错误提示的登录 HTML.
        """
        if not cfg.auth_token:
            return RedirectResponse("/", status_code=303)

        content_length = request.headers.get("content-length")
        try:
            if content_length is not None and int(content_length) > LOGIN_BODY_LIMIT_BYTES:
                return templates.TemplateResponse(
                    request,
                    "login.html",
                    {"error": "登录请求过大", "next_path": "/"},
                    status_code=413,
                )
        except ValueError:
            pass

        body = await request.body()
        if len(body) > LOGIN_BODY_LIMIT_BYTES:
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": "登录请求过大", "next_path": "/"},
                status_code=413,
            )
        form = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
        submitted_token = form.get("token", [""])[0]
        next_path = safe_next_path(form.get("next", ["/"])[0])
        if not token_value_valid(submitted_token, cfg.auth_token):
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": "Token 不正确", "next_path": next_path},
                status_code=401,
            )

        response = RedirectResponse(next_path, status_code=303)
        response.set_cookie(
            key=AUTH_COOKIE_NAME,
            value=make_auth_cookie_value(cfg.auth_token),
            max_age=AUTH_COOKIE_MAX_AGE_SECONDS,
            path="/",
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
        )
        return response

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
    parser.add_argument("--token", default=None, help="WebUI 鉴权 token (API Bearer / 浏览器登录)")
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
