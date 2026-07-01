"""@Project : DarkHunter
@File    : webui/ws/__init__.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI WebSocket 包初始化.

设计要点:
    - 仅暴露 ``ws_jobs_route`` (注册到 ``app.add_api_websocket_route``);
      不放 APIRouter 里 (跨 FastAPI 版本兼容).
    - 进度推送走 per-connection ``asyncio.Queue`` (services.job_manager 持有).
"""