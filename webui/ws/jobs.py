"""@Project : DarkHunter
@File    : webui/ws/jobs.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WS /ws/jobs/{id} — 实时推送进度 / 日志 / 完成事件.

设计要点:
    - 任务完成 5s 后自动关闭 (方案 §4.2 + SPEC §十二).
    - 不存在的 job_id 返 1008 Policy Violation (SPEC §4.2).
    - per-connection ``asyncio.Queue`` (JobManager.subscribe 持有), 满丢最旧.
    - 注册走 ``app.add_api_websocket_route`` (FastAPI 标准 API), 不进 APIRouter.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import WebSocket, WebSocketDisconnect

from webui.auth import is_authorized
from webui.config import WebUIConfig
from webui.models.job import JobStatus
from webui.services.job_manager import JobManager

logger = logging.getLogger(__name__)

# 任务结束后 WS 保持时间 (秒), 让前端拿到 done 事件后再断开
_DONE_KEEPALIVE_SECONDS = 5.0


async def ws_jobs_route(
    websocket: WebSocket,
    id: str,
) -> None:
    """``/ws/jobs/{id}`` 入口 (注册到 FastAPI app).

    :param websocket: FastAPI WebSocket 实例.
    :param id: 任务 id (URL 路径参数).
    :return: 无.
    """
    manager: Optional[JobManager] = getattr(
        websocket.app.state, "job_manager", None,
    )
    config: Optional[WebUIConfig] = getattr(
        websocket.app.state, "config", None,
    )
    if not is_authorized(
        websocket.headers,
        websocket.cookies,
        getattr(config, "auth_token", None),
    ):
        await websocket.close(code=1008)
        return

    if manager is None:
        await websocket.close(code=1011)  # server error
        return

    record = manager.get(id)
    if record is None:
        # SPEC §4.2: 不存在的 id 返 1008 Policy Violation
        await websocket.close(code=1008)
        return

    await websocket.accept()

    # === 推送 snapshot (当前状态) ===
    snapshot = record.to_persisted_dict()
    snapshot["status"] = record.status.value if hasattr(record.status, "value") else record.status
    await _send(websocket, "snapshot", snapshot)

    # === 订阅新事件 ===
    q = manager.subscribe(id)
    if q is None:
        await websocket.close(code=1011)
        return

    last_event_at = datetime.utcnow()
    try:
        while True:
            try:
                evt: Dict[str, Any] = await asyncio.wait_for(q.get(), timeout=1.0)
            except asyncio.TimeoutError:
                # 检查任务是否结束 + 5s keepalive 到期 (CANCELLED 同 SUCCESS/FAILED/TIMEOUT)
                if record.status in (
                    JobStatus.SUCCESS, JobStatus.FAILED, JobStatus.TIMEOUT, JobStatus.CANCELLED,
                ):
                    elapsed = (datetime.utcnow() - last_event_at).total_seconds()
                    if elapsed >= _DONE_KEEPALIVE_SECONDS:
                        break
                continue

            last_event_at = datetime.utcnow()
            await websocket.send_json(evt)
            if evt.get("type") in ("done", "error", "cancelled"):
                # done / error / cancelled 之后只保持 5s
                last_event_at = datetime.utcnow()
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug("ws_jobs %s 异常: %s: %s", id, type(e).__name__, e)
    finally:
        manager.unsubscribe(id, q)
        # 防止 close 已关闭的 socket 抛异常
        try:
            await websocket.close()
        except Exception:
            pass


async def _send(websocket: WebSocket, event_type: str, data: Dict[str, Any]) -> None:
    """统一事件帧包装.

    :param websocket: WebSocket.
    :param event_type: ``progress`` / ``log`` / ``done`` / ``error`` / ``snapshot``.
    :param data: 事件 payload dict.
    :return: 无.
    """
    await websocket.send_json({
        "type": event_type,
        "timestamp": datetime.utcnow().replace(microsecond=0).isoformat(),
        "data": data,
    })
