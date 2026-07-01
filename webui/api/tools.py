"""@Project : DarkHunter
@File    : webui/api/tools.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: GET /api/v1/tools — 从 app.py 移过来的工具列表路由.

设计要点:
    - 纯数据暴露, 无副作用.
    - 返回 ``[ToolMetadata.model_dump() for t in BATCH1_TOOLS]`` 跟 agent-A 实现一致
      (下游 agent-C 按这个形状渲染表单).
"""

from __future__ import annotations

from fastapi import APIRouter

from webui.models.tool import BATCH1_TOOLS

router = APIRouter(prefix="/api/v1", tags=["tools"])


@router.get("/tools")
async def list_tools() -> list:
    """列出全部已注册子工具 + 参数 schema — 前端动态渲染表单用.

    :return: ``list[ToolMetadata.model_dump()]`` 形式, 长度 = 4 (批次 1).
    """
    return [t.model_dump() for t in BATCH1_TOOLS]