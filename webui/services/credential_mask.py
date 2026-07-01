"""@Project : DarkHunter
@File    : webui/services/credential_mask.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 复用 tools.result_writer.mask_credential 对 ResultItem 凭据字段做遮蔽.

设计要点:
    - 不重写 mask 逻辑, 纯转发到 ``tools.result_writer.mask_credential``
      (AGENTS.md §4 landmines: ``tools/result_writer.py`` 是已稳定 ACL 模块).
    - 返回 Pydantic ``model_copy`` 的新对象, 不就地改 (开发规范: Pydantic v2 写法).
    - 同时遮蔽 detail + evidence 两字段 (凭据常见出现位置).
"""

from __future__ import annotations

from typing import Optional

from tools.result_writer import mask_credential

from webui.models.result import ResultItem


def mask_result_evidence(item: ResultItem) -> ResultItem:
    """对 ``ResultItem.detail`` + ``ResultItem.evidence`` 走 mask_credential, 返回新对象.

    :param item: 待遮蔽的 ResultItem.
    :return: 新 ResultItem (Pydantic ``model_copy``), evidence / detail 已遮蔽,
        其他字段保持原值. 空字符串也会被 mask 处理为 ``<empty>``.
    """
    return item.model_copy(update={
        "detail": _mask_field(item.detail),
        "evidence": _mask_field(item.evidence),
    })


def _mask_field(value: Optional[str]) -> Optional[str]:
    """统一处理 None 与 str 两种情况 — mask_credential 接受 str, None 走原值.

    :param value: 待遮蔽字段值, 可能为 None.
    :return: 遮蔽后的字符串; 原 None 透传 (避免把 None 转 ``<empty>``, 让前端按字段类型渲染).
    """
    if value is None:
        return None
    return mask_credential(value)