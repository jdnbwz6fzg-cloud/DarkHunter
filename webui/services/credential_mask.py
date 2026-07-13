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

from typing import List, Optional

from tools.result_writer import mask_credential

from webui.models.result import ResultItem


_SENSITIVE_LONG_ARGS = frozenset({
    "password",  # Secret value passed after --password or in --password=...
    "passwd",  # Common alias for password value.
    "pwd",  # Common alias for password value.
    "pass",  # Common alias for password value.
    "token",  # Bearer/API token value.
    "auth-token",  # Authentication token value.
    "access-token",  # OAuth-style access token value.
    "refresh-token",  # OAuth-style refresh token value.
    "api-token",  # API token value.
    "api-key",  # API key value.
    "secret",  # Generic secret value.
    "secret-key",  # Generic secret key value.
    "client-secret",  # OAuth-style client secret value.
})

_SENSITIVE_SHORT_ARGS = frozenset({
    "-PASS",  # Project brute tools password wordlist alias; intentionally not "-p".
})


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


def mask_argv(args: List[str]) -> List[str]:
    """Mask sensitive CLI argv values for persisted/API/HTML/WS display only.

    :param args: Original argv list used to launch the subprocess.
    :return: New argv list with sensitive values masked; option names and non-secret
        values are preserved so users can still diagnose job shape.
    """
    masked: List[str] = []
    mask_next = False
    for raw_arg in args:
        arg = str(raw_arg)
        if mask_next:
            masked.append(mask_credential(arg))
            mask_next = False
            continue
        inline = _mask_inline_secret_arg(arg)
        if inline is not None:
            masked.append(inline)
            continue
        masked.append(arg)
        if _is_sensitive_arg_name(arg):
            mask_next = True
    return masked


def _mask_field(value: Optional[str]) -> Optional[str]:
    """统一处理 None 与 str 两种情况 — mask_credential 接受 str, None 走原值.

    :param value: 待遮蔽字段值, 可能为 None.
    :return: 遮蔽后的字符串; 原 None 透传 (避免把 None 转 ``<empty>``, 让前端按字段类型渲染).
    """
    if value is None:
        return None
    return mask_credential(value)


def _mask_inline_secret_arg(arg: str) -> Optional[str]:
    """Mask ``--secret=value`` style argv tokens when the option name is sensitive.

    :param arg: Single argv token.
    :return: Masked token, or None when the token is not an inline sensitive option.
    """
    if not arg.startswith("--") or "=" not in arg:
        return None
    name, value = arg.split("=", 1)
    if not _is_sensitive_arg_name(name):
        return None
    return f"{name}={mask_credential(value)}"


def _is_sensitive_arg_name(arg: str) -> bool:
    """Return whether an argv option name expects a secret value.

    :param arg: Single argv token, usually an option name.
    :return: True when the following value, or inline value, must be masked.
    """
    if arg in _SENSITIVE_SHORT_ARGS:
        return True
    if not arg.startswith("--"):
        return False
    name = arg[2:].split("=", 1)[0].replace("_", "-").lower()
    return name in _SENSITIVE_LONG_ARGS
