#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/cmdi_utils.py
@Author  : agent-recon (星澄河阮)
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: 命令注入 (Command Injection) 黑盒检测 (time / output / error / 平台差异)

设计要点:
1. 暴露 detect_cmdi(target, path, method, param, payload, cookie) -> VulnResult
2. 2 类核心检测:
   - time-based: payload 含 sleep/ping/timeout,响应时间 > 2.5s → FOUND
   - output-based: payload 含 id/whoami/uname/cat,响应含 `uid=` / `www-data` / `root` / `Linux` → FOUND
3. 区分 Bash 解析路径 (target/path 包含 'bash' / 'sh' / 'cmd' 关键字) 和 Shlex 解析路径
   - Bash: payload 中 `;` `|` `&` `&&` 都可作分隔符
   - Shlex: 仅 `;` `|` `&` 可作分隔符,且 payload 必须有空格分隔命令
4. 平台差异: Windows (ping -n) vs Linux (sleep / ping -c)
5. 复用 sqli_utils 的 _http_request,保证 5s 默认超时 + 1MB body 截断
"""
from __future__ import annotations

import logging
import re
import time
from typing import Optional

from .vuln_result import VulnResult, VulnStatus

from .sqli_utils import _http_request, _build_url_with_param, _build_body_with_param

logger = logging.getLogger(__name__)

__all__ = ["detect_cmdi", "CMDI_OUTPUT_HINTS", "TIME_BLIND_THRESHOLD"]


# === 阈值 ===
TIME_BLIND_THRESHOLD = 2.5  # sleep(3) 容忍 0.5s 网络抖动

# output-based 嗅探 — 覆盖 Linux (uid= / root / www-data) + Windows (NT AUTHORITY)
CMDI_OUTPUT_HINTS: tuple[str, ...] = (
    # Linux id 命令典型输出
    "uid=", "gid=", "groups=",
    # Linux whoami
    "root\n", "www-data\n", "nobody\n", "apache\n", "nginx\n",
    # Linux uname
    "linux", "GNU/Linux", "x86_64", "i686", "aarch64",
    # Linux /etc/passwd 第一行
    "root:x:0:0:",
    # Windows
    "nt authority\\system", "nt authority\\local service",
    "administrator", "windows", "microsoft windows",
    # 通用
    "volume in drive", "directory of",
)


# === payload 形态嗅探 ===
_TIME_SENTINELS = ("sleep", "ping -c", "ping -n", "timeout", "waitfor")
_OUTPUT_SENTINELS = ("id", "whoami", "uname", "cat /etc/passwd", "type ", "ver", "echo ")
_BASH_SEPARATORS = (";", "|", "&&", "||", "`", "$()")


def _classify_payload(payload: str) -> str:
    """嗅探 payload 类型: 'time' | 'output' | 'plain'。"""
    p = payload.lower()
    if any(s in p for s in _TIME_SENTINELS):
        return "time"
    if any(s in p for s in _OUTPUT_SENTINELS):
        return "output"
    return "plain"


def _is_bash_path(path: str) -> bool:
    """判定 path 是否走 Bash 解析 (而非 Shlex 安全解析)。

    约定: path 末段含 'bash' / 'sh' / 'cmd' / 'shell' / 'system' 走 Bash。
    例: /exec/ping/bash → Bash (直接拼接执行)
        /exec/ping/shlex → Shlex (Python shlex 解析,更严)
    """
    p = path.lower()
    # 末段含 bash/sh (排除 shlex) 即为 Bash 路径
    if "bash" in p or "/sh" in p or p.endswith("sh"):
        return True
    if "shlex" in p:
        return False
    if "cmd" in p or "shell" in p or "system" in p:
        return True
    # 默认按 Shlex 解析 (更安全, 减小误报)
    return False


def _match_cmdi_output(body: str) -> Optional[str]:
    """响应 body 是否含命令执行输出痕迹。"""
    if not body:
        return None
    body_lower = body.lower()
    for hint in CMDI_OUTPUT_HINTS:
        if hint.lower() in body_lower:
            return hint
    return None


# === 公开 API ===
def detect_cmdi(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测命令注入漏洞.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/exec/ping/bash' 或 '/exec/ping/shlex')
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE')
    :param param: 参数名 (例: 'ip'), 空字符串表示无参数
    :param payload: 注入的 payload (从 cmdi_payloads.txt 加载)
    :param cookie: 可选 Cookie 头
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    headers: dict = {}
    if cookie:
        headers["Cookie"] = cookie
    method_u = method.upper()
    is_get = method_u == "GET"

    if is_get:
        url = _build_url_with_param(target, path, param, payload)
        body_bytes: Optional[bytes] = None
    else:
        url = f"{target.rstrip('/')}{path if path.startswith('/') else '/' + path}"
        body_bytes = _build_body_with_param(None, param, payload)

    ptype = _classify_payload(payload)
    is_bash = _is_bash_path(path)

    # 1) time-based: sleep/ping, 响应时长 > 2.5s → FOUND
    if ptype == "time":
        t0 = time.time()
        status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=8, follow_redirects=False)
        if err is not None:
            return VulnResult(
                status=err.status, vuln_type="cmdi", url=err.url or url, payload=payload,
                evidence=err.evidence, error_msg=err.error_msg,
            )
        elapsed = time.time() - t0
        if elapsed >= TIME_BLIND_THRESHOLD:
            return VulnResult(
                status=VulnStatus.FOUND, vuln_type="cmdi", url=url, payload=payload,
                evidence=f"时间盲注触发 (elapsed={elapsed:.2f}s >= {TIME_BLIND_THRESHOLD}s); 解析路径={'Bash' if is_bash else 'Shlex'}",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="cmdi", url=url, payload=payload,
            evidence=f"时间盲注未触发 (elapsed={elapsed:.2f}s)",
            response_size=len(body_text), response_status=status,
        )

    # 2) output-based: 响应含命令输出 → FOUND
    if ptype == "output":
        status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
        if err is not None:
            return VulnResult(
                status=err.status, vuln_type="cmdi", url=err.url or url, payload=payload,
                evidence=err.evidence, error_msg=err.error_msg,
            )
        hit = _match_cmdi_output(body_text)
        if hit:
            return VulnResult(
                status=VulnStatus.FOUND, vuln_type="cmdi", url=url, payload=payload,
                evidence=f"命令输出回显 (含 '{hit}'); 解析路径={'Bash' if is_bash else 'Shlex'}",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="cmdi", url=url, payload=payload,
            evidence=f"payload 无命令输出回显; 解析路径={'Bash' if is_bash else 'Shlex'}",
            response_size=len(body_text), response_status=status,
        )

    # 3) plain: 只看响应是否 5xx (Bash 解析失败) → SUSPECTED
    status, body_text, _, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=5, follow_redirects=False)
    if err is not None:
        return VulnResult(
            status=err.status, vuln_type="cmdi", url=err.url or url, payload=payload,
            evidence=err.evidence, error_msg=err.error_msg,
        )
    if 500 <= status < 600:
        return VulnResult(
            status=VulnStatus.SUSPECTED, vuln_type="cmdi", url=url, payload=payload,
            evidence=f"plain payload {status},可能 shell 解析失败,需配 time/output 验证",
            response_size=len(body_text), response_status=status,
        )
    return VulnResult(
        status=VulnStatus.SAFE, vuln_type="cmdi", url=url, payload=payload,
        evidence=f"plain payload 响应 {status},无命令执行痕迹",
        response_size=len(body_text), response_status=status,
    )
