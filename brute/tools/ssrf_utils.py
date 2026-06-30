#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/ssrf_utils.py
@Author  : agent-recon (星澄河阮)
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: SSRF (Server-Side Request Forgery) 黑盒检测 (内网探测 + file:// + 开放重定向)

设计要点:
1. 暴露 detect_ssrf(target, path, method, param, payload, cookie) -> VulnResult
2. payload 是 URL (http://127.0.0.1/, file:///etc/passwd, gopher://..., http://169.254.169.254/ 等)
3. FOUND 判定 4 类:
   - file:// 协议 → body 含 `root:` / `daemon:` / `nobody:` 标识本地文件读
   - http(s)://127.0.0.1/169.254.169.254/[::1]/10.x/192.168.x/172.16-31.x → body 含内网资源特征 (html title / EC2 metadata json)
   - 开放重定向: Location header 指向 user-controlled URL
   - OOB callback 简化: body 含 'fetched' / 'internal' / 'metadata' 字样
4. SUSPECTED: 响应体大小 < 50B (可能拒绝服务但未暴露内容) / 内网 IP 协议不同
5. 不做真 callback (避免真去打 attacker.example);只看响应内容
6. 复用 sqli_utils 的 _http_request,保证行为一致
"""
from __future__ import annotations

import logging
import re
from typing import Optional
from urllib.parse import urlencode, urlparse

from .vuln_result import VulnResult, VulnStatus

from .sqli_utils import _http_request, _build_url_with_param, _build_body_with_param

logger = logging.getLogger(__name__)

__all__ = ["detect_ssrf", "INTERNAL_IP_RE", "LOCAL_FILE_HINTS", "EC2_METADATA_HINTS"]


# === 内网 / loopback IP 段 (RFC1918 + 169.254 link-local + IPv6 loopback) ===
INTERNAL_IP_RE = re.compile(
    r"(?ix) \b (?:"
    r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}"        # 127.0.0.0/8 loopback
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"        # 10.0.0.0/8
    r"|192\.168\.\d{1,3}\.\d{1,3}"           # 192.168.0.0/16
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"   # 172.16.0.0/12
    r"|169\.254\.\d{1,3}\.\d{1,3}"           # 169.254.0.0/16 (link-local + EC2 metadata)
    r"|0\.0\.0\.0"
    r"|::1"                                   # IPv6 loopback
    r"|fe80::"                                # IPv6 link-local
    r") \b"
)

# file:// 协议下读取 /etc/passwd / /etc/hosts 等典型文件首部特征
LOCAL_FILE_HINTS: tuple[str, ...] = (
    "root:x:0:",        # /etc/passwd 经典首行
    "root:*:",
    "daemon:",
    "nobody:",
    "127.0.0.1\tlocalhost",   # /etc/hosts
    "localhost",
)

# AWS EC2 metadata 服务响应特征 (IMDSv1/v2)
EC2_METADATA_HINTS: tuple[str, ...] = (
    "ami-id",
    "instance-id",
    "iam/security-credentials",
    "access-key-id",
    "secretaccesskey",
    "meta-data/",
)

# OOB callback 响应字样 (简化 — 不真做 callback)
OOB_HINTS: tuple[str, ...] = (
    "fetched", "internal", "metadata", "callback received",
    "request received from",
)


# === 协议嗅探 ===
def _classify_payload_scheme(payload: str) -> str:
    """嗅探 payload 协议: 'file' | 'http' | 'gopher' | 'dict' | 'other'。"""
    p = payload.lower()
    if p.startswith("file://"):
        return "file"
    if p.startswith("gopher://"):
        return "gopher"
    if p.startswith("dict://"):
        return "dict"
    if p.startswith("http://") or p.startswith("https://"):
        return "http"
    return "other"


def _is_internal_target(payload: str) -> bool:
    """payload URL 是否指向内网 / loopback / link-local。"""
    if INTERNAL_IP_RE.search(payload):
        return True
    # 解析 host 部分
    try:
        # urlparse 对 file:// 也兼容
        parsed = urlparse(payload)
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        if host in ("localhost", "0.0.0.0", "::1", "[::1]"):
            return True
        if INTERNAL_IP_RE.search(host):
            return True
    except (ValueError, TypeError):
        return False
    return False


def _match_local_file(body: str) -> Optional[str]:
    """file:// 协议响应是否含本地文件读取痕迹。"""
    if not body:
        return None
    for hint in LOCAL_FILE_HINTS:
        if hint in body:
            return hint
    return None


def _match_internal_resource(body: str) -> Optional[str]:
    """内网 HTTP 资源响应是否含内网/云 metadata 痕迹。"""
    if not body:
        return None
    body_lower = body.lower()
    for hint in EC2_METADATA_HINTS:
        if hint in body_lower:
            return hint
    return None


def _match_oob(body: str) -> Optional[str]:
    """响应是否含 OOB callback 痕迹。"""
    if not body:
        return None
    body_lower = body.lower()
    for hint in OOB_HINTS:
        if hint in body_lower:
            return hint
    return None


# === 公开 API ===
def detect_ssrf(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测 SSRF 漏洞.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/ssrf/in-get')
    :param method: HTTP 方法 ('GET' / 'POST' / 'PUT' / 'DELETE')
    :param param: 参数名 (例: 'url'), 空字符串表示无参数
    :param payload: 注入的 URL payload (从 ssrf_targets.txt 加载)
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

    status, body_text, resp_headers, err = _http_request(method_u, url, headers=headers, body=body_bytes, timeout=6, follow_redirects=False)
    if err is not None:
        return VulnResult(
            status=err.status, vuln_type="ssrf", url=err.url or url, payload=payload,
            evidence=err.evidence, error_msg=err.error_msg,
        )

    scheme = _classify_payload_scheme(payload)
    is_internal = _is_internal_target(payload)

    # === 1) file:// 协议 ===
    if scheme == "file":
        hit = _match_local_file(body_text)
        if hit:
            return VulnResult(
                status=VulnStatus.FOUND, vuln_type="ssrf", url=url, payload=payload,
                evidence=f"file:// 协议读到本地文件 (含 '{hit}')",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="ssrf", url=url, payload=payload,
            evidence="file:// 协议未读到本地文件",
            response_size=len(body_text), response_status=status,
        )

    # === 2) 内网目标 ===
    if is_internal:
        hit = _match_internal_resource(body_text)
        if hit:
            return VulnResult(
                status=VulnStatus.FOUND, vuln_type="ssrf", url=url, payload=payload,
                evidence=f"内网 {scheme} 资源命中 (含 '{hit}')",
                response_size=len(body_text), response_status=status,
            )
        # 内网目标,200 OK, body 长度 > 200: 可能内网服务响应但我们不认得
        if 200 <= status < 300 and len(body_text) > 200:
            return VulnResult(
                status=VulnStatus.SUSPECTED, vuln_type="ssrf", url=url, payload=payload,
                evidence=f"内网 {scheme} 目标响应 {status},body={len(body_text)}B,无明显 metadata 痕迹",
                response_size=len(body_text), response_status=status,
            )
        # 5xx: 内部服务故障但表明 SSRF 通了
        if 500 <= status < 600:
            return VulnResult(
                status=VulnStatus.SUSPECTED, vuln_type="ssrf", url=url, payload=payload,
                evidence=f"内网 {scheme} 目标 {status},内部服务故障但 SSRF 已触发",
                response_size=len(body_text), response_status=status,
            )
        return VulnResult(
            status=VulnStatus.SAFE, vuln_type="ssrf", url=url, payload=payload,
            evidence=f"内网 {scheme} 目标响应 {status},无 SSRF 痕迹",
            response_size=len(body_text), response_status=status,
        )

    # === 3) 公网/未知目标 — 走开放重定向 + OOB 判定 ===
    # 3a) 开放重定向: Location header 含 user-controlled URL
    location = ""
    for k, v in resp_headers.items():
        if k.lower() == "location":
            location = v
            break
    if location and payload and payload in location:
        return VulnResult(
            status=VulnStatus.FOUND, vuln_type="ssrf", url=url, payload=payload,
            evidence=f"开放重定向: Location={location[:120]}",
            response_size=len(body_text), response_status=status,
        )
    # 3b) OOB callback 痕迹
    hit = _match_oob(body_text)
    if hit:
        return VulnResult(
            status=VulnStatus.FOUND, vuln_type="ssrf", url=url, payload=payload,
            evidence=f"OOB 痕迹: 含 '{hit}'",
            response_size=len(body_text), response_status=status,
        )
    # 3c) gopher/dict 协议: 响应 200 表明协议通了,但 OOB 不一定回写
    if scheme in ("gopher", "dict"):
        if 200 <= status < 500:
            return VulnResult(
                status=VulnStatus.SUSPECTED, vuln_type="ssrf", url=url, payload=payload,
                evidence=f"{scheme}:// 协议响应 {status},SSRF 可能通了需配 OOB 验证",
                response_size=len(body_text), response_status=status,
            )

    return VulnResult(
        status=VulnStatus.SAFE, vuln_type="ssrf", url=url, payload=payload,
        evidence=f"{scheme or 'http'} 公网目标响应 {status},无 SSRF 痕迹",
        response_size=len(body_text), response_status=status,
    )
