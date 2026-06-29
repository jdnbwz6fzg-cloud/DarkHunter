#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""TCP banner probe + per-protocol-family parser (stdlib only).

For authorized testing only.

@Project : DarkHunter
@File    : recon/tools/service_detect.py
@脚本说明: 服务版本 / banner 抓取 + 解析.

设计要点:
    - 5 个协议族分支: SSH(22) / MySQL(3306) / Redis(6379) / HTTP(80/443/8080/8443/...) /
      其它. 客户端发送策略按族定制 (SSH/MySQL 不发, Redis 发 PING + INFO, HTTP 发 HEAD).
    - 全部 stdlib socket, 无第三方依赖 (与本项目 §2.2 探测类全 stdlib 一致).
    - 解析失败 / 超时 / 协议错 → ServiceInfo(probed=False). 不抛异常 (跟 run_scan
      4 态语义对齐, 让上层 caller 自己决定怎么算 error).
    - raw_banner 字段保留首 256 字节解码后字符串, 供 logging / 调试用. banner
      含二进制时不强求 utf-8, 用 errors='replace' 容错.
"""
from __future__ import annotations

import logging
import re
import socket
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

# recv 上限: 256 字节够解析所有常见 banner (SSH 全版本 / MySQL greeting 头部 /
# Redis INFO 起始段 / HTTP Server 头). 超过的截掉, 不影响解析.
_RECV_MAX = 256
# HTTP 默认探测端口列表 (来自用户常见 WEB 服务暴露端口, 命中后改走 HTTP HEAD 探测)
_HTTP_DEFAULT_PORTS = frozenset({80, 443, 8080, 8081, 8088, 8443, 8888, 9000, 9090})


@dataclass
class ServiceInfo:
    """Result of a single banner probe + parse attempt.

    :param service: 服务名 ("OpenSSH" / "MySQL" / "Redis" / "nginx" / "Apache" /
                           "unknown"). 解析失败时为 "unknown".
    :param version: 版本字符串 ("8.9p1" / "5.7.40-log" / "1.21.3" / "" 未知时).
    :param raw_banner: 首 256 字节解码后字符串 (logging / 调试用).
    :param probed: 是否成功 probe (False = 端口开但 banner 抓不到 / 协议解析错).
    """
    service: str = "unknown"
    version: str = ""
    raw_banner: str = ""
    probed: bool = False


# === 协议族解析器 (内部, 每个返回 (service, version) 或 (None, None)) ===

# SSH banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4" / "SSH-2.0-OpenSSH_7.4"
# 首行首字段, software 与 version 用 '_' 隔开, 取 software + version (含 'p1').
# 设计: 第一组 greedy 匹配一串字母数字 + '_', 第二组必须是 '_' 后接 \S+ (含 'p1').
# 例: "SSH-2.0-OpenSSH_8.9p1 ..." -> group1="OpenSSH", group2="8.9p1".
# 旧 regex 用 +? non-greedy + 可选 group2, 实际会让 group1 只抓 "O". 这里强制
# '_' 前缀 (OpenSSH_xxxx) 才算完整 software 名, 避免误吞 '_' 后内容.
_SSH_RE = re.compile(r"^SSH-\d+\.\d+-([A-Za-z][A-Za-z0-9_-]*?)_(\S+?)(?:\s|$)")

# MySQL greeting packet (v10 protocol):
#   4-byte pkt len (LE) | 1-byte seq | 1-byte proto ver | NUL-terminated server_version
# 我们 recv(256) 后第 5 字节是 protocol version (期望 0x0a = 10), 第 6 字节起
# server_version (null-terminated). 第 1-4 字节 pkt length 用不到, 直接跳过.
def _parse_mysql_greeting(raw: bytes) -> Optional[str]:
    """Extract server_version from raw MySQL greeting bytes (best-effort)."""
    if len(raw) < 6:
        return None
    # 第 5 字节 (index 4) 是 protocol version, 期望 0x0a (10)
    if raw[4] != 0x0A:
        return None
    # 第 6 字节 (index 5) 起 server_version, null-terminated
    end = raw.find(b"\x00", 5)
    if end < 0 or end <= 5:
        return None
    try:
        return raw[5:end].decode("ascii", errors="replace")
    except Exception:
        return None


# Redis INFO server 输出 (任意一行 'redis_version:7.2.4')
_REDIS_VERSION_RE = re.compile(r"^redis_version:([0-9A-Za-z.\-]+)", re.MULTILINE)

# HTTP Server header: "Server: nginx/1.21.3" / "Server: Apache/2.4.41 (Ubuntu)"
_HTTP_SERVER_RE = re.compile(r"^Server:\s*(.+?)\s*$", re.MULTILINE | re.IGNORECASE)

# HTTP body 兜底: 一些 HTTP 服务 (Tomcat 默认页 / Spring Boot 内嵌) 不返 Server 头,
# 但 HTML title 里含 "Apache Tomcat/X.Y.Z" / "Spring Boot" / 其它, 可二次抓.
# 例: "<title>Apache Tomcat/8.5.95</title>"
_HTTP_BODY_TITLE_RE = re.compile(
    r"<title>\s*([A-Za-z][A-Za-z0-9_.\- ]*?)\s*/\s*([0-9][A-Za-z0-9.\-]*)\s*</title>",
    re.IGNORECASE,
)


def _parse_http_server_header(text: str) -> tuple:
    """Extract (name, version) from HTTP Server header, fallback to body <title>.

    优先级:
        1. ``Server: <name>/<version>`` 头 (nginx/Apache/IIS 等)
        2. ``<title>Apache Tomcat/X.Y</title>`` body 兜底 (Tomcat 默认页 / Spring Boot
           内嵌等不返 Server 头)

    :param text: HTTP response raw text (含 status line + headers + 部分 body, 4KB 上限)
    :return: (name, version) 或 ("unknown", "")
    """
    m = _HTTP_SERVER_RE.search(text)
    if m:
        server = m.group(1).strip()
        # 形式: "nginx/1.21.3" / "Apache/2.4.41 (Ubuntu)" / "Microsoft-IIS/10.0"
        parts = server.split("/", 1)
        if len(parts) == 2:
            name = parts[0].strip() or "unknown"
            version = parts[1].strip().split()[0]  # 去 "(Ubuntu)" 后缀
            return (name, version)
        return (server, "")
    # 兜底: 一些 HTTP 服务 (Tomcat 默认页 / Spring Boot 内嵌) 不返 Server 头
    # 但 HTML title 含 "Apache Tomcat/X.Y" 形式, 可二次抓.
    m_body = _HTTP_BODY_TITLE_RE.search(text)
    if m_body:
        name = m_body.group(1).strip()
        version = m_body.group(2).strip()
        return (name, version)
    return ("unknown", "")


# === 主入口 ===

def detect_service(host: str, port: int, timeout: float = 2.0) -> ServiceInfo:
    """Connect to (host, port), grab banner, parse by port → ServiceInfo.

    Implementation dispatch:
        port == 22          → SSH (recv only, no client send)
        port == 3306        → MySQL (recv only, parse greeting packet)
        port == 6379        → Redis (PING + INFO server, parse version)
        port in {80,443,8080,8081,8088,8443,8888,9000,9090} → HTTP HEAD /
        其它                → recv 256 bytes, raw_banner only

    Failure cases (all return probed=False, do NOT raise):
        socket.timeout      → ServiceInfo(probed=False)
        ConnectionRefusedError → probed=False (port actually closed)
        OSError             → probed=False
        parse error         → probed=True, service="unknown"
    """
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        logger.debug(f"detect_service connect fail {host}:{port} - {type(e).__name__}")
        return ServiceInfo(probed=False)

    try:
        if port == 22:
            return _probe_ssh(sock)
        if port == 3306:
            return _probe_mysql(sock)
        if port == 6379:
            return _probe_redis(sock)
        if port in _HTTP_DEFAULT_PORTS:
            return _probe_http(sock, host=host, port=port, ssl=(port == 443 or port == 8443))
        return _probe_raw(sock)
    except (socket.timeout, OSError) as e:
        logger.debug(f"detect_service protocol fail {host}:{port} - {type(e).__name__}: {e}")
        return ServiceInfo(probed=False)
    except Exception as e:
        logger.debug(f"detect_service unexpected fail {host}:{port} - {type(e).__name__}: {e}")
        return ServiceInfo(probed=False)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _safe_recv(sock: socket.socket, n: int = _RECV_MAX) -> bytes:
    """Best-effort recv with timeout; returns whatever we got, '' on timeout."""
    try:
        data = sock.recv(n)
        return data or b""
    except (socket.timeout, OSError):
        return b""


def _probe_ssh(sock: socket.socket) -> ServiceInfo:
    """SSH probe: server speaks first, parse SSH-2.0-<software> <version>."""
    raw = _safe_recv(sock)
    if not raw:
        return ServiceInfo(probed=False)
    text = raw.decode("utf-8", errors="replace")[:_RECV_MAX]
    m = _SSH_RE.match(text)
    if not m:
        return ServiceInfo(probed=True, raw_banner=text)  # 抓到 banner 但解析失败
    software = m.group(1) or "SSH"
    version = m.group(2) or ""
    return ServiceInfo(
        service=software,
        version=version,
        raw_banner=text,
        probed=True,
    )


def _probe_mysql(sock: socket.socket) -> ServiceInfo:
    """MySQL probe: server speaks first, parse greeting packet."""
    raw = _safe_recv(sock)
    if not raw:
        return ServiceInfo(probed=False)
    text = raw.decode("utf-8", errors="replace")[:_RECV_MAX]
    version = _parse_mysql_greeting(raw)
    if not version:
        return ServiceInfo(probed=True, raw_banner=text)
    return ServiceInfo(
        service="MySQL",
        version=version,
        raw_banner=text,
        probed=True,
    )


def _probe_redis(sock: socket.socket) -> ServiceInfo:
    """Redis probe: send PING + INFO server, parse version field.

    处理 3 种情况:
    1. PING 返 ``+PONG``  → INFO server 拿 redis_version → (Redis, X.Y.Z)
    2. PING 返 ``-NOAUTH``  → 确认是 Redis (requirepass 启用), version 标 ``(auth required)``
    3. PING 返其它         → 不是 Redis, 当 raw banner
    """
    # 先 PING 确认服务在线 + AUTH 前置 (无需密码 INFO 也能查, Redis 6+ ACL 例外)
    try:
        sock.sendall(b"PING\r\n")
    except (socket.timeout, OSError):
        return ServiceInfo(probed=False)
    pong = _safe_recv(sock)
    if not pong:
        return ServiceInfo(probed=False)
    if pong.startswith(b"-NOAUTH") or pong.startswith(b"-ERR") or b"NOAUTH" in pong:
        # 确认是 Redis (requirepass 启用), 但拿不到版本. 不算 false positive.
        # 标 service="Redis" version="(auth required)", 跟 verify_service_detect 期望对齐.
        return ServiceInfo(
            service="Redis",
            version="(auth required)",
            raw_banner=pong.decode("utf-8", errors="replace")[:_RECV_MAX],
            probed=True,
        )
    if not pong.startswith(b"+PONG"):
        # 不是 Redis, 但可能是 MySQL / 其它 banner 服务, 返回 raw
        text = pong.decode("utf-8", errors="replace") if pong else ""
        return ServiceInfo(probed=True, raw_banner=text)
    # INFO server, 等回响应 (可能包含 200+ 行)
    try:
        sock.sendall(b"INFO server\r\n")
    except (socket.timeout, OSError):
        return ServiceInfo(probed=True, raw_banner=pong.decode("utf-8", errors="replace"))
    info = _safe_recv(sock, 4096)
    text = info.decode("utf-8", errors="replace")[:_RECV_MAX]
    m = _REDIS_VERSION_RE.search(text)
    version = m.group(1) if m else ""
    return ServiceInfo(
        service="Redis",
        version=version,
        raw_banner=text,
        probed=True,
    )


def _probe_http(sock: socket.socket, host: str, port: int, ssl: bool) -> ServiceInfo:
    """HTTP probe: 直接发 GET /, 一次拿 Server 头 + body <title> 兜底.

    为什么不用 HEAD:
        - HEAD 不返 body, Tomcat / Spring Boot 等不返 Server 头的服务需要 body
          <title> 二次兜底
        - HTTP/1.0 + Connection: close, 服务端响应完即关 socket, 同一 socket
          发二次请求会 broken pipe
        - GET 4KB 限, 大部分默认页 body 都够

    注: 走裸 socket 发 HTTP/1.0, 避免 HTTPS 时还需要 ssl.wrap_socket. 这里仅
    处理 HTTP (port=443 时 ssl=True 是 caller 责任, 当前函数不内置 TLS).
    实际上 _HTTP_DEFAULT_PORTS 列表里 443/8443 走 ssl, 但保持极简: ssl=True
    时不内置 TLS 握手, 直接发明文, 服务端会断连 → ServiceInfo(probed=False).
    用户传非 https 端口时 (80/8080/8081 等) 正常工作.
    """
    del ssl  # 当前极简实现: 只支持明文 HTTP. HTTPS 端口会探失败但不影响其它端口.
    request = (
        f"GET / HTTP/1.0\r\n"
        f"Host: {host}:{port}\r\n"
        f"User-Agent: DarkHunter/1.0\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii")
    try:
        sock.sendall(request)
    except (socket.timeout, OSError):
        return ServiceInfo(probed=False)
    raw = _safe_recv(sock, 4096)
    if not raw:
        return ServiceInfo(probed=False)
    text = raw.decode("utf-8", errors="replace")
    name, version = _parse_http_server_header(text)
    if name == "unknown" and "HTTP/" not in text:
        return ServiceInfo(probed=False)
    return ServiceInfo(
        service=name, version=version,
        raw_banner=text[:_RECV_MAX],  # raw_banner 仍限 256 字节 (debug 用, 不污染日志)
        probed=True,
    )


def _probe_raw(sock: socket.socket) -> ServiceInfo:
    """Generic probe: recv 256 bytes, no parsing."""
    raw = _safe_recv(sock)
    if not raw:
        return ServiceInfo(probed=False)
    text = raw.decode("utf-8", errors="replace")[:_RECV_MAX]
    return ServiceInfo(
        service="unknown",
        version="",
        raw_banner=text,
        probed=True,
    )