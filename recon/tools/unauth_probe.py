#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/unauth_probe.py
@Author  : darkhunter-team
@Time    : 2026-06-30
@脚本说明: 11 个服务未授权探测的协议层 (v2.1 P0-1)
          设计要点:
            1. TCP 类 5 函数 (agent-A 本次实装): redis / mongodb / memcached /
               zookeeper / docker. HTTP/HTTPS 类 6 函数 (es / couchdb / k8s /
               jenkins / yarn / rabbitmq) 由 Phase II agent-B 追加.
            2. 4 态语义复用 ``recon.tools.scan_result.ScanResult/ScanStatus``
               (FOUND / NOT_FOUND / UNREACHABLE / ERROR). 调用方一律 duck
               typing (``hasattr(result, "status")`` + 字符串比 .value) —
               跟 web-vuln-scan 教训一致,避免 typing 演变导致的耦合崩裂.
            3. 错误处理双层 (本项目 §1.3):
                 - ``except (socket.timeout, ConnectionRefusedError, OSError)``
                   → UNREACHABLE (网络层错)
                 - ``except Exception as e`` → logger.debug + ERROR (协议错)
            4. 全部 stdlib + urllib3 (本项目 §2.1 / §2.2). Redis/MongoDB/
               Memcached/ZK 都走裸 socket 自写协议头, Docker 走 urllib3.
            5. 探测函数"返回 ScanResult, 不抛错 (异常归 ERROR)" —
               所有 try_*_unauth 不抛异常到 caller, 跟 web-vuln-scan bug #4
               的 API 契约不一致教训对齐. CLI 层 scan_unauth_batch 拿到结果
               直接判状态分发.
            6. ``scan_unauth_batch`` 用 ThreadPoolExecutor + per-worker
               jitter (random.uniform(0, delay)), 接口风格对齐
               ``brute.tools.brute_runner.run_brute``. 默认 max_workers=5
               (11 服务并发 5 已够, 避免对单目标侧 IDS 触发).
            7. SERVICE_REGISTRY 字典: name → (default_port, probe_fn, protocol).
               Phase II agent-B 追加 6 条 HTTP 类服务条目.
            8. 跨 Python 3.8+ 兼容: ``from __future__ import annotations`` +
               ``Optional`` / ``List`` / ``Dict``, 不用 PEP 604 / match/case.
"""
from __future__ import annotations

import json
import logging
import random
import socket
import struct
import time
import urllib3  # type: ignore
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from recon.tools.scan_result import ScanResult, ScanStatus

logger = logging.getLogger(__name__)


# ============================================================
# 模块级常量
# ============================================================

# Recv 上限 (跟 service_detect 对齐): banner / INFO server 头几百字节足够,
# 1KB 兜底留余量. Memcached stats 单行 ~80B × 20 行 = 1.6KB, 给 4KB.
_RECV_BUFFER_DEFAULT = 4096

# Redis INFO server 解析: 提取 redis_version 行 (例 "redis_version:7.2.4")
# INFO server 段 (而非 INFO 默认段) 是因为 server 段固定包含版本且 < 100 行,
# 而 INFO 默认段 30+ 字段 (含 16+ 客户端连接详情), 体积冗余.
_REDIS_VERSION_RE_PREFIX = b"redis_version:"

# MongoDB OP_QUERY (legacy, opcode 2004) — isMaster 命令专用.
# 注意: MongoDB 5.1+ 已弃用 OP_QUERY, 7.0 移除. 仍然广泛部署的 3.x/4.x/5.0
# 都支持. 失败回退到 OP_MSG (opcode 2013). 实装里只用 OP_QUERY (跟方案契
# 约对齐), 7.0+ 上失败 ERROR 让 caller 重试或跳过.
OP_QUERY = 2004
MSG_HEADER_SIZE = 16

# Memcached stats 输出截前 4KB 即可拿到 pid / uptime / version 等核心信息.
_MEMCACHED_STATS_RECV = 4096

# ZooKeeper srvr 命令 4 字母, 返 ~10 行 (Zxid / Mode / Node count / Version),
# 1KB 足够.
_ZK_SRVR_RECV = 2048

# Docker API 默认走 HTTP 2375 (明文), TLS 2376 由 caller use_https=True 触发.
# urllib3 disable_warnings 模块级一次性 (跟 web_client 对齐, 避免自签证书
# 警告刷屏).
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Docker HTTP 请求 UA
_DOCKER_UA = "DarkHunter/2.1 scan-unauth (urllib3)"

# Docker 响应体上限 1MB (防恶意 server 触发 OOM; Docker /containers/json
# 几百 container 才几十 KB)
_DOCKER_MAX_BODY = 1 * 1024 * 1024


# ============================================================
# TCP 类服务探测函数 (5 个, agent-A 实装)
# ============================================================

def try_redis_unauth(host: str, port: int = 6379, timeout: float = 3.0) -> ScanResult:
    """Redis 6379 未授权探测 (RESP 协议 INFO server).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).
    4 态语义:
      FOUND + detail="redis:<version>"  — INFO server 返 redis_version
      DENIED (实际走 FOUND 但 detail 标 auth required) — Redis 返 -NOAUTH
      UNREACHABLE — 网络层错 (timeout / RST / OSError)
      ERROR — 协议错 / 解析失败

    :param host: 目标 IP / 域名 (避免 DNS 解析延迟, 优先用 IP).
    :param port: 默认 6379.
    :param timeout: 单次 recv 超时秒 (默认 3.0).
    :return: ScanResult. FOUND detail 含版本字符串.
    """
    target_str = f"{host}:{port}"
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        logger.debug("redis connect fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"redis connect fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("redis connect unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"redis connect unexpected: {type(e).__name__}: {e}"[:200],
        )

    try:
        # 发 INFO server (固定 14B: "INFO server\r\n"). PING 也能用, 但
        # PING 只返 +PONG 拿不到版本; INFO server 段固定含 redis_version.
        sock.sendall(b"INFO server\r\n")
        buf = b""
        # recv 循环直到拿到 redis_version 行或超时; server 段一般 < 4KB.
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = sock.recv(_RECV_BUFFER_DEFAULT)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if b"redis_version:" in buf or len(buf) >= 16384:
                break

        if not buf:
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg="redis: empty reply (server may require AUTH)",
            )

        # 命中 -NOAUTH / -ERR: 服务在但要密码 (仍记 FOUND + detail 标 auth)
        if buf.startswith(b"-NOAUTH") or buf.startswith(b"-ERR") or b"-NOAUTH" in buf[:32]:
            # 跟 verify_service_detect 期望对齐: 标 service=Redis version=(auth required)
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail="redis:(auth required)",
            )

        # 解析 redis_version: 行
        version = ""
        for line in buf.splitlines():
            if line.startswith(_REDIS_VERSION_RE_PREFIX):
                version = line[len(_REDIS_VERSION_RE_PREFIX):].strip().decode(
                    "ascii", errors="replace"
                )
                break
        if version:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail=f"redis:{version}",
            )
        # 拿到响应但解析不出 version: 当 ERROR (服务端实现怪)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg="redis: INFO server reply has no redis_version line",
        )
    except (socket.timeout, OSError) as e:
        logger.debug("redis protocol fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"redis protocol fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("redis unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"redis unexpected: {type(e).__name__}: {e}"[:200],
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _bson_cstring(s: str) -> bytes:
    """BSON cstring: UTF-8 编码 + NUL 终止. 仅用于 MongoDB OP_QUERY body."""
    return s.encode("utf-8") + b"\x00"


def _bson_kv_int(name: str, value: int) -> bytes:
    """BSON 键值对: type 0x10 (int32) + cstring key + LE32 value."""
    return b"\x10" + _bson_cstring(name) + struct.pack("<i", value)


def _bson_document(body: bytes) -> bytes:
    """完整 BSON 文档: 长度前缀 (含自身 + 末尾 0x00) + body + 0x00 终止."""
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def _build_op_query(request_id: int, full_collection: str, doc_body: bytes,
                    flags: int = 0, skip: int = 0, return_rows: int = 1) -> bytes:
    """构造 MongoDB OP_QUERY 包 (legacy wire protocol, opcode 2004).

    格式 (LE32 + LE32 except body):
      - messageLength(LE32): 含 header + body 全长
      - requestID(LE32)
      - responseTo(LE32) = 0
      - opCode(LE32) = 2004 (OP_QUERY)
      - flags(LE32): 0 = 保留
      - fullCollectionName(cstring): "$cmd" (走 command collection, 旧 ismaster)
      - numberToSkip(LE32)
      - numberToReturn(LE32)
      - query(BSON document): { ismaster: 1 }
    """
    body = struct.pack("<I", flags)
    body += _bson_cstring(full_collection)
    body += struct.pack("<i", skip)
    body += struct.pack("<i", return_rows)
    body += _bson_document(doc_body)
    msg_length = MSG_HEADER_SIZE + len(body)
    header = struct.pack("<iiii", msg_length, request_id, 0, OP_QUERY)
    return header + body


def _recv_full_msg(sock: socket.socket, timeout: float = 3.0) -> bytes:
    """从 socket 读完整 OP_QUERY 响应: 先读 16B header 拿 messageLength, 再读 body."""
    sock.settimeout(timeout)
    header = b""
    while len(header) < MSG_HEADER_SIZE:
        chunk = sock.recv(MSG_HEADER_SIZE - len(header))
        if not chunk:
            break
        header += chunk
    if len(header) < MSG_HEADER_SIZE:
        return header
    msg_length = struct.unpack("<i", header[:4])[0]
    if msg_length < MSG_HEADER_SIZE or msg_length > 1024 * 1024:
        return header  # 异常长度, 仅返 header
    remaining = msg_length - MSG_HEADER_SIZE
    body = b""
    while len(body) < remaining:
        chunk = sock.recv(remaining - len(body))
        if not chunk:
            break
        body += chunk
    return header + body


def _parse_bson_int32(data: bytes, name: str) -> Optional[int]:
    """极简 BSON 解析: 在 data 内找 ``name<cstring><type 0x10><int32>``.

    OP_QUERY 响应 body 第二段是 BSON reply document (含 ok/maxWireVersion).
    本函数不通用, 仅针对 OP_QUERY isMaster reply 已知 schema.
    """
    needle = _bson_cstring(name)
    pos = 0
    while pos < len(data):
        idx = data.find(needle, pos)
        if idx < 0:
            return None
        # 验证 type 字节在 cstring 之前 (按 BSON spec)
        if idx > 0 and data[idx - 1:idx] == b"\x10":
            value = struct.unpack("<i", data[idx + len(needle):idx + len(needle) + 4])[0]
            return value
        pos = idx + 1
    return None


def try_mongodb_unauth(host: str, port: int = 27017, timeout: float = 3.0) -> ScanResult:
    """MongoDB 27017 未授权探测 (OP_QUERY isMaster).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么用 OP_QUERY isMaster 而非 OP_MSG isMaster:
      - 方案 §2.1 明确指定 OP_QUERY
      - OP_QUERY 在 MongoDB 3.x / 4.x / 5.0 普遍支持, 不需要 flagBits/section
        段; 7.0+ 移除 OP_QUERY 但 7.0+ 部署时此函数返 ERROR, 调用方可走
        Phase II 的 OP_MSG 兜底

    为什么 isMaster 而非 listDatabases:
      - isMaster 不需要任何权限 (MongoDB 默认 enableLocalhostAuthBypass 关
        也是 isMaster 允许), 是未授权探测的标准探活命令
      - listDatabases 需要 clusterAdmin / readAnyDatabase, 会触发 DENIED

    4 态语义:
      FOUND + detail="mongodb:wire=N" — isMaster 返 ok=1, maxWireVersion=N
      DENIED (FOUND + detail 标 auth required) — 服务端返 code 13 (auth req)
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 27017.
    :param timeout: socket 超时秒.
    :return: ScanResult. FOUND detail 含 maxWireVersion.
    """
    target_str = f"{host}:{port}"
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        logger.debug("mongodb connect fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"mongodb connect fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"mongodb connect unexpected: {type(e).__name__}: {e}"[:200],
        )

    try:
        # ismaster (历史拼写, MongoDB 也接受 isMaster). $cmd 是 OP_QUERY
        # 跑命令的官方 collection (legacy).
        body = _bson_kv_int("ismaster", 1)
        pkt = _build_op_query(request_id=1, full_collection="$cmd", doc_body=body)
        sock.sendall(pkt)
        resp = _recv_full_msg(sock, timeout=timeout)
        if len(resp) < MSG_HEADER_SIZE:
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg="mongodb: short OP_QUERY response",
            )
        # body 段从 offset 16 起
        body_start = MSG_HEADER_SIZE
        # ok 字段 (BSON int32 0x10 'ok\0' + 4B value)
        ok_value = _parse_bson_int32(resp[body_start:], "ok")
        if ok_value is None:
            # 可能不是 MongoDB (opCode 不对 / 不是 BSON)
            op_code = struct.unpack("<i", resp[12:16])[0]
            return ScanResult(
                status=ScanStatus.ERROR,
                target=target_str,
                error_msg=f"mongodb: no ok field (opCode={op_code}, resp_len={len(resp)})",
            )
        if ok_value != 1:
            # ok=0 → 服务端 error, 通常 code 13 = Unauthorized
            errmsg_idx = resp.find(b"errmsg")
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail="mongodb:(auth required)" if b"Unauthorized" in resp else f"mongodb:error-ok={ok_value}",
            )
        # ok=1: 未授权可访问, 取 maxWireVersion 体现版本
        wire = _parse_bson_int32(resp[body_start:], "maxWireVersion")
        version_detail = f"mongodb:wire={wire}" if wire is not None else "mongodb:ok"
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail=version_detail,
        )
    except (socket.timeout, OSError) as e:
        logger.debug("mongodb protocol fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"mongodb protocol fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("mongodb unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"mongodb unexpected: {type(e).__name__}: {e}"[:200],
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def try_memcached_unauth(host: str, port: int = 11211, timeout: float = 3.0) -> ScanResult:
    """Memcached 11211 未授权探测 (``stats`` 命令).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么用 stats 而非 version:
      - stats 命令会返 STAT pid / STAT uptime / STAT version 等 20+ 行,
        既能确认服务在, 又能拿到版本号 + 进程 pid
      - version 只返 "VERSION X.Y.Z", 信息少且某些 patched memcached 不支持

    4 态语义:
      FOUND + detail="memcached:<version>" — stats 返 STAT 行, 提取 version
      FOUND + detail="memcached:no-version" — STAT 行但解析不出 version
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 11211.
    :param timeout: socket 超时秒.
    :return: ScanResult.
    """
    target_str = f"{host}:{port}"
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        logger.debug("memcached connect fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"memcached connect fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"memcached connect unexpected: {type(e).__name__}: {e}"[:200],
        )

    try:
        # stats\r\n (6 bytes)
        sock.sendall(b"stats\r\n")
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = sock.recv(_MEMCACHED_STATS_RECV)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            # END 标志 stats 结束 (memcached 协议约定)
            if b"END\r\n" in buf or b"END\n" in buf or len(buf) >= 16384:
                break

        if not buf:
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg="memcached: empty reply",
            )
        if b"STAT " not in buf:
            # 不是 memcached, 或返了 error
            return ScanResult(
                status=ScanStatus.ERROR,
                target=target_str,
                error_msg=f"memcached: no STAT line, first bytes={buf[:40]!r}",
            )
        # 解析 STAT version X.Y.Z 行
        version = ""
        for line in buf.splitlines():
            if line.startswith(b"STAT version "):
                # 格式: "STAT version 1.6.21" — 取第 3 字段
                parts = line.split()
                if len(parts) >= 3:
                    version = parts[2].decode("ascii", errors="replace")
                    break
        if version:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail=f"memcached:{version}",
            )
        # 有 STAT 行但无 version (罕见, 当 FOUND 给个干净标识)
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="memcached:no-version",
        )
    except (socket.timeout, OSError) as e:
        logger.debug("memcached protocol fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"memcached protocol fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("memcached unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"memcached unexpected: {type(e).__name__}: {e}"[:200],
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def try_zookeeper_unauth(host: str, port: int = 2181, timeout: float = 3.0) -> ScanResult:
    """ZooKeeper 2181 未授权探测 (``srvr`` 4 字母命令).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 srvr 而非 stat:
      - srvr 只返 server 自身信息 (Zxid/Mode/Node count), ~10 行, 体积小
      - stat 返 server + connections + 客户端信息, 100+ 行, 体积冗余
      - 4 字母命令默认在 ZK 3.5+ 仍可用 (3.5.0 引入 read-only 4lw, srvr
        不受影响; 4lwwhitelist 可禁用但默认开启)

    4 态语义:
      FOUND + detail="zk:<version>" — srvr 返 Zookeeper version 行
      FOUND + detail="zk:reply-no-version" — srvr 返响应但无 version 行
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 2181.
    :param timeout: socket 超时秒.
    :return: ScanResult.
    """
    target_str = f"{host}:{port}"
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        logger.debug("zookeeper connect fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"zookeeper connect fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"zookeeper connect unexpected: {type(e).__name__}: {e}"[:200],
        )

    try:
        # srvr 命令 (4 字母命令, RFC 不标准化但 ZK 实现固定), 4 bytes + \n
        sock.sendall(b"srvr\n")
        try:
            buf = sock.recv(_ZK_SRVR_RECV)
        except socket.timeout:
            buf = b""
        if not buf:
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg="zookeeper: empty reply (4lw disabled?)",
            )
        # 解析 "Zookeeper version: 3.7.1--..." 行 (格式: "Zookeeper version: X.Y.Z-<build-date>")
        version = ""
        text = buf.decode("utf-8", errors="replace")
        for line in text.splitlines():
            line_strip = line.strip()
            if line_strip.startswith("Zookeeper version:"):
                # "Zookeeper version: 3.7.1--..." → 取 version 段
                parts = line_strip.split(":", 1)
                if len(parts) == 2:
                    version_str = parts[1].strip()
                    # 取首段 (到第一个 '-' 或空格)
                    version = version_str.split()[0] if version_str.split() else version_str
                    break
        if version:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail=f"zk:{version}",
            )
        # 拿到响应但解析不出 version: 当 FOUND 给干净标识
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="zk:reply-no-version",
        )
    except (socket.timeout, OSError) as e:
        logger.debug("zookeeper protocol fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=target_str,
            error_msg=f"zookeeper protocol fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("zookeeper unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"zookeeper unexpected: {type(e).__name__}: {e}"[:200],
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def try_docker_unauth(host: str, port: int = 2375, timeout: float = 3.0,
                      use_https: bool = False) -> ScanResult:
    """Docker API 2375/2376 未授权探测 (HTTP GET /containers/json).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET /containers/json 而非 GET /_ping:
      - /_ping 返 200 OK 即视为 OK, 但不证明 API 可用 (可能 anonymous OK)
      - /containers/json 需要 auth 才能列容器列表; 200 即未授权可列容器
      - 即使容器列表为空 [], 200 也算 FOUND (Docker daemon 在监听)

    4 态语义:
      FOUND + detail="docker:<version>" + evidence={containers 前 10 条}
        — /containers/json 200 + 解析 server header + 前 10 container
      FOUND + detail="docker:unauth" — 200 但 body 非 JSON 数组
      DENIED (FOUND + detail 标 auth required) — 401/403
      UNREACHABLE / ERROR

    TLS: use_https=True 时走 HTTPS (port=2376 通常开 TLS, 但 self-signed 证
    书 verify=False 兜底避免 UNREACHABLE 假阳, 跟 web_client 一致).

    :param host: 目标 IP / 域名.
    :param port: 默认 2375 (明文); 2376 时 caller 应传 use_https=True.
    :param timeout: HTTP 超时秒.
    :param use_https: True → HTTPS (cert_reqs="CERT_NONE" 容忍自签).
    :return: ScanResult. evidence 字段 (dict) 含前 10 container_id+name.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/containers/json"
    target_str = f"{host}:{port}"

    # 每次请求新建 PoolManager, 跟 web_client 风格一致, 避免连接池错误混淆
    cert_reqs = "CERT_REQUIRED" if use_https else "CERT_NONE"  # HTTP 实际不影响
    if use_https:
        cert_reqs = "CERT_NONE"  # 自签证书兜底, 避免 UNREACHABLE 假阳
    http = urllib3.PoolManager(cert_reqs=cert_reqs)
    try:
        try:
            resp = http.request(
                "GET",
                url,
                headers={"User-Agent": _DOCKER_UA, "Accept": "application/json"},
                timeout=urllib3.Timeout(connect=max(1, min(timeout, 3)), read=max(1, timeout)),
                redirect=False,
                retries=False,  # 不重试, 跟 _http_get 风格对齐, 避免 urllib3 WARNING 噪音
            )
        except urllib3.exceptions.HTTPError as e:
            # 网络层错 (timeout / ConnectionRefusedError / NewConnectionError)
            # vs 协议层错 (SSLError / DecodeError) 都归到 ERROR, 然后靠
            # _is_network_error 拆出 UNREACHABLE
            from urllib3.exceptions import (  # type: ignore
                TimeoutError as U3Timeout,
                NewConnectionError,
                ConnectTimeoutError,
                ReadTimeoutError,
                MaxRetryError,
                ProxyError,
            )
            if isinstance(e, (U3Timeout, ConnectTimeoutError, ReadTimeoutError,
                              NewConnectionError, ProxyError)):
                logger.debug("docker net fail %s - %s: %s", target_str, type(e).__name__, e)
                return ScanResult(
                    status=ScanStatus.UNREACHABLE,
                    target=target_str,
                    error_msg=f"docker net fail: {type(e).__name__}: {e}"[:200],
                )
            if isinstance(e, MaxRetryError) and e.reason:
                cause = e.reason
                if isinstance(cause, (U3Timeout, NewConnectionError, ConnectTimeoutError, ReadTimeoutError)):
                    return ScanResult(
                        status=ScanStatus.UNREACHABLE,
                        target=target_str,
                        error_msg=f"docker net fail: {type(cause).__name__}: {cause}"[:200],
                    )
            logger.debug("docker proto fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.ERROR,
                target=target_str,
                error_msg=f"docker proto fail: {type(e).__name__}: {e}"[:200],
            )
        except Exception as e:  # noqa: BLE001
            logger.debug("docker unexpected %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.ERROR,
                target=target_str,
                error_msg=f"docker unexpected: {type(e).__name__}: {e}"[:200],
            )

        status = resp.status
        # 取 server 头 (Docker 引擎返 "Docker/X.Y.Z (...)" 格式)
        server_header = resp.headers.get("Server", "") or resp.headers.get("server", "")
        # 截前 60 字符 (跟 snmp_probe.sysdescr 风格对齐)
        version_hint = ""
        if "Docker/" in server_header:
            version_hint = server_header.split("Docker/", 1)[-1].split(" ", 1)[0][:60]
        raw_body = resp.data[:_DOCKER_MAX_BODY]
        body_text = raw_body.decode("utf-8", errors="replace")

        if status == 401 or status == 403:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail="docker:(auth required)",
                evidence=json.dumps({"status": status, "server": server_header[:120]}, ensure_ascii=False),
            )
        if status != 200:
            return ScanResult(
                status=ScanStatus.ERROR,
                target=target_str,
                error_msg=f"docker: HTTP {status}",
                evidence=json.dumps({"status": status, "server": server_header[:120]}, ensure_ascii=False),
            )
        # 200 OK: 解析 JSON 数组, 取前 10 container
        try:
            containers_raw = json.loads(body_text)
        except (ValueError, TypeError) as e:
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail=f"docker:{version_hint or 'unknown'}",
                evidence=json.dumps({"status": 200, "server": server_header[:120], "body_head": body_text[:200]}, ensure_ascii=False),
            )
        if not isinstance(containers_raw, list):
            return ScanResult(
                status=ScanStatus.FOUND,
                target=target_str,
                detail=f"docker:{version_hint or 'unknown'}",
                evidence=json.dumps({"status": 200, "server": server_header[:120], "body_head": body_text[:200]}, ensure_ascii=False),
            )
        # 200 + JSON 数组: 未授权列容器成功
        containers_preview = []
        for c in containers_raw[:10]:
            if isinstance(c, dict):
                cid = c.get("Id") or c.get("id") or ""
                cname = ""
                names = c.get("Names") or c.get("names") or []
                if isinstance(names, list) and names:
                    cname = str(names[0])
                containers_preview.append({
                    "Id": str(cid)[:64],  # Docker container ID 是 64 hex char
                    "Names": cname[:120],
                })
        version_part = version_hint if version_hint else "unauth"
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail=f"docker:{version_part}",
            evidence=json.dumps({
                "status": 200,
                "server": server_header[:120],
                "count": len(containers_raw),
                "containers": containers_preview,
            }, ensure_ascii=False),
        )
    finally:
        try:
            http.clear()
        except Exception as e:  # noqa: BLE001
            logger.debug("docker http.clear fail: %s: %s", type(e).__name__, e)


# ============================================================
# 批量调度 (ThreadPoolExecutor + per-worker jitter, 跟 brute_runner 对齐)
# ============================================================

def _dispatch_one(svc_name: str, host: str, port: int, timeout: float,
                  use_https: bool) -> ScanResult:
    """查 SERVICE_REGISTRY 调对应 try_*_unauth. service 不在表里 → ERROR.

    :param svc_name: SERVICE_REGISTRY key (e.g. "redis" / "mongodb" / ...).
                      自动归一化: 'k8s' / 'kube' → 'kubernetes', 大小写不敏感.
    :param host: 目标 IP.
    :param port: 显式覆盖端口 (None 时用 SERVICE_REGISTRY 默认端口).
    :param timeout: per-probe timeout.
    :param use_https: 透传到 try_docker_unauth 等接受 use_https 的函数.
    :return: ScanResult.
    """
    # 别名归一化: 让 "k8s" / "kube" / "K8S" 都能命中 "kubernetes"
    _SVC_ALIAS = {'k8s': 'kubernetes', 'kube': 'kubernetes'}
    canonical = _SVC_ALIAS.get(svc_name.lower(), svc_name.lower())
    entry = SERVICE_REGISTRY.get(canonical)
    if entry is None:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port or 0}",
            error_msg=f"unknown service: {svc_name}",
        )
    default_port, probe_fn, _proto = entry
    actual_port = port if port else default_port
    try:
        # 大多数 try_*_unauth 签名是 (host, port, timeout); docker 多一个 use_https
        # 用 duck typing 试调两个签名, 避免显式 if-else 套娃
        try:
            return probe_fn(host, actual_port, timeout, use_https=use_https)
        except TypeError:
            return probe_fn(host, actual_port, timeout)
    except Exception as e:  # noqa: BLE001
        # 兜底: 任何 try_*_unauth 漏返 ScanResult (违反 API 契约) 时, 兜成 ERROR
        logger.debug("dispatch unexpected %s - %s: %s", svc_name, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{actual_port}",
            error_msg=f"dispatch {svc_name} unexpected: {type(e).__name__}: {e}"[:200],
        )


def scan_unauth_batch(host: str, services: List[str], timeout: float = 3.0,
                      use_https: bool = False, max_workers: int = 5,
                      delay: float = 0.0) -> List[ScanResult]:
    """批量探测多个服务的未授权配置 (ThreadPoolExecutor + per-worker jitter).

    API 契约: 返回 List[ScanResult], 顺序按 services 入参顺序 (start 模式),
              不抛错 (异常归 ERROR).

    4 态语义: 复用 try_*_unauth 的 ScanResult; FOUND 状态需重点关注 (未授
              权), UNREACHABLE/ERROR 计入 error_count 但不停扫描.

    跟 ``brute.tools.brute_runner.run_brute`` 风格对齐:
      - ThreadPoolExecutor + max_workers (默认 5, 11 服务并发 5 避免 IDS)
      - per-worker jitter: random.uniform(0, delay) 在 worker 入口, 主循环不 sleep
      - 进度日志可选 (delay=0 时静默跑, 适合批量; delay>0 时打 debug)

    :param host: 目标 IP / 域名.
    :param services: SERVICE_REGISTRY 的服务名列表 (e.g. ["redis", "mongodb", "docker"]).
    :param timeout: per-probe 超时秒 (默认 3.0).
    :param use_https: 透传到接受 use_https 的函数 (docker); redis 等忽略.
    :param max_workers: 线程池大小 (默认 5, 跟项目 11 服务并发需求匹配).
    :param delay: per-worker jitter 上限秒 (默认 0 = 无 jitter; 推荐 0.5).
    :return: 按 services 入参顺序的 ScanResult 列表. 调用方用 duck typing
             ``hasattr(r, "status") and r.status.value == "found"`` 判定 FOUND.
    """
    if not services:
        return []
    # 去重保序 (跟 udp_scanner.try_udp_batch 一致)
    seen: set = set()
    svc_list: List[str] = []
    for s in services:
        if s not in seen:
            seen.add(s)
            svc_list.append(s)
    if not svc_list:
        return []

    workers = max(1, max_workers)
    results_by_idx: Dict[int, ScanResult] = {}

    def _worker(idx_svc: Tuple[int, str]) -> Tuple[int, ScanResult]:
        idx, svc = idx_svc
        # per-worker jitter (delay>0 才 sleep, 避免默认慢)
        if delay > 0:
            time.sleep(random.uniform(0, delay))
        res = _dispatch_one(svc, host, port=0, timeout=timeout, use_https=use_https)
        return idx, res

    logger.info("scan_unauth_batch start host=%s services=%d timeout=%.1f workers=%d delay=%.2f",
                host, len(svc_list), timeout, workers, delay)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        # start 模式: 提交后立即按 index 装回去, 保 services 入参顺序
        futures = [ex.submit(_worker, (idx, svc)) for idx, svc in enumerate(svc_list)]
        for fut in futures:
            try:
                idx, res = fut.result()
                results_by_idx[idx] = res
            except Exception as e:  # noqa: BLE001
                # framework bug: worker 自己已 try/except, 这里再兜底
                logger.debug("scan_unauth_batch worker future exception: %s: %s",
                             type(e).__name__, e)
                results_by_idx[len(results_by_idx)] = ScanResult(
                    status=ScanStatus.ERROR,
                    target=host,
                    error_msg=f"worker future: {type(e).__name__}: {e}"[:200],
                )

    # 收集, 缺位 (异常 worker) 用 ERROR 补
    out: List[ScanResult] = []
    for idx in range(len(svc_list)):
        out.append(results_by_idx.get(idx, ScanResult(
            status=ScanStatus.ERROR,
            target=host,
            error_msg=f"missing result for service[{idx}]={svc_list[idx]}",
        )))
    logger.info("scan_unauth_batch done host=%s found=%d/%d",
                host, sum(1 for r in out if r.status is ScanStatus.FOUND), len(out))
    return out


# ============================================================
# 服务注册表 (11 条, agent-A 5 + agent-B 6)
# ============================================================
#
# 注: SERVICE_REGISTRY 字典在文件最末尾 (所有 try_*_unauth 函数定义之后)
# 真正赋值, 这里只留类型注解占位 + 注释. 因为 Python 解释器按从上到下
# 顺序执行模块体, dict 字面量内的函数名引用必须在函数定义之后才解析得到.


# ============================================================
# HTTP/HTTPS 类服务探测函数 (6 个, agent-B 实装 2026-06-30)
# ============================================================


# ============================================================
# HTTP/HTTPS 类服务探测函数 (6 个, agent-B 实装 2026-06-30)
# ============================================================
#
# 设计要点:
#   1. 全部走 urllib3 (跟 web_client / web_utils 对齐); 不引 requests (避免
#      Python 3.8 PEP 604 兼容性坑).
#   2. 模块级单例 _http_pool 复用连接池, 11 服务并发时避免每请求都新建 TCP
#      连接. 注意: docker 已经单独用 urllib3.PoolManager (跟 web_client 风
#      格一致 — 单次请求), HTTP 6 服务走共享 pool 走 start 模式不同场景.
#   3. self-signed cert: HTTPS (kubernetes 10250) 强制 cert_reqs="CERT_NONE",
#      跟 try_docker_unauth 一致避免 UNREACHABLE 假阳. urllib3 全局
#      disable_warnings 已在文件顶部 (跟 docker 共享).
#   4. body 截前 4KB 足够判 cluster_name / couchdb / clusterInfo / overview
#      (kubelet /pods 在无授权时可能返长 JSON, 截 4KB 不影响 FOUND 判定).
#   5. 4 态语义: 网络层错 (urllib3 TimeoutError / NewConnectionError /
#      MaxRetryError / ConnectTimeoutError / ReadTimeoutError) → UNREACHABLE;
#      协议层错 (JSON parse / 字段缺失 / HTTP 5xx) → logger.debug + ERROR;
#      业务判定 (200 + 关键字段) → FOUND; 401/403 → DENIED.
#   6. API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR), 跟 5 个 TCP 函数
#      对称. scan_unauth_batch 通过 duck typing 调用, 无需新增 dispatch 分支.
#   7. ScanResult 字段约束: dataclass 只有 status/target/detail/error_msg,
#      不传 evidence=... (agent-A docker 用了 evidence= 是 overspec,
#      主 Agent 整合阶段统一处理; 我们 6 函数严格遵循 4 字段).
#
# urllib3 模块级 warnings 关闭已在顶部统一处理 (跟 docker 共享).

_HTTP_POOL_MAXSIZE = 10
_HTTP_POOL_NUMPOOLS = 10
_HTTP_BODY_MAX = 4096  # 4KB 上限, 防止恶意巨型响应 OOM (kubelet /pods 单 pod metadata < 2KB)
_HTTP_UA = "DarkHunter/2.1 scan-unauth (urllib3)"

# 模块级单例 pool; 同一 scheme 复用连接, 不同 scheme (http vs https)
# 分别建一个 pool 避免 SSL context 混乱.
_http_pool_http: Optional[urllib3.PoolManager] = None
_http_pool_https: Optional[urllib3.PoolManager] = None


def _get_http_pool(use_https: bool) -> urllib3.PoolManager:
    """获取模块级单例 urllib3.PoolManager. HTTP / HTTPS 分别一个 pool."""
    global _http_pool_http, _http_pool_https
    if use_https:
        if _http_pool_https is None:
            _http_pool_https = urllib3.PoolManager(
                num_pools=_HTTP_POOL_NUMPOOLS,
                maxsize=_HTTP_POOL_MAXSIZE,
                cert_reqs="CERT_NONE",  # HTTPS 服务自签证书兜底
                retries=False,  # 不重试, 跟 web_brute 风格对齐
            )
        return _http_pool_https
    if _http_pool_http is None:
        _http_pool_http = urllib3.PoolManager(
            num_pools=_HTTP_POOL_NUMPOOLS,
            maxsize=_HTTP_POOL_MAXSIZE,
            cert_reqs="CERT_REQUIRED",
            retries=False,
        )
    return _http_pool_http


def _http_get(url: str, timeout: float, use_https: bool) -> Tuple[int, str]:
    """urllib3 GET 包装. 返 (status_code, body_text). 失败抛 HTTPError /
    TimeoutError / NewConnectionError / MaxRetryError 等由 caller 归类.

    :param url: 完整 URL (含 scheme://host:port/path).
    :param timeout: per-request 秒 (connect 跟 read 都按这个值, 至少 1.0).
    :param use_https: 透传, 影响 cert_reqs (HTTPS 时 CERT_NONE).
    :return: (status, body_text). status=0 仅当网络错抛异常前的占位.
    :raise: urllib3.exceptions.HTTPError (含子类 TimeoutError /
            NewConnectionError / MaxRetryError / ConnectTimeoutError /
            ReadTimeoutError).
    """
    pool = _get_http_pool(use_https)
    # connect 跟 read 都按 caller 的 timeout; 最少 1 秒避免 0 timeout 触发 ValueError.
    connect_to = max(1.0, min(timeout, 3.0))
    read_to = max(1.0, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)
    resp = pool.request(
        "GET",
        url,
        headers={"User-Agent": _HTTP_UA, "Accept": "application/json,*/*;q=0.1"},
        timeout=u3_timeout,
        redirect=False,  # 未授权探测不跟重定向 (避免慢)
        retries=False,
    )
    body_text = resp.data[:_HTTP_BODY_MAX].decode("utf-8", errors="replace")
    return resp.status, body_text


# 网络层异常类型 — 跟 web_client._is_network_error 对齐, 触发时归 UNREACHABLE.
_HTTP_NETWORK_EXC: Tuple[type, ...] = (
    urllib3.exceptions.TimeoutError,         # urllib3 base TimeoutError (subclass of HTTPError)
    urllib3.exceptions.ConnectTimeoutError,  # 连接阶段超时
    urllib3.exceptions.ReadTimeoutError,     # 读阶段超时
    urllib3.exceptions.NewConnectionError,   # TCP connect 失败 (RST / ENETUNREACH 等)
    urllib3.exceptions.ProxyError,           # 代理不可用
)


def _is_http_network_error(exc: BaseException) -> bool:
    """判断 urllib3 异常是否属于网络层错 → UNREACHABLE.

    跟 brute/tools/web_client.py::_is_network_error 同语义; 此处复刻一份
    避免 cross-package import (recon/tools 不应 import brute/tools).
    """
    if isinstance(exc, _HTTP_NETWORK_EXC):
        return True
    # MaxRetryError 包装了下层异常, 拆 reason 再判一次.
    if isinstance(exc, urllib3.exceptions.MaxRetryError) and exc.reason is not None:
        return _is_http_network_error(exc.reason)
    return False


# ============================================================
# 1) Elasticsearch 9200
# ============================================================

def try_elasticsearch_unauth(host: str, port: int = 9200, timeout: float = 3.0,
                              use_https: bool = False) -> ScanResult:
    """Elasticsearch 9200 未授权探测 (HTTP ``GET /``).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET / 而不是 GET /_cluster/health:
      - GET / 返 ES 集群 root info (cluster_name / version / tagline), ~500B,
        既能验证存活也能拿到 cluster_name + version 一手信息
      - /_cluster/health 也可, 但额外返 shards 列表, 体积冗余
      - X-Pack security 开启时 GET / 仍返 cluster_name (因为 health/read 类
        endpoint 默认开放), 真要鉴权要 GET /_cat/indices 或 _search

    4 态语义:
      FOUND + detail="es:<version>" — 200 + cluster_name JSON 解析成功
      FOUND + detail="es:json-only" — 200 + JSON 但字段缺失 (极少)
      DENIED (FOUND + detail 标 auth) — 401/403
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 9200.
    :param timeout: HTTP 超时秒.
    :param use_https: ES 通常 HTTP, 仅当 X-Pack security 强制 TLS 时传 True.
    :return: ScanResult. FOUND detail 含 cluster_name + version.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/"
    target_str = f"{host}:{port}"
    try:
        status, body = _http_get(url, timeout, use_https)
    except urllib3.exceptions.HTTPError as e:
        # 网络层错 → UNREACHABLE; 协议层错 (SSLError / LocationParseError 等) → ERROR
        if _is_http_network_error(e):
            logger.debug("elasticsearch net fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg=f"elasticsearch net fail: {type(e).__name__}: {e}"[:200],
            )
        logger.debug("elasticsearch proto fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"elasticsearch proto fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("elasticsearch unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"elasticsearch unexpected: {type(e).__name__}: {e}"[:200],
        )

    if status in (401, 403):
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="elasticsearch:(auth required)",
        )
    if status != 200:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"elasticsearch: HTTP {status}",
        )
    # 200 OK: 校验 cluster_name + version 字段
    if '"cluster_name"' not in body:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="elasticsearch:no-cluster_name",
        )
    try:
        data = json.loads(body)
    except (ValueError, TypeError) as e:
        logger.debug("elasticsearch json fail %s: %s", target_str, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"elasticsearch json parse: {type(e).__name__}: {e}"[:200],
        )
    cluster = data.get("cluster_name", "unknown") if isinstance(data, dict) else "unknown"
    version_obj = data.get("version", {}) if isinstance(data, dict) else {}
    version = version_obj.get("number", "unknown") if isinstance(version_obj, dict) else "unknown"
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=f"elasticsearch:{version}",
        error_msg=None,
    )


# ============================================================
# 2) CouchDB 5984
# ============================================================

def try_couchdb_unauth(host: str, port: int = 5984, timeout: float = 3.0,
                       use_https: bool = False) -> ScanResult:
    """CouchDB 5984 未授权探测 (HTTP ``GET /``).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET / 而不是 GET /_all_dbs:
      - GET / 返 CouchDB welcome JSON ({"couchdb": "Welcome", "version": "X.Y.Z"}),
        ~100B, 既能验证存活也能拿版本
      - /_all_dbs 返数据库列表, 体积冗余且某些 CouchDB 配置禁用
      - 注意: CouchDB 默认 admin party (无密码), GET / 不需要 auth;
        配 CouchDB 2.x+ 通常启 _admin 用户, 此时 GET / 仍开放, 只是 PUT/DELETE 需 admin

    4 态语义:
      FOUND + detail="couchdb:<version>" — 200 + couchdb welcome 字段
      FOUND + detail="couchdb:welcome-only" — 200 + couchdb 字段但无 version
      DENIED (FOUND + detail 标 auth) — 401/403
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 5984.
    :param timeout: HTTP 超时秒.
    :param use_https: CouchDB 通常 HTTP (5984), 极少 HTTPS.
    :return: ScanResult. FOUND detail 含 version.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/"
    target_str = f"{host}:{port}"
    try:
        status, body = _http_get(url, timeout, use_https)
    except urllib3.exceptions.HTTPError as e:
        if _is_http_network_error(e):
            logger.debug("couchdb net fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg=f"couchdb net fail: {type(e).__name__}: {e}"[:200],
            )
        logger.debug("couchdb proto fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"couchdb proto fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("couchdb unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"couchdb unexpected: {type(e).__name__}: {e}"[:200],
        )

    if status in (401, 403):
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="couchdb:(auth required)",
        )
    if status != 200:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"couchdb: HTTP {status}",
        )
    # 200 OK: 校验 couchdb welcome 字段
    if '"couchdb"' not in body:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="couchdb:no-welcome",
        )
    try:
        data = json.loads(body)
    except (ValueError, TypeError) as e:
        logger.debug("couchdb json fail %s: %s", target_str, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"couchdb json parse: {type(e).__name__}: {e}"[:200],
        )
    version = "unknown"
    if isinstance(data, dict):
        # couchdb 字段值是 "Welcome" (字符串), version 是 "X.Y.Z"
        couchdb_field = data.get("couchdb", "")
        version = data.get("version", "unknown") if isinstance(data.get("version"), str) else "unknown"
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=f"couchdb:{version}",
    )


# ============================================================
# 3) Kubernetes kubelet API 10250 (HTTPS 强制)
# ============================================================

def try_k8s_unauth(host: str, port: int = 10250, timeout: float = 3.0,
                   use_https: bool = True) -> ScanResult:
    """Kubernetes kubelet API 10250 未授权探测 (HTTPS ``GET /pods``).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET /pods 而不是 GET /:
      - kubelet root / 返 404 (kubelet 只暴露特定 endpoint)
      - GET /pods 返 JSON {"items":[...]} 列表, kubelet 默认在未授权模式下
        允许此 endpoint (匿名认证 authn 关闭时), 200 即未授权可枚举 pods
      - /runningpods /metrics 也可, 但 /pods 是最广泛部署的默认 endpoint

    TLS 强制: kubelet 默认自签证书 (--kubelet-certificate-authority /certDir),
    默认 use_https=True + cert_reqs="CERT_NONE" 兜底, 避免 UNREACHABLE 假阳.
    caller 仍可显式 use_https=False (罕见, 跟 docker 自签 HTTP 场景类似).

    4 态语义:
      FOUND + detail="k8s:<pod_count>" — 200 + JSON items[] 数组
      FOUND + detail="k8s:empty" — 200 + 空 items[]
      DENIED (FOUND + detail 标 auth) — 401/403 (kubelet 启了 webhook authn)
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 10250 (kubelet read-only API 10255 也常开, 但 10250 是主).
    :param timeout: HTTP 超时秒.
    :param use_https: 默认 True; HTTPS 自签证书由 _get_http_pool CERT_NONE 兜底.
    :return: ScanResult. FOUND detail 含 pod 数量.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/pods"
    target_str = f"{host}:{port}"
    try:
        status, body = _http_get(url, timeout, use_https)
    except urllib3.exceptions.HTTPError as e:
        if _is_http_network_error(e):
            logger.debug("k8s net fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg=f"k8s net fail: {type(e).__name__}: {e}"[:200],
            )
        # SSLError / LocationParseError 等 → ERROR (协议层)
        logger.debug("k8s proto fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"k8s proto fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("k8s unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"k8s unexpected: {type(e).__name__}: {e}"[:200],
        )

    if status in (401, 403):
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="k8s:(auth required)",
        )
    if status != 200:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"k8s: HTTP {status}",
        )
    # 200 OK: 校验 JSON items 数组
    if '"items"' not in body:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="k8s:no-items",
        )
    try:
        data = json.loads(body)
    except (ValueError, TypeError) as e:
        logger.debug("k8s json fail %s: %s", target_str, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"k8s json parse: {type(e).__name__}: {e}"[:200],
        )
    items = data.get("items", []) if isinstance(data, dict) else []
    if not isinstance(items, list):
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="k8s:items-not-list",
        )
    count = len(items)
    if count == 0:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="k8s:empty",
        )
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=f"k8s:{count}",
    )


# ============================================================
# 4) Jenkins 8080
# ============================================================

def try_jenkins_unauth(host: str, port: int = 8080, timeout: float = 3.0,
                       use_https: bool = False, path: str = "/api/json") -> ScanResult:
    """Jenkins 8080 未授权探测 (HTTP ``GET /api/json``).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET /api/json 而不是 GET /scriptText:
      - GET /api/json 是 Jenkins 公开 API 根, 返 Jenkins 实例元信息 (mode /
        nodeName / nodeDescription / version), 不需要 auth, ~300B
      - GET /scriptText (Groovy 控制台) 是 Jenkins 0day 重灾区, 默认开启
        但 jenkins 2.x 安全策略下要求 Overall/Read 权限 (会返 403)
      - 即便 Jenkins 启了"匿名可读" (默认), GET /api/json 也总是开放; 真
        要判 RCE 风险还得 GET /scriptText (主 Agent 整合阶段可加 --deep)

    4 态语义:
      FOUND + detail="jenkins:<mode>" — 200 + Jenkins JSON
      DENIED (FOUND + detail 标 auth) — 401/403
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 8080; Jenkins 常见 8080/8443.
    :param timeout: HTTP 超时秒.
    :param use_https: Jenkins 通常 HTTP, 8443 时 caller 传 True.
    :param path: 探测路径, 默认 "/api/json". 上游方案 §1 标 "/scriptText"
                  可作 deep probe 候选; 默认不动 (保持 caller 可控).
    :return: ScanResult. FOUND detail 含 Jenkins mode.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}{path}"
    target_str = f"{host}:{port}"
    try:
        status, body = _http_get(url, timeout, use_https)
    except urllib3.exceptions.HTTPError as e:
        if _is_http_network_error(e):
            logger.debug("jenkins net fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg=f"jenkins net fail: {type(e).__name__}: {e}"[:200],
            )
        logger.debug("jenkins proto fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"jenkins proto fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("jenkins unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"jenkins unexpected: {type(e).__name__}: {e}"[:200],
        )

    if status in (401, 403):
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="jenkins:(auth required)",
        )
    if status != 200:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"jenkins: HTTP {status}",
        )
    # 200 OK: 校验 Jenkins 标识 (mode / nodeName 字段)
    if '"mode"' not in body and '"nodeName"' not in body:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="jenkins:no-mode",
        )
    try:
        data = json.loads(body)
    except (ValueError, TypeError) as e:
        logger.debug("jenkins json fail %s: %s", target_str, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"jenkins json parse: {type(e).__name__}: {e}"[:200],
        )
    mode = "unknown"
    if isinstance(data, dict):
        m = data.get("mode", "unknown")
        if isinstance(m, str):
            mode = m
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=f"jenkins:{mode}",
    )


# ============================================================
# 5) Hadoop YARN 8088
# ============================================================

def try_yarn_unauth(host: str, port: int = 8088, timeout: float = 3.0,
                    use_https: bool = False) -> ScanResult:
    """Hadoop YARN 8088 未授权探测 (HTTP ``GET /ws/v1/cluster/info``).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET /ws/v1/cluster/info 而不是 GET /:
      - YARN ResourceManager Web UI root 是 HTML (人眼看的), 不方便 JSON 解析
      - /ws/v1/cluster/info 是 YARN REST API, 返 JSON
        {"clusterInfo":{"id":"...","startedOn":..., ...}}, 不需要 auth
      - YARN 默认 WebAppProxyServer 不启 authn, 默认未授权可访问

    4 态语义:
      FOUND + detail="yarn:<cluster_id>" — 200 + clusterInfo JSON
      FOUND + detail="yarn:no-clusterInfo" — 200 + 200 但字段缺失
      DENIED (FOUND + detail 标 auth) — 401/403
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 8088; YARN 常见 8088/8090.
    :param timeout: HTTP 超时秒.
    :param use_https: YARN 通常 HTTP, 仅启 HTTPS 时 caller 传 True.
    :return: ScanResult. FOUND detail 含 clusterInfo.id.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/ws/v1/cluster/info"
    target_str = f"{host}:{port}"
    try:
        status, body = _http_get(url, timeout, use_https)
    except urllib3.exceptions.HTTPError as e:
        if _is_http_network_error(e):
            logger.debug("yarn net fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg=f"yarn net fail: {type(e).__name__}: {e}"[:200],
            )
        logger.debug("yarn proto fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"yarn proto fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("yarn unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"yarn unexpected: {type(e).__name__}: {e}"[:200],
        )

    if status in (401, 403):
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="yarn:(auth required)",
        )
    if status != 200:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"yarn: HTTP {status}",
        )
    # 200 OK: 校验 clusterInfo 字段
    if '"clusterInfo"' not in body:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="yarn:no-clusterInfo",
        )
    try:
        data = json.loads(body)
    except (ValueError, TypeError) as e:
        logger.debug("yarn json fail %s: %s", target_str, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"yarn json parse: {type(e).__name__}: {e}"[:200],
        )
    cluster_id = "unknown"
    if isinstance(data, dict):
        ci = data.get("clusterInfo", {})
        if isinstance(ci, dict):
            cid = ci.get("id", "unknown")
            if isinstance(cid, str):
                cluster_id = cid
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=f"yarn:{cluster_id}",
    )


# ============================================================
# 6) RabbitMQ 15672
# ============================================================

def try_rabbitmq_unauth(host: str, port: int = 15672, timeout: float = 3.0,
                        use_https: bool = False) -> ScanResult:
    """RabbitMQ 15672 未授权探测 (HTTP ``GET /api/overview``).

    API 契约: 返回 ScanResult, 不抛错 (异常归 ERROR).

    为什么 GET /api/overview 而不是 GET /:
      - GET / 返 HTML 管理 UI, 不方便解析
      - /api/overview 返 RabbitMQ overview JSON (rabbitmq_version / product /
        product_version), ~500B, 是 Management Plugin 公开 endpoint
      - RabbitMQ 默认启 management plugin + guest:guest 默认账号; loopback
        (localhost) 才允许 guest 登录, 远程 host 访问 15672 通常 401

    4 态语义:
      FOUND + detail="rabbitmq:<version>" — 200 + overview JSON
      DENIED + detail="rabbitmq:auth_required" — 401 (guest 远程被拒) — 注意
        此处返回 DENIED 状态 (跟 web-vuln-scan 一致) 而非 FOUND, 跟 5 TCP
        函数 FOUND+detail 标 auth 略不同 — RabbitMQ 401 是"明确知道服务在
        但 guest:guest 不接受", 跟 web 服务 DENIED 语义一致.
      FOUND + detail="rabbitmq:no-version" — 200 但字段缺失
      UNREACHABLE / ERROR

    :param host: 目标 IP / 域名.
    :param port: 默认 15672.
    :param timeout: HTTP 超时秒.
    :param use_https: RabbitMQ 通常 HTTP, 启用 TLS 时 caller 传 True.
    :return: ScanResult. FOUND detail 含 rabbitmq_version.
    """
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/api/overview"
    target_str = f"{host}:{port}"
    try:
        status, body = _http_get(url, timeout, use_https)
    except urllib3.exceptions.HTTPError as e:
        if _is_http_network_error(e):
            logger.debug("rabbitmq net fail %s - %s: %s", target_str, type(e).__name__, e)
            return ScanResult(
                status=ScanStatus.UNREACHABLE,
                target=target_str,
                error_msg=f"rabbitmq net fail: {type(e).__name__}: {e}"[:200],
            )
        logger.debug("rabbitmq proto fail %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"rabbitmq proto fail: {type(e).__name__}: {e}"[:200],
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("rabbitmq unexpected %s - %s: %s", target_str, type(e).__name__, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"rabbitmq unexpected: {type(e).__name__}: {e}"[:200],
        )

    if status in (401, 403):
        # RabbitMQ 远程访问 guest 默认被拒 → FOUND + detail 标 auth_required
        # (跟 5 TCP 函数一致; ScanStatus 只有 FOUND/NOT_FOUND/UNREACHABLE/ERROR
        # 4 态, 没有 DENIED — DENIED 是 LoginStatus 的语义, 不可借用).
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="rabbitmq:(auth required)",
        )
    if status != 200:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"rabbitmq: HTTP {status}",
        )
    # 200 OK: 校验 rabbitmq_version 字段
    if '"rabbitmq_version"' not in body and '"product_version"' not in body:
        return ScanResult(
            status=ScanStatus.FOUND,
            target=target_str,
            detail="rabbitmq:no-version",
        )
    try:
        data = json.loads(body)
    except (ValueError, TypeError) as e:
        logger.debug("rabbitmq json fail %s: %s", target_str, e)
        return ScanResult(
            status=ScanStatus.ERROR,
            target=target_str,
            error_msg=f"rabbitmq json parse: {type(e).__name__}: {e}"[:200],
        )
    version = "unknown"
    if isinstance(data, dict):
        v = data.get("rabbitmq_version")
        if not isinstance(v, str):
            v = data.get("product_version", "unknown")
        if isinstance(v, str):
            version = v
    return ScanResult(
        status=ScanStatus.FOUND,
        target=target_str,
        detail=f"rabbitmq:{version}",
    )


# ============================================================
# 服务注册表 (11 条: agent-A 5 + agent-B 6) — 必须在所有 try_*_unauth
# 函数定义之后才赋值, 否则 dict 字面量里的函数名引用会触发 NameError.
# ============================================================

# value 格式: (default_port, probe_fn, protocol)
# protocol 仅作 hint 字段, 当前实现未用到; 11 条全填 "tcp" (HTTP over TCP
# 实质上仍是 TCP), 区分留给 schema 后续扩展.
SERVICE_REGISTRY: Dict[str, Tuple[int, Any, str]] = {
    # === TCP 类 5 条 (agent-A 实装) ===
    "redis": (6379, try_redis_unauth, "tcp"),
    "mongodb": (27017, try_mongodb_unauth, "tcp"),
    "memcached": (11211, try_memcached_unauth, "tcp"),
    "zookeeper": (2181, try_zookeeper_unauth, "tcp"),
    "docker": (2375, try_docker_unauth, "tcp"),
    # === HTTP/HTTPS 类 6 条 (agent-B 实装, 2026-06-30) ===
    "elasticsearch": (9200, try_elasticsearch_unauth, "tcp"),
    "couchdb": (5984, try_couchdb_unauth, "tcp"),
    "kubernetes": (10250, try_k8s_unauth, "tcp"),
    "jenkins": (8080, try_jenkins_unauth, "tcp"),
    "yarn": (8088, try_yarn_unauth, "tcp"),
    "rabbitmq": (15672, try_rabbitmq_unauth, "tcp"),
}


if __name__ == "__main__":
    # 自检: 仅打印模块级状态, 不发包
    # 注: 本模块依赖 recon.tools 双注册, 必须用 `python -m recon.tools.unauth_probe` 跑
    # (跟 scan_udp.py / sniff_alert.py 一致, 直接 python 跑会 ModuleNotFoundError)
    print("unauth_probe self-check")
    print("  SERVICE_REGISTRY size =", len(SERVICE_REGISTRY))
    print("  service names =", list(SERVICE_REGISTRY.keys()))
    for name, (port, fn, proto) in SERVICE_REGISTRY.items():
        print(f"    {name}: port={port} fn={fn.__name__} proto={proto}")