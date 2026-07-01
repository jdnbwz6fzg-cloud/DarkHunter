#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_webui_subprocess.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 批次 1 Round 3 — 验证子进程化 + WebSocket 进度推送:
    1. 启动 darkhunter-webui (后台)
    2. POST /api/v1/jobs (scan-host 极简参数, 避免依赖 192.168.88.66 在线)
    3. 拿到 job_id, GET /api/v1/jobs/{id} 初始 status=PENDING/RUNNING
    4. WS /ws/jobs/{id} 连上, 收 ≥1 progress 帧 (或 log 帧)
    5. 等 status=SUCCESS/FAILED (最多 60s)
    6. 任务完成 WS 自动关闭
    7. GET /api/v1/jobs/{id}/results 不为 404 (可能 409 未完成 或 200 空列表)
    8. 干净关闭
退出码: 0 PASS / 1 FAIL / 2 SKIP
用法:
    python verify_webui_subprocess.py
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import List, Optional, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win")
WS_TEST_PORT = 8767
WS_TEST_HOST = "127.0.0.1"


def _print_section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)


def _wait_port(host: str, port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _http_post_json(url: str, body: dict, timeout: float = 5.0) -> Tuple[int, str]:
    """最小 HTTP/1.1 POST JSON."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _http_get(url: str, timeout: float = 5.0) -> Tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _ws_recv_frames(host: str, port: int, path: str,
                    timeout_total: float = 30.0) -> List[dict]:
    """最小 WS 客户端 (RFC 6455) — 不引 websockets 库 (webui 也不引).

    只支持文本帧 (server→client), 跟 FastAPI WebSocket 兼容.
    :return: list[dict] (反序列化后的 JSON 帧)
    """
    import base64
    import hashlib
    import secrets
    import struct

    sock = socket.create_connection((host, port), timeout=5.0)
    try:
        # WebSocket 握手
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        # 读响应头 (到 \r\n\r\n)
        buf = b""
        deadline = time.time() + 5.0
        while b"\r\n\r\n" not in buf and time.time() < deadline:
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError("ws handshake closed")
            buf += chunk
        if b" 101 " not in buf.split(b"\r\n", 1)[0]:
            raise ConnectionError(f"ws handshake failed: {buf[:200]!r}")

        # 读帧
        frames: List[dict] = []
        deadline = time.time() + timeout_total
        leftover = b""
        while time.time() < deadline:
            sock.settimeout(min(2.0, max(0.1, deadline - time.time())))
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                # 没数据 → 检查是否还连着; 任务完成 server 5s 后会 close
                if leftover:
                    continue
                # 试一次 peek
                try:
                    sock.sendall(b"")  # 触发 broken pipe 探测
                except (BrokenPipeError, ConnectionResetError):
                    break
                continue
            if not chunk:
                break  # server closed
            leftover += chunk
            # 解帧 (简化: 不处理 fragmentation / ping/pong / 控制帧)
            while len(leftover) >= 2:
                b1, b2 = leftover[0], leftover[1]
                fin = b1 & 0x80
                opcode = b1 & 0x0F
                masked = b2 & 0x80
                plen = b2 & 0x7F
                idx = 2
                if plen == 126:
                    if len(leftover) < 4:
                        break
                    plen = struct.unpack(">H", leftover[2:4])[0]
                    idx = 4
                elif plen == 127:
                    if len(leftover) < 10:
                        break
                    plen = struct.unpack(">Q", leftover[2:10])[0]
                    idx = 10
                if masked:
                    if len(leftover) < idx + 4:
                        break
                    mask_key = leftover[idx:idx + 4]
                    idx += 4
                else:
                    mask_key = None
                if len(leftover) < idx + plen:
                    break
                payload = leftover[idx:idx + plen]
                leftover = leftover[idx + plen:]
                if mask_key:
                    payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
                if opcode == 0x1 and (fin or True):  # text frame
                    try:
                        frames.append(json.loads(payload.decode("utf-8", errors="replace")))
                    except json.JSONDecodeError:
                        pass
                elif opcode == 0x8:  # close
                    return frames
                # ping/pong/binary 忽略
        return frames
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _kill_port(port: int) -> None:
    """跨平台杀掉监听端口的进程."""
    if IS_WINDOWS:
        # netstat -ano 拿 PID → taskkill /F /PID
        # 注: Windows netstat 输出可能含非 UTF-8 字节 (GBK locale),
        # 用 errors="replace" 兜底, 避免 UnicodeDecodeError
        out = subprocess.run(
            ["netstat", "-ano", "-p", "TCP"],
            capture_output=True, timeout=5,
        ).stdout.decode("utf-8", errors="replace")
        for line in out.splitlines():
            if f":{port}" in line and "LISTENING" in line:
                parts = line.split()
                if len(parts) >= 5:
                    try:
                        pid = int(parts[-1])
                        subprocess.run(
                            ["taskkill", "/F", "/PID", str(pid)],
                            capture_output=True,
                        )
                    except (ValueError, subprocess.TimeoutExpired):
                        pass
    else:
        # Linux/macOS: lsof -ti :port | xargs kill -9
        try:
            pids = subprocess.run(
                ["lsof", "-ti", f":{port}"],
                capture_output=True, timeout=5,
            ).stdout.decode("utf-8", errors="replace").strip().split()
            for pid in pids:
                subprocess.run(["kill", "-9", pid], capture_output=True)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass


def _check_webui_ready() -> bool:
    try:
        import webui  # noqa: F401
        import webui.app  # noqa: F401
        import webui.services.job_manager  # noqa: F401
        return True
    except ImportError as e:
        print(f"  [skip] webui.services 导入失败: {e}")
        return False


def test_verify_webui_subprocess() -> int:
    _print_section("verify_webui_subprocess — 子进程化 + WebSocket (Round 3)")

    if not _check_webui_ready():
        return 2

    # 0. 准备 jobs_dir (避免 lifespan mkdir 异常)
    jobs_dir = PROJECT_ROOT / "data" / "verify_subprocess_jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    # 1. 启动 webui (后台, 自定义端口 + jobs-dir 隔离)
    print(f"\n[1/8] 启动 darkhunter-webui --port {WS_TEST_PORT}")
    log_path = jobs_dir / "webui.log"
    log_file = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        ["darkhunter-webui", "--port", str(WS_TEST_PORT), "--jobs-dir", str(jobs_dir)],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        cwd=str(PROJECT_ROOT),
    )
    if not _wait_port(WS_TEST_HOST, WS_TEST_PORT, timeout=10.0):
        log_file.flush()
        print(f"  FAIL: 端口 {WS_TEST_PORT} 未起来")
        print(f"  日志: {log_path.read_text(encoding='utf-8', errors='replace')[:500]}")
        _kill_port(WS_TEST_PORT)
        log_file.close()
        return 1
    print(f"  OK: 端口 {WS_TEST_PORT} 起来 (pid={proc.pid})")

    try:
        # 2. POST 任务 (scan-host 用 scanme.nmap.org 兜底, 不依赖 88.66 在线)
        print("\n[2/8] POST /api/v1/jobs (scan-host scanme.nmap.org)")
        body = {
            "tool": "scan-host",
            "args": ["-H", "scanme.nmap.org", "-t", "5", "--timeout", "2"],
        }
        status, resp = _http_post_json(
            f"http://{WS_TEST_HOST}:{WS_TEST_PORT}/api/v1/jobs", body,
        )
        if status != 201:
            print(f"  FAIL: POST 返 {status}: {resp[:300]}")
            return 1
        try:
            j = json.loads(resp)
            job_id = j.get("id")
        except json.JSONDecodeError as e:
            print(f"  FAIL: POST 返非 JSON: {e}: {resp[:200]}")
            return 1
        if not job_id:
            print(f"  FAIL: POST 返 JSON 但缺 id: {j}")
            return 1
        print(f"  OK: job_id={job_id}")

        # 3. GET 初始 status
        print("\n[3/8] GET /api/v1/jobs/{id} 初始状态")
        status, resp = _http_get(
            f"http://{WS_TEST_HOST}:{WS_TEST_PORT}/api/v1/jobs/{job_id}",
        )
        if status != 200:
            print(f"  FAIL: GET 返 {status}: {resp[:200]}")
            return 1
        j = json.loads(resp)
        initial_status = j.get("status")
        if initial_status not in ("PENDING", "RUNNING", "SUCCESS", "FAILED"):
            print(f"  FAIL: 初始 status={initial_status!r}")
            return 1
        print(f"  OK: initial status={initial_status}")

        # 4. WS 连上收帧 (最多 30s, 等任务完成)
        print("\n[4/8] WS /ws/jobs/{id} 收 ≥1 帧 (最多 30s)")
        frames = _ws_recv_frames(
            WS_TEST_HOST, WS_TEST_PORT, f"/ws/jobs/{job_id}",
            timeout_total=30.0,
        )
        if not frames:
            print(f"  FAIL: WS 30s 内未收到任何帧 (任务可能太慢或 WS 未实现)")
            return 1
        types_seen = {f.get("type") for f in frames}
        print(f"  OK: 收到 {len(frames)} 帧, type={sorted(types_seen)}")
        if not (types_seen & {"progress", "log", "done", "error"}):
            print(f"  FAIL: WS 帧 type 都不在预期集合: {types_seen}")
            return 1

        # 5. 等 status=SUCCESS 或 FAILED (≤30s)
        print("\n[5/8] 等任务完成 (status=SUCCESS/FAILED, ≤30s)")
        final_status: Optional[str] = None
        deadline = time.time() + 30.0
        while time.time() < deadline:
            status, resp = _http_get(
                f"http://{WS_TEST_HOST}:{WS_TEST_PORT}/api/v1/jobs/{job_id}",
            )
            if status == 200:
                final_status = json.loads(resp).get("status")
                if final_status in ("SUCCESS", "FAILED"):
                    break
            time.sleep(1.0)
        if final_status not in ("SUCCESS", "FAILED"):
            print(f"  FAIL: 30s 内未结束, last_status={final_status}")
            return 1
        print(f"  OK: final status={final_status}")

        # 6. 验证 WS 收到 done/error 帧 (任务结束标志)
        print("\n[6/8] 验证 WS 收到 done / error 帧")
        if not (types_seen & {"done", "error"}):
            # 可能在 (4) 收完帧时 done 还没推 — 再连一次确认
            extra = _ws_recv_frames(
                WS_TEST_HOST, WS_TEST_PORT, f"/ws/jobs/{job_id}",
                timeout_total=5.0,
            )
            extra_types = {f.get("type") for f in extra}
            if not (extra_types & {"done", "error"}):
                print(f"  FAIL: WS 未收到 done/error (types seen: {types_seen} + {extra_types})")
                return 1
            print(f"  OK: 二次 WS 收到 done/error")
        else:
            print(f"  OK: WS 含 done/error")

        # 7. GET /results (可能 200 空 / 200 命中 / 409 未完成 — 这里已 SUCCESS 应 200)
        print("\n[7/8] GET /api/v1/jobs/{id}/results")
        status, resp = _http_get(
            f"http://{WS_TEST_HOST}:{WS_TEST_PORT}/api/v1/jobs/{job_id}/results",
        )
        if status == 404:
            print(f"  FAIL: /results 返 404 (job 不应不存在)")
            return 1
        if status not in (200, 409):
            print(f"  FAIL: /results 返 {status}: {resp[:200]}")
            return 1
        if status == 200:
            try:
                results = json.loads(resp)
                print(f"  OK: 收到 {len(results)} 条结果")
            except json.JSONDecodeError:
                print(f"  FAIL: /results 返非 JSON")
                return 1
        else:
            print(f"  OK: 409 (任务刚完成, 结果尚未解析 — 容忍)")

        # 8. 干净关闭 (Round 3 自带清理)
        print("\n[8/8] 干净关闭")
    finally:
        _kill_port(WS_TEST_PORT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log_file.close()

    _print_section("Summary")
    print("PASS — Round 3 全 8 步子进程 + WebSocket 验证通过")
    return 0


if __name__ == "__main__":
    try:
        rc = test_verify_webui_subprocess()
        sys.exit(rc)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[interrupted]")
        sys.exit(130)