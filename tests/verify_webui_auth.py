#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_webui_auth.py
@Author  : darkhunter-team
@Time    : 2026-07-03
@脚本说明: 验证 WebUI ``--token`` 在 HTML / API / WebSocket / 浏览器 cookie 下统一鉴权:
    1. 启动 ``python -m webui.app --token=<hex>``
    2. ``/health`` 匿名 200
    3. 登录所需 ``/static/css/main.css`` 匿名 200
    4. 未登录 HTML ``/`` 跳 ``/login``
    5. API 未登录 401
    6. API 错 Bearer 401
    7. API 正 Bearer 200
    8. 登录错 token 401
    9. 登录正 token 写 HttpOnly / SameSite=Lax 签名 cookie
    10. API 只带 cookie 200
    11. API 只带 cookie 可创建任务
    12. WS 未登录不得 101
    13. WS 只带 cookie 可 101 并收到 snapshot
退出码: 0 PASS / 1 FAIL / 2 SKIP (webui 导入失败)
用法:
    python tests/verify_webui_auth.py
"""
from __future__ import annotations

import base64
import http.client
import http.cookies
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    sys.stdout.reconfigure(encoding="utf-8")
except AttributeError:
    pass

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
IS_WINDOWS = sys.platform.startswith("win")
TEST_PORT = 8769
TEST_HOST = "127.0.0.1"


def _print_section(title: str) -> None:
    """打印 verify 分段标题.

    :param title: 分段标题.
    :return: 无.
    """
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)


def _wait_port(host: str, port: int, timeout: float = 10.0) -> bool:
    """等待 TCP 端口开始监听.

    :param host: 目标主机.
    :param port: 目标端口.
    :param timeout: 最长等待秒数.
    :return: True 表示端口已可连接.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _header(headers: Dict[str, str], name: str) -> str:
    """大小写不敏感读取 HTTP header.

    :param headers: ``dict(resp.getheaders())``.
    :param name: header 名.
    :return: header 值; 不存在返回空字符串.
    """
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return ""


def _http_request(
    method: str,
    url: str,
    body: Optional[dict] = None,
    headers: Optional[Dict[str, str]] = None,
    raw_body: Optional[bytes] = None,
    timeout: float = 5.0,
) -> Tuple[int, str, Dict[str, str]]:
    """最小 HTTP/1.1 请求; 不自动跟随 303, 便于验证登录跳转.

    :param method: HTTP 方法.
    :param url: 完整 HTTP URL.
    :param body: JSON body; None 表示无 JSON body.
    :param headers: 额外 headers.
    :param raw_body: 原始 body bytes; 用于 form-urlencoded 登录.
    :param timeout: socket 超时秒数.
    :return: ``(status, body_text, headers)``; 异常时 status=0.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http":
        return 0, f"EXC:ValueError:unsupported scheme {parsed.scheme!r}", {}
    data = raw_body
    h = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        h.setdefault("Content-Type", "application/json")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn = http.client.HTTPConnection(
        parsed.hostname or TEST_HOST,
        parsed.port or 80,
        timeout=timeout,
    )
    try:
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, raw.decode("utf-8", errors="replace"), dict(resp.getheaders())
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}", {}
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _form_body(fields: Dict[str, str]) -> bytes:
    """构造 ``application/x-www-form-urlencoded`` 请求体.

    :param fields: 表单字段.
    :return: UTF-8 bytes.
    """
    return urllib.parse.urlencode(fields).encode("utf-8")


def _auth_cookie_from_headers(headers: Dict[str, str]) -> Tuple[Optional[str], str]:
    """从 Set-Cookie 提取 WebUI 登录 cookie header.

    :param headers: HTTP 响应 headers.
    :return: ``(Cookie header 值, Set-Cookie 原文)``.
    """
    from webui.auth import AUTH_COOKIE_NAME

    set_cookie = _header(headers, "set-cookie")
    if not set_cookie:
        return None, ""
    parsed = http.cookies.SimpleCookie()
    parsed.load(set_cookie)
    morsel = parsed.get(AUTH_COOKIE_NAME)
    if morsel is None:
        return None, set_cookie
    return AUTH_COOKIE_NAME + "=" + morsel.value, set_cookie


def _ws_connect_and_recv(
    host: str,
    port: int,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    timeout_total: float = 5.0,
) -> Tuple[int, List[dict]]:
    """最小 WebSocket 握手并读取少量 server→client 文本帧.

    :param host: WebUI host.
    :param port: WebUI port.
    :param path: WebSocket path.
    :param headers: 额外握手 headers, 例 ``{"Cookie": "..."}``.
    :param timeout_total: 握手后读帧最长秒数.
    :return: ``(HTTP handshake status, JSON frames)``; 未握手成功时 frames 为空.
    """
    sock = socket.create_connection((host, port), timeout=5.0)
    frames: List[dict] = []
    try:
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        req = "\r\n".join(lines) + "\r\n\r\n"
        sock.sendall(req.encode("ascii"))

        buf = b""
        deadline = time.time() + 5.0
        while b"\r\n\r\n" not in buf and time.time() < deadline:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, _, leftover = buf.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0]
        parts = status_line.split()
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if status != 101:
            return status, frames

        deadline = time.time() + timeout_total
        while time.time() < deadline and len(frames) < 3:
            sock.settimeout(max(0.1, min(1.0, deadline - time.time())))
            if len(leftover) < 2:
                try:
                    leftover += sock.recv(4096)
                except socket.timeout:
                    continue
            parsed, leftover = _ws_pop_frame(leftover)
            if parsed is None:
                try:
                    leftover += sock.recv(4096)
                except socket.timeout:
                    continue
                parsed, leftover = _ws_pop_frame(leftover)
            if parsed is None:
                continue
            if parsed.get("type") == "close":
                break
            frames.append(parsed)
        return status, frames
    except Exception as e:  # noqa: BLE001
        return 0, [{"type": "exception", "error": f"{type(e).__name__}: {e}"}]
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _ws_pop_frame(buf: bytes) -> Tuple[Optional[dict], bytes]:
    """从 WebSocket buffer 中弹出一个完整文本帧.

    :param buf: 待读取 bytes.
    :return: ``(event, rest)``; 帧不完整时 event=None 且 rest 为原 buffer.
    """
    if len(buf) < 2:
        return None, buf
    b1, b2 = buf[0], buf[1]
    opcode = b1 & 0x0F
    masked = b2 & 0x80
    length = b2 & 0x7F
    offset = 2
    if length == 126:
        if len(buf) < 4:
            return None, buf
        length = struct.unpack(">H", buf[2:4])[0]
        offset = 4
    elif length == 127:
        if len(buf) < 10:
            return None, buf
        length = struct.unpack(">Q", buf[2:10])[0]
        offset = 10
    if masked:
        if len(buf) < offset + 4:
            return None, buf
        mask_key = buf[offset:offset + 4]
        offset += 4
    else:
        mask_key = None
    if len(buf) < offset + length:
        return None, buf
    payload = buf[offset:offset + length]
    rest = buf[offset + length:]
    if mask_key:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    if opcode == 0x8:
        return {"type": "close"}, rest
    if opcode != 0x1:
        return {"type": "raw", "opcode": opcode, "payload_len": length}, rest
    try:
        return json.loads(payload.decode("utf-8", errors="replace")), rest
    except json.JSONDecodeError:
        return {"type": "raw_text", "body": payload.decode("utf-8", errors="replace")}, rest


def _kill_port(port: int) -> None:
    """跨平台杀掉测试端口上的残留 WebUI 进程.

    :param port: TCP 端口.
    :return: 无.
    """
    if IS_WINDOWS:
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
    """确认 WebUI 包和 auth helper 可导入.

    :return: True 表示可继续跑验证; False 表示 SKIP.
    """
    try:
        import webui  # noqa: F401
        import webui.app  # noqa: F401
        import webui.auth  # noqa: F401
        return True
    except Exception as e:  # noqa: BLE001
        print(f"  [skip] webui 导入失败: {type(e).__name__}: {e}")
        return False


def test_verify_webui_auth() -> int:
    """主验证流程.

    :return: 0 PASS, 1 FAIL, 2 SKIP.
    """
    _print_section("verify_webui_auth — Token / Cookie / WebSocket 鉴权")

    if not _check_webui_ready():
        return 2

    token = secrets.token_hex(16)
    print(f"\n[1/13] 启动 python -m webui.app --port {TEST_PORT} --token=<随机>")
    print(f"       token={token[:8]}...")

    jobs_dir = PROJECT_ROOT / "data" / "verify_auth_jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    log_path = jobs_dir / "webui.log"
    log_file = open(log_path, "w", encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "webui.app",
            "--port", str(TEST_PORT),
            "--token", token,
            "--jobs-dir", str(jobs_dir),
        ],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        cwd=str(PROJECT_ROOT),
        env=env,
    )
    if not _wait_port(TEST_HOST, TEST_PORT, timeout=10.0):
        print(f"  FAIL: 端口 {TEST_PORT} 未起来")
        try:
            print(f"  日志: {log_path.read_text(encoding='utf-8', errors='replace')[:800]}")
        except OSError:
            pass
        _kill_port(TEST_PORT)
        log_file.close()
        return 1
    print(f"  OK: 端口 {TEST_PORT} 起来 + token 启用")

    try:
        base = f"http://{TEST_HOST}:{TEST_PORT}"

        print("\n[2/13] GET /health 无鉴权 → 期望 200")
        status, resp, _ = _http_request("GET", f"{base}/health")
        if status != 200:
            print(f"  FAIL: /health 返 {status}: {resp[:200]}")
            return 1
        health = json.loads(resp)
        if health.get("status") != "ok" or health.get("tools") != 4:
            print(f"  FAIL: /health body 异常: {health}")
            return 1
        print("  OK: /health 匿名 200")

        print("\n[3/13] GET /static/css/main.css 无鉴权 → 期望 200")
        status, resp, _ = _http_request("GET", f"{base}/static/css/main.css")
        if status != 200 or "--color-bg-0" not in resp:
            print(f"  FAIL: static 返 {status}: {resp[:120]}")
            return 1
        print("  OK: 登录所需静态资源匿名 200")

        print("\n[4/13] GET / 未登录 HTML → 期望 303 /login")
        status, _, headers = _http_request(
            "GET", f"{base}/",
            headers={"Accept": "text/html"},
        )
        location = _header(headers, "location")
        if status != 303 or not location.startswith("/login"):
            print(f"  FAIL: / 未登录返 {status}, Location={location!r}")
            return 1
        print(f"  OK: 303 Location={location}")

        print("\n[5/13] GET /api/v1/tools 未登录 → 期望 401")
        status, resp, _ = _http_request("GET", f"{base}/api/v1/tools")
        if status != 401:
            print(f"  FAIL: 未登录 API 返 {status}: {resp[:200]}")
            return 1
        print("  OK: API 未登录 401")

        print("\n[6/13] GET /api/v1/tools Bearer=wrong → 期望 401")
        status, resp, _ = _http_request(
            "GET", f"{base}/api/v1/tools",
            headers={"Authorization": "Bearer wrong-token-xxx"},
        )
        if status != 401:
            print(f"  FAIL: 错 token 返 {status}: {resp[:200]}")
            return 1
        print("  OK: 错 Bearer 401")

        print("\n[7/13] GET /api/v1/tools Bearer=<正确> → 期望 200")
        status, resp, _ = _http_request(
            "GET", f"{base}/api/v1/tools",
            headers={"Authorization": f"Bearer {token}"},
        )
        if status != 200:
            print(f"  FAIL: 正确 Bearer 返 {status}: {resp[:200]}")
            return 1
        tools = json.loads(resp)
        if len(tools) != 4:
            print(f"  FAIL: 工具数 {len(tools)}, 期望 4")
            return 1
        print("  OK: 正确 Bearer 200 + 4 工具")

        print("\n[8/13] POST /login 错 token → 期望 401 且不写 cookie")
        status, resp, headers = _http_request(
            "POST", f"{base}/login",
            raw_body=_form_body({"token": "wrong-token", "next": "/jobs"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if status != 401 or _header(headers, "set-cookie"):
            print(f"  FAIL: 错登录返 {status}, Set-Cookie={_header(headers, 'set-cookie')!r}")
            return 1
        if "wrong-token" in resp:
            print("  FAIL: 响应体泄露提交的错 token")
            return 1
        print("  OK: 错登录 401, 未写 cookie")

        print("\n[9/13] POST /login 正 token → 期望 303 + HttpOnly/SameSite=Lax cookie")
        status, _, headers = _http_request(
            "POST", f"{base}/login",
            raw_body=_form_body({"token": token, "next": "/jobs"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        cookie_header, set_cookie = _auth_cookie_from_headers(headers)
        if status != 303 or not cookie_header:
            print(f"  FAIL: 正登录返 {status}, Set-Cookie={set_cookie!r}")
            return 1
        set_cookie_lower = set_cookie.lower()
        if "httponly" not in set_cookie_lower or "samesite=lax" not in set_cookie_lower:
            print(f"  FAIL: cookie 属性缺失: {set_cookie}")
            return 1
        if token in cookie_header:
            print("  FAIL: cookie 中出现明文 token")
            return 1
        print("  OK: 登录写入签名 cookie, 未包含明文 token")

        print("\n[10/13] GET /api/v1/tools 只带 cookie → 期望 200")
        status, resp, _ = _http_request(
            "GET", f"{base}/api/v1/tools",
            headers={"Cookie": cookie_header},
        )
        if status != 200 or len(json.loads(resp)) != 4:
            print(f"  FAIL: cookie API 返 {status}: {resp[:200]}")
            return 1
        print("  OK: API fetch 场景可只靠 cookie")

        print("\n[11/13] POST /api/v1/jobs 只带 cookie → 期望 201")
        status, resp, _ = _http_request(
            "POST", f"{base}/api/v1/jobs",
            body={"tool": "scan-host", "args": ["-H", "127.0.0.1", "-t", "1", "--timeout", "1"]},
            headers={"Cookie": cookie_header},
        )
        if status != 201:
            print(f"  FAIL: cookie POST 返 {status}: {resp[:300]}")
            return 1
        job_id = json.loads(resp).get("id")
        if not job_id:
            print(f"  FAIL: 201 但缺 id: {resp[:300]}")
            return 1
        print(f"  OK: job_id={job_id[:8]}...")

        print("\n[12/13] WS /ws/jobs/{id} 未登录 → 期望不得 101")
        ws_status, ws_frames = _ws_connect_and_recv(
            TEST_HOST, TEST_PORT, f"/ws/jobs/{job_id}",
        )
        if ws_status == 101:
            print(f"  FAIL: 未登录 WS 被 accept, frames={ws_frames[:2]}")
            return 1
        print(f"  OK: 未登录 WS handshake status={ws_status}, 未 accept")

        print("\n[13/13] WS /ws/jobs/{id} 只带 cookie → 期望 101 + snapshot")
        ws_status, ws_frames = _ws_connect_and_recv(
            TEST_HOST, TEST_PORT, f"/ws/jobs/{job_id}",
            headers={"Cookie": cookie_header},
        )
        if ws_status != 101:
            print(f"  FAIL: cookie WS handshake status={ws_status}, frames={ws_frames[:2]}")
            return 1
        if not any(frame.get("type") == "snapshot" for frame in ws_frames):
            print(f"  FAIL: cookie WS 未收到 snapshot: {ws_frames[:3]}")
            return 1
        print("  OK: WS 只靠 cookie 通过并收到 snapshot")
    finally:
        _kill_port(TEST_PORT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log_file.close()

    _print_section("Summary")
    print("PASS — WebUI token / cookie / API / WS 鉴权验证通过")
    return 0


if __name__ == "__main__":
    try:
        rc = test_verify_webui_auth()
        sys.exit(rc)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[interrupted]")
        sys.exit(130)
