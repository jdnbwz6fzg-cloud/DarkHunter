#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_webui_auth.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 批次 1 Round 6 — 验证 Bearer Token 鉴权:
    1. 启动 darkhunter-webui --token=<hex> (启用鉴权)
    2. GET /health 无 Authorization → 401 (注意: /health 是否鉴权由 agent-A/B 设计决定;
       若 /health 公开则跳过此断言, 改测 /api/v1/tools)
    3. GET /api/v1/tools 无 Authorization → 401
    4. GET /api/v1/tools 错 Bearer (Bearer wrong-token) → 401
    5. GET /api/v1/tools 正确 Bearer (Bearer <hex>) → 200
    6. POST /api/v1/jobs 无 Authorization → 401
    7. POST /api/v1/jobs 正确 Bearer → 201
    8. 干净关闭
退出码: 0 PASS / 1 FAIL / 2 SKIP (webui 没起或 token middleware 未实现)
用法:
    python verify_webui_auth.py
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win")
TEST_PORT = 8769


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


def _http_request(method: str, url: str, body: dict = None,
                  headers: dict = None, timeout: float = 5.0):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _kill_port(port: int) -> None:
    if IS_WINDOWS:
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
        return True
    except ImportError as e:
        print(f"  [skip] webui 导入失败: {e}")
        return False


def test_verify_webui_auth() -> int:
    _print_section("verify_webui_auth — Bearer Token 鉴权 (Round 6)")

    if not _check_webui_ready():
        return 2

    # 1. 生成随机 token (32 hex)
    token = secrets.token_hex(16)  # 32 hex chars
    print(f"\n[1/8] 启动 darkhunter-webui --port {TEST_PORT} --token=<随机>")
    print(f"       token={token[:8]}...")

    jobs_dir = PROJECT_ROOT / "data" / "verify_auth_jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    log_file = open(jobs_dir / "webui.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        ["darkhunter-webui", "--port", str(TEST_PORT),
         "--token", token, "--jobs-dir", str(jobs_dir)],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        cwd=str(PROJECT_ROOT),
    )
    if not _wait_port("127.0.0.1", TEST_PORT, timeout=10.0):
        print(f"  FAIL: 端口 {TEST_PORT} 未起来")
        _kill_port(TEST_PORT)
        log_file.close()
        return 1
    print(f"  OK: 端口 {TEST_PORT} 起来 + token 启用")

    try:
        base = f"http://127.0.0.1:{TEST_PORT}"

        # 2. GET /health 无 Authorization → 期望 401 (如果 /health 也走鉴权)
        # 注: agent-A 的设计是 middleware 拦截 /api/* (FastAPI 默认全 middleware);
        # 如果 /health 也被拦, 这里期望 401; 否则 200 也可接受 (健康检查公开)
        print("\n[2/8] GET /health 无 Authorization")
        status, resp = _http_request("GET", f"{base}/health")
        if status == 401:
            print(f"  OK: /health 被鉴权拦截 (401)")
        elif status == 200:
            print(f"  INFO: /health 公开 (200) — 鉴权仅护 /api/* (可接受)")
        else:
            print(f"  FAIL: /health 返 {status}, 期望 200 或 401")
            return 1

        # 3. GET /api/v1/tools 无 Authorization → 401
        print("\n[3/8] GET /api/v1/tools 无 Authorization → 期望 401")
        status, resp = _http_request("GET", f"{base}/api/v1/tools")
        if status != 401:
            print(f"  FAIL: /api/v1/tools 返 {status}: {resp[:200]}, 期望 401")
            return 1
        print(f"  OK: 401")

        # 4. GET /api/v1/tools 错 Bearer → 401
        print("\n[4/8] GET /api/v1/tools Bearer=wrong → 期望 401")
        status, resp = _http_request(
            "GET", f"{base}/api/v1/tools",
            headers={"Authorization": "Bearer wrong-token-xxx"},
        )
        if status != 401:
            print(f"  FAIL: 错 token 返 {status}: {resp[:200]}, 期望 401")
            return 1
        print(f"  OK: 401")

        # 5. GET /api/v1/tools 正确 Bearer → 200
        print("\n[5/8] GET /api/v1/tools Bearer=<正确> → 期望 200")
        status, resp = _http_request(
            "GET", f"{base}/api/v1/tools",
            headers={"Authorization": f"Bearer {token}"},
        )
        if status != 200:
            print(f"  FAIL: 正确 token 返 {status}: {resp[:200]}, 期望 200")
            return 1
        tools = json.loads(resp)
        if len(tools) != 4:
            print(f"  FAIL: 工具数 {len(tools)}, 期望 4")
            return 1
        print(f"  OK: 200, 4 工具")

        # 6. POST /api/v1/jobs 无 Authorization → 401
        print("\n[6/8] POST /api/v1/jobs 无 Authorization → 期望 401")
        status, resp = _http_request(
            "POST", f"{base}/api/v1/jobs",
            body={"tool": "scan-host", "args": ["-H", "127.0.0.1"]},
        )
        if status != 401:
            print(f"  FAIL: 无 token POST 返 {status}, 期望 401")
            return 1
        print(f"  OK: 401")

        # 7. POST /api/v1/jobs 正确 Bearer → 201
        print("\n[7/8] POST /api/v1/jobs Bearer=<正确> → 期望 201")
        status, resp = _http_request(
            "POST", f"{base}/api/v1/jobs",
            body={"tool": "scan-host", "args": ["-H", "127.0.0.1", "-t", "1", "--timeout", "1"]},
            headers={"Authorization": f"Bearer {token}"},
        )
        if status != 201:
            print(f"  FAIL: 带 token POST 返 {status}: {resp[:300]}, 期望 201")
            return 1
        job_id = json.loads(resp).get("id")
        if not job_id:
            print(f"  FAIL: 201 但缺 id")
            return 1
        print(f"  OK: 201, job_id={job_id[:8]}...")

        # 8. 干净关闭 (留 finally)
        print("\n[8/8] 干净关闭 (在 finally)")
    finally:
        _kill_port(TEST_PORT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log_file.close()

    _print_section("Summary")
    print("PASS — Round 6 全 8 步 Token 鉴权验证通过")
    return 0


if __name__ == "__main__":
    try:
        rc = test_verify_webui_auth()
        sys.exit(rc)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)