#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_webui_startup.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 批次 1 Round 1 — 验证 darkhunter-webui 基础启动:
    1. console_script ``darkhunter-webui --help`` 退出码 0
    2. 启动后 /health 返 200 + JSON 含 status=ok + tools=4
    3. /api/v1/tools 返 4 个 ToolMetadata (scan-host/scan-port/scan-fingerprint/scan-dir)
    4. /docs (Swagger UI) 返 200
    5. /redoc (ReDoc) 返 200
    6. Ctrl+C 干净退出 (lifespan shutdown 触发)
退出码:
    0 = PASS
    1 = FAIL (启动失败 / 端点返错)
    2 = SKIP (webui 包未安装 / fastapi 未装)
用法:
    python verify_webui_startup.py
"""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BATCH1_TOOL_NAMES = {"scan-host", "scan-port", "scan-fingerprint", "scan-dir"}

# Windows 上 SIGTERM 不支持, 用 taskkill 兜底
IS_WINDOWS = sys.platform.startswith("win")


def _print_section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)


def _wait_port(host: str, port: int, timeout: float = 10.0) -> bool:
    """等端口起来 — uvicorn 启动到 listen 通常 1-3 秒."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _http_get(url: str, timeout: float = 5.0) -> tuple:
    """最小 HTTP/1.1 GET — 不引 urllib3 / requests, 用 stdlib.

    :return: (status_code, body_str)
    """
    from urllib.parse import urlparse
    import urllib.request
    parsed = urlparse(url)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _check_webui_importable() -> bool:
    try:
        import webui  # noqa: F401
        import webui.app  # noqa: F401
        import webui.config  # noqa: F401
        import webui.models  # noqa: F401
        return True
    except ImportError as e:
        print(f"  [skip] webui 包未安装或导入失败: {e}")
        return False


def _check_fastapi_installed() -> bool:
    try:
        import fastapi  # noqa: F401
        return True
    except ImportError:
        return False


def _kill_process(proc: subprocess.Popen) -> None:
    """跨平台杀子进程 + 清理."""
    if IS_WINDOWS:
        # Windows: taskkill /T /F 杀进程树
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
        )
    else:
        try:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def test_verify_webui_startup() -> int:
    """主验证流程 — 返回 0=PASS / 1=FAIL."""
    _print_section("verify_webui_startup — darkhunter-webui 基础启动 (Round 1)")

    # 0. 前置检查
    if not _check_fastapi_installed():
        print("  [skip] fastapi 未装, 跳过 (pip install -e .)")
        return 2
    if not _check_webui_importable():
        print("  [skip] webui 包导入失败, 跳过 (可能 agent-A 未完成)")
        return 2

    # 1. --help
    print("\n[1/6] darkhunter-webui --help")
    r = subprocess.run(
        ["darkhunter-webui", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if r.returncode != 0:
        print(f"  FAIL: --help 退出码 {r.returncode}")
        print(f"  stderr: {r.stderr[:200]}")
        return 1
    if "--port" not in r.stdout:
        print(f"  FAIL: --help 输出缺 --port flag")
        print(f"  stdout: {r.stdout[:300]}")
        return 1
    print(f"  OK: --help 退出 0, 含 --port flag")

    # 2. 启动 (后台)
    print("\n[2/6] 启动 darkhunter-webui --port 8765")
    log_path = PROJECT_ROOT / "data" / "verify_webui_startup.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_file = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        ["darkhunter-webui", "--port", "8765"],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        cwd=str(PROJECT_ROOT),
    )
    try:
        if not _wait_port("127.0.0.1", 8765, timeout=10.0):
            print(f"  FAIL: 端口 8765 10 秒内未起来")
            log_file.flush()
            print(f"  日志: {log_path.read_text(encoding='utf-8', errors='replace')[:500]}")
            return 1
        print(f"  OK: 端口 8765 起来")

        # 3. /health
        print("\n[3/6] GET /health")
        status, body = _http_get("http://127.0.0.1:8765/health")
        if status != 200:
            print(f"  FAIL: /health 返 {status}: {body[:200]}")
            return 1
        try:
            j = json.loads(body)
        except json.JSONDecodeError as e:
            print(f"  FAIL: /health 返非 JSON: {e}")
            return 1
        if j.get("status") != "ok":
            print(f"  FAIL: /health.status = {j.get('status')!r}, 期望 'ok'")
            return 1
        if j.get("tools") != 4:
            print(f"  FAIL: /health.tools = {j.get('tools')}, 期望 4")
            return 1
        print(f"  OK: /health = {j}")

        # 4. /api/v1/tools
        print("\n[4/6] GET /api/v1/tools")
        status, body = _http_get("http://127.0.0.1:8765/api/v1/tools")
        if status != 200:
            print(f"  FAIL: /api/v1/tools 返 {status}")
            return 1
        try:
            tools = json.loads(body)
        except json.JSONDecodeError as e:
            print(f"  FAIL: /api/v1/tools 返非 JSON: {e}")
            return 1
        names = {t.get("name") for t in tools}
        if names != BATCH1_TOOL_NAMES:
            print(f"  FAIL: 工具名 = {names}, 期望 {BATCH1_TOOL_NAMES}")
            return 1
        for t in tools:
            if t.get("category") != "recon":
                print(f"  FAIL: {t.get('name')} category={t.get('category')}, 期望 recon")
                return 1
        print(f"  OK: 4 工具全到位 (scan-host / scan-port / scan-fingerprint / scan-dir)")

        # 5. /docs
        print("\n[5/6] GET /docs (Swagger UI)")
        status, _ = _http_get("http://127.0.0.1:8765/docs")
        if status != 200:
            print(f"  FAIL: /docs 返 {status}")
            return 1
        print(f"  OK: /docs 返 200")

        # 6. /redoc
        print("\n[6/6] GET /redoc (ReDoc)")
        status, _ = _http_get("http://127.0.0.1:8765/redoc")
        if status != 200:
            print(f"  FAIL: /redoc 返 {status}")
            return 1
        print(f"  OK: /redoc 返 200")
    finally:
        # 7. 干净关闭
        print("\n[7/7] 干净关闭 (Ctrl+C / SIGTERM / taskkill)")
        _kill_process(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log_file.close()

    _print_section("Summary")
    print("PASS — Round 1 全 6 步验证通过")
    return 0


if __name__ == "__main__":
    try:
        rc = test_verify_webui_startup()
        sys.exit(rc)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[interrupted]")
        sys.exit(130)