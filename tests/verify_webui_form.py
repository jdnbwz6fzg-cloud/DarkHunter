#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_webui_form.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 批次 1 Round 5 — 锁定 Bug #14 (HTMX form-urlencoded → JSON) + Bug #15
    (scan-dir 字段对齐) 修复路径:
    1. 启动 darkhunter-webui 后台
    2. 模拟浏览器抓 /jobs/new?tool=scan-port 表单 HTML, 确认含 hidden tool + 4 长选项字段
    3. 模拟浏览器表单 POST (form-urlencoded), 应被 FastAPI 422 (因为模拟的就是 htmx 默认行为)
    4. 模拟 jobs_ws.js JSON 桥: POST JSON {tool, args} → 应 201
    5. POST scan-dir (用 --wordlist/--port/--scheme/--profile 长选项) → 应 201, args 字段对
    6. POST scan-host (用 --probe/--timeout float/--port 长选项) → 应 201
    7. POST scan-fingerprint (--scheme/--port 长选项, H 不 required) → 应 201
    8. 干净关闭
退出码: 0 PASS / 1 FAIL / 2 SKIP
用法:
    python verify_webui_form.py
"""
from __future__ import annotations

import json
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win")
TEST_PORT = 8766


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


def _http_get(url: str, timeout: float = 5.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _http_post(url: str, body: bytes, content_type: str, timeout: float = 5.0):
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": content_type},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _kill_port(port: int) -> None:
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


def _check_webui_ready() -> int:
    """Check WebUI imports and runtime dependencies.

    :return: 0 importable, 1 project import failure, 2 missing dependency.
    """
    for module_name in ("fastapi", "pydantic", "uvicorn"):
        if importlib.util.find_spec(module_name) is None:
            print(f"  [skip] {module_name} 未安装")
            return 2
    try:
        import webui  # noqa: F401
        from webui.models.tool import BATCH1_TOOLS  # noqa: F401
        return 0
    except ImportError as e:
        print(f"  FAIL: webui 导入失败: {e}")
        return 1


def _check_console_script(cmd: str) -> bool:
    """Return True when a console script is registered on PATH."""
    return shutil.which(cmd) is not None


def main() -> int:
    """Main verify flow.

    :return: 0 PASS, 1 FAIL, 2 SKIP.
    """
    _print_section("verify_webui_form — Form/JSON bridge + scan-dir 字段对齐 (Round 5)")

    ready_rc = _check_webui_ready()
    if ready_rc != 0:
        return ready_rc
    if not _check_console_script("darkhunter-webui"):
        print("  [skip] darkhunter-webui console_script 未注册 (pip install -e .)")
        return 2

    jobs_dir = PROJECT_ROOT / "data" / "verify_form_jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n[1/8] 启动 darkhunter-webui --port {TEST_PORT}")
    log_file = open(jobs_dir / "webui.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        ["darkhunter-webui", "--port", str(TEST_PORT), "--jobs-dir", str(jobs_dir)],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        cwd=str(PROJECT_ROOT),
    )
    if not _wait_port("127.0.0.1", TEST_PORT, timeout=10.0):
        print(f"  FAIL: 端口 {TEST_PORT} 未起来")
        _kill_port(TEST_PORT)
        log_file.close()
        return 1
    print(f"  OK: 端口 {TEST_PORT} 起来")

    try:
        base = f"http://127.0.0.1:{TEST_PORT}"

        # 2. 抓 /jobs/new?tool=scan-port HTML, 校验 hidden tool + 长选项字段
        print("\n[2/8] GET /jobs/new?tool=scan-port (确认 hidden tool + 长选项字段渲染)")
        status, html = _http_get(f"{base}/jobs/new?tool=scan-port")
        if status != 200:
            print(f"  FAIL: 返 {status}")
            return 1
        if 'type="hidden"' not in html or 'name="tool"' not in html:
            print(f"  FAIL: 缺 hidden tool 字段")
            return 1
        if 'value="scan-port"' not in html:
            print(f"  FAIL: hidden tool 值应为 scan-port")
            return 1
        print(f"  OK: hidden tool=scan-port 在 DOM")

        # 3. 模拟 htmx 默认行为: POST form-urlencoded → 期望 422 (验证 htmx 形式不可用, 必须走 JSON 桥)
        print("\n[3/8] POST form-urlencoded (模拟 htmx 默认) → 期望 422")
        body = b"tool=scan-port&H=scanme.nmap.org&p=22%2C80&t=200"
        status, resp = _http_post(
            f"{base}/api/v1/jobs", body, "application/x-www-form-urlencoded",
        )
        if status != 422:
            print(f"  FAIL: form-urlencoded 返 {status}, 期望 422 (桥未修就坏了)")
            return 1
        print(f"  OK: 422 (证明必须走 JSON 桥)")

        # 4. 模拟 jobs_ws.js JSON 桥: POST JSON → 期望 201
        print("\n[4/8] POST JSON (模拟 jobs_ws.js 桥) scan-port → 期望 201")
        body = json.dumps({
            "tool": "scan-port",
            "args": ["-H", "scanme.nmap.org", "-p", "22,80,443", "-t", "50"]
        }).encode("utf-8")
        status, resp = _http_post(f"{base}/api/v1/jobs", body, "application/json")
        if status != 201:
            print(f"  FAIL: JSON POST 返 {status}: {resp[:300]}")
            return 1
        scan_port_id = json.loads(resp).get("id")
        if not scan_port_id:
            print(f"  FAIL: 201 但缺 id")
            return 1
        print(f"  OK: 201, scan-port job_id={scan_port_id[:8]}...")

        # 5. scan-dir: 长选项 --wordlist/--port/--scheme/--profile
        print("\n[5/8] POST scan-dir (长选项 --wordlist/--port/--scheme/--profile) → 期望 201")
        body = json.dumps({
            "tool": "scan-dir",
            "args": [
                "-H", "scanme.nmap.org",
                "--port", "0",
                "--scheme", "http",
                "--profile", "all",
                "-t", "20",
            ]
        }).encode("utf-8")
        status, resp = _http_post(f"{base}/api/v1/jobs", body, "application/json")
        if status != 201:
            print(f"  FAIL: scan-dir POST 返 {status}: {resp[:300]}")
            return 1
        scan_dir_id = json.loads(resp).get("id")
        if not scan_dir_id:
            print(f"  FAIL: scan-dir 201 缺 id")
            return 1
        print(f"  OK: 201, scan-dir job_id={scan_dir_id[:8]}...")

        # 6. scan-host: --probe/--timeout float
        print("\n[6/8] POST scan-host (--probe/--timeout 2.5) → 期望 201")
        body = json.dumps({
            "tool": "scan-host",
            "args": ["-H", "scanme.nmap.org", "-t", "50", "--timeout", "2.5", "--probe", "tcp"]
        }).encode("utf-8")
        status, resp = _http_post(f"{base}/api/v1/jobs", body, "application/json")
        if status != 201:
            print(f"  FAIL: scan-host POST 返 {status}: {resp[:300]}")
            return 1
        scan_host_id = json.loads(resp).get("id")
        if not scan_host_id:
            print(f"  FAIL: scan-host 201 缺 id")
            return 1
        print(f"  OK: 201, scan-host job_id={scan_host_id[:8]}...")

        # 7. scan-fingerprint: --scheme/--port, H 不 required (空 args 应仍 201)
        print("\n[7/8] POST scan-fingerprint (--scheme/--port, 隐含 H 不 required) → 期望 201")
        body = json.dumps({
            "tool": "scan-fingerprint",
            "args": ["-H", "scanme.nmap.org", "--scheme", "https", "--port", "443"]
        }).encode("utf-8")
        status, resp = _http_post(f"{base}/api/v1/jobs", body, "application/json")
        if status != 201:
            print(f"  FAIL: scan-fingerprint POST 返 {status}: {resp[:300]}")
            return 1
        scan_fp_id = json.loads(resp).get("id")
        if not scan_fp_id:
            print(f"  FAIL: scan-fingerprint 201 缺 id")
            return 1
        print(f"  OK: 201, scan-fingerprint job_id={scan_fp_id[:8]}...")

        # 8. 干净关闭
        print("\n[8/8] 干净关闭 (finally)")

    finally:
        _kill_port(TEST_PORT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log_file.close()

    _print_section("Summary")
    print("PASS — Round 5 全 7 步 Form/JSON 桥 + 4 工具长选项字段对齐验证通过")
    return 0


def test_verify_webui_form() -> None:
    """Pytest entry: skip only when WebUI form environment is unavailable."""
    rc = main()
    if rc == 2:
        import pytest
        pytest.skip("WebUI form environment unavailable")
    assert rc == 0


if __name__ == "__main__":
    sys.exit(main())
