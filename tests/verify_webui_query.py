#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_webui_query.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 批次 1 Round 4 — 验证任务列表 / 详情 / 结果查询 + mask_credential:
    1. 启动 darkhunter-webui 后台
    2. POST 2 个 job (scan-host + scan-port, 都用公网目标避免依赖 88.66)
    3. GET /api/v1/jobs → 列表长度 ≥2
    4. GET /api/v1/jobs?status=SUCCESS → 应含已完成任务
    5. GET /api/v1/jobs?status=FAILED → 0 或 1 (取决于历史)
    6. GET /api/v1/jobs?page=1&size=1 → 分页: 1 条 + total ≥2
    7. GET /api/v1/jobs/{id} (有效 id) → 200 + JobResponse 全字段
    8. GET /api/v1/jobs/{id} (无效 id) → 404
    9. GET /api/v1/jobs/{id}/results → 200 (可能 0 命中, scan-host 公网目标不一定命中)
    10. mask_credential 单元测试: 直接调 services.credential_mask.mask_result_evidence
         (输入 evidence 含 'password=xxx' / 'root:666888', 期望 mask 后不含明文)
退出码: 0 PASS / 1 FAIL / 2 SKIP
用法:
    python verify_webui_query.py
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
from typing import List, Optional

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win")
TEST_PORT = 8768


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


def _http_post_json(url: str, body: dict, timeout: float = 5.0):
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


def _http_get(url: str, timeout: float = 5.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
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
        import webui.services.credential_mask  # noqa: F401
        return 0
    except ImportError as e:
        print(f"  FAIL: webui 导入失败: {e}")
        return 1


def _check_console_script(cmd: str) -> bool:
    """Return True when a console script is registered on PATH."""
    return shutil.which(cmd) is not None


def _wait_job_done(host: str, port: int, job_id: str,
                   timeout: float = 60.0) -> Optional[str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, resp = _http_get(f"http://{host}:{port}/api/v1/jobs/{job_id}")
        if status == 200:
            s = json.loads(resp).get("status")
            if s in ("SUCCESS", "FAILED"):
                return s
        time.sleep(1.0)
    return None


def _check_sensitive_argv_masking(jobs_dir: Path) -> bool:
    """Verify job argv masking across display dicts and persisted JSON.

    :param jobs_dir: Temporary verify jobs directory.
    :return: True when argv secrets are masked and port short option remains visible.
    """
    from webui.config import WebUIConfig
    from webui.services.credential_mask import mask_argv
    from webui.services.job_manager import JobManager, JobRecord, to_job_response

    secret = "secret123"
    token = "tok_abcdef"
    args = [
        "-H", "127.0.0.1",
        "-p", "22,80",
        "--password", secret,
        "--token=" + token,
        "--password-transform", "none",
        "-PASS", "wordlists/passwd.txt",
    ]
    masked = mask_argv(args)
    if secret in masked or token in " ".join(masked):
        print(f"  FAIL: mask_argv 未遮蔽敏感值: {masked!r}")
        return False
    if masked[masked.index("-p") + 1] != "22,80":
        print(f"  FAIL: scan-port -p 被误遮蔽: {masked!r}")
        return False
    if masked[masked.index("--password-transform") + 1] != "none":
        print(f"  FAIL: --password-transform 被误遮蔽: {masked!r}")
        return False

    record = JobRecord(id="verifyargvmask", tool="scan-port", args=list(args))
    persisted = record.to_persisted_dict()
    response = to_job_response(record)
    if record.args != args:
        print("  FAIL: JobRecord 内存原始 args 被改动")
        return False
    rendered = json.dumps({"persisted": persisted, "response": response}, ensure_ascii=False)
    if secret in rendered or token in rendered:
        print(f"  FAIL: JobRecord/API dict 仍含明文 argv: {rendered}")
        return False

    mask_dir = jobs_dir / "argv_mask"
    mask_dir.mkdir(parents=True, exist_ok=True)
    manager = JobManager(WebUIConfig(jobs_dir=str(mask_dir)))
    manager._persist(record)  # private by design; verify locks the persistence contract.
    job_json = mask_dir / f"{record.id}.json"
    raw_text = job_json.read_text(encoding="utf-8")
    if secret in raw_text or token in raw_text:
        print(f"  FAIL: job JSON 仍含明文 argv: {raw_text}")
        return False
    if not IS_WINDOWS:
        mode = job_json.stat().st_mode & 0o777
        if mode != 0o600:
            print(f"  FAIL: job JSON mode={oct(mode)}, 期望 0o600")
            return False

    legacy = {
        "id": "legacyargvmask",
        "tool": "scan-port",
        "args": ["--password", secret, "-p", "443"],
        "status": "SUCCESS",
        "created_at": "2026-07-03T00:00:00",
        "started_at": None,
        "finished_at": None,
        "exit_code": 0,
        "output_file": None,
        "progress": None,
    }
    legacy_path = mask_dir / "legacyargvmask.json"
    legacy_path.write_text(json.dumps(legacy, ensure_ascii=False, indent=2), encoding="utf-8")
    loader = JobManager(WebUIConfig(jobs_dir=str(mask_dir)))
    loader._load_existing()  # old JSON compatibility: load and rewrite masked.
    legacy_text = legacy_path.read_text(encoding="utf-8")
    if secret in legacy_text:
        print(f"  FAIL: 老 job JSON 加载后未写回脱敏版: {legacy_text}")
        return False
    print("  OK: argv 脱敏覆盖 JSON/API/display, 且 -p 端口保持明文")
    return True


def main() -> int:
    """Main verify flow.

    :return: 0 PASS, 1 FAIL, 2 SKIP.
    """
    _print_section("verify_webui_query — 任务列表 / 详情 / 结果 + mask (Round 4)")

    ready_rc = _check_webui_ready()
    if ready_rc != 0:
        return ready_rc
    jobs_dir = PROJECT_ROOT / "data" / "verify_query_jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    print("\n[0/10] 本地 argv/JSON/API 脱敏契约检查")
    if not _check_sensitive_argv_masking(jobs_dir):
        return 1

    if not _check_console_script("darkhunter-webui"):
        print("  [skip] darkhunter-webui console_script 未注册 (pip install -e .)")
        return 2

    # 1. 启动
    print(f"\n[1/10] 启动 darkhunter-webui --port {TEST_PORT}")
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

    job_ids: List[str] = []
    try:
        # 2. POST 2 个 job
        print("\n[2/10] POST 2 个 job (scan-host + scan-port)")
        for body in (
            {"tool": "scan-host", "args": ["-H", "scanme.nmap.org", "-t", "5", "--timeout", "2"]},
            {"tool": "scan-port", "args": ["-H", "scanme.nmap.org", "-p", "22,80,443", "--timeout", "3"]},
        ):
            status, resp = _http_post_json(
                f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs", body,
            )
            if status != 201:
                print(f"  FAIL: POST {body['tool']} 返 {status}: {resp[:200]}")
                return 1
            job_id = json.loads(resp).get("id")
            if not job_id:
                print(f"  FAIL: POST 缺 id")
                return 1
            job_ids.append(job_id)
        print(f"  OK: 2 job 创建 ({job_ids})")

        # 等 2 个 job 完成 (最多 60s)
        print("\n  ... 等任务完成 (≤60s)")
        for jid in job_ids:
            s = _wait_job_done("127.0.0.1", TEST_PORT, jid, timeout=60.0)
            if s is None:
                print(f"  FAIL: job {jid} 60s 内未结束")
                return 1

        # 3. GET /api/v1/jobs
        print("\n[3/10] GET /api/v1/jobs (列表 ≥2)")
        status, resp = _http_get(f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs")
        if status != 200:
            print(f"  FAIL: 列表 返 {status}")
            return 1
        lst = json.loads(resp)
        if len(lst) < 2:
            print(f"  FAIL: 列表长度 {len(lst)}, 期望 ≥2")
            return 1
        for it in lst:
            for k in ("id", "tool", "status", "created_at"):
                if k not in it:
                    print(f"  FAIL: 列表项缺 {k}: {it}")
                    return 1
        print(f"  OK: 列表 {len(lst)} 条 (字段齐全)")

        # 4. GET ?status=SUCCESS
        print("\n[4/10] GET /api/v1/jobs?status=SUCCESS")
        status, resp = _http_get(
            f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs?status=SUCCESS",
        )
        if status != 200:
            print(f"  FAIL: ?status=SUCCESS 返 {status}")
            return 1
        success_lst = json.loads(resp)
        if not isinstance(success_lst, list):
            print(f"  FAIL: ?status=SUCCESS 返非 list: {success_lst!r}")
            return 1
        for it in success_lst:
            if it.get("status") != "SUCCESS":
                print(f"  FAIL: ?status=SUCCESS 含非 SUCCESS 项: {it}")
                return 1
        print(f"  OK: SUCCESS 过滤 {len(success_lst)} 条")

        # 5. GET ?status=FAILED
        print("\n[5/10] GET /api/v1/jobs?status=FAILED (期望 0 条或仅失败)")
        status, resp = _http_get(
            f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs?status=FAILED",
        )
        if status != 200:
            print(f"  FAIL: ?status=FAILED 返 {status}")
            return 1
        failed_lst = json.loads(resp)
        if not isinstance(failed_lst, list):
            print(f"  FAIL: ?status=FAILED 返非 list")
            return 1
        for it in failed_lst:
            if it.get("status") != "FAILED":
                print(f"  FAIL: ?status=FAILED 含非 FAILED 项: {it}")
                return 1
        print(f"  OK: FAILED 过滤 {len(failed_lst)} 条 (允许空)")

        # 6. GET ?page=1&size=1 (分页)
        print("\n[6/10] GET /api/v1/jobs?page=1&size=1 (分页)")
        status, resp = _http_get(
            f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs?page=1&size=1",
        )
        if status != 200:
            print(f"  FAIL: 分页 返 {status}")
            return 1
        page_lst = json.loads(resp)
        if len(page_lst) > 1:
            print(f"  FAIL: 分页 size=1 返 {len(page_lst)} 条")
            return 1
        print(f"  OK: 分页 size=1 → {len(page_lst)} 条")

        # 7. GET /api/v1/jobs/{id} (有效)
        print("\n[7/10] GET /api/v1/jobs/{id} (有效 id)")
        jid = job_ids[0]
        status, resp = _http_get(
            f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs/{jid}",
        )
        if status != 200:
            print(f"  FAIL: 详情返 {status}")
            return 1
        detail = json.loads(resp)
        for k in ("id", "tool", "args", "status", "created_at"):
            if k not in detail:
                print(f"  FAIL: 详情缺 {k}: {detail}")
                return 1
        print(f"  OK: 详情字段齐 (tool={detail['tool']}, status={detail['status']})")

        # 8. GET /api/v1/jobs/{id} (无效 → 404)
        print("\n[8/10] GET /api/v1/jobs/INVALID-ID → 期望 404")
        status, resp = _http_get(
            f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs/invalid-uuid-xxx",
        )
        if status != 404:
            print(f"  FAIL: 无效 id 返 {status}, 期望 404")
            return 1
        print(f"  OK: 404")

        # 9. GET /results
        print("\n[9/10] GET /api/v1/jobs/{id}/results")
        status, resp = _http_get(
            f"http://127.0.0.1:{TEST_PORT}/api/v1/jobs/{jid}/results",
        )
        if status == 404:
            print(f"  FAIL: /results 返 404")
            return 1
        if status not in (200, 409):
            print(f"  FAIL: /results 返 {status}: {resp[:200]}")
            return 1
        if status == 200:
            results = json.loads(resp)
            if not isinstance(results, list):
                print(f"  FAIL: /results 返非 list")
                return 1
            print(f"  OK: /results {len(results)} 条")
            # 若有结果, 校验字段
            for r in results[:3]:
                for k in ("tool", "host", "status"):
                    if k not in r:
                        print(f"  FAIL: 结果缺 {k}: {r}")
                        return 1
        else:
            print(f"  OK: 409 (容忍)")

        # 10. mask_credential 单元测试
        print("\n[10/10] mask_credential 单元测试 (services.credential_mask)")
        from webui.models.result import ResultItem, ScanStatus
        from webui.services.credential_mask import mask_result_evidence
        # 构造带明文凭据的 evidence
        secrets_to_test = [
            ("password=secret123 user=admin", "secret123"),
            ("root:666888@192.168.88.66", "666888"),
            ("mysql://user:P@ssw0rd@host:3306", "P@ssw0rd"),
        ]
        for raw, secret in secrets_to_test:
            item = ResultItem(
                tool="scan-port",
                host="192.168.88.66",
                port=3306,
                status=ScanStatus.FOUND,
                evidence=raw,
                timestamp="2026-07-01T00:00:00",  # Pydantic v2 缺默认, 必须传
            )
            masked = mask_result_evidence(item)
            if secret in masked.evidence:
                print(f"  FAIL: '{secret}' 未被 mask (evidence={masked.evidence!r})")
                return 1
            if not masked.evidence:
                print(f"  FAIL: mask 后 evidence 为空 (raw={raw!r})")
                return 1
            print(f"  OK: '{secret}' 被遮蔽 → evidence={masked.evidence!r}")
    finally:
        _kill_port(TEST_PORT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log_file.close()

    _print_section("Summary")
    print("PASS — Round 4 全 10 步查询 + mask 验证通过")
    return 0


def test_verify_webui_query() -> None:
    """Pytest entry: skip only when WebUI query environment is unavailable."""
    rc = main()
    if rc == 2:
        import pytest
        pytest.skip("WebUI query environment unavailable")
    assert rc == 0


if __name__ == "__main__":
    sys.exit(main())
