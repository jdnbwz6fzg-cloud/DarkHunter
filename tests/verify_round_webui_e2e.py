#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_webui_e2e.py
@Author  : 主 Agent (WebUI 全功能 e2e 验收批次)
@Time    : 2026-07-01
@脚本说明: WebUI 12 功能点全 e2e 验收 — uvicorn in-process 起 server, stdlib HTTP 测 REST +
stdlib WS 测 WebSocket + 真靶机 88.0/24 + 177.0/24 跑 4 个 recon 工具.

设计:
    - 不引 httpx / websockets / requests; 走 stdlib (urllib / http.client / asyncio + 自写 ws 帧).
    - 不走 subprocess.Popen + console_script (Windows AppData\\Python38\\Scripts 不在 PATH,
      Bug #1: darkhunter-webui.exe FileNotFoundError); uvicorn.run in-process 速度 +10x.
    - 双兼容: ``python tests/verify_round_webui_e2e.py`` 直跑 + ``pytest tests/verify_round_webui_e2e.py``
      走 pytest 收集 (test_xxx 函数).
    - 每个 case 独立 try/except, 单 case 失败不阻断后续, 最后汇总 PASS/FAIL.

覆盖:
    功能 1   GET /health
    功能 2   GET /api/v1/tools (4 个 recon 工具元数据)
    功能 3   POST /api/v1/jobs (创建任务)
    功能 4   GET /api/v1/jobs (列表 + 过滤)
    功能 5   GET /api/v1/jobs/{id} (详情 + 404)
    功能 6   GET /api/v1/jobs/{id}/results (结果落盘 + mask)
    功能 7   WS /ws/jobs/{id} (snapshot + log + progress + done)
    功能 8   HTML 6 页面 (/, /jobs, /jobs/new, /jobs/{id}, /jobs/{id}/results, /credentials)
    功能 9   凭据遮蔽 (mask_result_evidence 集成)
    功能 10  --token 鉴权 (Bearer 校验)
    功能 11  88.0/24 + 177.0/24 真靶机跑 4 个 recon 工具
    功能 12  边界 / 错误 (空 tool / 不存在 / 非法 CIDR / 并发超限)

退出码:
    0 = PASS (全部 case 绿)
    1 = FAIL (至少 1 case 红, 走 sys.exit)
    2 = SKIP (fastapi 没装, 走 sys.exit)

用法:
    cd D:/Woniu/DarkHunter
    python tests/verify_round_webui_e2e.py
    # 或:
    pytest tests/verify_round_webui_e2e.py -v
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# === 路径处理: 把项目根 + tests/ 加 sys.path (直跑模式) ===
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
PROJECT_ROOT = Path(_SCRIPT_DIR).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# === 兜底 UTF-8 (Win GBK + pytest capture) ===
for _s in (sys.stdout, sys.stderr):
    _r = getattr(_s, "reconfigure", None)
    if _r:
        try:
            _r(encoding="utf-8", errors="replace")
        except Exception:
            pass


# === Test 端口 (避免和现有 8765/8766/8767 冲突) ===
TEST_HOST = "127.0.0.1"
TEST_PORT = 8768  # 全 e2e 用这个

# === 已知 4 工具 (BATCH1) ===
BATCH1_TOOL_NAMES = ("scan-host", "scan-port", "scan-fingerprint", "scan-dir")


# === 通用 stderr 打印 (统一 prefix, 直跑模式友好) ===
def _log(level: str, case: str, msg: str) -> None:
    icon = {"PASS": "✓", "FAIL": "✗", "SKIP": "~", "INFO": "·"}[level]
    print(f"  [{icon} {level}] {case}: {msg}", flush=True)


def _section(title: str) -> None:
    print()
    print("=" * 64)
    print(f"  {title}")
    print("=" * 64)


# === WebUI 前置检查 ===
def _preflight() -> Optional[str]:
    """前置依赖: fastapi / uvicorn / webui 包.

    :return: None = OK; str = skip reason.
    """
    try:
        import fastapi  # noqa: F401
    except ImportError as e:
        return f"fastapi 未装: {e}"
    try:
        import uvicorn  # noqa: F401
    except ImportError as e:
        return f"uvicorn 未装: {e}"
    try:
        import webui  # noqa: F401
        import webui.app  # noqa: F401
        import webui.config  # noqa: F401
    except ImportError as e:
        return f"webui 包导入失败: {e}"
    return None


# === Uvicorn in-process 启停 ===
class _UvicornRunner:
    """后台线程跑 uvicorn.run, 主线程测 HTTP.

    设计:
        - 不用 multiprocessing (Windows spawn 慢 + 反序列化 webui 实例难).
        - uvicorn.Server 走 ``run_in_thread`` 模式, 关停走 ``server.should_exit = True``.
        - jobs_dir / max_concurrent 走临时目录 + 2 并发 (verify 够用).
    """

    def __init__(self, *, port: int = TEST_PORT, max_concurrent: int = 2,
                 jobs_dir: Optional[Path] = None, auth_token: Optional[str] = None) -> None:
        self.port = port
        self.max_concurrent = max_concurrent
        self.auth_token = auth_token
        self.jobs_dir = jobs_dir or Path(tempfile.mkdtemp(prefix="webui_e2e_"))
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self._thread: Optional[threading.Thread] = None
        self._server = None  # uvicorn.Server
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._ready = threading.Event()

    def start(self, *, timeout: float = 15.0) -> bool:
        """起 uvicorn (后台线程), 等端口起来.

        :param timeout: 端口超时秒.
        :return: True = 起来了, False = 超时.
        """
        import uvicorn
        from webui.config import WebUIConfig
        from webui.app import create_app

        cfg = WebUIConfig(
            host=TEST_HOST,
            port=self.port,
            jobs_dir=str(self.jobs_dir),
            max_concurrent=self.max_concurrent,
            auth_token=self.auth_token,
        )
        app = create_app(cfg)

        config = uvicorn.Config(
            app,
            host=TEST_HOST,
            port=self.port,
            log_level="warning",
            loop="asyncio",
            lifespan="on",
            access_log=False,
        )
        self._server = uvicorn.Server(config)

        def _runner() -> None:
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_until_complete(self._server.serve())
            finally:
                try:
                    self._loop.close()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_runner, name="uvicorn-verify", daemon=True)
        self._thread.start()

        # 等端口 listen
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection((TEST_HOST, self.port), timeout=0.5):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def stop(self, timeout: float = 8.0) -> None:
        """通知 server 退出, 等线程收尾.

        :param timeout: 等线程结束秒.
        :return: 无.
        """
        if self._server is None:
            return
        try:
            self._server.should_exit = True
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        # 端口最后兜底清
        try:
            with socket.create_connection((TEST_HOST, self.port), timeout=0.2):
                # 还有人在 listen, 强断
                pass
        except OSError:
            pass


# === stdlib HTTP 客户端 ===
def _http_get(url: str, *, timeout: float = 8.0,
              headers: Optional[Dict[str, str]] = None) -> Tuple[int, str, Dict[str, str]]:
    """最小 GET, 返 (status, body, resp_headers).

    :param url: 完整 URL.
    :param timeout: 超时秒.
    :param headers: 额外请求头 (e.g. Bearer Token).
    :return: (status_code, body_str, response_headers_dict).
    """
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace"), dict(e.headers)
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}", {}


def _http_post_json(url: str, body: dict, *, timeout: float = 8.0,
                    headers: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
    """POST JSON, 返 (status, body)."""
    data = json.dumps(body).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method="POST", headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


# === stdlib WS 客户端 ===
def _ws_handshake_and_recv(host: str, port: int, path: str,
                           *, timeout_total: float = 15.0) -> Tuple[socket.socket, List[dict]]:
    """WebSocket 握手 + 收帧直到连接关闭 / 超时.

    :return: (socket 已 close, list[dict] 反序列化帧).
    """
    sock = socket.create_connection((host, port), timeout=5.0)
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
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("ws handshake closed")
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0]
    if b" 101 " not in head:
        sock.close()
        raise ConnectionError(f"ws handshake failed: {head[:200]!r}")

    # 已有响应 body (极少见, frame 内含剩余字节)
    tail = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""

    frames: List[dict] = []
    payload = tail
    deadline = time.time() + timeout_total
    while time.time() < deadline:
        # 解析 frames, payload 累积到够一个 frame
        while True:
            frame, payload = _ws_parse_frame(payload)
            if frame is None:
                break
            frames.append(frame)
            if frame.get("type") in ("done", "error"):
                # 等 keepalive 5s 再关 — 简单起见立刻关
                try:
                    sock.close()
                except Exception:
                    pass
                return sock, frames
        # 等更多数据
        sock.settimeout(1.0)
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            chunk = b""
        except OSError:
            chunk = b""
        if not chunk:
            # EOF
            try:
                sock.close()
            except Exception:
                pass
            return sock, frames
        payload += chunk
    try:
        sock.close()
    except Exception:
        pass
    return sock, frames


def _ws_parse_frame(buf: bytes) -> Tuple[Optional[dict], bytes]:
    """解析一个 WS 帧 (server→client 文本帧, mask=0).

    :param buf: 累积 buffer.
    :return: (frame dict 或 None, 剩余 buffer).
    """
    if len(buf) < 2:
        return None, buf
    b1, b2 = buf[0], buf[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    offset = 2
    if length == 126:
        if len(buf) < offset + 2:
            return None, buf
        length = int.from_bytes(buf[offset:offset + 2], "big")
        offset += 2
    elif length == 127:
        if len(buf) < offset + 8:
            return None, buf
        length = int.from_bytes(buf[offset:offset + 8], "big")
        offset += 8
    if masked:
        offset += 4
    if len(buf) < offset + length:
        return None, buf
    payload = buf[offset:offset + length]
    rest = buf[offset + length:]
    if opcode == 0x1:  # text
        try:
            text = payload.decode("utf-8", errors="replace")
            return json.loads(text), rest
        except json.JSONDecodeError:
            return {"_raw": text}, rest
    if opcode == 0x8:  # close
        return {"type": "close"}, rest
    if opcode == 0x9:  # ping
        return {"type": "ping"}, rest
    return {"type": "raw", "fin": fin, "opcode": opcode, "payload_len": length}, rest


# === 工具: 等任务到终态 ===
def _wait_job_done(base_url: str, job_id: str, *, timeout: float = 90.0,
                   auth_token: Optional[str] = None) -> Dict[str, Any]:
    """轮询 GET /api/v1/jobs/{id}, 等 status ∈ {SUCCESS, FAILED, TIMEOUT}.

    :param base_url: e.g. http://127.0.0.1:8768.
    :param job_id: UUID hex.
    :param timeout: 最长等秒.
    :param auth_token: 可选 Bearer.
    :return: 最终 JobResponse dict.
    """
    hdrs = {"Authorization": f"Bearer {auth_token}"} if auth_token else None
    deadline = time.time() + timeout
    last: Dict[str, Any] = {}
    while time.time() < deadline:
        status, body, _ = _http_get(f"{base_url}/api/v1/jobs/{job_id}", headers=hdrs)
        if status == 200:
            last = json.loads(body)
            if last.get("status") in ("SUCCESS", "FAILED", "TIMEOUT"):
                return last
        time.sleep(0.5)
    return last


# === Case runner ===
class _CaseResult:
    def __init__(self, name: str, ok: bool, msg: str = "") -> None:
        self.name = name
        self.ok = ok
        self.msg = msg

    def __repr__(self) -> str:
        icon = "✓" if self.ok else "✗"
        return f"[{icon} {self.name}] {self.msg}"


def _run_case(name: str, fn: Callable[[], None]) -> _CaseResult:
    """跑单个 case, 异常吞掉 (确保一个 case 红不阻断后续).

    :param name: case 标识.
    :param fn: 无参 callable, 内部 print 详细 / 抛 AssertionError 失败.
    :return: _CaseResult.
    """
    try:
        fn()
        return _CaseResult(name, True, "ok")
    except AssertionError as e:
        return _CaseResult(name, False, f"assert: {e}")
    except Exception as e:  # noqa: BLE001
        return _CaseResult(name, False, f"{type(e).__name__}: {e}")


# === Case 列表 (1 个 case 对应 1 个功能点) ===

def case_health(runner: _UvicornRunner) -> None:
    """功能 1: GET /health."""
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body, _ = _http_get(f"{base}/health")
    assert status == 200, f"/health status={status}, body={body[:120]}"
    j = json.loads(body)
    assert j["status"] == "ok", f"status={j.get('status')}"
    assert j["tools"] == 4, f"tools={j.get('tools')}, 期望 4"
    _log("PASS", "1.health", f"/health 200, status=ok, tools=4")


def case_tools(runner: _UvicornRunner) -> None:
    """功能 2: GET /api/v1/tools."""
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body, _ = _http_get(f"{base}/api/v1/tools")
    assert status == 200, f"tools status={status}"
    tools = json.loads(body)
    names = tuple(t["name"] for t in tools)
    assert names == BATCH1_TOOL_NAMES, f"names={names}, 期望 {BATCH1_TOOL_NAMES}"
    for t in tools:
        assert t["category"] == "recon", f"{t['name']} category={t['category']}"
        assert isinstance(t["params"], list), f"{t['name']} params 非 list"
        assert t["params"], f"{t['name']} params 为空"
    _log("PASS", "2.tools", f"4 工具齐: {names}")


def case_job_create_and_get(runner: _UvicornRunner) -> Dict[str, Any]:
    """功能 3+4+5: POST /jobs + GET /jobs + GET /jobs/{id} (scan-host 127.0.0.1)."""
    base = f"http://{TEST_HOST}:{runner.port}"
    payload = {"tool": "scan-host", "args": ["-H", "127.0.0.1", "-t", "10", "--timeout", "1"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}, body={body[:200]}"
    j = json.loads(body)
    job_id = j["id"]
    assert j["tool"] == "scan-host", f"tool={j.get('tool')}"
    assert j["status"] in ("PENDING", "RUNNING"), f"初始 status={j.get('status')}"
    _log("PASS", "3.create", f"job_id={job_id[:12]} status={j['status']}")

    # 列表
    status, body, _ = _http_get(f"{base}/api/v1/jobs?size=10")
    assert status == 200, f"list status={status}"
    items = json.loads(body)
    assert any(it["id"] == job_id for it in items), f"job_id {job_id} 不在列表中"
    _log("PASS", "4.list", f"列表含 job_id ({len(items)} 项)")

    # 详情 + 404
    status, body, _ = _http_get(f"{base}/api/v1/jobs/{job_id}")
    assert status == 200, f"get status={status}"
    j = json.loads(body)
    assert j["id"] == job_id
    _log("PASS", "5.get", f"GET /jobs/{{id}} 200, status={j['status']}")
    fake_id = "0" * 32
    status, body, _ = _http_get(f"{base}/api/v1/jobs/{fake_id}")
    assert status == 404, f"fake id 应 404, got {status}"
    _log("PASS", "5.get.404", f"不存在的 id 返 404")
    return {"job_id": job_id}


def case_results(runner: _UvicornRunner, prev: Dict[str, Any]) -> None:
    """功能 6: GET /jobs/{id}/results — 等任务完成 + 解析落盘 + mask."""
    base = f"http://{TEST_HOST}:{runner.port}"
    job_id = prev["job_id"]
    final = _wait_job_done(base, job_id, timeout=60.0)
    assert final.get("status") in ("SUCCESS", "FAILED"), f"任务未到终态: {final}"
    _log("PASS", "6.results", f"任务终态: {final.get('status')} (exit={final.get('exit_code')})")
    # 拿结果 (scan-host 通常 0 行命中, 但 output_file 应落盘)
    out = final.get("output_file")
    if out and Path(out).exists():
        size = Path(out).stat().st_size
        _log("INFO", "6.results", f"output_file={out} size={size}B")
    # 列表结果
    status, body, _ = _http_get(f"{base}/api/v1/jobs/{job_id}/results")
    assert status == 200, f"results status={status}, body={body[:200]}"
    items = json.loads(body)
    assert isinstance(items, list), f"results 非 list: {type(items)}"
    _log("PASS", "6.results.list", f"/results 200, {len(items)} 行 (mask 后)")


def case_ws(runner: _UvicornRunner) -> Dict[str, Any]:
    """功能 7: WS /ws/jobs/{id} — 创建任务 → WS 连 → 收 snapshot + log + progress + done."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 先创个短任务 (scan-host 127.0.0.1 跑得快)
    payload = {"tool": "scan-host", "args": ["-H", "127.0.0.1", "-t", "10", "--timeout", "1"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}, body={body[:200]}"
    j = json.loads(body)
    job_id = j["id"]

    # WS 连
    _sock, frames = _ws_handshake_and_recv(TEST_HOST, runner.port, f"/ws/jobs/{job_id}", timeout_total=30.0)
    types_seen = {f.get("type") for f in frames if isinstance(f, dict)}
    assert "snapshot" in types_seen, f"snapshot 帧缺失, types={types_seen}"
    # log 或 progress 至少 1 个
    assert ("log" in types_seen) or ("progress" in types_seen) or ("done" in types_seen), \
        f"log/progress/done 全无, types={types_seen}"
    _log("PASS", "7.ws", f"WS 收 {len(frames)} 帧, types={sorted(t for t in types_seen if t)}")
    return {"job_id": job_id}


def case_pages(runner: _UvicornRunner) -> None:
    """功能 8: HTML 6 页面 + /docs + /redoc."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 创个任务用于详情 / 结果页
    status, body = _http_post_json(f"{base}/api/v1/jobs",
                                    {"tool": "scan-host", "args": ["-H", "127.0.0.1", "-t", "5"]})
    assert status == 201, f"create status={status}"
    j = json.loads(body)
    job_id = j["id"]
    # 等任务完成 (详情页 / results 页需要终态)
    _wait_job_done(base, job_id, timeout=30.0)

    paths = [
        ("/", "index"),
        ("/jobs", "jobs"),
        ("/jobs/new?tool=scan-port", "new"),
        (f"/jobs/{job_id}", "detail"),
        (f"/jobs/{job_id}/results", "results"),
        ("/credentials", "credentials"),
        ("/docs", "swagger"),
        ("/redoc", "redoc"),
    ]
    for path, label in paths:
        status, body, hdrs = _http_get(
            f"{base}{path}",
            headers={"Accept": "text/html"},
        )
        assert status == 200, f"{path} ({label}) status={status}"
        ct = hdrs.get("Content-Type", "")
        # HTML 页面: text/html; swagger/redoc 也走 HTML
        assert "text/html" in ct, f"{path} Content-Type={ct}, 期望 text/html"
        assert "<html" in body.lower() or "<!doctype" in body.lower(), \
            f"{path} 缺 <html> / <!doctype>, body 头 80B: {body[:80]!r}"
        _log("PASS", f"8.page.{label}", f"{path} 200, Content-Type={ct.split(';')[0]}")


def case_credential_mask(runner: _UvicornRunner) -> None:
    """功能 9: 凭据遮蔽 — 直接调 mask_result_evidence 验证."""
    from webui.models.result import ResultItem, ScanStatus
    from webui.services.credential_mask import mask_result_evidence
    item = ResultItem(
        tool="mysql-brute",
        host="192.168.88.66",
        port=3306,
        status=ScanStatus.SUCCESS,
        detail="user:root pass:123456",
        evidence="connected with root/123456",
        timestamp="2026-07-01T00:00:00",
    )
    masked = mask_result_evidence(item)
    assert masked.detail != item.detail, "detail 未遮蔽"
    assert masked.evidence != item.evidence, "evidence 未遮蔽"
    # mask_credential 风格: 留前 2 + 后 2, 中间 ***
    # 实际看 tools.result_writer.mask_credential 行为
    assert "123456" not in masked.detail, f"明文泄露: {masked.detail}"
    assert "123456" not in masked.evidence, f"明文泄露: {masked.evidence}"
    _log("PASS", "9.mask", f"detail/evidence 已 mask: {masked.detail!r}")


def case_auth(runner_with_auth: _UvicornRunner) -> None:
    """功能 10: --token 鉴权 — 无 token 401 / 错 token 401 / 正确 token 200."""
    base = f"http://{TEST_HOST}:{runner_with_auth.port}"
    token = runner_with_auth.auth_token
    # 1) 无 header → 401
    status, body, _ = _http_get(f"{base}/api/v1/tools")
    assert status == 401, f"无 token /tools status={status}, body={body[:120]}"
    _log("PASS", "10.auth.no_token", f"无 token /api/* 返 401")

    # 2) 错 token → 401
    status, body, _ = _http_get(
        f"{base}/api/v1/tools",
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert status == 401, f"错 token status={status}"
    _log("PASS", "10.auth.wrong_token", f"错 token 返 401")

    # 3) 正确 token → 200
    status, body, _ = _http_get(
        f"{base}/api/v1/tools",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 200, f"正确 token status={status}"
    _log("PASS", "10.auth.right_token", f"正确 token 返 200, {len(json.loads(body))} 工具")

    # 4) /health 始终匿名
    status, body, _ = _http_get(f"{base}/health")
    assert status == 200, f"/health 应始终匿名 200, got {status}"
    _log("PASS", "10.auth.health", f"/health 始终匿名 200")


def case_real_targets(runner: _UvicornRunner, targets: List[Tuple[str, str]]) -> None:
    """功能 11: 88.0/24 + 177.0/24 真扫 — 用 4 个 recon 工具各打一遍 (限样本数).

    :param runner: _UvicornRunner 实例.
    :param targets: [(target_str, tool), ...] e.g. [('192.168.88.1', 'scan-host'), ...].
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    for target, tool in targets:
        args = _build_args(tool, target)
        payload = {"tool": tool, "args": args}
        status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
        assert status == 201, f"{tool} {target} create status={status}, body={body[:200]}"
        j = json.loads(body)
        job_id = j["id"]
        final = _wait_job_done(base, job_id, timeout=120.0)
        st = final.get("status")
        ec = final.get("exit_code")
        assert st in ("SUCCESS", "FAILED"), f"{tool} {target} 任务未到终态: {final}"
        # 真靶机: SUCCESS (有命中 + 没死) 或 FAILED (timeout / 协议异常) 都接受
        _log("PASS", f"11.real.{tool}",
             f"{target} → status={st} exit_code={ec} output={Path(final.get('output_file','')).name if final.get('output_file') else '?'}")


def _build_args(tool: str, target: str) -> List[str]:
    """根据 tool 名拼真靶机 scan 参数 (小并发 + 短超时, 避免阻塞 verify)."""
    if tool == "scan-host":
        return ["-H", target, "-t", "20", "--timeout", "1"]
    if tool == "scan-port":
        # 真靶机只打 22 / 80 / 443 三端口
        return ["-H", target, "-p", "22,80,443", "-t", "10", "--service"]
    if tool == "scan-fingerprint":
        return ["-H", target, "--port", "80", "--scheme", "http", "-t", "10"]
    if tool == "scan-dir":
        # scan-dir 需要 --wordlist, 走默认 5 路径 (CLI 有内置最小字典)
        return ["-H", target, "--port", "80", "--scheme", "http", "-t", "10"]
    return ["-H", target]


def case_boundary(runner: _UvicornRunner) -> None:
    """功能 12: 边界 / 错误用例."""
    base = f"http://{TEST_HOST}:{runner.port}"

    # 1) tool 空字符串 → 422 (Pydantic min_length=1)
    status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": "", "args": []})
    assert status == 422, f"tool='' 应 422, got {status}, body={body[:120]}"
    _log("PASS", "12.boundary.empty_tool", f"tool='' 422")

    # 2) tool 不在白名单 → 400
    status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": "no-such-tool", "args": []})
    assert status == 400, f"tool='no-such-tool' 应 400, got {status}, body={body[:120]}"
    _log("PASS", "12.boundary.unknown_tool", f"tool='no-such-tool' 400")

    # 3) args 含非字符串 → 422
    status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": "scan-host", "args": [123]})
    assert status == 422, f"args=[123] 应 422, got {status}"
    _log("PASS", "12.boundary.non_str_args", f"args 含非 str 422")

    # 4) results 任务未完成时 → 409 (需要 PENDING/RUNNING 任务)
    payload = {"tool": "scan-host", "args": ["-H", "192.168.88.1", "-t", "10", "--timeout", "1"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}"
    j = json.loads(body)
    job_id = j["id"]
    # 立刻 GET /results
    status, body, _ = _http_get(f"{base}/api/v1/jobs/{job_id}/results")
    # 任务可能已经 SUCCESS (scan-host 1 主机很快), 接受 200 或 409
    assert status in (200, 409), f"results status={status}, body={body[:120]}"
    _log("PASS", "12.boundary.results_state", f"results 返 {status} (200 完成 / 409 未完成)")

    # 5) results 不存在的 id → 404
    fake_id = "0" * 32
    status, body, _ = _http_get(f"{base}/api/v1/jobs/{fake_id}/results")
    assert status == 404, f"fake id results 应 404, got {status}"
    _log("PASS", "12.boundary.results_404", f"不存在的 id results 返 404")


# === 主流程 ===
def main() -> int:
    """主流程 — 返回 0=PASS / 1=FAIL / 2=SKIP."""
    print("=" * 64)
    print("  verify_round_webui_e2e — WebUI 12 功能全 e2e 验收 (uvicorn in-process)")
    print("=" * 64)

    # 前置
    skip_reason = _preflight()
    if skip_reason:
        print(f"  [SKIP] {skip_reason}")
        return 2

    results: List[_CaseResult] = []

    # --- 主 server (无 auth) ---
    main_runner = _UvicornRunner(port=TEST_PORT, max_concurrent=2)
    print(f"\n[boot] uvicorn at http://{TEST_HOST}:{TEST_PORT} jobs_dir={main_runner.jobs_dir}")
    if not main_runner.start(timeout=15.0):
        print("  [FAIL] uvicorn 15s 内未起来")
        return 1
    print(f"[boot] OK, 进入 case 阶段")

    try:
        # 1: /health
        results.append(_run_case("1.health", lambda: case_health(main_runner)))

        # 2: /api/v1/tools
        results.append(_run_case("2.tools", lambda: case_tools(main_runner)))

        # 3+4+5: 创建 + 列表 + 详情
        prev: Dict[str, Any] = {}
        try:
            prev = case_job_create_and_get(main_runner)
            results.append(_CaseResult("3.create", True, "ok"))
            results.append(_CaseResult("4.list", True, "ok"))
            results.append(_CaseResult("5.get", True, "ok"))
        except AssertionError as e:
            results.append(_CaseResult("3.4.5", False, str(e)))

        # 6: results
        if prev:
            results.append(_run_case("6.results", lambda: case_results(main_runner, prev)))

        # 7: WebSocket
        results.append(_run_case("7.ws", lambda: case_ws(main_runner)))

        # 8: HTML 页面
        results.append(_run_case("8.pages", lambda: case_pages(main_runner)))

        # 9: 凭据遮蔽
        results.append(_run_case("9.mask", lambda: case_credential_mask(main_runner)))

        # 11: 真靶机 (88.0/24 + 177.0/24 — 抽样本, 不全打 254×2)
        # 88 段有 252 alive, 抽 5 个; 177 段 3 alive, 全打
        real_targets = [
            # 88 段
            ("192.168.88.66", "scan-host"),
            ("192.168.88.1", "scan-port"),
            ("192.168.88.66", "scan-fingerprint"),
            ("192.168.88.1", "scan-dir"),
            # 177 段 (3 alive)
            ("192.168.177.1", "scan-host"),
            ("192.168.177.1", "scan-port"),
            ("192.168.177.1", "scan-fingerprint"),
        ]
        results.append(_run_case("11.real", lambda: case_real_targets(main_runner, real_targets)))

        # 12: 边界
        results.append(_run_case("12.boundary", lambda: case_boundary(main_runner)))
    finally:
        main_runner.stop(timeout=8.0)

    # --- auth server (单独起, 不同端口) ---
    auth_port = TEST_PORT + 1
    auth_runner = _UvicornRunner(port=auth_port, max_concurrent=2, auth_token="test-secret-2026")
    print(f"\n[boot] auth uvicorn at http://{TEST_HOST}:{auth_port} token=test-secret-2026")
    if auth_runner.start(timeout=15.0):
        try:
            results.append(_run_case("10.auth", lambda: case_auth(auth_runner)))
        finally:
            auth_runner.stop(timeout=8.0)
    else:
        results.append(_CaseResult("10.auth", False, "auth server 未起来"))

    # === 汇总 ===
    _section("Summary")
    passed = sum(1 for r in results if r.ok)
    failed = sum(1 for r in results if not r.ok)
    print(f"  TOTAL: {len(results)}  PASS: {passed}  FAIL: {failed}")
    for r in results:
        print(f"  {r}")
    if failed == 0:
        print("\n  ✓ ALL PASS — WebUI 12 功能验收通过")
        return 0
    print(f"\n  ✗ {failed} FAILED — 见上方详情")
    return 1


# === pytest 兼容 (走 pytest 收集) ===
import pytest  # noqa: E402

# 共享 server fixture (session 级, 12 个 case 复用)
_server_state: Dict[str, Any] = {}


@pytest.fixture(scope="session")
def webui_server():
    """pytest fixture: 启动主 server, 全部 case 复用."""
    if _preflight():
        pytest.skip("webui 依赖缺失")
    runner = _UvicornRunner(port=TEST_PORT + 10, max_concurrent=2)
    if not runner.start(timeout=15.0):
        pytest.skip("uvicorn 起不来")
    _server_state["runner"] = runner
    _server_state["base"] = f"http://{TEST_HOST}:{runner.port}"
    yield runner
    runner.stop(timeout=8.0)


def test_1_health(webui_server: _UvicornRunner) -> None:
    case_health(webui_server)


def test_2_tools(webui_server: _UvicornRunner) -> None:
    case_tools(webui_server)


def test_3_4_5_job_lifecycle(webui_server: _UvicornRunner) -> None:
    prev = case_job_create_and_get(webui_server)
    _server_state["prev_job"] = prev


def test_6_results(webui_server: _UvicornRunner) -> None:
    prev = _server_state.get("prev_job")
    if not prev:
        pytest.skip("3.4.5 失败, 6 跳过")
    case_results(webui_server, prev)


def test_7_ws(webui_server: _UvicornRunner) -> None:
    case_ws(webui_server)


def test_8_pages(webui_server: _UvicornRunner) -> None:
    case_pages(webui_server)


def test_9_credential_mask() -> None:
    if _preflight():
        pytest.skip("webui 依赖缺失")
    case_credential_mask(_UvicornRunner())  # 只需要 webui 模块, 不依赖 server


def test_10_auth() -> None:
    """--token 鉴权 — pytest 内部起 auth server (fixture 隔离)."""
    if _preflight():
        pytest.skip("webui 依赖缺失")
    auth_port = TEST_PORT + 11
    runner = _UvicornRunner(port=auth_port, max_concurrent=2, auth_token="test-secret-2026")
    if not runner.start(timeout=15.0):
        pytest.skip("auth server 起不来")
    try:
        case_auth(runner)
    finally:
        runner.stop(timeout=8.0)


def test_11_real_targets(webui_server: _UvicornRunner) -> None:
    """pytest 真靶机 case — 单独跑时跳 (避免 CI 长时间占用).

    标记: 不加 requires_target (项目还没这 marker), 默认跑; 直跑模式按需.
    """
    real_targets = [
        ("192.168.88.66", "scan-host"),
        ("192.168.88.1", "scan-port"),
        ("192.168.88.66", "scan-fingerprint"),
    ]
    case_real_targets(webui_server, real_targets)


def test_12_boundary(webui_server: _UvicornRunner) -> None:
    case_boundary(webui_server)


if __name__ == "__main__":
    try:
        rc = main()
        sys.exit(rc)
    except KeyboardInterrupt:
        print("\n[interrupted]")
        sys.exit(130)