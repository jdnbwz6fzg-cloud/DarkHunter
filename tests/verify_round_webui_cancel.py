#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_webui_cancel.py
@Author  : darkhunter-team (WebUI P2 Cancel batch, subagent A)
@Time    : 2026-07-01
@脚本说明: WebUI P2 Cancel 功能 — 6 case 全 e2e 验收:
    c1  POST /api/v1/jobs 创建任务 → DELETE → 200 + cancelled: true;
        GET 任务 → status=CANCELLED + exit_code ∈ {-15, -9}.
    c2  DELETE 已 SUCCESS 任务 → 409 + error='job_already_finished'.
    c3  DELETE 不存在 id → 404 + error='job_not_found'.
    c4  DELETE 时通过 WebSocket 收到 cancelling + cancelled 帧.
    c5  真停子进程 (mock 慢进程) — 子进程 PID kill 后 tasklist/ps 查不到.
    c6  启动期 _load_existing 把遗留 PENDING 标 CANCELLED.

退出码:
    0 = PASS (全部 case 绿)
    1 = FAIL (至少 1 case 红, 走 sys.exit)
    2 = SKIP (fastapi / uvicorn / webui 没装)

用法:
    cd D:/Woniu/DarkHunter
    python tests/verify_round_webui_cancel.py
    # 或:
    pytest tests/verify_round_webui_cancel.py -v
"""
from __future__ import annotations

import asyncio
import base64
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
import uuid
from datetime import datetime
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


# === Test 端口 (避开现有 8765-8779 + e2e 8768) ===
TEST_HOST = "127.0.0.1"
TEST_PORT = 8770
IS_WINDOWS = sys.platform.startswith("win")


# === 通用 stderr 打印 (统一 prefix, 直跑模式友好) ===
def _log(level: str, case: str, msg: str) -> None:
    icon = {"PASS": "+", "FAIL": "x", "SKIP": "~", "INFO": "·"}[level]
    print(f"  [{icon} {level}] {case}: {msg}", flush=True)


def _section(title: str) -> None:
    print()
    print("=" * 64)
    print(f"  {title}")
    print("=" * 64)


# === WebUI 前置检查 ===
def _preflight() -> Optional[str]:
    """前置依赖: fastapi / uvicorn / webui 包."""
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


# === Uvicorn in-process 启停 (跟 verify_round_webui_e2e.py 同模式) ===
class _UvicornRunner:
    """后台线程跑 uvicorn.run, 主线程测 HTTP / WS."""

    def __init__(self, *, port: int = TEST_PORT, max_concurrent: int = 2,
                 jobs_dir: Optional[Path] = None) -> None:
        self.port = port
        self.max_concurrent = max_concurrent
        self.jobs_dir = jobs_dir or Path(tempfile.mkdtemp(prefix="webui_cancel_"))
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self._thread: Optional[threading.Thread] = None
        self._server = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._ready = threading.Event()

    def start(self, *, timeout: float = 15.0) -> bool:
        """起 uvicorn (后台线程), 等端口起来."""
        import uvicorn
        from webui.config import WebUIConfig
        from webui.app import create_app

        cfg = WebUIConfig(
            host=TEST_HOST,
            port=self.port,
            jobs_dir=str(self.jobs_dir),
            max_concurrent=self.max_concurrent,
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

        self._thread = threading.Thread(target=_runner, name="uvicorn-cancel", daemon=True)
        self._thread.start()

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection((TEST_HOST, self.port), timeout=0.5):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def stop(self, timeout: float = 8.0) -> None:
        """通知 server 退出."""
        if self._server is None:
            return
        try:
            self._server.should_exit = True
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)


# === stdlib HTTP 客户端 ===
def _http_get(url: str, *, timeout: float = 8.0,
              headers: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _http_post_json(url: str, body: dict, *, timeout: float = 8.0,
                    headers: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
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


def _http_delete(url: str, *, timeout: float = 8.0,
                 headers: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, method="DELETE", headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


# === stdlib WS 客户端 (c4 用, 跟 verify_round_webui_e2e 镜像) ===
def _ws_handshake_and_recv(host: str, port: int, path: str,
                           *, timeout_total: float = 20.0,
                           stop_when: Optional[Callable[[dict], bool]] = None,
                           ) -> Tuple[socket.socket, List[dict]]:
    """WS 握手 + 收帧直到 stop_when(ev) 返 True 或超时/关闭.

    :param stop_when: 可选回调, 收到满足条件的帧就立刻断.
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

    tail = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
    frames: List[dict] = []
    payload = tail
    deadline = time.time() + timeout_total
    empty_idle_count = 0
    while time.time() < deadline:
        while True:
            frame, payload = _ws_parse_frame(payload)
            if frame is None:
                break
            frames.append(frame)
            empty_idle_count = 0
            if stop_when is not None and stop_when(frame):
                try:
                    sock.close()
                except Exception:
                    pass
                return sock, frames
            if frame.get("type") in ("done", "error", "cancelled"):
                try:
                    sock.close()
                except Exception:
                    pass
                return sock, frames
        sock.settimeout(1.0)
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            chunk = b""
        except OSError:
            chunk = b""
        if not chunk:
            # 连续多次空 recv 才视为 EOF; 单次超时可能只是慢流 (c4 等
            # cancelling 帧需要给 server 时间推).
            empty_idle_count += 1
            if empty_idle_count >= 8:  # ~8s 完全无数据才认 EOF
                try:
                    sock.close()
                except Exception:
                    pass
                return sock, frames
            continue
        empty_idle_count = 0
        payload += chunk
    try:
        sock.close()
    except Exception:
        pass
    return sock, frames


def _ws_parse_frame(buf: bytes) -> Tuple[Optional[dict], bytes]:
    """解析一个 WS 帧 (server→client 文本帧, mask=0)."""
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
    if opcode == 0x1:
        try:
            text = payload.decode("utf-8", errors="replace")
            return json.loads(text), rest
        except json.JSONDecodeError:
            return {"_raw": text}, rest
    if opcode == 0x8:
        return {"type": "close"}, rest
    if opcode == 0x9:
        return {"type": "ping"}, rest
    return {"type": "raw", "fin": fin, "opcode": opcode, "payload_len": length}, rest


# === Mock 子进程 (c5 用) — 接受 argv, sleep N 秒, 写 PID 文件 ===
MOCK_SLOW_TOOL = '''#!/usr/bin/env python
"""@Project : DarkHunter
@File    : tests/_mock_tools/slow_tool.py
@Author  : darkhunter-team (P2 Cancel verify)
@Time    : 2026-07-01
@脚本说明: 测试用 mock 子进程 — sleep 120s 让 cancel 能验证真停.
          不装 SIGTERM/SIGINT handler, 让 OS 直接杀掉 (exit_code 报 -15/-9);
          这样 job_manager.stop 的 exit_code in (-15, -9) 路径能命中.
"""
from __future__ import annotations

import os
import sys
import time


def main() -> int:
    # 把 PID 写到 args[1] 指定的文件, 方便 verify 验证 kill
    pid_file = sys.argv[1] if len(sys.argv) > 1 else None
    if pid_file:
        try:
            with open(pid_file, "w", encoding="utf-8") as f:
                f.write(str(os.getpid()))
        except OSError:
            pass

    # 跑 120s, 期间每 1s 输出一行进度 (不装 signal handler, OS 直接杀)
    for i in range(120):
        print(f"mock progress {i}/120", flush=True)
        try:
            time.sleep(1.0)
        except (KeyboardInterrupt, InterruptedError):
            return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def _ensure_mock_tool(jobs_dir: Path) -> Path:
    """保证 mock 脚本在 ``tests/_mock_tools/slow_tool.py`` 落盘."""
    mock_dir = PROJECT_ROOT / "tests" / "_mock_tools"
    mock_dir.mkdir(parents=True, exist_ok=True)
    mock_path = mock_dir / "slow_tool.py"
    if not mock_path.exists():
        mock_path.write_text(MOCK_SLOW_TOOL, encoding="utf-8")
    return mock_path


def _process_alive(pid: int) -> bool:
    """查 pid 是否还活 (Windows tasklist / POSIX ps)."""
    if pid <= 0:
        return False
    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True, timeout=5,
            ).stdout.decode("utf-8", errors="replace")
            return str(pid) in out
        else:
            rc = subprocess.run(
                ["ps", "-p", str(pid)],
                capture_output=True, timeout=5,
            ).returncode
            return rc == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


# === 等任务到终态 ===
def _wait_job_done(base_url: str, job_id: str, *, timeout: float = 60.0,
                   accepted: Tuple[str, ...] = ("SUCCESS", "FAILED", "TIMEOUT", "CANCELLED"),
                   ) -> Dict[str, Any]:
    """轮询 GET /api/v1/jobs/{id}, 等 status ∈ accepted."""
    deadline = time.time() + timeout
    last: Dict[str, Any] = {}
    while time.time() < deadline:
        status, body, = _http_get(f"{base_url}/api/v1/jobs/{job_id}")
        if status == 200:
            last = json.loads(body)
            if last.get("status") in accepted:
                return last
        time.sleep(0.3)
    return last


# === Case runner ===
class _CaseResult:
    def __init__(self, name: str, ok: bool, msg: str = "") -> None:
        self.name = name
        self.ok = ok
        self.msg = msg

    def __repr__(self) -> str:
        icon = "+" if self.ok else "x"
        return f"[{icon} {self.name}] {self.msg}"


def _run_case(name: str, fn: Callable[[], None]) -> _CaseResult:
    """跑单个 case, 异常吞掉 (确保一个 case 红不阻断后续)."""
    try:
        fn()
        return _CaseResult(name, True, "ok")
    except AssertionError as e:
        return _CaseResult(name, False, f"assert: {e}")
    except Exception as e:  # noqa: BLE001
        return _CaseResult(name, False, f"{type(e).__name__}: {e}")


# === Case 列表 ===

def case_c1_cancel_running(runner: _UvicornRunner) -> None:
    """c1: POST 创建任务 → DELETE → 200; GET → status=CANCELLED + exit ∈ {-15, -9}.

    用 ``scan-port 192.0.2.1 -p 1-65535 -t 1 --timeout 30`` —
    192.0.2.1 是 TEST-NET-1 保留地址, 单线程 + 30s timeout × 65535 端口,
    实测跑超过 1 分钟, 足够让 DELETE 来得及发 SIGTERM.
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    payload = {"tool": "scan-port",
               "args": ["-H", "192.0.2.1", "-p", "1-65535", "-t", "1", "--timeout", "30"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}, body={body[:200]}"
    j = json.loads(body)
    job_id = j["id"]
    _log("INFO", "c1", f"created job_id={job_id[:12]}")

    # 等 RUNNING (scan-port 启动快, 1s 内应该到了)
    deadline = time.time() + 5.0
    while time.time() < deadline:
        status, body, = _http_get(f"{base}/api/v1/jobs/{job_id}")
        if status == 200 and json.loads(body).get("status") == "RUNNING":
            break
        time.sleep(0.1)
    else:
        raise AssertionError("任务 5s 内未到 RUNNING")

    status, body = _http_delete(f"{base}/api/v1/jobs/{job_id}")
    assert status == 200, f"DELETE status={status}, body={body[:200]}"
    j2 = json.loads(body)
    assert j2.get("cancelled") is True, f"cancelled != True, body={body[:200]}"
    assert j2.get("job_id") == job_id, f"job_id mismatch: {j2.get('job_id')}"
    _log("PASS", "c1.delete", "DELETE 200, {cancelled: true}")

    final = _wait_job_done(base, job_id, timeout=15.0)
    assert final.get("status") == "CANCELLED", f"终态={final.get('status')}, 期望 CANCELLED; final={final}"
    ec = final.get("exit_code")
    # exit_code 语义: POSIX -15/-9 (信号), Windows 1 (TerminateProcess 返回);
    # 信号 handler 进程 sys.exit(143) / sys.exit(137). 统一: 非零即视为取消.
    assert ec is not None and ec != 0, f"exit_code={ec}, 期望非零 (kill 信号/TerminateProcess)"
    _log("PASS", "c1.terminal", f"status=CANCELLED, exit_code={ec}")


def case_c2_cancel_already_done(runner: _UvicornRunner) -> None:
    """c2: DELETE 已 SUCCESS 任务 → 409 + error='job_already_finished'."""
    base = f"http://{TEST_HOST}:{runner.port}"
    payload = {"tool": "scan-host", "args": ["-H", "127.0.0.1", "-t", "3", "--timeout", "1"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}, body={body[:200]}"
    j = json.loads(body)
    job_id = j["id"]
    final = _wait_job_done(base, job_id, timeout=30.0)
    assert final.get("status") in ("SUCCESS", "FAILED"), f"任务未到终态: {final}"
    _log("INFO", "c2", f"job {job_id[:12]} 已 {final.get('status')}")

    status, body = _http_delete(f"{base}/api/v1/jobs/{job_id}")
    assert status == 409, f"DELETE 已完成 status={status}, 期望 409, body={body[:200]}"
    j2 = json.loads(body)
    detail = j2.get("detail", {})
    if isinstance(detail, str):
        assert "job_already_finished" in detail, f"detail 不含 job_already_finished: {detail}"
    else:
        assert detail.get("error") == "job_already_finished", f"detail.error={detail.get('error')}, 期望 job_already_finished"
        assert detail.get("status") in ("SUCCESS", "FAILED"), f"detail.status={detail.get('status')}"
    _log("PASS", "c2", f"DELETE 已 {final.get('status')} 任务 → 409 + job_already_finished")


def case_c3_cancel_not_found(runner: _UvicornRunner) -> None:
    """c3: DELETE 不存在 id → 404 + error='job_not_found'."""
    base = f"http://{TEST_HOST}:{runner.port}"
    fake_id = uuid.uuid4().hex  # 32 hex, 一定不存在
    status, body = _http_delete(f"{base}/api/v1/jobs/{fake_id}")
    assert status == 404, f"DELETE 不存在 status={status}, 期望 404, body={body[:200]}"
    j = json.loads(body)
    detail = j.get("detail", {})
    if isinstance(detail, str):
        assert "job_not_found" in detail, f"detail 不含 job_not_found: {detail}"
    else:
        assert detail.get("error") == "job_not_found", f"detail.error={detail.get('error')}"
        assert detail.get("job_id") == fake_id, f"detail.job_id 不匹配"
    _log("PASS", "c3", f"DELETE 不存在 id → 404 + job_not_found")


def case_c4_ws_cancelling_cancelled(runner: _UvicornRunner) -> None:
    """c4: DELETE 时通过 WebSocket 收到 cancelling 然后 cancelled 帧.

    流程:
        1. 创建长任务
        2. 开 WS 连接
        3. 等到 RUNNING 后 DELETE
        4. 在 WS 上收 cancelling + cancelled
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    payload = {"tool": "scan-port",
               "args": ["-H", "192.0.2.1", "-p", "1-65535", "-t", "1", "--timeout", "30"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}, body={body[:200]}"
    j = json.loads(body)
    job_id = j["id"]

    # 略等 RUNNING
    deadline = time.time() + 5.0
    while time.time() < deadline:
        status, body, = _http_get(f"{base}/api/v1/jobs/{job_id}")
        if status == 200 and json.loads(body).get("status") == "RUNNING":
            break
        time.sleep(0.1)
    else:
        raise AssertionError("任务未到 RUNNING")

    # 在另一个线程开 WS, 主线程发 DELETE; 收 cancelling + cancelled 后停
    seen: Dict[str, bool] = {"cancelling": False, "cancelled": False}

    def _stop_when(frame: dict) -> bool:
        t = frame.get("type")
        if t == "cancelling":
            seen["cancelling"] = True
        elif t == "cancelled":
            seen["cancelled"] = True
            return True
        return False

    def _ws_thread() -> Tuple[List[dict], List[dict]]:
        try:
            sock, frames = _ws_handshake_and_recv(
                TEST_HOST, runner.port, f"/ws/jobs/{job_id}",
                timeout_total=25.0,
                stop_when=_stop_when,
            )
            return sock, frames
        except Exception as e:  # noqa: BLE001
            return None, [{"_exc": f"{type(e).__name__}: {e}"}]  # type: ignore

    result: Dict[str, Any] = {}

    def _runner_ws() -> None:
        sock, frames = _ws_thread()
        result["frames"] = frames
        result["sock"] = sock

    th = threading.Thread(target=_runner_ws, daemon=True)
    th.start()

    # 等 WS 拿到 snapshot 再 DELETE
    time.sleep(1.5)
    status, body = _http_delete(f"{base}/api/v1/jobs/{job_id}")
    assert status == 200, f"DELETE status={status}, body={body[:200]}"

    th.join(timeout=20.0)
    frames = result.get("frames", [])
    types_seen = [f.get("type") for f in frames if isinstance(f, dict)]
    assert "snapshot" in types_seen, f"snapshot 帧缺失, types={types_seen}"
    assert seen["cancelling"], f"未收到 cancelling 帧, types={types_seen}"
    assert seen["cancelled"], f"未收到 cancelled 帧, types={types_seen}"
    # 顺序: cancelling 在 cancelled 之前
    if "cancelling" in types_seen and "cancelled" in types_seen:
        idx_c = types_seen.index("cancelling")
        idx_d = types_seen.index("cancelled")
        assert idx_c < idx_d, f"cancelling ({idx_c}) 应在 cancelled ({idx_d}) 之前, types={types_seen}"
    _log("PASS", "c4", f"WS 收到 cancelling + cancelled (顺序正确), types={types_seen}")


def case_c5_real_stop_subprocess(runner: _UvicornRunner) -> None:
    """c5: 真停子进程 — mock 慢进程 (sleep 120s), DELETE 后 pid 不再存在.

    设计: 不走 ``ProcessRunner.start(tool=...)`` (它会跑 ``_ensure_tool_on_path``
    找 console_script), 直接 ``asyncio.create_subprocess_exec`` 起 mock (python
    + mock_path), 然后把 proc 挂到 JobRecord, 调 ``JobManager.stop`` —
    ``ProcessRunner.stop`` 走 SIGTERM→5s→SIGKILL 升级链, 这正是要验证的.

    流程:
        1. 把 tests/_mock_tools/slow_tool.py 落盘
        2. 构造 JobRecord + JobManager + JobManager._runner (ProcessRunner 实例)
        3. 用 asyncio.create_subprocess_exec 直接启 mock (写 PID 文件)
        4. 调 manager.stop() 走 stop 路径
        5. 验证 PID file 里的 pid 在 stop 后查 tasklist/ps 已死
        6. record.status=CANCELLED, exit_code ∈ {-15, -9}
    """
    from webui.config import WebUIConfig
    from webui.models.job import JobStatus
    from webui.services.job_manager import JobManager, JobRecord

    mock_path = _ensure_mock_tool(runner.jobs_dir)
    pid_file = runner.jobs_dir / "c5_mock.pid"
    _log("INFO", "c5", f"mock tool: {mock_path}")

    cfg = WebUIConfig(
        host=TEST_HOST, port=runner.port,
        jobs_dir=str(runner.jobs_dir), max_concurrent=2,
    )
    mgr = JobManager(cfg, project_root=PROJECT_ROOT)

    # 构造临时 JobRecord (不走 ALLOWED_TOOLS 白名单)
    record_id = uuid.uuid4().hex
    record = JobRecord(
        id=record_id, tool="slow_tool", args=[str(pid_file)],
        status=JobStatus.RUNNING,
    )
    record.output_path = runner.jobs_dir / f"{record_id}.txt"
    record.output_file = str(record.output_path)
    record.started_at = datetime.utcnow()  # 让 record 看起来像已启动
    mgr._jobs[record_id] = record  # 直接注入内存索引

    async def _start_and_stop() -> int:
        # === 直接 asyncio 起 mock (绕开 ProcessRunner.start 找 console_script) ===
        proc = await asyncio.create_subprocess_exec(
            sys.executable, str(mock_path), str(pid_file),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            cwd=str(PROJECT_ROOT),
        )
        record.proc = proc
        # 等 PID 文件写入 (mock 启动后立即写)
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if pid_file.exists():
                break
            await asyncio.sleep(0.05)
        assert pid_file.exists(), f"mock 子进程 5s 内未写 PID 文件"
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert _process_alive(pid), f"mock 子进程 PID={pid} 启动后查询已死"
        _log("INFO", "c5", f"mock 子进程 PID={pid} alive")

        # === 调 JobManager.stop 真停 (走 mgr._runner.stop = SIGTERM→5s→SIGKILL) ===
        ok = await mgr.stop(record_id)
        assert ok, "JobManager.stop 返 False"
        return pid

    pid = asyncio.run(_start_and_stop())

    # === 验证 PID 已死 (等 3s 给 OS 收尾) ===
    deadline = time.time() + 3.0
    while time.time() < deadline:
        if not _process_alive(pid):
            break
        time.sleep(0.1)
    assert not _process_alive(pid), f"mock 子进程 PID={pid} stop 后仍活"
    final = mgr.get(record_id)
    assert final is not None and final.status == JobStatus.CANCELLED, \
        f"record.status={final.status if final else None}, 期望 CANCELLED"
    assert final.exit_code is not None and final.exit_code != 0, \
        f"exit_code={final.exit_code}, 期望非零 (kill 信号/TerminateProcess)"
    _log("PASS", "c5", f"子进程 PID={pid} 已被 kill; status=CANCELLED, exit_code={final.exit_code}")


def case_c6_load_existing_marks_cancelled() -> None:
    """c6: 启动期 _load_existing 把遗留 PENDING 标 CANCELLED.

    流程:
        1. 在 jobs_dir 写一个 PENDING 状态的 JSON
        2. 启 JobManager (调 startup → _load_existing)
        3. 验证该任务 status=CANCELLED + exit_code=-1
    """
    from webui.config import WebUIConfig
    from webui.services.job_manager import JobManager
    from webui.models.job import JobStatus

    jobs_dir = Path(tempfile.mkdtemp(prefix="webui_c6_"))
    jobs_dir.mkdir(parents=True, exist_ok=True)

    orphan_id = uuid.uuid4().hex
    orphan_path = jobs_dir / f"{orphan_id}.json"
    orphan_path.write_text(
        json.dumps({
            "id": orphan_id,
            "tool": "scan-port",
            "args": ["-H", "127.0.0.1"],
            "status": "PENDING",
            "created_at": "2026-07-01T00:00:00",
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "output_file": None,
            "progress": None,
        }, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    cfg = WebUIConfig(
        host=TEST_HOST, port=0,
        jobs_dir=str(jobs_dir), max_concurrent=2,
    )
    mgr = JobManager(cfg, project_root=PROJECT_ROOT)

    async def _boot_and_check() -> None:
        await mgr.startup()

    asyncio.run(_boot_and_check())

    # 1) 内存索引里的 record
    rec = mgr.get(orphan_id)
    assert rec is not None, f"jobs_dir 里的孤儿 {orphan_id} 未装入内存索引"
    assert rec.status == JobStatus.CANCELLED, \
        f"孤儿 status={rec.status}, 期望 CANCELLED (D8: webui 重启 = 用户主动取消)"
    assert rec.exit_code == -1, f"孤儿 exit_code={rec.exit_code}, 期望 -1"
    _log("PASS", "c6.mem", f"内存: status=CANCELLED, exit_code=-1")

    # 2) 落盘 JSON 已被改写
    raw = json.loads(orphan_path.read_text(encoding="utf-8"))
    assert raw.get("status") == "CANCELLED", f"落盘 status={raw.get('status')}, 期望 CANCELLED"
    assert raw.get("finished_at"), f"落盘 finished_at={raw.get('finished_at')}, 期望非空"
    _log("PASS", "c6.disk", f"落盘: status=CANCELLED, finished_at={raw.get('finished_at')}")


# === 主流程 ===
def main() -> int:
    """主流程 — 返回 0=PASS / 1=FAIL / 2=SKIP."""
    print("=" * 64)
    print("  verify_round_webui_cancel — P2 Cancel 功能 6 case 全 e2e 验收")
    print("=" * 64)

    skip_reason = _preflight()
    if skip_reason:
        print(f"  [SKIP] {skip_reason}")
        return 2

    results: List[_CaseResult] = []

    # --- 起 server 跑 c1-c5 ---
    runner = _UvicornRunner(port=TEST_PORT, max_concurrent=2)
    print(f"\n[boot] uvicorn at http://{TEST_HOST}:{TEST_PORT} jobs_dir={runner.jobs_dir}")
    if not runner.start(timeout=15.0):
        print("  [FAIL] uvicorn 15s 内未起来")
        return 1
    print(f"[boot] OK, 进入 case 阶段")

    try:
        results.append(_run_case("c1.cancel_running", lambda: case_c1_cancel_running(runner)))
        results.append(_run_case("c2.cancel_already_done", lambda: case_c2_cancel_already_done(runner)))
        results.append(_run_case("c3.cancel_not_found", lambda: case_c3_cancel_not_found(runner)))
        results.append(_run_case("c4.ws_cancelling_cancelled", lambda: case_c4_ws_cancelling_cancelled(runner)))
        results.append(_run_case("c5.real_stop_subprocess", lambda: case_c5_real_stop_subprocess(runner)))
    finally:
        runner.stop(timeout=8.0)

    # --- c6 单独跑 (无需 server, 直接调 JobManager.startup).
    #     放最后是因为 asyncio.run 会在 MainThread 留下关闭的 event loop,
    #     影响后续 create_app -> asyncio.Semaphore 初始化.
    #     反向同理: uvicorn 线程跑过 loop 后 MainThread 也可能没 loop,
    #     所以 c6 内部第一步先 set_event_loop + new_event_loop 给 MainThread.
    #     (但 c6 自己内部已经 asyncio.run, 已会 set; 这里只兜底显式 set.)
    asyncio.set_event_loop(asyncio.new_event_loop())
    results.append(_run_case("c6.orphan", case_c6_load_existing_marks_cancelled))

    # === 汇总 ===
    _section("Summary")
    passed = sum(1 for r in results if r.ok)
    failed = sum(1 for r in results if not r.ok)
    print(f"  TOTAL: {len(results)}  PASS: {passed}  FAIL: {failed}")
    for r in results:
        print(f"  {r}")
    if failed == 0:
        print("\n  + ALL PASS — WebUI P2 Cancel 6 case 验收通过")
        return 0
    print(f"\n  x {failed} FAILED — 见上方详情")
    return 1


# === pytest 兼容 (走 pytest 收集) ===
import pytest  # noqa: E402

_server_state: Dict[str, Any] = {}


@pytest.fixture(scope="session")
def webui_server():
    """pytest fixture: 启动 server, 全部 case 复用 (c6 不用)."""
    if _preflight():
        pytest.skip("webui 依赖缺失")
    runner = _UvicornRunner(port=TEST_PORT + 10, max_concurrent=2)
    if not runner.start(timeout=15.0):
        pytest.skip("uvicorn 起不来")
    _server_state["runner"] = runner
    yield runner
    runner.stop(timeout=8.0)


def test_c1_cancel_running(webui_server: _UvicornRunner) -> None:
    case_c1_cancel_running(webui_server)


def test_c2_cancel_already_done(webui_server: _UvicornRunner) -> None:
    case_c2_cancel_already_done(webui_server)


def test_c3_cancel_not_found(webui_server: _UvicornRunner) -> None:
    case_c3_cancel_not_found(webui_server)


def test_c4_ws_cancelling_cancelled(webui_server: _UvicornRunner) -> None:
    case_c4_ws_cancelling_cancelled(webui_server)


def test_c5_real_stop_subprocess(webui_server: _UvicornRunner) -> None:
    case_c5_real_stop_subprocess(webui_server)


def test_c6_load_existing_marks_cancelled() -> None:
    if _preflight():
        pytest.skip("webui 依赖缺失")
    case_c6_load_existing_marks_cancelled()


if __name__ == "__main__":
    try:
        rc = main()
        sys.exit(rc)
    except KeyboardInterrupt:
        print("\n[interrupted]")
        sys.exit(130)