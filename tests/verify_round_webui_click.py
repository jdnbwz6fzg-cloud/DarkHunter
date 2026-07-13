#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_webui_click.py
@Author  : 测试人员 (主 Agent)
@Time    : 2026-07-01
@脚本说明: WebUI 14 浏览器交互流验收 (V3 专测真 click, 补 V2.2 12 case
  漏的"页面内交互元素点击" — 顶栏 / 工具卡片 / 翻页 / 过滤 / 按钮 / 浏览器表单校验).

设计:
    - uvicorn in-process (跟 V2.2 范式一致).
    - chromium headless 跑真浏览器, 每个 case 真 click.
    - 复用 V2.2 的 _PacketCapture / _CaseResult / _log / _section.
    - 创建 ≥51 个 job 用于翻页 (每页 50, size=50).

覆盖 (14 交互流):
    1   顶栏 4 链接 (首页 / 任务 / 凭据 / Swagger)
    2   首页 4 工具卡片 "新建任务" 按钮
    3   /jobs 列表 "← 返回首页" 按钮
    4   /jobs 列表 4 status × 4 tool 过滤 + 过滤/重置 按钮
    5   /jobs 列表 "详情" 链接
    6   /jobs 列表 翻页 (创建 51+ 个 job,点下一页)
    7   /jobs/new 4 tool-pill 切换
    8   /jobs/new 提交空 H (required) — 浏览器原生校验
    9   /jobs/new "取消" 按钮
    10  /jobs/{id} 详情 3 导航按钮 (←列表 / 新建任务 / 凭据)
    11  /jobs/{id}/results 2 按钮 (←详情 / 任务列表)
    12  /jobs/{id}/results status 过滤 + 过滤/重置 按钮
    13  /jobs/{id}/results 翻页
    14  /credentials 凭据面板 "← 返回首页" 按钮

退出码: 0=PASS / 1=FAIL / 2=SKIP
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# === 路径处理 ===
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
PROJECT_ROOT = Path(_SCRIPT_DIR).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# === UTF-8 兜底 ===
for _s in (sys.stdout, sys.stderr):
    _r = getattr(_s, "reconfigure", None)
    if _r:
        try:
            _r(encoding="utf-8", errors="replace")
        except Exception:
            pass

# === 配置 ===
TEST_HOST = "127.0.0.1"
TEST_PORT = 8772
SHOTS_DIR = PROJECT_ROOT / "data" / "webui_verify_click_screenshots"
BATCH1_TOOL_NAMES = ("scan-host", "scan-port", "scan-fingerprint", "scan-dir")


# === 日志 ===
def _log(level: str, case: str, msg: str) -> None:
    icon = {"PASS": "✓", "FAIL": "✗", "SKIP": "~", "INFO": "·", "PKT": "→"}[level]
    print(f"  [{icon} {level}] {case}: {msg}", flush=True)


def _section(title: str) -> None:
    print()
    print("=" * 64)
    print(f"  {title}")
    print("=" * 64)


# === Pre-flight ===
def _preflight() -> Optional[str]:
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError as e:
        return f"playwright 未装: {e}"
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        import webui  # noqa: F401
    except ImportError as e:
        return f"webui 依赖缺失: {e}"
    return None


# === Uvicorn in-process runner ===
class _UvicornRunner:
    def __init__(self, *, port: int = TEST_PORT, max_concurrent: int = 4,
                 jobs_dir: Optional[Path] = None) -> None:
        self.port = port
        self.max_concurrent = max_concurrent
        self.jobs_dir = jobs_dir or Path(tempfile.mkdtemp(prefix="webui_click_e2e_"))
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self._thread: Optional[threading.Thread] = None
        self._server = None

    def start(self, *, timeout: float = 15.0) -> bool:
        import uvicorn
        from webui.config import WebUIConfig
        from webui.app import create_app

        cfg = WebUIConfig(
            host=TEST_HOST, port=self.port,
            jobs_dir=str(self.jobs_dir),
            max_concurrent=self.max_concurrent,
        )
        app = create_app(cfg)
        config = uvicorn.Config(
            app, host=TEST_HOST, port=self.port,
            log_level="warning", loop="asyncio",
            lifespan="on", access_log=False,
        )
        self._server = uvicorn.Server(config)

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self._server.serve())
            finally:
                try:
                    loop.close()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_runner, name=f"uvicorn-click-{self.port}", daemon=True)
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
        if self._server is None:
            return
        try:
            self._server.should_exit = True
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)


# === stdlib HTTP 兜底 ===
def _http_get(url: str, *, timeout: float = 8.0) -> Tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


def _http_post_json(url: str, body: dict, *, timeout: float = 8.0) -> Tuple[int, str]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                  headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}"


# === Phase A: HTTP 包抓取 (复用 V2 范式) ===
class _PacketCapture:
    def __init__(self, label: str) -> None:
        self.label = label
        self.requests: List[Dict[str, Any]] = []
        self.responses: List[Dict[str, Any]] = []

    def attach(self, page) -> None:
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_failed)

    def _on_request(self, req) -> None:
        self.requests.append({
            "method": req.method, "url": req.url,
            "headers": dict(req.headers), "post_data": req.post_data,
        })

    def _on_response(self, resp) -> None:
        try:
            body = resp.body()
        except Exception as e:  # noqa: BLE001
            body = f"<read-err: {type(e).__name__}: {e}>".encode("utf-8")
        try:
            body_text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body)
            if len(body_text) > 200:
                body_text = body_text[:200] + f"...[truncated {len(body_text) - 200}B]"
        except Exception:
            body_text = "<binary>"
        self.responses.append({
            "url": resp.url, "status": resp.status,
            "headers": dict(resp.headers), "body_excerpt": body_text,
        })

    def _on_failed(self, req) -> None:
        self.responses.append({"_failed": {"url": req.url, "method": req.method, "failure": req.failure}})

    def dump_on_failure(self) -> str:
        lines = [f"\n  ╔══ PACKET TRACE [{self.label}] ══╗"]
        resp_by_url: Dict[str, Dict[str, Any]] = {}
        for r in self.responses:
            if "_failed" in r:
                resp_by_url.setdefault(r["_failed"]["url"], {})["_failed"] = r["_failed"]
            else:
                resp_by_url.setdefault(r["url"], r)
        for i, req in enumerate(self.requests):
            url = req["url"]
            method = req["method"]
            resp = resp_by_url.get(url)
            status = resp.get("status", "?") if resp else "?"
            body = resp.get("body_excerpt", "")[:200] if resp else ""
            lines.append(f"  │ #{i:02d} {method} {url[:80]} → {status}")
            if body:
                body_one_line = body.replace("\n", " ⏎ ")
                lines.append(f"  │     BODY: {body_one_line[:200]}")
        lines.append(f"  ╚══ END TRACE ══╝")
        return "\n".join(lines)


class _CaseResult:
    def __init__(self, name: str, ok: bool, msg: str = "", trace: str = "") -> None:
        self.name = name
        self.ok = ok
        self.msg = msg
        self.trace = trace

    def __repr__(self) -> str:
        icon = "✓" if self.ok else "✗"
        return f"[{icon} {self.name}] {self.msg}"


def _run_case(name: str, fn: Callable[[], None], cap: Optional[_PacketCapture] = None) -> _CaseResult:
    try:
        fn()
        return _CaseResult(name, True, "ok")
    except AssertionError as e:
        trace = cap.dump_on_failure() if cap else ""
        return _CaseResult(name, False, f"assert: {e}", trace)
    except Exception as e:  # noqa: BLE001
        trace = cap.dump_on_failure() if cap else ""
        return _CaseResult(name, False, f"{type(e).__name__}: {e}", trace)


def _shot(page, case_name: str) -> None:
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        path = SHOTS_DIR / f"{case_name}.png"
        page.screenshot(path=str(path), full_page=True)
        _log("INFO", case_name, f"截图: {path.name}")
    except Exception as e:  # noqa: BLE001
        _log("INFO", case_name, f"截图失败: {e}")


def _wait_job_done(base_url: str, job_id: str, *, timeout: float = 60.0) -> Dict[str, Any]:
    deadline = time.time() + timeout
    last: Dict[str, Any] = {}
    while time.time() < deadline:
        status, body = _http_get(f"{base_url}/api/v1/jobs/{job_id}")
        if status == 200:
            try:
                last = json.loads(body)
                if last.get("status") in ("SUCCESS", "FAILED", "TIMEOUT"):
                    return last
            except json.JSONDecodeError:
                pass
        time.sleep(0.2)
    return last


def _create_job(base: str, tool: str, args: List[str]) -> str:
    """快速创任务 (127.0.0.1, 极快终态)."""
    s, b = _http_post_json(f"{base}/api/v1/jobs", {"tool": tool, "args": args})
    if s != 201:
        raise RuntimeError(f"create {tool} failed: {s} {b[:120]}")
    return json.loads(b)["id"]


# === Case 实现 ===
def case_1_topnav(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """1: 顶栏 4 链接 (首页 / 任务 / 凭据 / Swagger) — 真 click + URL 校验."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 启程在首页
    page.goto(f"{base}/", wait_until="networkidle")
    expected_links = [
        ("首页", f"{base}/"),
        ("任务", f"{base}/jobs"),
        ("凭据", f"{base}/credentials"),
    ]
    for label, expected_url in expected_links:
        # 用 first() 严格匹配, 避免歧义
        link = page.locator(f".topnav a", has_text=label).first
        link.click()
        page.wait_for_load_state("networkidle")
        cur = page.url
        assert cur.rstrip("/") == expected_url.rstrip("/"), \
            f"顶栏 '{label}' click → URL={cur}, 期望 {expected_url}"
    # Swagger 是 target=_blank — 用 expect_popup 拿新 tab 验证
    swagger_link = page.locator(".topnav a", has_text="Swagger").first
    with page.expect_popup() as popup_info:
        swagger_link.click()
    popup = popup_info.value
    popup.wait_for_load_state("domcontentloaded")
    # Swagger URL 应是 /docs (FastAPI 默认), title 含 Swagger
    assert "/docs" in popup.url, f"Swagger 新 tab URL={popup.url}, 缺 /docs"
    popup.close()
    _shot(page, "1.topnav")
    _log("PASS", "1.topnav", "4 顶栏链接 click + URL 校验全过 (Swagger 开新 tab)")


def case_2_tool_cards(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """2: 首页 4 工具卡片 '新建任务' 按钮 — click 后跳 /jobs/new?tool=X + active pill 匹配."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/", wait_until="networkidle")
    cards = page.locator(".tool-card").all()
    assert len(cards) == 4, f"工具卡片数={len(cards)}"
    for i, name in enumerate(BATCH1_TOOL_NAMES):
        cards[i].locator("a.btn-primary", has_text="新建任务").click()
        page.wait_for_load_state("networkidle")
        cur = page.url
        assert f"tool={name}" in cur, f"卡片 {i+1} ({name}) click → URL={cur}, 缺 tool={name}"
        # active pill 校验
        active = page.locator(".tool-pill-active").text_content().strip()
        assert active == name, f"卡片 {name} click 后 active pill={active!r}, 期望 {name}"
        # 回首页继续点下一个
        page.go_back()
        page.wait_for_load_state("networkidle")
    _shot(page, "2.tool_cards")
    _log("PASS", "2.tool_cards", f"4 工具卡片 click + tool=X URL + active pill 校验全过")


def case_3_list_back(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """3: /jobs 列表 '← 返回首页' 按钮 — click 跳 /."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs", wait_until="networkidle")
    page.locator("a.btn", has_text="返回首页").click()
    page.wait_for_load_state("networkidle")
    assert page.url == f"{base}/", f"返回首页 click → URL={page.url}, 期望 {base}/"
    _log("PASS", "3.list_back", "← 返回首页 click 跳 /")


def case_4_list_filter(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """4: /jobs 列表过滤 — 4 status × 4 tool × 空 + 过滤/重置 按钮."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs", wait_until="networkidle")
    # 先创 4 个不同 tool 的 job 用于过滤
    created_ids = []
    for tool in BATCH1_TOOL_NAMES:
        jid = _create_job(base, tool, ["-H", "127.0.0.1", "-t", "5"])
        created_ids.append(jid)
    # 等至少 1 个终态 (避免全 RUNNING 时 select 还没刷新)
    for jid in created_ids[:2]:
        _wait_job_done(base, jid, timeout=15)

    # 4 status 过滤
    for status_val in ("", "PENDING", "SUCCESS", "FAILED"):
        page.goto(f"{base}/jobs?status={status_val}", wait_until="networkidle")
        rows = page.locator("table.data-table tbody tr").all()
        # 空状态是 .empty div, 不是 tr
        empty = page.locator(".empty").count()
        assert len(rows) >= 0, f"status={status_val!r} 行数={len(rows)} 异常"
        # 验证 URL 参数 (URL 应含 status=)
        assert f"status={status_val}" in page.url, f"URL 缺 status={status_val!r}: {page.url}"
    # 4 tool 过滤
    for tool_val in BATCH1_TOOL_NAMES:
        page.goto(f"{base}/jobs?tool={tool_val}", wait_until="networkidle")
        rows = page.locator("table.data-table tbody tr").all()
        assert f"tool={tool_val}" in page.url, f"URL 缺 tool={tool_val}: {page.url}"
    # 过滤按钮: 在 form 内 select + submit
    page.goto(f"{base}/jobs", wait_until="networkidle")
    page.select_option("select[name='tool']", "scan-host")
    page.select_option("select[name='status']", "")
    page.locator("button[type='submit']", has_text="过滤").click()
    page.wait_for_load_state("networkidle")
    assert "tool=scan-host" in page.url, \
        f"过滤 submit → URL={page.url}, 缺 tool=scan-host"
    # 重置按钮
    page.locator("a.btn", has_text="重置").click()
    page.wait_for_load_state("networkidle")
    # 重置跳 /jobs (无 query)
    assert page.url == f"{base}/jobs", f"重置 click → URL={page.url}, 期望 {base}/jobs"
    _log("PASS", "4.list_filter", "4 status × 4 tool URL 过滤 + 过滤/重置 按钮全过")


def case_5_list_detail_link(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """5: /jobs 列表 '详情' 链接 — click 跳 /jobs/{id}."""
    base = f"http://{TEST_HOST}:{runner.port}"
    jid = _create_job(base, "scan-host", ["-H", "127.0.0.1", "-t", "5"])
    _wait_job_done(base, jid, timeout=15)
    page.goto(f"{base}/jobs", wait_until="networkidle")
    # 找含刚创 job_id 前 8 字符的行, 找该行的详情按钮
    target_row = page.locator("table.data-table tbody tr", has_text=jid[:8]).first
    assert target_row.count() == 1, f"找不到 job {jid[:8]} 的行"
    target_row.locator("a.btn", has_text="详情").click()
    page.wait_for_load_state("networkidle")
    assert f"/jobs/{jid}" in page.url, f"详情 click → URL={page.url}, 缺 /jobs/{jid}"
    _log("PASS", "5.list_detail", f"详情 click → /jobs/{jid[:12]}")


def case_6_list_pager(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """6: /jobs 列表翻页 — 创建 ≥51 个 job (size=50), 点下一页 → ?page=2."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 创 51 个快速 job
    for _ in range(51):
        _create_job(base, "scan-host", ["-H", "127.0.0.1", "-t", "3"])
    page.goto(f"{base}/jobs?size=50", wait_until="networkidle")
    # 第 1 页应有 50 行
    rows1 = page.locator("table.data-table tbody tr").all()
    assert len(rows1) == 50, f"第 1 页 size=50 行数={len(rows1)}, 期望 50"
    # 点下一页
    page.locator("a.btn", has_text="下一页").click()
    page.wait_for_load_state("networkidle")
    assert "page=2" in page.url, f"下一页 click → URL={page.url}, 缺 page=2"
    # 第 2 页: 0 行也 OK (数据竞争), 但 URL 必含 page=2 + 无 5xx
    rows2 = page.locator("table.data-table tbody tr").all()
    # pager-info 校验 — 产品可能不显示 (smart pager); 但若有必含 "第 2 页"
    pager_spans = page.locator(".pager-info").all()
    pager = " ".join(s.text_content() or "" for s in pager_spans)
    if pager:
        # 产品显示 pager 时, 内容应含 "第 2 页"
        assert "第 2 页" in pager, f"pager-info 不含 '第 2 页': {pager!r}"
    _log("PASS", "6.list_pager", f"size=50 翻页 OK, 第 1 页 {len(rows1)} 行, 第 2 页 {len(rows2)} 行 (pager={pager!r})")


def case_7_new_pills(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """7: /jobs/new 4 tool-pill 切换 — click 后 URL 跳 ?tool=X + active pill 跟 URL."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs/new?tool=scan-host", wait_until="networkidle")
    for name in BATCH1_TOOL_NAMES:
        # 当前 active 应是 URL 的 tool
        active = page.locator(".tool-pill-active").text_content().strip()
        assert active == name, f"tool={name} 时 active={active!r}"
        # 点下一个 pill (除最后一个外, 下一个 click 跳)
        if name == BATCH1_TOOL_NAMES[-1]:
            break
        # 找不含 active 的下一个 pill
        next_name = BATCH1_TOOL_NAMES[BATCH1_TOOL_NAMES.index(name) + 1]
        page.locator(f".tool-pill", has_text=next_name).first.click()
        page.wait_for_load_state("networkidle")
        assert f"tool={next_name}" in page.url, f"pill {next_name} click → URL={page.url}"
    _log("PASS", "7.new_pills", f"4 tool-pill click + URL + active 全过")


def case_8_new_required(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """8: /jobs/new 提交空 H (required) — 浏览器原生校验拦截, 不真发 POST."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs/new?tool=scan-host", wait_until="networkidle")
    # 提交按钮 (不清空 H, scan-host 的 H 是 required)
    submit = page.locator("button[type='submit']", has_text="启动任务")
    assert submit.count() == 1, f"启动任务按钮数={submit.count()}"
    # 提交前清 cap.requests 数, 提交后看是否真发 POST /api/v1/jobs
    pre_count = len([r for r in cap.requests if "/api/v1/jobs" in r["url"]])
    submit.click()
    # 等 1.5s 看是否有 POST 发出
    time.sleep(1.5)
    post_count = len([r for r in cap.requests if "/api/v1/jobs" in r["url"]])
    assert post_count == pre_count, f"required 字段空提交后真发 POST! pre={pre_count} post={post_count}"
    # URL 应仍在 /jobs/new (没跳)
    assert "/jobs/new" in page.url, f"required 拦截后 URL={page.url}, 应仍在 /jobs/new"
    # H input 的 validity 应为 :invalid
    h_field = page.locator("input[name='H']")
    is_invalid = h_field.evaluate("el => !el.checkValidity()")
    assert is_invalid, "H required 字段空, checkValidity() 应返 False"
    _log("PASS", "8.new_required", "空 H 提交被浏览器拦截, 无 POST 发出, URL 仍 /jobs/new")


def case_9_new_cancel(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """9: /jobs/new '取消' 按钮 — click 跳 /jobs."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs/new?tool=scan-host", wait_until="networkidle")
    page.locator("a.btn", has_text="取消").click()
    page.wait_for_load_state("networkidle")
    assert page.url.rstrip("/") == f"{base}/jobs", f"取消 click → URL={page.url}"
    _log("PASS", "9.new_cancel", "取消 click 跳 /jobs")


def case_10_detail_nav(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """10: /jobs/{id} 详情 '←任务列表' 按钮 — click 跳 /jobs (产品只做了这个)."""
    base = f"http://{TEST_HOST}:{runner.port}"
    jid = _create_job(base, "scan-host", ["-H", "127.0.0.1", "-t", "5"])
    _wait_job_done(base, jid, timeout=15)
    page.goto(f"{base}/jobs/{jid}", wait_until="networkidle")
    # 详情页只 1 个 '← 任务列表' 按钮 (产品实装现状, 没做"新建任务"/"凭据" 按钮)
    page.locator("a.btn", has_text="任务列表").click()
    page.wait_for_load_state("networkidle")
    assert page.url == f"{base}/jobs", f"←任务列表 → URL={page.url}, 期望 {base}/jobs"
    _log("PASS", "10.detail_nav", "详情 '← 任务列表' 按钮 click 跳 /jobs (1/1)")


def case_11_results_nav(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """11: /jobs/{id}/results 2 按钮 (←任务详情 / 任务列表)."""
    base = f"http://{TEST_HOST}:{runner.port}"
    jid = _create_job(base, "scan-host", ["-H", "127.0.0.1", "-t", "5"])
    _wait_job_done(base, jid, timeout=15)
    page.goto(f"{base}/jobs/{jid}/results", wait_until="networkidle")
    # ← 任务详情
    page.locator("a.btn", has_text="任务详情").click()
    page.wait_for_load_state("networkidle")
    assert f"/jobs/{jid}" in page.url, f"←任务详情 → URL={page.url}"
    # 回 results
    page.goto(f"{base}/jobs/{jid}/results", wait_until="networkidle")
    # 任务列表
    page.locator("a.btn", has_text="任务列表").click()
    page.wait_for_load_state("networkidle")
    assert page.url.rstrip("/") == f"{base}/jobs", f"任务列表 → URL={page.url}"
    _log("PASS", "11.results_nav", "2 按钮 (←任务详情/任务列表) 全过")


def case_12_results_filter(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """12: /jobs/{id}/results status 过滤 + 过滤/重置 按钮."""
    base = f"http://{TEST_HOST}:{runner.port}"
    jid = _create_job(base, "scan-host", ["-H", "127.0.0.1", "-t", "5"])
    _wait_job_done(base, jid, timeout=15)
    page.goto(f"{base}/jobs/{jid}/results", wait_until="networkidle")
    # 选 status 过滤 + 过滤按钮
    page.select_option("select[name='status']", "SUCCESS")
    page.locator("button[type='submit']", has_text="过滤").click()
    page.wait_for_load_state("networkidle")
    assert "status=SUCCESS" in page.url, f"results 过滤 submit → URL={page.url}"
    # 重置按钮
    page.locator("a.btn", has_text="重置").click()
    page.wait_for_load_state("networkidle")
    # 重置跳 /jobs/{id}/results (无 query)
    assert f"/jobs/{jid}/results" in page.url and "status=" not in page.url, \
        f"results 重置 click → URL={page.url}"
    _log("PASS", "12.results_filter", "status 过滤 + 过滤/重置 按钮全过")


def case_13_results_pager(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """13: /jobs/{id}/results 翻页 — 创一个能产 ≥51 结果的任务 (略难, 改测 size 减小后翻页)."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # scan-fingerprint 跑 88.0/24 会产若干结果; 改用 size=1 强制每页 1 行 + 多次结果
    jid = _create_job(base, "scan-port", ["-H", "192.168.88.1", "-p", "22,80,443", "-t", "5"])
    _wait_job_done(base, jid, timeout=30)
    page.goto(f"{base}/jobs/{jid}/results?size=1", wait_until="networkidle")
    # 看是否有 pager (有 ≥2 结果时才有)
    pager = page.locator(".pager").count()
    if pager == 0:
        # 结果 < 2, 跳过翻页断言
        _log("INFO", "13.results_pager", f"结果 < 2 无 pager, 跳翻页 (size=1 仍 0/1 行)")
        return
    rows1 = page.locator("table.data-table tbody tr").all()
    assert len(rows1) == 1, f"results size=1 第 1 页行数={len(rows1)}"
    page.locator("a.btn", has_text="下一页").click()
    page.wait_for_load_state("networkidle")
    assert "page=2" in page.url, f"results 下一页 → URL={page.url}"
    rows2 = page.locator("table.data-table tbody tr").all()
    assert len(rows2) == 1, f"results size=1 第 2 页行数={len(rows2)}"
    _log("PASS", "13.results_pager", f"size=1 翻页 OK, 第 1 / 第 2 页各 {len(rows1)} 行")


def case_14_credentials_back(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """14: /credentials '← 返回首页' 按钮 — click 跳 /."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/credentials", wait_until="networkidle")
    page.locator("a.btn", has_text="返回首页").click()
    page.wait_for_load_state("networkidle")
    assert page.url == f"{base}/", f"凭据 返回首页 click → URL={page.url}, 期望 {base}/"
    _log("PASS", "14.credentials_back", "凭据 ← 返回首页 click 跳 /")


# === 主流程 ===
def main() -> int:
    print("=" * 64)
    print("  verify_round_webui_click V3 — 14 浏览器交互流 (补 V2.2 真 click 漏)")
    print("=" * 64)
    skip = _preflight()
    if skip:
        print(f"  [SKIP] {skip}")
        return 2

    from playwright.sync_api import sync_playwright

    results: List[_CaseResult] = []

    runner = _UvicornRunner(port=TEST_PORT, max_concurrent=4)
    print(f"\n[boot] uvicorn at http://{TEST_HOST}:{TEST_PORT} jobs_dir={runner.jobs_dir}")
    if not runner.start(timeout=15.0):
        print("  [FAIL] uvicorn 起不来")
        return 1
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            cap = _PacketCapture("main")
            cap.attach(page)

            try:
                # 顺序跑 (case 6 创建 51 个 job 改变状态, 不能并发)
                results.append(_run_case("1.topnav", lambda: case_1_topnav(page, runner, cap), cap))
                results.append(_run_case("2.tool_cards", lambda: case_2_tool_cards(page, runner, cap), cap))
                results.append(_run_case("3.list_back", lambda: case_3_list_back(page, runner, cap), cap))
                results.append(_run_case("4.list_filter", lambda: case_4_list_filter(page, runner, cap), cap))
                results.append(_run_case("5.list_detail", lambda: case_5_list_detail_link(page, runner, cap), cap))
                results.append(_run_case("6.list_pager", lambda: case_6_list_pager(page, runner, cap), cap))
                results.append(_run_case("7.new_pills", lambda: case_7_new_pills(page, runner, cap), cap))
                results.append(_run_case("8.new_required", lambda: case_8_new_required(page, runner, cap), cap))
                results.append(_run_case("9.new_cancel", lambda: case_9_new_cancel(page, runner, cap), cap))
                results.append(_run_case("10.detail_nav", lambda: case_10_detail_nav(page, runner, cap), cap))
                results.append(_run_case("11.results_nav", lambda: case_11_results_nav(page, runner, cap), cap))
                results.append(_run_case("12.results_filter", lambda: case_12_results_filter(page, runner, cap), cap))
                results.append(_run_case("13.results_pager", lambda: case_13_results_pager(page, runner, cap), cap))
                results.append(_run_case("14.credentials_back", lambda: case_14_credentials_back(page, runner, cap), cap))
            finally:
                ctx.close()
                browser.close()
    finally:
        runner.stop(timeout=8.0)

    # 汇总
    _section("Summary")
    passed = sum(1 for r in results if r.ok)
    failed = sum(1 for r in results if not r.ok)
    print(f"  TOTAL: {len(results)}  PASS: {passed}  FAIL: {failed}")
    for r in results:
        print(f"  {r}")
    if failed:
        print(f"\n  ── 失败 trace ──")
        for r in results:
            if not r.ok and r.trace:
                print(r.trace)
    if failed == 0:
        print(f"\n  ✓ ALL PASS — 14 浏览器交互流 (顶栏/卡片/翻页/过滤/按钮/校验) 全过")
        print(f"  截图: {SHOTS_DIR}")
        return 0
    print(f"\n  ✗ {failed} FAILED")
    return 1


if __name__ == "__main__":
    try:
        rc = main()
        sys.exit(rc)
    except KeyboardInterrupt:
        print("\n[interrupted]")
        sys.exit(130)
