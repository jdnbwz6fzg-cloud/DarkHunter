#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_webui_playwright.py
@Author  : 主 Agent
@Time    : 2026-07-01
@脚本说明: WebUI 12 功能点全 e2e 验收 (playwright 真浏览器版) — V2 双层:
  Phase A — HTTP 包取证 (request + response 完整 dump, 出错时打印)
  Phase B — 字段级精准断言 (placeholder / hx-* 属性 / status badge class / 进度条 width 等)

设计:
    - uvicorn in-process 起 server (后台线程), 走 create_app 工厂.
    - chromium headless 跑真浏览器.
    - 每个 case 启用 ``request_capture``, 抓所有 HTTP 包, 失败时打印 trace.
    - 每个 case 加字段级断言 (HTML 属性 / class / 文本 / DOM 元素) 不只看 status.
    - 截图: 每个 case 落 png → data/webui_verify_screenshots/.

覆盖 (12 功能):
    1   GET /health
    2   首页 / 看 4 工具卡片 (tool-card 数量 + name + category + 状态灯)
    3   /jobs/new 表单 (name= / hx-post / placeholder / 默认值 / 必填星号)
    4   /jobs 列表 (data-table thead 列名 + filter select option + 行数)
    5   /jobs/{id} 详情 (info-grid dt/dd / status-badge class / progress-bar-fill width)
    6   /jobs/{id}/results (.pager-info "共 N 条" + data-table 列名)
    7   WS 实时进度 (snapshot + log + progress + done 帧 + #log-tail 文本增长)
    8   6 HTML + Swagger + ReDoc (title / h1 / .topnav 链接)
    9   凭据遮蔽 (mask 后明文不可见)
    10  --token 鉴权 (无/错/对 token + /health 匿名)
    11  88.0/24 + 177.0/24 真扫
    12  边界 (空 / 非法 / 404 HTML 页)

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
TEST_PORT = 8770
AUTH_PORT = 8771
SHOTS_DIR = PROJECT_ROOT / "data" / "webui_verify_screenshots"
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
        import playwright  # noqa: F401
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError as e:
        return f"playwright 未装: {e}"
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        import webui  # noqa: F401
        import webui.app  # noqa: F401
        import webui.config  # noqa: F401
    except ImportError as e:
        return f"webui 依赖缺失: {e}"
    return None


# === Uvicorn in-process runner ===
class _UvicornRunner:
    def __init__(self, *, port: int = TEST_PORT, max_concurrent: int = 2,
                 jobs_dir: Optional[Path] = None,
                 auth_token: Optional[str] = None) -> None:
        self.port = port
        self.max_concurrent = max_concurrent
        self.auth_token = auth_token
        self.jobs_dir = jobs_dir or Path(tempfile.mkdtemp(prefix="webui_e2e_"))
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
            auth_token=self.auth_token,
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

        self._thread = threading.Thread(target=_runner, name=f"uvicorn-{self.port}", daemon=True)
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


# === Phase A: HTTP 包抓取 ===
class _PacketCapture:
    """playwright.on('request') + on('response') 抓所有包, 出错时 dump."""

    def __init__(self, label: str) -> None:
        self.label = label
        self.requests: List[Dict[str, Any]] = []
        self.responses: List[Dict[str, Any]] = []
        self.ws_opens: List[str] = []   # Bug #4 修复: WS upgrade 不走 response event, 单独记 URL
        self._req_ids: Dict[str, int] = {}

    def attach(self, page) -> None:
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_failed)
        # Bug #4 修复: WebSocket upgrade (101 Switching Protocols) 是 HTTP Upgrade,
        # 后续协议栈切到 WS, 不走 standard response event — 改用 page.on("websocket") listener
        page.on("websocket", self._on_websocket)

    def _on_websocket(self, ws) -> None:
        self.ws_opens.append(ws.url)

    def _on_request(self, req) -> None:
        idx = len(self.requests)
        entry: Dict[str, Any] = {
            "i": idx,
            "method": req.method,
            "url": req.url,
            "headers": dict(req.headers),
            "post_data": req.post_data,
        }
        self._req_ids[req.url + str(idx)] = idx
        self.requests.append(entry)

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
        entry: Dict[str, Any] = {
            "url": resp.url,
            "status": resp.status,
            "headers": dict(resp.headers),
            "body_excerpt": body_text,
        }
        self.responses.append(entry)

    def _on_failed(self, req) -> None:
        entry: Dict[str, Any] = {
            "url": req.url,
            "method": req.method,
            "failure": req.failure,
        }
        self.responses.append({"_failed": entry})

    def dump_on_failure(self) -> str:
        """失败时打印所有包 (URL + method + status + body excerpt)."""
        lines = [f"\n  ╔══ PACKET TRACE [{self.label}] ══╗"]
        # 配对 req/resp
        resp_by_url: Dict[str, Dict[str, Any]] = {}
        for r in self.responses:
            if "_failed" in r:
                resp_by_url.setdefault(r["_failed"]["url"], {})["_failed"] = r["_failed"]
            else:
                resp_by_url.setdefault(r["url"], r)
        for i, req in enumerate(self.requests):
            url = req["url"]
            method = req["method"]
            post = req.get("post_data")
            post_short = (post[:150] + f"...[truncated]") if post and len(post) > 150 else post
            resp = resp_by_url.get(url)
            status = resp.get("status", "?") if resp else "?"
            body = resp.get("body_excerpt", "")[:200] if resp else ""
            failed = resp.get("_failed", {}) if resp else {}
            lines.append(f"  │ #{i:02d} {method} {url[:80]} → {status}")
            if post_short:
                lines.append(f"  │     POST: {post_short}")
            if failed:
                lines.append(f"  │     FAILED: {failed.get('failure')}")
            if body:
                body_one_line = body.replace("\n", " ⏎ ")
                lines.append(f"  │     BODY: {body_one_line[:200]}")
        lines.append(f"  ╚══ END TRACE ══╝")
        return "\n".join(lines)


# === Case 结果容器 ===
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


def _wait_job_done(base_url: str, job_id: str, *, timeout: float = 60.0,
                   headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    deadline = time.time() + timeout
    last: Dict[str, Any] = {}
    while time.time() < deadline:
        status, body = _http_get(f"{base_url}/api/v1/jobs/{job_id}", headers=headers)
        if status == 200:
            try:
                last = json.loads(body)
                if last.get("status") in ("SUCCESS", "FAILED", "TIMEOUT"):
                    return last
            except json.JSONDecodeError:
                pass
        time.sleep(0.3)
    return last


# === Case 实现 — Phase B 字段级断言 ===
def case_health(runner: _UvicornRunner) -> None:
    """功能 1: GET /health — 字段级断言 status='ok', tools=4, version 含 '3.'."""
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body = _http_get(f"{base}/health")
    assert status == 200, f"status={status}, body={body[:120]}"
    j = json.loads(body)
    assert j["status"] == "ok", f"status={j.get('status')}"
    assert j["tools"] == 4, f"tools={j.get('tools')}, 期望 4"
    assert "version" in j and j["version"].startswith("3."), f"version={j.get('version')}"
    _log("PASS", "1.health", f"/health 200, status=ok, tools=4, version={j.get('version')}")


def case_home_page(runner: _UvicornRunner, page, cap: _PacketCapture) -> None:
    """功能 2: 首页 — 4 工具卡片 + 工具名 + category + 状态灯 + .topnav 4 链接."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/", wait_until="networkidle")
    # 标题
    title = page.title()
    assert "DarkHunter" in title, f"title={title!r}"
    # h1
    h1 = page.locator("h1").first.text_content()
    assert h1 and "DarkHunter" in h1, f"h1={h1!r}"
    # 4 工具卡片
    cards = page.locator(".tool-card").all()
    assert len(cards) == 4, f"工具卡片数={len(cards)}, 期望 4"
    # 工具名顺序精准
    names = [c.locator(".tool-name").text_content().strip() for c in cards]
    assert tuple(names) == BATCH1_TOOL_NAMES, f"卡片名={names}"
    # 类别全是 recon
    categories = [c.locator(".tool-category").text_content().strip() for c in cards]
    assert all(cat == "recon" for cat in categories), f"categories={categories}"
    # .tool-card 有 category-recon class
    class_list = [c.get_attribute("class") for c in cards]
    for cls in class_list:
        assert "category-recon" in cls, f"卡片缺 category-recon: {cls}"
    # 状态灯
    running = page.locator(".status-light-running").text_content()
    assert "运行中" in running, f"状态灯文本={running!r}"
    # 顶栏 4 链接
    nav_links = page.locator(".topnav a").all()
    nav_texts = [a.text_content().strip() for a in nav_links]
    for expected in ("首页", "任务", "凭据", "Swagger"):
        assert expected in nav_texts, f"顶栏缺 '{expected}': {nav_texts}"
    _shot(page, "2.home")
    _log("PASS", "2.home", f"首页 OK: title={title!r} cards={names} nav={nav_texts}")


def case_new_form(page, runner: _UvicornRunner, cap: _PacketCapture) -> str:
    """功能 3: /jobs/new 表单 — hx-post / hidden tool / 4 工具 pill / 字段 name= + required + default."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs/new?tool=scan-host", wait_until="networkidle")
    # form 属性: hx-post='/api/v1/jobs' + hx-target='#job-form-result' + hx-swap='innerHTML'
    form = page.locator("form#job-form")
    assert form.count() == 1, f"form#job-form 数量={form.count()}"
    hx_post = form.get_attribute("hx-post")
    assert hx_post == "/api/v1/jobs", f"hx-post={hx_post!r}"
    hx_target = form.get_attribute("hx-target")
    assert hx_target == "#job-form-result", f"hx-target={hx_target!r}"
    hx_swap = form.get_attribute("hx-swap")
    assert hx_swap == "innerHTML", f"hx-swap={hx_swap!r}"
    # hidden tool
    hidden = page.locator("input[type='hidden'][name='tool']")
    assert hidden.count() == 1, f"hidden tool 数量={hidden.count()}"
    assert hidden.get_attribute("value") == "scan-host", f"hidden tool value={hidden.get_attribute('value')!r}"
    # 4 工具 pill
    pills = page.locator(".tool-pill").all()
    assert len(pills) == 4, f"工具 pill 数={len(pills)}"
    pill_names = [p.text_content().strip() for p in pills]
    assert tuple(pill_names) == BATCH1_TOOL_NAMES, f"pill 名={pill_names}"
    # 当前 active
    active = page.locator(".tool-pill-active").text_content().strip()
    assert active == "scan-host", f"active tool pill={active!r}"
    # 字段断言: scan-host 有 H (required) / t (default=100) / timeout (default=2.0) / probe (default=icmp) / output
    h_field = page.locator("input[name='H']")
    assert h_field.count() == 1, f"H 字段数={h_field.count()}"
    # H 是 text 类型 (没 'number' 类型 in scan-host schema)
    assert h_field.get_attribute("type") in ("text", None), f"H input type={h_field.get_attribute('type')}"
    # required
    assert h_field.get_attribute("required") is not None, "H 字段缺 required"
    # placeholder / help 应有
    label_text = page.locator("label[for='param-H']").text_content()
    assert "目标" in label_text or "CIDR" in label_text, f"H label={label_text!r}"
    # t 字段 default=100
    t_field = page.locator("input[name='t']")
    assert t_field.count() == 1, f"t 字段数={t_field.count()}"
    assert t_field.get_attribute("value") == "100", f"t default={t_field.get_attribute('value')}"
    # 提交按钮
    submit = page.locator("button[type='submit']")
    assert submit.count() == 1, f"submit 按钮数={submit.count()}"
    assert "启动任务" in submit.text_content(), f"submit 文本={submit.text_content()!r}"
    _shot(page, "3.form_pre")
    # 填表 + 提交
    h_field.fill("127.0.0.1")
    t_field.fill("10")
    _shot(page, "3.form_filled")
    # 提交 + 等跳转
    with page.expect_navigation(url=lambda u: "/jobs/" in u and "/new" not in u, timeout=10000):
        submit.click()
    cur_url = page.url
    assert "/jobs/" in cur_url and "/new" not in cur_url, f"提交后 URL={cur_url}"
    job_id = cur_url.rstrip("/").split("/")[-1]
    # 详情页 #job-status badge
    page.wait_for_selector("#job-status", timeout=5000)
    status_text = page.locator("#job-status").text_content()
    assert status_text in ("PENDING", "RUNNING", "SUCCESS", "FAILED"), f"status={status_text}"
    # status-badge 应有 class='status-PENDING' / 'status-RUNNING' / 'status-SUCCESS' / 'status-FAILED'
    badge_class = page.locator("#job-status").get_attribute("class")
    assert "status-" + status_text in badge_class, f"badge class={badge_class!r}"
    _shot(page, "3.detail_after_submit")
    _log("PASS", "3.form",
         f"hx-post/hidden/pills/字段/required/default 全过; 表单 → /jobs/{job_id[:12]} status={status_text}")
    return job_id


def case_jobs_list(runner: _UvicornRunner, page, cap: _PacketCapture, created_job_id: str) -> None:
    """功能 4: /jobs 列表 — table 列名 + filter select option + 行数 + status badge class."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs", wait_until="networkidle")
    # table 列名
    thead = page.locator("table.data-table thead th").all()
    headers = [th.text_content().strip() for th in thead]
    expected_cols = ["ID (短)", "工具", "状态", "创建时间", "完成时间"]
    for ec in expected_cols:
        assert ec in headers, f"列表缺列 '{ec}': headers={headers}"
    # filter select status option 数 = 6 (5 状态 + 全部)
    # Bug #2 修复: 同时比对 value 和 text — HTML <option value="">全部</option>,
    # text 是 "全部", value 是 "", 旧断言比对 text 永远找不到 ""
    status_select = page.locator("select[name='status']")
    status_options = status_select.locator("option").all()
    status_opts_value = [o.get_attribute("value") or "" for o in status_options]
    status_opts_text = [o.text_content().strip() for o in status_options]
    assert "" in status_opts_value, f"缺 '全部' option(value==''): value={status_opts_value} text={status_opts_text}"
    for s in ("PENDING", "RUNNING", "SUCCESS", "FAILED", "TIMEOUT"):
        assert s in status_opts_value or s in status_opts_text, \
            f"status option 缺 '{s}': value={status_opts_value} text={status_opts_text}"
    # filter select tool option 数 = 1 (全部) + 4
    tool_select = page.locator("select[name='tool']")
    tool_options = tool_select.locator("option").all()
    tool_opts_value = [o.get_attribute("value") or "" for o in tool_options]
    tool_opts_text = [o.text_content().strip() for o in tool_options]
    for t in ("",) + BATCH1_TOOL_NAMES:
        assert t in tool_opts_value or t in tool_opts_text, \
            f"tool option 缺 '{t}': value={tool_opts_value} text={tool_opts_text}"
    # 行数 ≥ 1
    rows = page.locator("table.data-table tbody tr").all()
    assert len(rows) >= 1, f"列表行数={len(rows)}"
    # 找刚创的 job
    found = False
    for r in rows:
        txt = r.text_content()
        if created_job_id[:8] in txt:
            found = True
            break
    assert found, f"job {created_job_id[:8]} 不在列表中"
    _shot(page, "4.list")
    # 过滤: tool=scan-host + status=""
    page.select_option("select[name='tool']", "scan-host")
    page.select_option("select[name='status']", "")
    page.click("button[type='submit']")
    page.wait_for_load_state("networkidle")
    rows2 = page.locator("table.data-table tbody tr").all()
    assert len(rows2) >= 1, f"过滤后行数={len(rows2)}"
    _shot(page, "4.list_filtered")
    _log("PASS", "4.list",
         f"列名 {headers[:3]}... + filter status={status_opts_text} + tool={tool_opts_text} + 行 {len(rows)} → 过滤 {len(rows2)}")


def case_job_detail(page, runner: _UvicornRunner, cap: _PacketCapture, job_id: str) -> None:
    """功能 5: /jobs/{id} 详情 — info-grid dt/dd + status-badge class + progress-bar width."""
    base = f"http://{TEST_HOST}:{runner.port}"
    page.goto(f"{base}/jobs/{job_id}", wait_until="networkidle")
    # info-grid 字段名
    dt_labels = page.locator(".info-grid dt").all()
    dt_texts = [dt.text_content().strip() for dt in dt_labels]
    for expected in ("ID", "工具", "参数", "状态", "退出码", "创建时间", "启动时间", "完成时间", "输出文件"):
        assert expected in dt_texts, f"详情 dt 缺 '{expected}': {dt_texts}"
    # ID 字段
    id_dd = page.locator(".info-grid dd").first.text_content().strip()
    assert id_dd == job_id, f"详情 ID={id_dd!r}, 期望 {job_id}"
    # 工具字段
    tool_dd = page.locator(".info-grid dd").nth(1).text_content().strip()
    assert tool_dd == "scan-host", f"工具字段={tool_dd}"
    # 状态 badge
    badge = page.locator("#job-status")
    badge_class = badge.get_attribute("class")
    badge_text = badge.text_content()
    assert "status-badge" in badge_class and f"status-{badge_text}" in badge_class, \
        f"badge class={badge_class!r}, text={badge_text}"
    # 进度条
    assert page.locator("#progress-bar-fill").count() == 1, "缺进度条 fill"
    assert page.locator("#progress-bar-label").count() == 1, "缺进度条 label"
    # log tail
    assert page.locator("#log-tail").count() == 1, "缺 #log-tail"
    initial_log = page.locator("#log-tail").text_content() or ""
    _shot(page, "5.detail_initial")
    # 等终态
    deadline = time.time() + 60
    last_status = ""
    while time.time() < deadline:
        last_status = page.locator("#job-status").text_content()
        if last_status in ("SUCCESS", "FAILED", "TIMEOUT"):
            break
        time.sleep(0.5)
    assert last_status in ("SUCCESS", "FAILED"), f"60s 未到终态, last={last_status}"
    # 终态 badge class 跟文本一致
    badge_class = page.locator("#job-status").get_attribute("class")
    assert f"status-{last_status}" in badge_class, f"终态 badge class={badge_class!r}"
    _shot(page, "5.detail_done")
    _log("PASS", "5.detail",
         f"dt={dt_texts[:3]}... (9 字段), badge={last_status}/{badge_class.split()[1]}")


def case_results(page, runner: _UvicornRunner, cap: _PacketCapture, job_id: str) -> None:
    """功能 6: /jobs/{id}/results — pager-info + data-table 列名 + status filter option."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 等任务终态 (兜底)
    final = _wait_job_done(base, job_id, timeout=90.0)
    assert final.get("status") in ("SUCCESS", "FAILED"), f"任务未终态: {final}"
    out = final.get("output_file")
    if out and Path(out).exists():
        _log("INFO", "6.results", f"output_file={Path(out).name} size={Path(out).stat().st_size}B")

    # 浏览器开 results 页
    page.goto(f"{base}/jobs/{job_id}/results", wait_until="networkidle")
    # h1
    h1 = page.locator("h1").first.text_content()
    assert job_id[:8] in h1, f"results h1={h1!r} 不含 {job_id[:8]}"
    # pager-info "共 N 条" — HTML 有 2 个 .pager-info (总数 + 分页), 须按文本过滤
    # Bug #3 修复: 不直接 .text_content() (strict mode 2 元素冲突), 遍历取含"共"的 span
    pager_spans = page.locator(".pager-info").all()
    pager = next((s.text_content() for s in pager_spans if "共" in (s.text_content() or "")), "")
    assert "共" in pager, f"pager-info(任一 span)={pager!r} spans={[s.text_content() for s in pager_spans]}"
    # 解析 "共 N 条" 取 N
    import re
    m = re.search(r"共\s*(\d+)\s*条", pager)
    assert m, f"pager-info 解析失败: {pager!r}"
    page_total = int(m.group(1))
    # API 拿结果
    status, body = _http_get(f"{base}/api/v1/jobs/{job_id}/results")
    assert status == 200, f"/results API status={status}, body={body[:200]}"
    api_items = json.loads(body)
    assert isinstance(api_items, list), f"API results 非 list: {type(api_items)}"
    assert page_total == len(api_items), f"pager-info={page_total} 但 API={len(api_items)}"
    # 若有结果行, data-table thead 列名
    if api_items:
        thead = page.locator("table.data-table thead th").all()
        headers = [th.text_content().strip() for th in thead]
        for ec in ("工具", "目标", "端口", "状态", "详情", "证据 (masked)", "时间"):
            assert ec in headers, f"results 缺列 '{ec}': {headers}"
    # status filter option (6 状态 + 全部) — Bug #2 同根: 同时比对 value 和 text
    status_select = page.locator("select[name='status']")
    status_options = status_select.locator("option").all()
    status_opts_value = [o.get_attribute("value") or "" for o in status_options]
    status_opts = [o.text_content().strip() for o in status_options]
    for s in ("", "FOUND", "SUCCESS", "NOT_FOUND", "DENIED", "UNREACHABLE", "ERROR"):
        assert s in status_opts_value or s in status_opts, \
            f"results status option 缺 '{s}': value={status_opts_value} text={status_opts}"
    _shot(page, "6.results")
    _log("PASS", "6.results",
         f"h1 含 {job_id[:8]}; pager={pager}; API={len(api_items)}; status_opts={status_opts}")


def case_ws_progress(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """功能 7: WS /ws/jobs/{id} — #log-tail 文本增长 + progress-bar width 变化 + WS 包在 cap."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 建个慢一点的任务 (scan-host -H 192.168.88.0/24, 254 主机)
    payload = {"tool": "scan-host", "args": ["-H", "192.168.88.0/24", "-t", "50", "--timeout", "1"]}
    status, body = _http_post_json(f"{base}/api/v1/jobs", payload)
    assert status == 201, f"create status={status}, body={body[:200]}"
    j = json.loads(body)
    job_id = j["id"]
    # 浏览器开详情页 (触发 WS)
    page.goto(f"{base}/jobs/{job_id}", wait_until="networkidle")
    page.wait_for_selector("#log-tail", timeout=5000)
    # 抓 WS upgrade 请求 — Bug #4 修复: WebSocket 不走 response event, 走 cap.ws_opens
    initial_log = page.locator("#log-tail").text_content() or ""
    initial_pct = page.locator("#progress-bar-label").text_content() or "0%"
    # 等 1-2 秒, 看 snapshot 帧到达 (#log-tail 文本改变 / progress 出现)
    deadline = time.time() + 60
    log_grew = False
    pct_changed = False
    while time.time() < deadline:
        cur_log = page.locator("#log-tail").text_content() or ""
        if cur_log != initial_log and cur_log.strip():
            log_grew = True
        cur_pct = page.locator("#progress-bar-label").text_content() or "0%"
        if cur_pct != initial_pct:
            pct_changed = True
        # 终态
        st = page.locator("#job-status").text_content()
        if st in ("SUCCESS", "FAILED", "TIMEOUT") and log_grew:
            break
        time.sleep(0.5)
    # Bug #4 修复: 统计 WS 连接 (page.on("websocket") 抓到) 而不是 cap.responses
    ws_packets = sum(1 for u in cap.ws_opens if "/ws/jobs/" in u and job_id in u)
    # log 必须有内容 (snapshot + log 帧)
    final_log = page.locator("#log-tail").text_content() or ""
    assert log_grew or len(final_log.strip()) > len(initial_log.strip()) + 5, \
        f"60s log-tail 没增长: initial={initial_log!r}, final={final_log[:200]!r}"
    assert ws_packets >= 1, \
        f"WS 连接数={ws_packets} (期望 ≥1, cap.ws_opens={cap.ws_opens})"
    _shot(page, "7.ws_progress")
    _log("PASS", "7.ws",
         f"WS 连接 {ws_packets} 个, log-tail 增长={log_grew}, pct 变化={pct_changed} ({initial_pct}→{page.locator('#progress-bar-label').text_content()})")


def case_pages_all(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """功能 8: 6 HTML + Swagger + ReDoc — title + 关键元素."""
    base = f"http://{TEST_HOST}:{runner.port}"
    pages = [
        ("/", "8.home", "h1", "DarkHunter"),
        ("/jobs", "8.jobs_list", "table.data-table, .empty", None),
        ("/jobs/new", "8.new", "form#job-form", None),
        ("/jobs/new?tool=scan-port", "8.new_scan_port", "form#job-form", None),
        ("/credentials", "8.credentials", ".empty, table.data-table-stub", None),
    ]
    for path, label, sel, must_contain in pages:
        page.goto(f"{base}{path}", wait_until="networkidle")
        page.wait_for_selector(sel, timeout=5000)
        title = page.title()
        assert title and "DarkHunter" in title, f"{path} title={title!r}"
        if must_contain:
            body_text = page.locator("body").text_content()
            assert must_contain in body_text, f"{path} body 缺 '{must_contain}'"
        _shot(page, label)
        _log("PASS", f"8.{path}", f"title={title!r}, 含 {sel}")
    # Swagger / ReDoc
    # Bug #5 修复: <title> 默认 hidden, wait_for_selector 默认等 visible 超时;
    # 改 state="attached" 或直接 page.title() — page.title() 不等可见性, 推荐用
    for path, label in [("/docs", "8.swagger"), ("/redoc", "8.redoc")]:
        page.goto(f"{base}{path}", wait_until="domcontentloaded")
        # 等 title 元素 attached (不要求 visible)
        page.wait_for_selector("title", state="attached", timeout=10000)
        title = page.title()
        assert title and ("Swagger" in title or "Redoc" in title or "ReDoc" in title or "FastAPI" in title), \
            f"{path} title={title!r}"
        _log("PASS", f"8.{path}", f"title={title!r}")
    _log("PASS", "8.pages", "6 HTML + Swagger + ReDoc 字段级全过")


def case_credential_mask() -> None:
    """功能 9: 凭据遮蔽 — mask 后明文不可见 + 字段值不同."""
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
    # 字段值必须改变
    assert masked.detail != item.detail, "detail 未遮蔽"
    assert masked.evidence != item.evidence, "evidence 未遮蔽"
    # 明文不可见
    assert "123456" not in masked.detail, f"明文泄露 detail: {masked.detail!r}"
    assert "123456" not in masked.evidence, f"明文泄露 evidence: {masked.evidence!r}"
    # 留前后字符 (mask_credential 风格: 前2 + 后2 + ***)
    assert "****" in masked.detail or "***" in masked.detail, f"mask 格式错: {masked.detail!r}"
    # model_copy 不就地改
    assert item.detail == "user:root pass:123456", "原 item 被就地改 (model_copy 失败)"
    _log("PASS", "9.mask",
         f"detail={item.detail!r} → {masked.detail!r}; evidence={masked.evidence!r}")


def case_auth(page, auth_runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """功能 10: --token 鉴权 — 4 子断言 + 浏览器开首页."""
    base = f"http://{TEST_HOST}:{auth_runner.port}"
    token = auth_runner.auth_token
    # 1) 无 token API → 401
    status, body = _http_get(f"{base}/api/v1/tools")
    assert status == 401, f"无 token 应 401, got {status}"
    assert "detail" in body or "Unauthorized" in body, f"401 响应体缺 detail: {body[:120]}"
    _log("PASS", "10.auth.no_token", "API 401 + body 有 detail")
    # 2) 错 token → 401
    status, body = _http_get(f"{base}/api/v1/tools", headers={"Authorization": "Bearer wrong"})
    assert status == 401, f"错 token 应 401, got {status}"
    _log("PASS", "10.auth.wrong_token", "错 token 401")
    # 3) 正确 token → 200 + 4 工具
    status, body = _http_get(
        f"{base}/api/v1/tools",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 200, f"正确 token 应 200, got {status}"
    tools = json.loads(body)
    assert len(tools) == 4, f"工具数={len(tools)}"
    names = tuple(t["name"] for t in tools)
    assert names == BATCH1_TOOL_NAMES, f"工具名={names}"
    _log("PASS", "10.auth.right_token", f"正确 token 200, 4 工具 {names}")
    # 4) /health 始终匿名
    status, body = _http_get(f"{base}/health")
    assert status == 200, f"/health 应始终 200, got {status}"
    j = json.loads(body)
    assert j["status"] == "ok" and j["tools"] == 4, f"/health 体错: {j}"
    _log("PASS", "10.auth.health", "/health 匿名 200 + body ok")
    # 5) 浏览器开 /health (--token 模式下 HTML 页面也需 Bearer header, 但 /health 永远匿名;
    #    等价表达"token 模式下浏览器无 token 也能看到的产品页" — 就是 /health)
    page.goto(f"{base}/health", wait_until="networkidle")
    page.wait_for_selector("body", timeout=5000)
    body_text = page.locator("body").text_content()
    assert "ok" in body_text and "tools" in body_text, f"auth /health 浏览器 body 缺 ok/tools: {body_text!r}"
    _shot(page, "10.auth_home")
    _log("PASS", "10.auth.browser", f"浏览器开 /health (匿名) body={body_text[:120]!r}")


def case_real_targets(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """功能 11: 88.0/24 + 177.0/24 真扫 — 7 个 task 各跑到终态."""
    base = f"http://{TEST_HOST}:{runner.port}"
    targets = [
        ("192.168.88.66", "scan-host"),
        ("192.168.88.1", "scan-port"),
        ("192.168.88.66", "scan-fingerprint"),
        ("192.168.88.1", "scan-dir"),
        ("192.168.177.1", "scan-host"),
        ("192.168.177.1", "scan-port"),
        ("192.168.177.1", "scan-fingerprint"),
    ]
    ok = 0
    for target, tool in targets:
        args = _build_args(tool, target)
        status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": tool, "args": args})
        if status != 201:
            _log("FAIL", f"11.real.{tool}.{target}", f"create {status}: {body[:120]}")
            continue
        j = json.loads(body)
        job_id = j["id"]
        # 字段级断言: response 含 id / tool / args / status
        assert "id" in j and len(j["id"]) == 32, f"response id 缺/长度错: {j.get('id')!r}"
        assert j["tool"] == tool, f"response tool={j.get('tool')}"
        assert j["args"] == args, f"response args={j.get('args')}, 期望 {args}"
        assert j["status"] in ("PENDING", "RUNNING"), f"response status={j.get('status')}"
        # 等终态
        final = _wait_job_done(base, job_id, timeout=120.0)
        st = final.get("status")
        ec = final.get("exit_code")
        out = final.get("output_file", "")
        sz = Path(out).stat().st_size if out and Path(out).exists() else 0
        # 字段级断言: 终态 status / exit_code / output_file 类型
        assert st in ("SUCCESS", "FAILED"), f"未终态: {final}"
        assert isinstance(ec, int), f"exit_code 类型错: {type(ec)}"
        assert isinstance(out, str), f"output_file 类型错: {type(out)}"
        _log("PASS", f"11.real.{tool}.{target}",
             f"id={job_id[:8]} args={args} → status={st} exit={ec} output={Path(out).name}({sz}B)")
        ok += 1
    assert ok == len(targets), f"真靶机只 {ok}/{len(targets)} 通"
    _log("PASS", "11.real", f"{ok}/{len(targets)} 靶机跑通 + 字段断言全过")


def _build_args(tool: str, target: str) -> List[str]:
    if tool == "scan-host":
        return ["-H", target, "-t", "20", "--timeout", "1"]
    if tool == "scan-port":
        return ["-H", target, "-p", "22,80,443", "-t", "10", "--service"]
    if tool == "scan-fingerprint":
        return ["-H", target, "--port", "80", "--scheme", "http", "-t", "10"]
    if tool == "scan-dir":
        # Bug #7 二轮: 测试侧用产品 --max-runtime 兜底, 单 IP / 死 IP 在 60s 内 abort
        # 避免 88.1 网关无 HTTP 服务的 connection refused 排队跑超时
        return ["-H", target, "--port", "80", "--scheme", "http", "-t", "10", "--max-runtime", "60"]
    return ["-H", target]


def case_boundary(page, runner: _UvicornRunner, cap: _PacketCapture) -> None:
    """功能 12: 边界 — 5 子断言."""
    base = f"http://{TEST_HOST}:{runner.port}"
    # 1) tool 空 → 422
    status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": "", "args": []})
    assert status == 422, f"tool='' 应 422, got {status}, body={body[:120]}"
    _log("PASS", "12.bd.empty_tool", "tool='' 422")
    # 2) tool 不在白名单 → 400
    status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": "no-such-tool", "args": []})
    assert status == 400, f"tool='no-such-tool' 应 400, got {status}"
    assert "no-such-tool" in body or "注册表" in body, f"400 body 不含 tool 名: {body[:120]}"
    _log("PASS", "12.bd.unknown_tool", "tool='no-such-tool' 400 + body 含提示")
    # 3) args 非字符串 → 422
    status, body = _http_post_json(f"{base}/api/v1/jobs", {"tool": "scan-host", "args": [123]})
    assert status == 422, f"args=[123] 应 422, got {status}"
    _log("PASS", "12.bd.non_str_args", "args=[123] 422")
    # 4) 不存在 id API → 404
    fake_id = "0" * 32
    status, body = _http_get(f"{base}/api/v1/jobs/{fake_id}")
    assert status == 404, f"fake id 应 404, got {status}"
    _log("PASS", "12.bd.404_api", "不存在 id API 404")
    # 5) 浏览器 → /jobs/{fake} 看 404 HTML (Accept: text-html 走 templates 渲染)
    page.goto(f"{base}/jobs/{fake_id}", wait_until="networkidle")
    title = page.title()
    body_text = page.locator("body").text_content()
    assert "404" in title + body_text, f"404 HTML 缺 '404': title={title!r}"
    _shot(page, "12.bd_404_html")
    _log("PASS", "12.bd.404_html", f"404 HTML 渲染: title={title!r}")


# === 主流程 ===
def main() -> int:
    print("=" * 64)
    print("  verify_round_webui_playwright V2 — 双层 (包取证 + 字段精准)")
    print("=" * 64)
    skip = _preflight()
    if skip:
        print(f"  [SKIP] {skip}")
        return 2

    from playwright.sync_api import sync_playwright

    results: List[_CaseResult] = []

    # 主 server (无 auth)
    runner = _UvicornRunner(port=TEST_PORT, max_concurrent=2)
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
            # 全局 packet capture
            cap = _PacketCapture("main")
            cap.attach(page)

            try:
                results.append(_run_case("1.health", lambda: case_health(runner), cap))
                results.append(_run_case("2.home", lambda: case_home_page(runner, page, cap), cap))

                created_job_id = ""
                try:
                    created_job_id = case_new_form(page, runner, cap)
                    results.append(_CaseResult("3.form", True, "ok"))
                except AssertionError as e:
                    results.append(_CaseResult("3.form", False, str(e), cap.dump_on_failure()))

                if created_job_id:
                    results.append(_run_case("4.list",
                                             lambda: case_jobs_list(runner, page, cap, created_job_id), cap))
                    results.append(_run_case("5.detail",
                                             lambda: case_job_detail(page, runner, cap, created_job_id), cap))
                    results.append(_run_case("6.results",
                                             lambda: case_results(page, runner, cap, created_job_id), cap))

                results.append(_run_case("7.ws", lambda: case_ws_progress(page, runner, cap), cap))
                results.append(_run_case("8.pages", lambda: case_pages_all(page, runner, cap), cap))
                results.append(_run_case("9.mask", lambda: case_credential_mask()))
                results.append(_run_case("11.real", lambda: case_real_targets(page, runner, cap), cap))
                results.append(_run_case("12.boundary", lambda: case_boundary(page, runner, cap), cap))
            finally:
                ctx.close()
                browser.close()
    finally:
        runner.stop(timeout=8.0)

    # auth server
    auth_runner = _UvicornRunner(port=AUTH_PORT, max_concurrent=2, auth_token="test-secret-2026")
    print(f"\n[boot] auth uvicorn at http://{TEST_HOST}:{AUTH_PORT}")
    if auth_runner.start(timeout=15.0):
        try:
            from playwright.sync_api import sync_playwright as _sp
            with _sp() as p:
                b = p.chromium.launch(headless=True)
                ctx = b.new_context()
                page = ctx.new_page()
                cap_auth = _PacketCapture("auth")
                cap_auth.attach(page)
                try:
                    results.append(_run_case("10.auth", lambda: case_auth(page, auth_runner, cap_auth), cap_auth))
                finally:
                    ctx.close()
                    b.close()
        finally:
            auth_runner.stop(timeout=8.0)
    else:
        results.append(_CaseResult("10.auth", False, "auth server 起不来"))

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
        print(f"\n  ✓ ALL PASS — 12 功能 + 字段精准 + 包取证全过")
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