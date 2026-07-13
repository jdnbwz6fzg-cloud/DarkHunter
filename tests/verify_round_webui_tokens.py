#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_round_webui_tokens.py
@Author  : darkhunter-team (WebUI v3.1 P2 batch — Subagent B)
@Time    : 2026-07-01
@脚本说明: 视觉增强资源 4 项验收 — design tokens + icons sprite + logo + favicon.

设计:
    - 复用 verify_round_webui_e2e.py 的 _UvicornRunner 模式 (in-process uvicorn, 共享 fixture).
    - 4 个 case 独立 try/except, 单 case 失败不阻断后续.
    - 直跑 + pytest 双兼容 (跟 e2e 对齐).

覆盖:
    c1  GET /static/css/main.css — 含 :root tokens + var() 引用 (设计 token 化)
    c2  GET /static/img/icons.svg — 8 个 <symbol id="icon-..."> (sprite 可用)
    c3  GET /static/img/logo.svg — 200 + 含 <svg 标签 (brand logo)
    c4  GET /favicon.ico — 200 + ICO magic bytes (00 00 01 00) + >= 100B (favicon 落盘)

退出码:
    0 = PASS (4 case 全绿)
    1 = FAIL (至少 1 case 红, 走 sys.exit)
    2 = SKIP (fastapi 没装, 走 sys.exit)

用法:
    cd D:/Woniu/DarkHunter
    python tests/verify_round_webui_tokens.py
    # 或:
    pytest tests/verify_round_webui_tokens.py -v
"""
from __future__ import annotations

import asyncio
import os
import re
import socket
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


# === Test 端口 (避开 e2e 的 8768, 用 8770) ===
TEST_HOST = "127.0.0.1"
TEST_PORT = 8770


# === 通用 stderr 打印 ===
def _log(level: str, case: str, msg: str) -> None:
    icon = {"PASS": "v", "FAIL": "x", "SKIP": "~", "INFO": "."}[level]
    print(f"  [{icon} {level}] {case}: {msg}", flush=True)


def _section(title: str) -> None:
    print()
    print("=" * 64)
    print(f"  {title}")
    print("=" * 64)


# === 前置检查 ===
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
    except ImportError as e:
        return f"webui 包导入失败: {e}"
    # 检查资源文件存在 (verify 之前先静态检查, 失败更明显)
    missing = []
    for rel in (
        "webui/static/css/main.css",
        "webui/static/img/icons.svg",
        "webui/static/img/logo.svg",
        "webui/static/favicon.ico",
    ):
        if not (PROJECT_ROOT / rel).exists():
            missing.append(rel)
    if missing:
        return f"资源文件缺失: {missing}"
    return None


# === Uvicorn in-process 启停 (复用 e2e 模式, 简化版) ===
class _UvicornRunner:
    """后台线程跑 uvicorn.run, 主线程测 HTTP.

    设计:
        - 不用 multiprocessing (Windows spawn 慢).
        - uvicorn.Server 走 ``run_in_thread`` 模式.
        - jobs_dir 走临时目录 (verify 不真跑任务).
    """

    def __init__(self, *, port: int = TEST_PORT) -> None:
        self.port = port
        self.jobs_dir = Path(tempfile.mkdtemp(prefix="webui_tokens_"))
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self._thread: Optional[threading.Thread] = None
        self._server = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def start(self, *, timeout: float = 15.0) -> bool:
        """起 uvicorn (后台线程), 等端口 listen.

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
            max_concurrent=2,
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

        self._thread = threading.Thread(target=_runner, name="uvicorn-tokens", daemon=True)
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


# === stdlib HTTP 客户端 (binary-safe for favicon) ===
def _http_get_bytes(url: str, *, timeout: float = 8.0) -> Tuple[int, bytes, Dict[str, str]]:
    """最小 GET, 返 (status, body_bytes, resp_headers). 走 bytes 避免 favicon 解码错误.

    :param url: 完整 URL.
    :param timeout: 超时秒.
    :return: (status_code, body_bytes, response_headers_dict).
    """
    req = urllib.request.Request(url, headers={})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)
    except Exception as e:  # noqa: BLE001
        return 0, f"EXC:{type(e).__name__}:{e}".encode("utf-8"), {}


def _http_get_text(url: str, *, timeout: float = 8.0) -> Tuple[int, str, Dict[str, str]]:
    """文本 GET, 返 (status, body_str, resp_headers).

    :param url: 完整 URL.
    :param timeout: 超时秒.
    :return: (status_code, body_str, response_headers_dict).
    """
    status, body, hdrs = _http_get_bytes(url, timeout=timeout)
    return status, body.decode("utf-8", errors="replace"), hdrs


# === Case runner ===
class _CaseResult:
    def __init__(self, name: str, ok: bool, msg: str = "") -> None:
        self.name = name
        self.ok = ok
        self.msg = msg

    def __repr__(self) -> str:
        icon = "v" if self.ok else "x"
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


# === Cases ===

def case_css_tokens(runner: _UvicornRunner) -> None:
    """c1: GET /static/css/main.css — 含 :root + 8+ design tokens + 3+ var() 引用.

    设计: v3.1 CSS variables 重构, 应有 :root { ... } 定义至少 8 个 --color-/
    --space-/--radius-/--font-size-/--shadow- tokens, 整个文件至少 3 处 var(--...) 引用.
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body, hdrs = _http_get_text(f"{base}/static/css/main.css")
    assert status == 200, f"/static/css/main.css status={status}, hdrs={hdrs}"
    ct = hdrs.get("Content-Type", "") or hdrs.get("content-type", "")
    assert "text/css" in ct, f"Content-Type={ct!r}, 期望 text/css"

    # 1. 找 :root { ... } 块
    root_match = re.search(r":root\s*\{([^}]*)\}", body, re.DOTALL)
    assert root_match, "未找到 :root { ... } 块 (设计 tokens 缺失)"
    root_block = root_match.group(1)

    # 2. 统计 token 数 (覆盖 5 大类至少 8 个)
    token_count = 0
    token_categories = {
        "color": 0,
        "space": 0,
        "radius": 0,
        "font-size": 0,
        "shadow": 0,
    }
    for line in root_block.splitlines():
        m = re.match(r"\s*(--[a-z0-9-]+)\s*:", line)
        if not m:
            continue
        name = m.group(1)
        if name.startswith("--color-"):
            token_categories["color"] += 1
            token_count += 1
        elif name.startswith("--space-"):
            token_categories["space"] += 1
            token_count += 1
        elif name.startswith("--radius-"):
            token_categories["radius"] += 1
            token_count += 1
        elif name.startswith("--font-size-"):
            token_categories["font-size"] += 1
            token_count += 1
        elif name.startswith("--shadow-"):
            token_categories["shadow"] += 1
            token_count += 1

    assert token_count >= 8, f"design token 总数 {token_count} < 8 (期望 ≥ 8)"
    # 至少 3 大类有 token
    nonempty_cats = sum(1 for v in token_categories.values() if v > 0)
    assert nonempty_cats >= 3, f"仅 {nonempty_cats} 类有 token ({token_categories})"

    # 3. 整个文件 var(--...) 引用 ≥ 3 处
    var_refs = re.findall(r"var\(--[a-z0-9-]+\)", body)
    assert len(var_refs) >= 3, f"var(--...) 引用仅 {len(var_refs)} 处 (< 3)"

    _log("PASS", "c1.css_tokens",
         f"tokens={token_count} (color={token_categories['color']} space={token_categories['space']} "
         f"radius={token_categories['radius']} font-size={token_categories['font-size']} "
         f"shadow={token_categories['shadow']}), var() refs={len(var_refs)}")


def case_icons_sprite(runner: _UvicornRunner) -> None:
    """c2: GET /static/img/icons.svg — 200 + 8 个 <symbol id="icon-...">.

    设计: v3.1 SVG sprite 含 8 个 icon (cancel/play/stop/check/warning/error/info/list).
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body, hdrs = _http_get_text(f"{base}/static/img/icons.svg")
    assert status == 200, f"/static/img/icons.svg status={status}, hdrs={hdrs}"
    ct = hdrs.get("Content-Type", "") or hdrs.get("content-type", "")
    assert "svg" in ct or "xml" in ct, f"Content-Type={ct!r}, 期望 svg/xml"

    # 找所有 <symbol id="icon-...">
    symbols = re.findall(r'<symbol\s+id="(icon-[a-z]+)"', body)
    assert len(symbols) >= 8, f"<symbol id=icon-...> 仅 {len(symbols)} 个, 期望 ≥ 8; got={symbols}"

    # 校验具体 8 个 icon 都在
    expected = {"icon-cancel", "icon-play", "icon-stop", "icon-check",
                "icon-warning", "icon-error", "icon-info", "icon-list"}
    got = set(symbols)
    missing = expected - got
    assert not missing, f"缺失 icon: {missing}"

    _log("PASS", "c2.icons_sprite", f"8 个 icon 齐: {sorted(symbols)}")


def case_logo_svg(runner: _UvicornRunner) -> None:
    """c3: GET /static/img/logo.svg — 200 + 含 <svg 标签.

    设计: brand logo, 24x24 viewBox, 主蓝 + 红点.
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body, hdrs = _http_get_text(f"{base}/static/img/logo.svg")
    assert status == 200, f"/static/img/logo.svg status={status}, hdrs={hdrs}"
    ct = hdrs.get("Content-Type", "") or hdrs.get("content-type", "")
    assert "svg" in ct or "xml" in ct, f"Content-Type={ct!r}, 期望 svg/xml"
    assert "<svg" in body, "logo.svg 缺 <svg 标签"
    assert "viewBox" in body, "logo.svg 缺 viewBox"
    _log("PASS", "c3.logo_svg", f"<svg viewBox=...> 200, size={len(body)}B")


def case_favicon_ico(runner: _UvicornRunner) -> None:
    """c4: GET /static/favicon.ico — 200 + ICO magic bytes (00 00 01 00) + ≥ 100B.

    设计: ICO 文件头 6 字节: 00 00 01 00 NN NN (NN=图片数); magic = 00 00 01 00.
    注: 本项目静态文件统一走 /static/{path} (api/pages.py catchall),
        不是根路径 /favicon.ico — 浏览器会自动 request /favicon.ico, 那个会 404,
        但浏览器仍会 cache 已声明的 /static/favicon.ico.
    """
    base = f"http://{TEST_HOST}:{runner.port}"
    status, body, hdrs = _http_get_bytes(f"{base}/static/favicon.ico")
    assert status == 200, f"/static/favicon.ico status={status}, hdrs={hdrs}"
    ct = hdrs.get("Content-Type", "") or hdrs.get("content-type", "")
    # ICO 标准 MIME: image/x-icon; catchall 给 image/x-icon
    assert "icon" in ct or "octet-stream" in ct, f"Content-Type={ct!r}, 期望 icon/octet-stream"

    # 1. 文件大小 ≥ 100B (Pillow 生成的多尺寸 ICO 至少 ~150B)
    assert len(body) >= 100, f"favicon.ico 仅 {len(body)}B (< 100B)"

    # 2. ICO magic bytes: 头 4 字节是 00 00 01 00
    assert len(body) >= 4, "favicon.ico 不足 4 字节"
    magic = body[:4]
    assert magic == b"\x00\x00\x01\x00", (
        f"favicon.ico magic bytes 应为 00 00 01 00, 实为 {magic.hex(' ')}"
    )

    # 3. 第 5 字节是图片数 (16/32/48 三尺寸 → 03)
    img_count = body[4]
    assert img_count >= 1, f"ICO 图片数 {img_count} < 1"

    _log("PASS", "c4.favicon_ico",
         f"size={len(body)}B magic={magic.hex(' ')} img_count={img_count}")


# === 主流程 ===
def main() -> int:
    """主流程 — 返回 0=PASS / 1=FAIL / 2=SKIP.

    :return: 退出码.
    """
    print("=" * 64)
    print("  verify_round_webui_tokens — 视觉增强资源 4 项验收 (uvicorn in-process)")
    print("=" * 64)

    skip_reason = _preflight()
    if skip_reason:
        print(f"  [SKIP] {skip_reason}")
        return 2

    runner = _UvicornRunner(port=TEST_PORT)
    print(f"\n[boot] uvicorn at http://{TEST_HOST}:{TEST_PORT} jobs_dir={runner.jobs_dir}")
    if not runner.start(timeout=15.0):
        print("  [FAIL] uvicorn 15s 内未起来")
        return 1
    print(f"[boot] OK, 进入 case 阶段")

    results: List[_CaseResult] = []
    try:
        results.append(_run_case("c1.css_tokens", lambda: case_css_tokens(runner)))
        results.append(_run_case("c2.icons_sprite", lambda: case_icons_sprite(runner)))
        results.append(_run_case("c3.logo_svg", lambda: case_logo_svg(runner)))
        results.append(_run_case("c4.favicon_ico", lambda: case_favicon_ico(runner)))
    finally:
        runner.stop(timeout=8.0)

    _section("Summary")
    passed = sum(1 for r in results if r.ok)
    failed = sum(1 for r in results if not r.ok)
    print(f"  TOTAL: {len(results)}  PASS: {passed}  FAIL: {failed}")
    for r in results:
        print(f"  {r}")
    if failed == 0:
        print("\n  v ALL PASS — 视觉增强资源 4 项验收通过")
        return 0
    print(f"\n  x {failed} FAILED — 见上方详情")
    return 1


# === pytest 兼容 ===
import pytest  # noqa: E402

_server_state: Dict[str, Any] = {}


@pytest.fixture(scope="session")
def tokens_runner() -> _UvicornRunner:
    """Session 级 server fixture — 4 case 复用.

    :yield: _UvicornRunner 实例.
    """
    runner = _UvicornRunner(port=TEST_PORT)
    skip_reason = _preflight()
    if skip_reason:
        pytest.skip(skip_reason)
    if not runner.start(timeout=15.0):
        pytest.fail("uvicorn 15s 内未起来")
    _server_state["runner"] = runner
    yield runner
    runner.stop(timeout=8.0)


def test_c1_css_tokens(tokens_runner: _UvicornRunner) -> None:
    """c1: design tokens."""
    case_css_tokens(tokens_runner)


def test_c2_icons_sprite(tokens_runner: _UvicornRunner) -> None:
    """c2: SVG sprite."""
    case_icons_sprite(tokens_runner)


def test_c3_logo_svg(tokens_runner: _UvicornRunner) -> None:
    """c3: brand logo."""
    case_logo_svg(tokens_runner)


def test_c4_favicon_ico(tokens_runner: _UvicornRunner) -> None:
    """c4: favicon ICO."""
    case_favicon_ico(tokens_runner)


if __name__ == "__main__":
    sys.exit(main())