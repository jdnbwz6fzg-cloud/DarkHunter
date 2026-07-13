# DarkHunter WebUI 缺陷报告 (Defect Report)

> **文档 ID**: DH-BUG-WEBUI-V1
> **测试轮次**: V1 (2026-07-01 首轮)
> **测试方法**: `tests/verify_round_webui_playwright.py` V2 (双层: HTTP 包取证 + 字段精准)
> **严重度评级**: P0 (致命) / P1 (高) / P2 (中) / P3 (低)
> **测试人**: 主 Agent 兼测试

---

## 缺陷总览

| Bug ID | 严重度 | 模块 | 现象 | 归属 | 状态 |
|--------|--------|------|------|------|------|
| **#1** | P1 | dev infra | `darkhunter-webui.exe` PATH 不可见, console_script 直接调用 FileNotFoundError | dev infra | **改**: 走 uvicorn in-process 验证 (规避) |
| **#2** | P3 | test infra | TC-4 select option 断言写法错 (比较文本而非 value) | test infra | **改**: 用 `get_attribute('value') == ''` |
| **#3** | P2 | test infra | TC-6 .pager-info 严格模式定位 2 元素 (HTML 有 2 个) | test infra | **改**: 用 `.first` 或 `nth(0)` |
| **#4** | P2 | test infra | TC-7 WS upgrade 不被 `response` event 抓到 (WebSocket 不是 HTTP response) | test infra | **改**: 用 `page.expect_websocket()` listener |
| **#5** | P3 | test infra | TC-8 Swagger `<title>` 是 hidden, 默认 `wait_for_selector` 等 visible 超时 | test infra | **改**: `wait_for_selector(..., state='attached')` |
| **#6** | **P1** | webui/app.py | **真 bug**: `--token` 启用后 `/health` 也被拦, 应始终匿名 | webui/app.py:99-104 | **未修** — 待子 agent |
| **#7** | P2 | webui/CLI | scan-dir 默认字典大, 单 IP 也跑 > 2 分钟未到终态 | recon/scan_dir.py | **改**: 验证 timeout 提到 180s + target 换小网段 |

---

## 详细缺陷登记

### Bug #1 — darkhunter-webui console_script PATH 不可见

- **严重度**: P1 (开发基础设施)
- **测试轮次**: V1
- **重现步骤**:
  ```bash
  cd D:/Woniu/DarkHunter
  python tests/verify_webui_startup.py  # 现有 verify
  ```
  期望: `/health` 200, tools=4
  实际: 第 1 步 `subprocess.run(["darkhunter-webui", "--help"])` 抛 `FileNotFoundError: WinError 2`

- **根因分析**:
  - `darkhunter-webui.exe` 在 `C:\Users\何俊儒\AppData\Roaming\Python\Python38\Scripts\`
  - Windows USER PATH 不含 `AppData\Roaming\Python\Python38\Scripts\` (Python 3.8 默认装在 `C:\Program Files\Python38\`, 但 `python -m pip install -e .` 在 Windows 上把 console_script 装到当前 USER 的 site-packages scripts)
  - `shutil.which("darkhunter-webui")` 返 None (PATH 没含)
  - 同 Bug 影响所有 28 个 console_script (darkhunter, scan-host, mysql-brute 等)

- **影响范围**: verify_webui_startup.py / verify_webui_subprocess.py / verify_webui_form.py 等 7 个老 verify 都受影响
- **建议修复**:
  1. **短期**: verify 改走 uvicorn in-process (本次已采纳)
  2. **长期**: 把 `AppData\Roaming\Python\Python38\Scripts\` 加到 USER PATH (一次性手工修), 或改用 console_script 启动时显式 `subprocess.run([sys.executable, "-m", "webui"])` (但 webui 没 __main__.py)
- **状态**: **规避** (verify 走 uvicorn in-process); 长期修复建议由 dev ops 处理

---

### Bug #2 — TC-4 select option 断言写法错误

- **严重度**: P3 (测试代码自身 bug, 不影响产品)
- **测试轮次**: V1
- **重现步骤**: 见 `verify_round_webui_playwright.py:case_jobs_list:472-478`
- **失败信息**: `assert: 缺 '全部' option: ['全部', 'PENDING', 'RUNNING', 'SUCCESS', 'FAILED', 'TIMEOUT']`
- **根因**: HTML `<option value="">全部</option>`, `text_content` 返 "全部", 但脚本比对 `"" in status_opts_text` 期望空字符串, 永远失败
- **修复**:
  ```python
  # 旧 (错):
  assert "" in status_opts_text, ...
  # 新 (对):
  status_opts_value = [o.get_attribute("value") or "" for o in status_select.locator("option").all()]
  assert "" in status_opts_value, ...
  # 或: 同时检查 value 和 text
  for v, t in zip(status_opts_value, status_opts_text):
      if v == "" or t == "全部":
          break
  else:
      assert False, "缺 '全部' option"
  ```
- **归属**: test infra (verify_round_webui_playwright.py)
- **状态**: 待修

---

### Bug #3 — TC-6 .pager-info 严格模式定位冲突

- **严重度**: P2 (测试代码)
- **失败信息**:
  ```
  Error: Locator.text_content: Error: strict mode violation:
  locator(".pager-info") resolved to 2 elements:
    1) <span class="pager-info">共 1 条</span>
    2) <span class="pager-info">第 1 页 (每页 50)</span>
  ```
- **根因**: HTML results/view.html 有 2 个 `.pager-info` span (总数 + 分页), 脚本 `page.locator(".pager-info").text_content()` 默认 strict mode → 抛错
- **修复**:
  ```python
  # 旧 (错):
  pager = page.locator(".pager-info").text_content()
  # 新 (对):
  pager_spans = page.locator(".pager-info").all()
  pager = next((s.text_content() for s in pager_spans if "共" in s.text_content()), "")
  ```
- **归属**: test infra
- **状态**: 待修

---

### Bug #4 — TC-7 WS upgrade 不被 response event 抓

- **严重度**: P2 (测试代码 — WebSocket 协议层差异)
- **失败信息**: `assert: WS upgrade 包数=0 (期望 ≥1, 在 cap.responses)`
- **根因**:
  - playwright 的 `page.on("response", ...)` 只对 HTTP/HTTPS fetch 的最终响应触发
  - WebSocket upgrade (101 Switching Protocols) 是 HTTP 1.1 Upgrade, 后续协议栈切到 WS — **不**走 standard response event
  - 应改用 `page.on("websocket", handler)` 或 `page.expect_websocket()` context manager
- **修复**:
  ```python
  # 旧 (错, response 不触发):
  ws_packets = sum(1 for r in cap.responses if "/ws/jobs/" in r.get("url","") and r.get("status") == 101)
  # 新 (对, 用 WebSocketRoute event):
  def on_ws(ws):
      _log("INFO", "7.ws", f"WS open: {ws.url}")
      cap.ws_opens.append(ws.url)
  page.on("websocket", on_ws)
  # 然后 cap.ws_opens 计数
  ```
- **归属**: test infra
- **状态**: 待修

---

### Bug #5 — TC-8 Swagger `<title>` hidden, wait_for_selector 超时

- **严重度**: P3 (测试代码)
- **失败信息**: `TimeoutError: Page.wait_for_selector: Timeout 10000ms exceeded. waiting for locator("title") to be visible - locator resolved to hidden <title>`
- **根因**: HTML `<title>` 默认 hidden (不在 viewport), `wait_for_selector` 默认等 visible
- **修复**:
  ```python
  # 旧 (错):
  page.wait_for_selector("title", timeout=10000)
  # 新 (对):
  page.wait_for_selector("title", state="attached", timeout=10000)
  # 或直接 page.title() 不等:
  page.goto(...)
  title = page.title()
  ```
- **归属**: test infra
- **状态**: 待修

---

### Bug #6 — `--token` middleware 把 `/health` 也拦了 (P1 真 bug)

- **严重度**: **P1** (产品功能 bug)
- **测试轮次**: V1
- **重现步骤**:
  ```bash
  cd D:/Woniu/DarkHunter
  python -c "
  import sys; sys.path.insert(0,'.')
  from webui.config import WebUIConfig
  from webui.app import create_app
  cfg = WebUIConfig(host='127.0.0.1', port=8771, auth_token='test', jobs_dir='/tmp/x')
  app = create_app(cfg)
  # curl http://127.0.0.1:8771/health → 期望 200 (匿名)
  # 实际: 401
  "
  ```
- **失败信息**: `assert: /health 应始终 200, got 401`
- **根因**: `webui/app.py:99-104` `verify_token` middleware 对所有请求校验 Authorization header, **没**给 `/health` 加 bypass 逻辑
- **代码定位**:
  ```python
  # webui/app.py:96-104
  if cfg.auth_token:
      @app.middleware("http")
      async def verify_token(request, call_next):
          expected = "Bearer " + cfg.auth_token
          if request.headers.get("Authorization") != expected:
              return JSONResponse({"detail": "Unauthorized"}, status_code=401)
          return await call_next(request)
  ```
- **影响**: 启用 `--token` 后, k8s readinessProbe / Docker healthcheck 都需要带 Bearer 才能访问 `/health`, 失去 healthcheck 意义
- **违反**: docstring 说"`/health` 永远匿名可访问, 用于 Docker / k8s readinessProbe", 与实际行为不一致
- **期望**: 启 `--token` 后, `/health` 仍匿名 200
- **建议修复**:
  ```python
  if cfg.auth_token:
      @app.middleware("http")
      async def verify_token(request, call_next):
          # /health 始终匿名 (k8s readinessProbe / Docker healthcheck 需要)
          if request.url.path == "/health":
              return await call_next(request)
          expected = "Bearer " + cfg.auth_token
          if request.headers.get("Authorization") != expected:
              return JSONResponse({"detail": "Unauthorized"}, status_code=401)
          return await call_next(request)
  ```
- **归属**: **子 agent (webui/app.py)**
- **优先级**: **P1** — 修后立刻回归
- **状态**: **未修**

---

### Bug #7 — scan-dir 单 IP 跑 2 分钟未到终态

- **严重度**: P2 (CLI 性能 / 测试数据选择)
- **重现步骤**:
  ```
  scan-dir -H 192.168.88.1 --port 80 --scheme http -t 10
  ```
  期望: ≤ 60s 内 SUCCESS
  实际: 120s+ RUNNING, completed=0, total=0
- **根因**:
  - scan-dir 默认字典大 (内置最小字典含 ~500 路径, 实际可能是更大内置)
  - scan-dir 走 `wordlists/dirsearch.txt` 默认 8000+ 路径
  - 88.1 网关单 IP 全打 8000 路径 × HTTP 请求 = 慢
- **影响**: TC-11 真靶机 scan-dir 子用例永远超时
- **建议修复**:
  1. **短期**: 测试数据改用 scan-dir 自带 `--wordlist /tmp/short.txt` (5 路径) 或加 `--limit 10`
  2. **中期**: scan-dir 加 timeout 默认值 (现需用户显式传)
- **归属**: 子 agent (recon/scan_dir.py 性能调优) + 测试用例优化
- **状态**: 待修

---

## 缺陷优先级处理建议

| 优先级 | 处理时限 | Bug ID |
|--------|---------|--------|
| P1 (立刻修) | 当天 | **#6** — /health 鉴权 bypass |
| P2 (本轮修) | 1-2 天 | **#4** (WS 包取证), **#7** (scan-dir 性能) |
| P3 (后续优化) | 下个 sprint | **#2** (断言写法), **#3** (pager-info), **#5** (Swagger title) |
| dev infra | 长期 | **#1** (console_script PATH) |

## 修复后回归策略

1. Bug #6 修后:
   - 重跑 TC-10 验证 /health 仍 200
   - 跑全套 TC-1 ~ TC-12 无回归

2. Bug #2/3/4/5 (test infra) 修后:
   - 重跑全套 `tests/verify_round_webui_playwright.py`
   - 目标: 12/12 PASS

3. Bug #7 修后:
   - 跑 TC-11, 7/7 全到终态

4. 全套回归:
   ```bash
   pytest tests/verify_round_webui_playwright.py -v
   python tests/verify_round_webui_playwright.py
   ```