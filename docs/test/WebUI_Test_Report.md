# DarkHunter WebUI 测试报告 (Test Report)

> **文档 ID**: DH-TEST-REPORT-WEBUI-V1
> **测试轮次**: V1 (2026-07-01)
> **测试人**: 主 Agent 兼测试
> **测试方法**: `tests/verify_round_webui_playwright.py` V2
> **测试目标版本**: DarkHunter v3.1.0 WebUI 批次 1
> **测试时长**: ~5 分钟 (主流程), ~10 分钟 (含真靶机 + WS 慢任务)
> **结论**: **本轮 6/12 通过, 6 项发现 bug, 1 项为产品 P1 缺陷, 建议立刻修复后回归**

---

## 1. 测试环境

| 项 | 值 |
|----|----|
| OS | Windows 11 Home China (10.0.26200) |
| Python | 3.8.10 |
| 浏览器 | Chromium (playwright 1.x, headless) |
| 浏览器路径 | `C:\Users\何俊儒\AppData\Local\ms-playwright\chromium-1140\chrome-win\chrome.exe` |
| WebUI server | uvicorn in-process, port 8770 (主) / 8771 (auth) |
| jobs_dir | 临时目录 `/tmp/webui_e2e_*` (per run) |
| max_concurrent | 2 |
| 截图目录 | `data/webui_verify_screenshots/` |
| 包 trace | 失败时打印到 stdout |
| 真靶机 | 192.168.88.0/24 (252 alive) + 192.168.177.0/24 (3 alive) |

## 2. 测试范围

12 个功能 (见 `WebUI_Test_Cases.md`), 116 个原子断言。

## 3. 测试结果汇总

### 3.1 功能维度

| # | 功能 | 结果 | 失败原因 | 截图 |
|---|------|------|---------|------|
| 1 | GET /health | ✅ PASS | — | — |
| 2 | 首页 | ✅ PASS | — | `2.home.png` |
| 3 | 表单 + 创建 | ✅ PASS | — | `3.form_pre.png` / `3.form_filled.png` / `3.detail_after_submit.png` |
| 4 | 任务列表 | ❌ FAIL | Bug #2: select option 断言写法错 | — |
| 5 | 任务详情 | ✅ PASS | — | `5.detail_initial.png` / `5.detail_done.png` |
| 6 | 任务结果 | ❌ FAIL | Bug #3: `.pager-info` 严格模式 2 元素 | — |
| 7 | WS 实时 | ❌ FAIL | Bug #4: WS upgrade 不被 response event 抓 | — |
| 8 | 6 HTML + Swagger/ReDoc | ❌ FAIL | Bug #5: Swagger `<title>` hidden | — |
| 9 | 凭据遮蔽 | ✅ PASS | — | — |
| 10 | --token 鉴权 | ❌ FAIL | **Bug #6 (P1 真 bug)**: `/health` 应匿名被拦 | — |
| 11 | 真靶机 | ❌ FAIL | Bug #7: scan-dir 默认字典大, 单 IP 超时 | — |
| 12 | 边界 / 错误 | ✅ PASS | — | `12.bd_404_html.png` |

**统计**: 12 case, **6 PASS / 6 FAIL** (50% 通过率)

### 3.2 缺陷分布

| 归属 | 数量 | 严重度分布 |
|------|------|-----------|
| webui/app.py (产品代码) | 1 | P1: 1 |
| recon/scan_dir.py (产品代码) | 1 | P2: 1 |
| test infra (verify_round_webui_playwright.py) | 4 | P3: 3, P2: 1 |
| dev infra (console_script PATH) | 1 | P1: 1 (已规避) |

### 3.3 HTTP 包取证样例 (case 3 表单提交)

```
#08 POST http://127.0.0.1:8770/api/v1/jobs → 201
    POST: {"tool":"scan-host","args":["-H","127.0.0.1","-t","10","--timeout","2.0","--probe","icmp"]}
    BODY: {"id":"03418743b9734edd98e474dc4c1d186e","tool":"scan-host","args":[...],"status":"PENDING",...}

#09 GET http://127.0.0.1:8770/jobs/03418743b9734edd98e474dc4c1d186e → 200 (浏览器跳转)
```

所有静态资源 (css / htmx.min.js / jobs_ws.js) 200, 无 5xx, 无 requestfailed。

### 3.4 真靶机结果 (case 11, 部分)

| Target | Tool | Job ID | Status | Exit | Output Size |
|--------|------|--------|--------|------|-------------|
| 192.168.88.66 | scan-host | 847c5ded | SUCCESS | 0 | 32B |
| 192.168.88.1 | scan-port | 5502152d | SUCCESS | 0 | 0B |
| 192.168.88.66 | scan-fingerprint | 8afb9d20 | SUCCESS | 0 | 41B |
| 192.168.88.1 | scan-dir | c394ce77 | **RUNNING (timeout)** | None | 0B ← Bug #7 |
| 192.168.177.1 | scan-host | (未跑, 上一步阻) | — | — | — |
| 192.168.177.1 | scan-port | — | — | — | — |
| 192.168.177.1 | scan-fingerprint | — | — | — | — |

## 4. Bug 详细清单 (转交子 agent)

详见 `WebUI_Defect_Report.md`。重点关注:

| Bug | 严重度 | 归属 | 修复建议 (摘要) |
|-----|--------|------|---------------|
| **#6** | **P1** | webui/app.py:99-104 | middleware 加 `if request.url.path == "/health": return await call_next(request)` bypass |
| **#7** | P2 | recon/scan_dir.py | scan-dir 默认字典太大, 加 `--limit` 或 `--wordlist` 短字典; 测试侧 timeout 改 180s |
| **#2** | P3 | verify_round_webui_playwright.py:472-478 | 改 `option.get_attribute('value')` 比对, 不比对 text |
| **#3** | P2 | verify_round_webui_playwright.py:case_results:512 | `.pager-info` 加 `.first` 或过滤含"共"的 span |
| **#4** | P2 | verify_round_webui_playwright.py:case_ws_progress | 改用 `page.on("websocket", handler)` 抓 WS upgrade |
| **#5** | P3 | verify_round_webui_playwright.py:case_pages_all:592 | `wait_for_selector("title", state="attached")` 或直接 `page.title()` |

## 5. 测试结论与建议

### 5.1 通过项
- **后端核心链路 (REST + WS + 落盘) 功能基本正常**:
  - 任务创建 → 子进程启动 → output_file 落盘 → 结果解析 → mask → API 返回, 全链路通
  - 状态机 PENDING → RUNNING → SUCCESS/FAILED 正常
  - progress 字段实时更新
  - log-tail 实时推 WS 帧
  - 凭据遮蔽 mask 正确 (`123456` → `us***6` / `co***6`)
  - 鉴权 middleware 拒绝无 token / 错 token (Bug #6 是 bypass 漏)

### 5.2 阻塞项 (P1, 必须修)
- **Bug #6**: `/health` 在 `--token` 启用时被误拦, 违反 docstring "永远匿名可访问" 契约

### 5.3 建议 (P2, 本轮修)
- **Bug #7**: scan-dir 默认字典 8000+ 路径, 单 IP 也慢; 加 `--limit` 或 `--wordlist` 短字典
- **Bug #3 / #4**: 测试代码自身, 影响覆盖率统计

### 5.4 优化项 (P3, 后续)
- **Bug #2 / #5**: 测试断言写法 / Swagger title hidden
- **Bug #1**: console_script PATH 长期 infra 问题

### 5.5 下一步行动

| 责任人 | 行动 | 截止 |
|--------|------|------|
| 子 agent (webui) | 修 Bug #6 | 立即 |
| 子 agent (recon) | 修 Bug #7 | 1 天内 |
| 测试人员 (主 Agent) | 修 Bug #2 / #3 / #4 / #5, 跑回归 | Bug #6 修后 24h 内 |
| 测试人员 | 跑全套 `verify_round_webui_playwright.py`, 出 V2 测试报告 | 修后 |

## 6. 交付物清单

- ✅ `tests/verify_round_webui_playwright.py` — 自动化脚本 (V2 双层)
- ✅ `docs/test/WebUI_Test_Plan.md` — 测试计划
- ✅ `docs/test/WebUI_Test_Cases.md` — 测试用例库 (12 case, 116 断言)
- ✅ `docs/test/WebUI_Defect_Report.md` — 缺陷报告 (7 bug)
- ✅ `docs/test/WebUI_Test_Report.md` — 本报告
- ✅ `data/webui_verify_screenshots/*.png` — 截图取证 (V1 跑出 14 张, 部分 case 失败未截图)

## 7. 附件

### 7.1 V1 跑出的截图 (data/webui_verify_screenshots/)

- `2.home.png` — 首页 4 工具卡片
- `3.form_pre.png` — 新建任务表单 (未填)
- `3.form_filled.png` — 表单已填 H=127.0.0.1
- `3.detail_after_submit.png` — 表单提交后跳详情页
- `5.detail_initial.png` — 详情页初始 (RUNNING)
- `5.detail_done.png` — 详情页终态 (SUCCESS)
- `8.home.png` / `8.jobs_list.png` / `8.new.png` / `8.new_scan_port.png` / `8.credentials.png` — 6 HTML 页面
- `12.bd_404_html.png` — 404 HTML 页

### 7.2 V1 跑出的 HTTP 包 trace (失败时打印)

详见 V1 stdout 输出, 失败 trace 含 case 4 / 6 / 7 / 8 / 10 / 11 完整请求响应。

### 7.3 已知 limitation

- 不引 httpx / websockets 库 (stdlib + playwright 已够用)
- pytest 兼容未在本版本做 (直跑模式优先)
- 跨 Python 版本未测 (项目 GH Actions matrix 后续)
- 任务停止 API (POST /jobs/{id}/stop) 不在本批次范围
- WebSocket 鉴权不校验 token (Phase 2 安全加固)

---

**报告结束** — 待 Bug #6 修复后跑 V2 回归。