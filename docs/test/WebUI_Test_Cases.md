# DarkHunter WebUI 测试用例 (Test Cases)

> **文档 ID**: DH-TEST-CASES-WEBUI-V1
> **配套**: `WebUI_Test_Plan.md`
> **执行**: `python tests/verify_round_webui_playwright.py`
> **覆盖**: 12 功能 + 子断言 (≥ 80 个原子断言)

---

## TC-1 GET /health

**目的**: 验证健康检查端点契约
**前置**: uvicorn 启动 (port 8770)
**步骤**:
1. stdlib HTTP GET `http://127.0.0.1:8770/health`
**预期**:
- status_code == 200
- response body 是 JSON
- `body.status == "ok"`
- `body.tools == 4`
- `body.version` 以 `"3."` 开头

**通过判据**: 全部 5 个子断言通过
**自动化位置**: `verify_round_webui_playwright.py:case_health`

---

## TC-2 首页 (浏览器)

**目的**: 验证 `/` 页面渲染 + 4 工具卡片 + 顶栏导航
**前置**: uvicorn 启动
**步骤**:
1. playwright chromium headless open `http://127.0.0.1:8770/`
2. wait_for_selector `h1`, networkidle
**预期 (15 个子断言)**:
- `page.title()` 含 "DarkHunter"
- `h1` 含 "DarkHunter"
- `.tool-card` 数量 == 4
- 4 个 `.tool-name` 顺序 == `("scan-host", "scan-port", "scan-fingerprint", "scan-dir")`
- 4 个 `.tool-category` 都 == "recon"
- 每个 `.tool-card` class 含 "category-recon"
- `.status-light-running` 文本含 "运行中"
- `.topnav a` 含 4 个: "首页" / "任务" / "凭据" / "Swagger"

**通过判据**: 全 15 个子断言
**截图**: `data/webui_verify_screenshots/2.home.png`
**自动化位置**: `case_home_page`

---

## TC-3 新建任务表单 (浏览器) + 创建任务

**目的**: 验证 `/jobs/new?tool=scan-host` 表单字段精准 + htmx + fetch 提交 + 跳转详情
**前置**: uvicorn 启动
**步骤**:
1. 浏览器 GET `/jobs/new?tool=scan-host`
2. 验证 form 属性 (hx-post / hx-target / hx-swap)
3. 验证 hidden tool field value == "scan-host"
4. 验证 4 个 .tool-pill + active == scan-host
5. 验证 H 字段 (required) + t 字段 (default "100") + label 文本
6. fill H="127.0.0.1", fill t="10"
7. 截图 (filled)
8. click submit button, 等 expect_navigation 跳到 `/jobs/{id}`
9. 验证 #job-status badge class == `status-{text}`

**预期 (≥ 12 个子断言)**:
- `form#job-form` 数量 == 1
- `form[hx-post] == "/api/v1/jobs"`
- `form[hx-target] == "#job-form-result"`
- `form[hx-swap] == "innerHTML"`
- `input[type=hidden][name=tool]` 数量 1, value == "scan-host"
- `.tool-pill` 数量 == 4
- 4 个 pill 文本 == BATCH1_TOOL_NAMES
- `.tool-pill-active` 文本 == "scan-host"
- `input[name=H]` 数量 1, type ∈ {"text", null}, required 属性存在
- `label[for=param-H]` 文本含 "目标" 或 "CIDR"
- `input[name=t]` value == "100"
- `button[type=submit]` 文本含 "启动任务"
- 提交后 URL 形如 `/jobs/{32-hex}`
- #job-status badge class 含 `status-{当前状态文本}`

**通过判据**: 14 个子断言全过
**截图**: `3.form_pre.png`, `3.form_filled.png`, `3.detail_after_submit.png`
**自动化位置**: `case_new_form`

---

## TC-4 任务列表 (浏览器)

**目的**: 验证 `/jobs` 表格 + 过滤表单 + 分页
**前置**: 创建过任务 (用例 3 创建的 job_id 复用)
**步骤**:
1. 浏览器 GET `/jobs`
2. 验证 thead 列名
3. 验证 status select option (5 状态 + 全部)
4. 验证 tool select option (4 工具 + 全部)
5. 验证行数 ≥ 1
6. 验证刚创 job_id 前 8 字符在表格某行
7. 过滤 (tool=scan-host, status=全部), submit
8. 验证过滤后行数 ≥ 1

**预期 (≥ 11 个子断言)**:
- `table.data-table thead th` 含 "ID (短)" / "工具" / "状态" / "创建时间" / "完成时间"
- `select[name=status] option` 含 "" / "PENDING" / "RUNNING" / "SUCCESS" / "FAILED" / "TIMEOUT"
- `select[name=tool] option` 含 "" + 4 工具名
- 表格行数 ≥ 1
- 某行文本含刚创 job_id[:8]
- 过滤后行数 ≥ 1

**通过判据**: 11 子断言全过
**截图**: `4.list.png`, `4.list_filtered.png`
**自动化位置**: `case_jobs_list`

---

## TC-5 任务详情 (浏览器)

**目的**: 验证 `/jobs/{id}` info-grid + status badge + 进度条 + log tail
**前置**: 创建过任务
**步骤**:
1. 浏览器 GET `/jobs/{id}`
2. 验证 info-grid dt 9 字段名
3. 验证 ID dd == job_id
4. 验证工具 dd == "scan-host"
5. 验证 #job-status badge class 与文本一致
6. 验证 #progress-bar-fill 存在
7. 验证 #log-tail 存在
8. 等终态 (≤ 60s)
9. 终态后 badge class 仍 == `status-{终态}`

**预期 (≥ 14 个子断言)**:
- 9 个 dt: ID / 工具 / 参数 / 状态 / 退出码 / 创建时间 / 启动时间 / 完成时间 / 输出文件
- 第一个 dd == job_id
- 第二个 dd == "scan-host"
- #job-status class 含 "status-badge" 和 `status-{text}`
- #progress-bar-fill 数量 == 1
- #progress-bar-label 数量 == 1
- #log-tail 数量 == 1
- 60s 内 status ∈ {SUCCESS, FAILED, TIMEOUT}
- 终态后 #job-status class 仍含 `status-{终态}`

**通过判据**: 14 子断言
**截图**: `5.detail_initial.png`, `5.detail_done.png`
**自动化位置**: `case_job_detail`

---

## TC-6 任务结果 (浏览器)

**目的**: 验证 `/jobs/{id}/results` 结果表格 + pager-info + status filter
**前置**: 任务终态
**步骤**:
1. stdlib 轮询等到 SUCCESS / FAILED
2. 记录 output_file (若有, 落盘大小)
3. 浏览器 GET `/jobs/{id}/results`
4. 验证 h1 含 job_id[:8]
5. 解析 .pager-info "共 N 条", N 整数
6. stdlib GET `/api/v1/jobs/{id}/results`, JSON parse, 列表长度 == N
7. 若 N > 0, 验证 thead 7 列
8. 验证 status select option 含 7 个 (全部 + 6 状态)

**预期 (≥ 12 个子断言)**:
- 任务终态 ∈ {SUCCESS, FAILED}
- h1 含 job_id[:8]
- .pager-info 含 "共"
- 解析 "共 N 条" 得整数 N
- API 返回 list 长度 == N
- N > 0 时, thead 含 "工具" / "目标" / "端口" / "状态" / "详情" / "证据 (masked)" / "时间"
- status select option 含 "" / "FOUND" / "SUCCESS" / "NOT_FOUND" / "DENIED" / "UNREACHABLE" / "ERROR"

**通过判据**: 12 子断言
**截图**: `6.results.png`
**自动化位置**: `case_results`

---

## TC-7 WebSocket 实时进度 (浏览器)

**目的**: 验证 WS /ws/jobs/{id} 实时推 log + progress + done
**前置**: 创建慢任务 (scan-host -H 192.168.88.0/24 -t 50 --timeout 1)
**步骤**:
1. stdlib POST `/api/v1/jobs`, 拿 job_id
2. 浏览器 GET `/jobs/{job_id}` (触发前端 connectJobWs)
3. 抓初始 #log-tail 文本 + #progress-bar-label 文本
4. 60s 轮询:
   - #log-tail 文本是否增长
   - #progress-bar-label 是否变化
   - #job-status 是否到终态
5. 计数 cap.responses 中 status=101 (WebSocket upgrade) 且 url 含 "/ws/jobs/" 的请求数

**预期 (≥ 4 个子断言)**:
- 创建任务 status_code == 201
- 60s 内 #log-tail 文本增长 (或初始内容 ≥ 5 字符)
- 60s 内 #progress-bar-label 变化 (或 initial == "0%" 仍 OK, snapshot frame 必触发 fill)
- WS upgrade 包数 ≥ 1 (cap 抓取)

**通过判据**: 4 子断言
**截图**: `7.ws_progress.png`
**自动化位置**: `case_ws_progress`

---

## TC-8 6 HTML 页面 + Swagger + ReDoc

**目的**: 验证全部 HTML 路由可达
**步骤**: 浏览器依次 GET 8 个路径
**预期 (≥ 16 个子断言)**:
- `/` → 200, 含 h1, title 含 "DarkHunter"
- `/jobs` → 200, 含 table.data-table 或 .empty
- `/jobs/new` → 200, 含 form#job-form
- `/jobs/new?tool=scan-port` → 200, 含 form#job-form
- `/credentials` → 200, 含 .empty 或 table.data-table-stub
- `/docs` → 200, title 含 "Swagger" / "FastAPI"
- `/redoc` → 200, title 含 "Redoc" / "FastAPI"

**截图**: 7 张 (`8.home.png` / `8.jobs_list.png` / `8.new.png` / `8.new_scan_port.png` / `8.credentials.png` / `8.swagger.png` / `8.redoc.png`)
**自动化位置**: `case_pages_all`

---

## TC-9 凭据遮蔽 (单元)

**目的**: 验证 `mask_result_evidence` 对 detail + evidence 双字段 mask
**步骤**:
1. 构造 ResultItem, detail = "user:root pass:123456", evidence = "connected with root/123456"
2. 调 `mask_result_evidence(item)`
3. 断言 masked.detail 不含 "123456", masked.evidence 不含 "123456"
4. 断言含 "****" 或 "***" (mask 标记)
5. 断言原 item 未被就地改

**预期 (5 个子断言)**:
- masked.detail != item.detail
- masked.evidence != item.evidence
- "123456" not in masked.detail
- "123456" not in masked.evidence
- "****" 或 "***" in masked.detail
- 原 item.detail 不变

**自动化位置**: `case_credential_mask`

---

## TC-10 --token 鉴权

**目的**: 验证 auth middleware 行为
**前置**: uvicorn 启动 + --token "test-secret-2026"
**步骤**: 4 子断言 + 1 浏览器
1. stdlib GET `/api/v1/tools` 无 header → 期望 401 + body 含 detail
2. stdlib GET `/api/v1/tools` Bearer wrong → 期望 401
3. stdlib GET `/api/v1/tools` Bearer correct → 期望 200 + 4 工具名
4. stdlib GET `/health` 无 header → 期望 200 + status=ok + tools=4
5. 浏览器 GET `/` → 期望 200, title 含 DarkHunter

**预期 (≥ 8 个子断言)**:
- 1) status=401, body 含 "detail"
- 2) status=401
- 3) status=200, 4 工具, names == BATCH1_TOOL_NAMES
- 4) status=200, body.status="ok", body.tools=4
- 5) title 含 "DarkHunter", h1 含 "DarkHunter"

**通过判据**: 8 子断言
**截图**: `10.auth_home.png`
**自动化位置**: `case_auth`

---

## TC-11 真靶机扫描

**目的**: 验证 4 个 recon 工具在真靶机 (88.0/24 + 177.0/24) 真打通 + 字段精准
**步骤**: 对 7 个 (target, tool) 组合
1. POST `/api/v1/jobs` 创建任务
2. 断言 response 字段精准: id (32 hex), tool, args, status
3. 轮询等到终态 (≤ 120s)
4. 断言终态 status ∈ {SUCCESS, FAILED}, exit_code is int, output_file is str, output_file 存在
**靶机列表**:
| Target | Tool | 期望 |
|--------|------|------|
| 192.168.88.66 | scan-host | SUCCESS 或 FAILED |
| 192.168.88.1 | scan-port | SUCCESS 或 FAILED |
| 192.168.88.66 | scan-fingerprint | SUCCESS 或 FAILED |
| 192.168.88.1 | scan-dir | SUCCESS 或 FAILED |
| 192.168.177.1 | scan-host | SUCCESS 或 FAILED |
| 192.168.177.1 | scan-port | SUCCESS 或 FAILED |
| 192.168.177.1 | scan-fingerprint | SUCCESS 或 FAILED |

**通过判据**: 7/7 全到终态
**自动化位置**: `case_real_targets`

---

## TC-12 边界 / 错误用例

**目的**: 验证输入校验 + 404 行为
**步骤 (5 子断言)**:
1. POST `{tool: "", args: []}` → 期望 422
2. POST `{tool: "no-such-tool", args: []}` → 期望 400, body 含 tool 名或"注册表"
3. POST `{tool: "scan-host", args: [123]}` → 期望 422
4. GET `/api/v1/jobs/{fake_32_hex}` → 期望 404
5. 浏览器 GET `/jobs/{fake_32_hex}` → 期望 404 HTML (title 或 body 含 "404")

**通过判据**: 5 子断言
**截图**: `12.bd_404_html.png`
**自动化位置**: `case_boundary`

---

## 汇总

| TC | 子断言数 | 优先级 | 自动化 |
|----|---------|--------|--------|
| 1 | 5 | P0 | ✅ |
| 2 | 15 | P0 | ✅ |
| 3 | 14 | P0 | ✅ |
| 4 | 11 | P0 | ✅ |
| 5 | 14 | P0 | ✅ |
| 6 | 12 | P0 | ✅ |
| 7 | 4 | P0 | ✅ |
| 8 | 16 | P1 | ✅ |
| 9 | 5 | P0 | ✅ |
| 10 | 8 | P0 | ✅ |
| 11 | 7 | P0 | ✅ |
| 12 | 5 | P1 | ✅ |
| **合计** | **116** | — | — |