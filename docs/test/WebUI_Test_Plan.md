# DarkHunter WebUI 测试计划 (Test Plan)

> **文档 ID**: DH-TEST-PLAN-WEBUI-V1
> **版本**: v1.0 (2026-07-01)
> **作者**: 测试人员 (主 Agent 兼任)
> **范围**: DarkHunter WebUI v3.1.0 批次 1 — 4 个 recon 工具 (scan-host / scan-port / scan-fingerprint / scan-dir)
> **优先级**: P0 (新功能首次全量验收)

---

## 1. 测试目标

对 DarkHunter WebUI (批次 1) 做完整功能验收, 验证:

1. **REST API** 5 类端点 (health / tools / jobs / results) 行为符合 FastAPI 契约
2. **HTML 页面** 6 类路由 (首页 / 列表 / 新建 / 详情 / 结果 / 凭据) + Swagger/ReDoc 全部可达 + 字段精准
3. **WebSocket** /ws/jobs/{id} 实时进度 / 日志 / 完成事件 正常推送
4. **凭据遮蔽** 接入扫描结果链路, 明文密码不泄露
5. **鉴权** --token 中间件 401 / /health 匿名豁免
6. **真靶机** 192.168.88.0/24 + 192.168.177.0/24 跑 4 个 recon 工具真打通
7. **边界 / 错误** 输入校验 + 404 + 409 行为正确

## 2. 测试范围

### 2.1 in scope
| 模块 | 路径 / 端点 | 说明 |
|------|------------|------|
| 健康检查 | `GET /health` | 永远匿名, 返 status / version / tools |
| 工具注册表 | `GET /api/v1/tools` | 4 个 recon 工具元数据 |
| 任务生命周期 | `POST /api/v1/jobs` | 创建任务, 启动子进程 |
| | `GET /api/v1/jobs` | 列表 + status/tool 过滤 + 分页 |
| | `GET /api/v1/jobs/{id}` | 单任务详情 + 实时状态 |
| 任务结果 | `GET /api/v1/jobs/{id}/results` | 解析 CLI 落盘 TXT + mask |
| WebSocket | `WS /ws/jobs/{id}` | snapshot + progress + log + done |
| HTML 页面 | `/` / `/jobs` / `/jobs/new` / `/jobs/{id}` / `/jobs/{id}/results` / `/credentials` | 6 页面渲染 |
| 文档 | `/docs` / `/redoc` | Swagger UI + ReDoc |
| 鉴权 | `--token` middleware | Bearer 校验 |
| 凭据遮蔽 | `services.credential_mask.mask_result_evidence` | 明文密码不可见 |
| 真靶机 | 192.168.88.0/24 (252 alive) + 192.168.177.0/24 (3 alive) | 4 工具各打样本 |
| 边界 | tool 空 / 不存在 / args 非字符串 / 不存在 id | 输入校验 + 404 + 409 |

### 2.2 out of scope (本批次不做)
- brute 类工具 (mysql / redis / ssh / web 等 14 个) — 批次 3 接入
- 任务停止 API (POST /jobs/{id}/stop) — Phase 2
- 多用户隔离 / 角色权限 — Phase 3
- 长任务断点恢复 — Phase 2
- WebSocket 鉴权 (目前 WS 端不校验 token) — Phase 2 安全加固
- 跨 Python 版本 (3.8 / 3.10 / 3.12) — GH Actions matrix

## 3. 测试方法

### 3.1 自动化 e2e (`tests/verify_round_webui_playwright.py`)

- **双层**:
  - **Phase A — HTTP 包取证**: playwright `page.on("request"/"response"/"requestfailed")` 抓所有包, 失败时打印 trace (URL + method + status + body excerpt)
  - **Phase B — 字段级精准断言**: HTML 属性 (hx-post / hx-target / hx-swap / hidden value / required / placeholder / class) + DOM 元素计数 + 文本内容 + class 名
- **浏览器**: chromium headless
- **Server 启动**: uvicorn in-process (后台线程) 走 `create_app` 工厂注入 config, **不**走 console_script (Bug #1: `darkhunter-webui.exe` PATH 不可见)
- **辅助库**: 仅 stdlib (urllib / asyncio / threading / json / re) + playwright
- **不引**: httpx / requests / websockets / fastapi.testclient

### 3.2 截图取证
每个 case 落 png → `data/webui_verify_screenshots/`, 用于人工 debug

### 3.3 测试数据
- **真靶机样本**:
  - 88.0/24: 抽 88.66 (内网主基线) + 88.1 (网关)
  - 177.0/24: 抽 177.1 (3 alive 主机之一)
- **任务参数**:
  - `-t 10~50` 限并发
  - `--timeout 1.0` 限超时
  - `scan-port -p 22,80,443` 限端口
- **预期行为**:
  - 任务最终 status = SUCCESS (子进程 exit 0) 或 FAILED (exit ≠ 0, 含 timeout)
  - output_file 落盘, 内容 ≥ 0 字节

## 4. 准入 / 准出

### 4.1 准入 (测试启动前)
- [x] `pip install -e .` 已装 (darkhunter 包)
- [x] playwright 已装, chromium / firefox 浏览器二进制可用
- [x] fastapi / uvicorn / pydantic 已装 (pyproject.toml dependencies)
- [x] webui 包导入成功 (create_app / config / models / services / api / ws / templates)
- [x] 端口 8770 / 8771 未被占用

### 4.2 准出 (测试结束判定)
- [ ] 12 个功能 case 全 PASS (或显式登记的 known limitation)
- [ ] 真靶机 7 个 task 全到终态
- [ ] 全套 HTTP 包 trace 干净 (无 5xx, 无 requestfailed)
- [ ] 截图取证完整 (≥ 12 张)
- [ ] 测试报告产出

## 5. 测试项明细 (12 case)

| # | 功能 | 前置 | 步骤 | 预期 | 精准断言 |
|---|------|------|------|------|---------|
| 1 | `/health` | server up | GET | 200, `{status:'ok', tools:4, version:'3.x'}` | `version` 以 `3.` 开头 |
| 2 | 首页 | server up | 浏览器 GET `/` | 4 工具卡片 + 顶栏 4 链接 + 状态灯 | title 含 "DarkHunter", h1 含 "DarkHunter", 卡片 .tool-name 顺序 == `(scan-host, scan-port, scan-fingerprint, scan-dir)`, .tool-category == "recon", .tool-card class 含 "category-recon", .topnav 含 "首页/任务/凭据/Swagger" |
| 3 | 表单 + 创建 | server up | 浏览器 GET `/jobs/new?tool=scan-host`, 填 H/t, 提交 | 跳转 `/jobs/{id}` | form#job-form 的 `hx-post=/api/v1/jobs` + `hx-target=#job-form-result` + `hx-swap=innerHTML`; hidden tool value=`scan-host`; .tool-pill 4 个 + active = scan-host; H 字段 required; t 字段 default=`100`; submit 按钮文本含"启动任务" |
| 4 | 任务列表 | 创建 1 个任务 | 浏览器 GET `/jobs` | 表格 + 过滤 + 含刚创任务 | thead 列含 ID(短)/工具/状态/创建时间/完成时间; status select 含全部 + 5 状态; tool select 含全部 + 4 工具; 行数 ≥ 1; 刚创 job_id 前 8 字符在行内 |
| 5 | 任务详情 | 创建 1 个任务 | 浏览器 GET `/jobs/{id}` | info-grid + 进度条 + 实时状态 | info-grid dt 含 9 字段 (ID/工具/参数/状态/退出码/创建时间/启动时间/完成时间/输出文件); #job-status class 含 `status-{text}`; #progress-bar-fill 存在; #log-tail 存在 |
| 6 | 任务结果 | 任务终态 | 浏览器 GET `/jobs/{id}/results` | 表格 + pager | h1 含 job_id 前 8 字符; .pager-info 含"共 N 条"; N == API `/results` 长度; status select 含 7 个 (全部 + 6 状态); 若有结果行, thead 含 工具/目标/端口/状态/详情/证据 (masked)/时间 |
| 7 | WS 实时 | 慢任务 | 创建 scan-host -H 192.168.88.0/24, 浏览器开详情 | log-tail 文本增长 + 进度更新 | #log-tail 文本变长; #progress-bar-label 内容变; WS upgrade 请求触发 (cap.responses 抓到) |
| 8 | 6 页面 | server up | 浏览器依次 GET 6 路径 + /docs + /redoc | 全 200 | 5 页面 title 含 "DarkHunter"; /docs title 含 "Swagger"; /redoc title 含 "Redoc" |
| 9 | 凭据遮蔽 | 无 | 直接调 mask_result_evidence | 明文不可见 | detail "user:root pass:123456" → mask 后不含 "123456"; 含 "****"; 原 item 未被就地改 |
| 10 | 鉴权 | server up + --token | stdlib 4 子断言 + 浏览器 | 401 / 401 / 200 / 200 (health) | API 无 token → 401; 错 token → 401; 对 token → 200, 工具名 4 齐; /health → 200; 浏览器开首页 200 |
| 11 | 真靶机 | 88.0 + 177.0 在线 | POST 7 个 task + 等终态 | 全到终态 + 字段精准 | response 含 id (32 hex) + tool + args + status (PENDING/RUNNING); 终态 status ∈ {SUCCESS, FAILED}, exit_code is int, output_file is str, output_file 存在 |
| 12 | 边界 / 错误 | server up | stdlib 5 子断言 + 浏览器 | 422/400/422/404/HTML 404 | tool='' → 422, body 含 detail; tool='no-such-tool' → 400, body 含 tool 名或"注册表"; args=[123] → 422; 不存在 id API → 404; 浏览器开 `/jobs/{fake}` → 404 HTML 渲染 (title 或 body 含 "404") |

## 6. 风险与缓解

| 风险 | 缓解 |
|------|------|
| WebSocket 在 playwright response event 不触发 | 改用 `page.expect_websocket()` listener (Phase A 包取证层) |
| chromium headless 在 Windows 上启动慢 | 单 session 复用 browser, 减少启停次数 |
| 真靶机 scan-dir 默认字典大, 单 IP 也跑 2 分钟 | timeout 提到 120s + scan-dir 加 `--wordlist` 短字典 |
| `darkhunter-webui.exe` console_script PATH 不可见 (Bug #1) | verify 不走 subprocess.Popen, 走 uvicorn in-process |
| `--token` middleware 把 `/health` 也拦了 (Bug #6, 待修) | verify 校验这行为, 修了再回归 |
| scan-host 扫描 192.168.88.0/24 (254 主机) 实际要 5+ 分钟 | Phase 7 case 用 88.0/24 但 timeout 90s; 若不够就改小并发 |

## 7. 测试执行计划

| 阶段 | 内容 | 预计时长 |
|------|------|---------|
| 阶段 1 — 环境准备 | uvicorn in-process 起 server, playwright 启动 browser | 5-10s |
| 阶段 2 — 核心 API + 页面 | case 1-9 + case 12 (边界) | 30-60s |
| 阶段 3 — 真靶机 | case 11 — 7 个 task 跑完 | 3-5 分钟 |
| 阶段 4 — WS 实时 | case 7 — 慢任务跑完 | 1-3 分钟 |
| 阶段 5 — 鉴权 | case 10 — auth server 独立起 + 4 子断言 | 10s |
| 阶段 6 — 收尾 | 截图汇总 + 报告 | 5s |

## 8. 交付物

- `tests/verify_round_webui_playwright.py` — 自动化脚本 (可重跑)
- `docs/test/WebUI_Test_Plan.md` — 本文档
- `docs/test/WebUI_Test_Cases.md` — 详细用例库
- `docs/test/WebUI_Defect_Report.md` — 缺陷登记
- `docs/test/WebUI_Test_Report.md` — 测试执行报告
- `data/webui_verify_screenshots/*.png` — 截图取证
- 修复 commit — bug 修了再回归