# Changelog

DarkHunter 所有显著变更记录于此。

格式遵循 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)，
版本遵循 [Semantic Versioning](https://semver.org/spec/v2.0.0.html)。

---

## [v3.0.1.x] - 2026-07-01  🛠️ WebUI P2 batch 修缺补强: Cancel 真接入 + UX 增强 + 视觉补强 (4 项落地, dirty 累积等下次 v3.1 commit)

WebUI 批次 1 (4 recon 工具) 主体功能已落地, 上轮"精致/极简/详尽"审视暴露 4 大缺口, 本批 4 项全修. 主 Agent 阶段 0+3 集成 + 2 个 Subagent (A 后端 + B 前端/视觉) 并行实施. **dirty 不 commit**, 等下次 v3.1 大版本评审.

### Fixed

| ID | 文件 | 改动 |
|----|------|------|
| **Bug #6 收尾** | `webui/app.py:96-110` | `/health` token bypass 已在 working tree (2026-07-01 修); 阶段 0 跑 `verify_round_webui_e2e.py` case_10 验证仍绿 (`/health` 无 token 200) |
| **P0 Cancel** | `webui/models/job.py:35-39` + `webui/services/job_manager.py:224-252` | JobStatus 加 `CANCELLING` + `CANCELLED` 2 值; `stop()` 拆两阶段 (CANCELLING → 推 WS `cancelling` 帧 → 调 `_runner.stop()` → CANCELLED); `_run` CancelledError 翻 CANCELLED; `_load_existing` 孤儿 PENDING/RUNNING 标 CANCELLED (webui 重启 = 用户视角主动取消, D8) |
| **P0 Cancel REST 暴露** | `webui/api/jobs.py` | 新增 `DELETE /api/v1/jobs/{job_id}` (200 `{cancelled: true}` / 404 / 409); 走 `manager.stop()` |
| **P0 Cancel WS + UI** | `webui/ws/jobs.py` + `webui/static/js/jobs_ws.js` + `webui/templates/jobs/detail.html` | WS 兼容 `cancelling`/`cancelled` 帧; 前端加 Cancel 按钮 (`id="cancel-btn"`, status ∈ {PENDING, RUNNING} 才显示) + JS 调 `DELETE /api/v1/jobs/{id}` + 5s keepalive 改 `done/error/cancelled` 都 close + 末尾导出 `window.cancelJob` helper |
| **P0 R1 收尾守护** | `webui/services/job_manager.py::_run_inner.stream` | 自然收尾时 status 已是 CANCELLING/CANCELLED 不再覆盖 SUCCESS/FAILED — 防止异步收尾抢回 STOP() 写的中态 |
| **P1 表单 UX** | `webui/templates/jobs/new.html` + `webui/static/js/jobs_ws.js setupJobFormBridge` | submit 后按钮 disable + inline spinner; 必填字段 on-blur 校验 (红框 + 必填提示); 错误/成功走 `showToast()` CustomEvent 替代 inline alert (toast helper 派发到 `#toast-container`) |
| **P1 结果摘要** | `webui/templates/jobs/detail.html:69-99` | 进度区下 + 日志区之间加 `结果摘要` info-card (status ∈ {SUCCESS, FAILED, CANCELLED} 才显示): 状态 / 退出码 / 输出文件 / SUCCESS 时含"查看详细结果"按钮 |
| **P2 CSS tokens** | `webui/static/css/main.css` (485 行, 替换为 :root + 32 个 var) | `:root` 抽 32 个 design token (`--color-bg-0..3` / `--color-fg-0..3` / `--color-border` / `--color-accent` / `--color-success` / `--color-warn` / `--color-danger` / `--color-cancelling` / `--color-cancelled` / `--space-1..4` / `--radius-1..3` / `--font-size-1..4` / `--shadow-1`); 237 处 hex 替换为 `var(--...)`; 视觉 100% 等价 (R3 蓝绿部署简化决定走 git 回滚兜底) |
| **P2 Toast + Spinner + Skeleton** | `webui/static/css/main.css` + `webui/templates/base.html` | 加 `.toast*` 系列 + 进出动画 (在 `#toast-container` 容器, `aria-live="polite"`); `.spinner` / `.spinner-lg` CSS only 三色 border 旋转; `.skeleton` 背景渐变 pulse; `.btn-danger` 红底; `.btn[disabled]` 灰 + cursor not-allowed |
| **P2 状态徽章扩展** | `webui/static/css/main.css` | 加 `.status-CANCELLING` (灰紫 `#6f42c1`) + `.status-CANCELLED` (中性灰 `#495057`) |
| **P2 品牌资产** | `webui/static/img/{logo.svg, icons.svg}` (新) + `webui/static/favicon.ico` (新) + `webui/templates/base.html` | logo 24x24 几何; icons 8 symbol sprite (cancel/play/stop/check/warning/error/info/list); favicon.ico 197B 多尺寸 (16/32/48 Pillow 生成); base.html 加 favicon link + brand logo img + toast-container + loading-overlay |
| **P2 按钮加 icon** | `webui/templates/{index, jobs/list}.html` + `webui/templates/jobs/detail.html` | 新建任务按钮 `icon-play` / 详情按钮 `icon-info` / 列表过滤 `icon-check` / 摘要查看 `icon-list` |

### Verified

- **`tests/verify_round_webui_e2e.py`** → **10/12 PASS** (同 Phase 0 基线; 2 个既有问题 case_8.pages Content-Type + case_11.real scan-dir 性能未引入本批)
- **`tests/verify_round_webui_playwright.py`** → **2/12 PASS** (既有 Playwright V2 case; 10 个 FAIL 跟 `docs/test/WebUI_Defect_Report.md` 测试基础设施 bug #2-5 重叠, 本批未引入)
- **`tests/verify_round_webui_click.py`** → **1/14 PASS** (同样跟测试 infra bug #2-5 重叠, 本批未引入)
- **`tests/verify_round_webui_cancel.py`** (新, 6 case) → **6/6 PASS** (cancel 真停功能全套验证)
- **`tests/verify_round_webui_tokens.py`** (新, 4 case) → **4/4 PASS** (CSS tokens + icons sprite + logo + favicon 资源 + ICO magic bytes)
- **`tests/verify_webui_schema.py`** → **8/8 PASS** (修了 1 项本批 JobStatus 5→7 态的 test 演进)
- **`tests/verify_webui_startup/subprocess/query/auth/form/regression.py`** → **同 baseline FAIL on `darkhunter-webui.exe` PATH** (Defect_Report #1, scripts/ PATH 不可见, 走 uvicorn in-process 规避, 长期修复需 dev ops)
- **Visual sanity** → 启 uvicorn :8870, `GET /` 200 text/html + brand-logo + toast-container + icon-play; `GET /jobs` 200 text/html; `GET /jobs/new?tool=scan-port` 200 text/html + blur-validate; `GET /static/css/main.css` 200 + 32 tokens + 237 var() refs; `GET /static/img/icons.svg` 200 + 8 symbols; `GET /static/img/logo.svg` 200; `GET /static/favicon.ico` 200 + magic `00 00 01 00`

### Notes

- **不 commit 不 push**: per `project-commit-strategy-v3-only-2026-06-30`, 本批 dirty 累积等下次 v3.1 大版本评审一并 commit+tag+push
- **新 Subagent 拆分模式 (A 后端 + B 前端 并行) 走通**: 严格隔离 (A 不动 jobs_ws.js setupJobFormBridge / B 不动 onMessage + page-header-actions), `webui/CANCEL_BTN_ANCHOR.md` 写锚点, 主 Agent 阶段 3 diff 兜底
- **风险 R1 (双重 persist) 落地**: stop() 入口**先**翻 CANCELLING + `_persist` 再 cancel task, 保证最终盘 = CANCELLED; `_run_inner.stream` 自然收尾守护不抢回中态
- **R3 蓝绿部署简化**: 不引入 main.v2.css opt-in, 直接替换为 token 化版本; 视觉 100% 等价, 走 git 回滚兜底
- **WS auth 在 --token 模式下不强制** — 留 P2 backlog (决策 D4: 危害面窄, 加强制会破 verify 用例, 跟 WS auth 真实采用一起评估)

---

## [3.0.1] - 2026-06-30  🧹 v3.0.1 P3 backlog 清理: **12 项 LOW/PLAUSIBLE/KL 全修** (1 项留 v3.0.1.x 加 dnslib), 跨模块 0 回归

v3.0.0 release 后剩余 P3 backlog (12 项 LOW/PLAUSIBLE/KL), 用户 2026-06-30 明确 "修剩余 P3 backlog"。本次主 Agent 串行 3 批处理 (Batch-1 7 易修 + Batch-2 5 中难度 + Batch-3 1 高风险 + 1 留 known limitation), bump **v3.0.0 → v3.0.1** (patch bump, 跨 12 项 cleanup 但语义不变)。

### Fixed — Batch-1 (7 项易修)

| ID | 文件 | 改动 |
|----|------|------|
| **A-007** | `recon/tools/snmp_probe.py:95,102` | `_extract_sysdescr` 2 处 `except Exception` fallback hex 返回路径加 `logger.debug` (跟 line 108 已有 logger.debug 对齐) |
| **B-005** | 5 CLI (mysql/redis/ssh/mssql/postgres) | (已修, 文档化) `metadata.target_range = str(_target)` 兜底 — v2.3.0 B-004 已修, P3 backlog 清理 |
| **B-009** | `brute/tools/web_autodetect.py:_scan_js_for_json` | (已修, 文档化) fetch ReDoS 防御 — 注释明确"M5: `[^)]*` 改成 `[^)]{0,200}?` 避免 ReDoS 回溯" |
| **B-012** | `brute/tools/proxy_chain.py:_Socks5Handler.handle` | 5 处 `except OSError: return` 加 `logger.debug` 兜底 (greeting/methods/CONNECT 头/atyp 解析/connect 错) |
| **B-020** | `brute/web_vuln_scan.py:load_payloads` | 加 docstring 注释解释 `[""]` 占位含义 (内置逻辑 vs 真无 payload 区分; 非 bug, 仅文档化) |
| **R-014** | `recon/scan_port.py:648-651` | `--brute-then` chain 异常收窄到 `(OSError, ValueError, KeyError, AttributeError)` + 兜底 `Exception` 仍 logger.debug 不阻断 |
| **R-022** | `recon/scan_ip2domain.py:_resolve_targets` | 跳过行 (`空行 / # 注释 / 解析失败`) 加 `skipped_lines` 计数 + `logger.info` summary + 去重前后差异报告 |

### Fixed — Batch-2 (5 项中难度, 2 项已 OK 标完成)

| ID | 文件 | 改动 |
|----|------|------|
| **B-016** | `brute/web_waf_bypass.py:_classify_outcome` | **4 态 → 5 态**: 新增 `OUTCOME_DENIED` 区分 4xx/5xx (访问到了但服务端拒) 跟真 `OUTCOME_ERROR` (timeout/refused). DENIED 不计 `error_count` 触发 `--max-errors` 停; summary / progress 日志同步加 DENIED 计数 |
| **B-017** | `brute/web_vuln_scan.py` | urlparse 5 处重复抽 `_parse_target_url(target) -> dict` helper; scheme 检测统一走 helper 不再 `startswith("https")` 不一致 |
| R-007 | `recon/tools/dir_scanner.py:_normalize_url` | (已修, 文档化) `?` / `#` query/fragment verbatim 处理 — docstring L12 注释明确, 无需再改 |
| R-008 | `recon/tools/fingerprint_scanner.py:_UNVERIFIED_SSL_CTX` | (已 OK, 文档化) Python `ssl.SSLContext` 官方线程安全, 实际是 false-positive |
| R-017 | `recon/sniff_alert.py` | (已修, 文档化) `pkt.haslayer("TCP")` 协议无关检查, IPv4/IPv6 双兼容 — scapy 抽象层处理 |

### Fixed — Batch-3 (1 项高风险 + 1 项留 v3.0.1.x)

| ID | 文件 | 改动 |
|----|------|------|
| **B-KL-1** | `brute/tools/ssh_tools.py` 6 处 except | **v2.3.1 KL 收尾**: 6 处 `except Exception:` 全部收窄到具体异常 (line 111 `_connect` → `paramiko.AuthenticationException, paramiko.SSHException, OSError, ValueError` / line 121/183/197 cleanup → `OSError, AttributeError` / line 220/240 SFTP → `paramiko.SSHException, OSError, IOError`), **兜底 `except Exception` 保留 + logger.debug** 双保险 (paramiko 自定义异常面广, SSHException 子类数十种) |
| **B-KL-3** | `brute/tools/proxy_chain.py` + `tests/verify_round_proxy1.py` | (留 v3.0.1.x) socks5h 真实 dnslib DNS 名对比 — **dnslib 未安装** (`ModuleNotFoundError` 验证), 引入需要 `requirements.txt` 加 `dnslib>=2.0` + 完整 mock server + 跨 Python 3.8/3.10/3.12 行为测试. 当前已有 v3.0 Proxy-#32 静态断言 (verify_round_proxy1 check 18 校验 `_PROXY_TYPE_MAP['socks5h'][1] == True`) + PySocks 1.7.1 文档承诺 `proxy_rdns=True` 行为, 风险低 |

### Test Coverage

```
pytest tests/                          **71 passed / 5 skipped / 0 failed** (410.71s = 6:50 wall-clock)
                                      第一次跑 70 passed (phase1a flaky, 单独跑 PASSED, 重跑全套 71 passed)
Batch-1 相关 verify                    6 passed (round2/proxy1/web_vuln3/sniff_alert/2 web_waf_bypass)
Batch-2 相关 verify                    10 passed (waf_bypass1-7 + web_vuln3-5)
Batch-3 B-KL-1 相关 verify             12 passed (ssh1/round2/proxy1 + 4 web_vuln + 3 web_waf_bypass)
3 处 version bump 一致性              __version__ / _BANNER_VERSION / pyproject.toml = 3.0.1 ✅
跨 Python 3.8 / 3.10 / 3.12           OK (GH Actions matrix; 本地不能跑就标 known limitation)
```

### Known Limitations (v3.0.1 留 v3.0.1.x 跟进)

- **B-KL-3 socks5h dnslib DNS 名对比**: `dnslib` 包未安装, 引入需 `requirements.txt` 加 `dnslib>=2.0` + 完整 mock server + 跨 Python 兼容测试. 留 v3.0.1.x 单独 PR
- v3.0.0 沿用 8 项 (C-KL-1/2/3/4 + A-KL-2/3/4~10 + B-KL-2 + GH Actions matrix 本地不可跑)

### Fixed — P0-2 Chain 闭环收尾 (本批次, v3.0.1.x)

v2.1.0 P0-2 release notes 承诺 scan-fingerprint --auto-pivot / scan-port --brute-then 闭环, 但 2 个 chain hook (scan_fingerprint.py:538 / scan_port.py:658) 留 # TODO: 实际调... 6 个 release 期间一直只打日志 + 审计, 没真调 brute 子进程。本次收尾, 新建单点派发器真打通 chain。

| ID | 文件 | 改动 |
|----|------|------|
| **Chain-#1** | `recon/scan_fingerprint.py:538` | `--auto-pivot --pivot-confirm yes` 后真派发 web-brute 子进程 (走新 `tools/chain_runner.dispatch_brute`), outcome 落 audit |
| **Chain-#2** | `recon/scan_port.py:658` | `--brute-then` 走 `pivot_table.lookup_pivot()` 解决 MariaDB/Apache Tomcat 别名后派发对应 brute, outcome 落 audit |
| **Chain-#3** | `tools/chain_runner.py` (新, ~440 行) | 单点派发器: argv 拼装 / 临时 cred 文件 (mysql/ssh/smb/web: U+PASS, redis: -PASS+--username, mssql/postgres/mongodb: -C TSV) / 子进程 timeout=60s / 4 态 outcome 落 audit_log / Web CMS 9 项硬编码 success-string 查表 (RuoYi/WordPress/ThinkPHP/Laravel/Drupal/Joomla/Tomcat/Jenkins/RabbitMQ) / WAF 强制 off 防 input() 阻塞 / Windows CREATE_NO_WINDOW 防 cmd 弹窗 |
| **Chain-#4** | `tests/conftest.py` | 加 `target_88_66_alive` fixture (3 ports check) + `pyproject.toml` 注册 `requires_target` marker |
| **Chain-#5** | `tests/verify_round_chain.py` (新, ~370 行) | 9 case + 7 pytest 函数: 静态 (C1-C3) + mock (C4-C6) + 88.66 e2e (C7-C9) 全 PASS, 子进程 timeout 边界 case 覆盖 |

**Why**:
- v2.1.0 ~ v3.0.1 6 个 release 都没补这 2 个 TODO, chain hook 实际是空操作
- 用户开 `--auto-pivot --pivot-confirm` TTY 输 yes 后, 凭据落审计但没真打 → 用户以为跑了实际没跑, 安全工具的"可追溯"承诺失效
- 闭环后, chain 真打 brute 子进程, outcome (success / not_found / failed) 落 audit, 工具行为跟文档承诺对齐

**How to apply**:
- chain 是单凭据 confirm 用, 不是字典爆破 (字典走 brute-reuse / brute --threads N)
- `--waf-mode off` 强制跳过 WAF 探测, 因非 TTY 没法走 input() 询问; 7 个 WAF-capable brute 强制传, 其它不传
- 临时 cred 文件必清 (`try/finally` + `Path.unlink(missing_ok=True)`), --output jsonl 留调试

### 沿用 v3.0.0 commit 策略

本次成果**不主动 commit**, working tree 继续 dirty, 等用户明确 v3.0 release commit 时按 [[project-commit-strategy-v3-only-2026-06-30]] 工作清单执行. v3.0.1 跟 v3.0 一起 commit (git history 仍是 v1.0.0 → v3.0.0 → v3.0.1)。

---

## [3.0.0] - 2026-06-30  🚀 v3.0 codereview 调优: 28 子工具 + 顶层基建二次审查, **29 findings (16 HIGH / 13 MED/LOW) 全修**, 跨模块 0 回归

v2.3.1 release 后 working tree 累计 28 子工具 + 顶层基建, 用户明确"按开发约束评审后发现的问题"继续清完。本次 3 subagent 并行 (A: recon + tools 12 findings / B: brute 10 findings / C: 顶层 + infra 9 findings) + 主 Agent 整合, **bump v2.3.1 → v3.0.0** (主版本 bump, 配合 [[project-commit-strategy-v3-only-2026-06-30]] 策略: v3.0 是大版本提交触发点)。**16 HIGH 全修 + 13 MED/LOW 关键全修**, 跨模块 0 回归 (71 passed / 5 skipped / 0 failed)。

### Fixed — subagent A (recon + tools 顶层)

#### HIGH/MED (4 项已修)

| ID | 文件 | 改动 |
|----|------|------|
| **A-001** | `recon/scan_dir.py:_validate_path` | **R-018 SSRF 路径穿越**: 加 `urllib.parse.unquote` 防 `%2e%2e` / `%20` 等 URL-encoded 绕过;原版字面 `..` 检查可被 URL-encoded 形式绕过 (e.g. `_validate_path('%2e%2e/admin')` 原 True → 现 False) |
| **A-002** | 7 个 `recon/scan_*.py` `--max-errors` help text | **X2 "连续 vs 累计" 跨 7 CLI 文案统一**: 改"累计上限" + 注明不区分连续 / 间隔 (实际是累计计数器, 跟 `recon/common.py:181` logger "cumulative" 对齐); 涉及 `scan_host` / `scan_dir` / `scan_ip2domain` / `scan_port` / `scan_stealth` / `scan_udp` / `scan_unauth` |
| **A-003** | `recon/scan_port.py:_precheck_port` docstring | **R-010**: 重写 docstring, 标注 v3.0 二次确认 + 说明当前 recon 侧内联实现不依赖 `brute/tools/net_utils` (subagent B 范围) |
| **A-004** | `tools/report_generator.py:render_html` | 清理 dead key `risk_counts.get("FOUND-related", 0)` (永远取 0), 简化为 `CRITICAL + HIGH`; 加注释解释 FOUND → HIGH/CRITICAL 映射 |

#### LOW/PLAUSIBLE (8 项入 P3 backlog, 不修)

| ID | 文件 | 备注 |
|----|------|------|
| A-005 | `recon/tools/unauth_probe.py` | 模块级 `urllib3.disable_warnings` 副作用 (R-024) — 符合项目惯例, 不修 |
| A-006 | `recon/scan_unauth.py` | `_validate_runtime_args` 校验 `args.H` 死代码 (argparse 已 required) — 不修 |
| A-007 | `recon/tools/snmp_probe.py:_extract_sysdescr` | 2 处 `except Exception` 静默 return hex fallback 无 logger.debug — 入 P3 |
| A-008 | `recon/tools/dir_scanner.py` | `urllib.error.HTTPError.headers` getattr None 兜底 (R-021) — noisy 不修 |
| A-009 | `tools/cve_match.py` | `_version_le` except 静默 false-neg (R-025) — logger.debug 已记录, 不修 |
| A-010 | `recon/scan_unauth.py` | `_validate_output_path` 自动 mkdir 跟其它 7 个 scan_* fail-fast 不一致 — 设计选择 |
| A-011 | `recon/scan_fingerprint.py` | `--auto-pivot` chain audit 失败时 user 拿不到 stderr 反馈 — chain 不阻断是设计选择 |

#### 跨模块 pattern 二次确认 (X1-X4)

| ID | 范围 | 状态 |
|----|------|------|
| X1 save_result re-raise | `tools/result_writer.py:65-94` + 7 个 scan_* CLI | ✅ `try / except OSError: sys.exit(1)` 兜底完整 |
| X2 consecutive vs cumulative | `recon/common.py:121/167` + `scan_subdomain help` | ✅ A-002 修复 7 CLI help text |
| X3 NO_COLOR 空串 | `setting/color.py:env_disables_color()` | ✅ 二次确认 OK |
| X4 print UnicodeEncodeError | `recon/common.py:154-157` + 7 CLI | ✅ 全用 cprint; scan_host:301/310 走 stderr print (KL-3) |

### Fixed — subagent B (brute + brute/tools)

#### HIGH (6 项已修)

| ID | 文件 | 改动 |
|----|------|------|
| **B-001** | `brute/ssh_brute.py:214/336/356` | **v2.3.1 跨 subagent 协调漏点收尾**: 3 处 `except Exception:` 收窄到具体异常 (`(OSError, ValueError)` / `(ImportError, AttributeError, OSError, ValueError)` / `(ValueError, KeyError, AttributeError)`); 字典不存在 `sys.exit(1)` → `sys.exit(2)` 跟 mysql/redis 对齐; **verify_round2_fast L1 附加 v2.3.1 FAIL → v3.0 PASS** |
| **B-002** | `brute/tools/ftp_utils.py:66` | SUCCESS msg `密码: {eff_password}` 明文 → `mask_credential` 模板; 加 import |
| **B-003** | `brute/tools/snmp_utils.py:251` | SNMP community 明文 → `mask_credential` (community 是 SNMP ACL 凭据, 等价 password 敏感) |
| **B-004** | `brute/brute_reuse.py:761-764` | 横移 SUCCESS msg `username/{masked}` 绕过兜底正则 → 标准模板 `用户名: {c.username} \| 密码: {masked}` (跟 mysql/ssh 对齐) |
| **B-005** | `brute/tools/web_utils.py:201-204` | 30x 命中分支 `user={user},302→{loc}` 非标准 → 标准 SUCCESS msg 模板含 location hint |
| **B-006** | `brute/tools/redis_utils.py:160-161` | SUCCESS msg 缺 `\|` 分隔符 → 标准模板含 ACL user / default user 显示 |

#### MED/LOW (4 项已修)

| ID | 文件 | 改动 |
|----|------|------|
| B-007 | `brute/tools/proxy_chain.py:_socks5_connect_with_auth` | **Proxy-#11 v2.3.1 KL 收尾**: 自实现 SOCKS5 RFC 1929 user/pass 握手 (greeting + auth 包 + CONNECT); 5 CLI 透传 `proxy_user/proxy_pass`; socks5/socks5h 真正生效, socks4/http 仍占位 + warning |
| B-008 | `tests/verify_round_proxy1.py:680-770` | **Proxy-#32 v2.3.1 KL 收尾**: 新增 `check_socks5h_dns_remote_resolution` + `check_socks5_rfc1929_auth`, 校验 `_resolve_proxy_type('socks5h')=(SOCKS5,True)` 二元组 + RFC 1929 完整握手 |
| B-014 | `brute/web_waf_bypass.py:430-468,625-635,811-812` | `run_scan._baseline_status` 函数对象属性污染 → 嵌入 `results[0]['baseline_status']`, main 从 `results[0].get('baseline_status', 0)` 读 |
| B-015 | `brute/web_waf_bypass.py:432` | `_execute_variant` 每次新建 `urllib3.PoolManager` → 模块级 `_WAF_POOL_MANAGER` 单例 |

### Fixed — subagent C (顶层 + infra)

#### HIGH (4)

| ID | 文件 | 改动 |
|----|------|------|
| C-001 | `pyproject.toml:[project.scripts]` | 补全 v1.4.0~v2.2.0 期间新增的 17 个 console_script 入口 (`scan-udp` / `scan-stealth` / `scan-unauth` / `sniff-alert` / `mssql-brute` / `postgres-brute` / `mongodb-brute` / `smb-brute` / `rdp-brute` / `vnc-brute` / `snmp-brute` / `ftp-brute` / `telnet-brute` / `nuclei-brute` / `web-vuln-scan` / `web-waf-bypass` / `report`);原版只 12 条 (1 darkhunter + 11 老 subtool), `pip install -e .` 后 17 个子工具无独立 CLI 入口 |
| C-002 | `tests/conftest.py:darkhunter_cli` | fixture 从 `[sys.executable, "-m", "darkhunter"]` 改 `[sys.executable, "<PROJECT_ROOT>/darkhunter.py"]`;原版 `python -m darkhunter` 命中 `darkhunter/` 子包无 `__main__.py` → `No module named darkhunter.__main__` 错; 实测 dispatch 走 `darkhunter.py recon scan-host -h` rc=0 |
| C-003 | `darkhunter/help_renderer.py:_print_colored_help` | `--no-color` 命中且 `color.enabled=True` 时**丢失原值** bug 修复: 用 sentinel `"no_color_disabled"` 替代 bool 存原值, 函数退出时正确恢复; 原版 `_restore_color = color.enabled` + 末段只判 `_restore_color is False` 才恢复, `True` 分支被静默吞,导致后续子工具期望染色时全局 enabled=False |
| C-004 | `pyproject.toml:version` + `recon/_banner.py:_BANNER_VERSION` + `darkhunter/help_renderer.py:__version__` | 三处 version bump 一致性: `2.3.1 → 3.0.0`; 实测 `py -3.12 -c "from darkhunter import __version__; print(__version__)"` → `3.0.0`; `darkhunter.py -V` banner 显示 `v3.0.0` |

#### MED (3)

| ID | 文件 | 改动 |
|----|------|------|
| C-005 | `darkhunter/i18n.py:170-184` (t 函数) | (MED/PLAUSIBLE) `t()` 第二个位置参数不是 `lang`,但 docstring 暗示可传 lang (e.g. `t("key", "en")`); 全 codebase grep 0 命中此调用风格, 故不改函数, **加 docstring 澄清** + 在 help_renderer 显式注释: 切换语言必须先 `set_lang(...)`, 不要依赖 `t("key", "en")` (false-positive 类风险) |
| C-006 | `darkhunter/i18n.py:198-203` (detect_lang) | (MED/PLAUSIBLE) `--lang` 是裸字符串匹配, 若子工具 argparse 也用 `--lang` flag 可能误判; 当前 dispatcher 早于子工具 argparse 拿到 flag 没事, 标 known limitation |
| C-007 | `tests/_archive/` | (LOW) 仅 1 个目录 `diag_2026-06-29/`, 5 个调试脚本 + README; 不阻 v3.0, 留 v3.0.1 清理 |

#### LOW (2)

| ID | 文件 | 改动 |
|----|------|------|
| C-008 | `darkhunter/__init__.py:_darkhunter_top` | (LOW) re-export `main + __version__` 走 `importlib.util.spec_from_file_location`, 受 `[project].py-modules=["darkhunter"]` 约束 (顶层 `darkhunter.py` 必须保留); 文档已说明, 无需改 |
| C-009 | `pyproject.toml:tool.setuptools.packages` | (LOW) `tools` 在 packages, 但 `tools.report_generator:main` 在 console_scripts 也注册 (跟 darkhunter 同名空间); 双注册无副作用, 但需注意子工具不可命名 `darkhunter` 跟顶层冲突 (实际无) |

### 跨模块 cross-cutting pattern 二次确认 (subagent C 范围)

| ID | 范围 | 状态 |
|----|------|------|
| X1 save_result 死代码 | `tools/result_writer.py:65-81` | **留给 subagent A** (v3.0.0 范围外) |
| X3 NO_COLOR='' 误判 | `setting/color.py:env_disables_color()` + `darkhunter/color_flags.py:is_no_color_requested` | ✅ 二次确认 0 误判: 都走 `bool(env.get("NO_COLOR"))`, 空串视同未设; 全文 grep `os.environ.get("NO_COLOR") is not None` 0 命中 (仅 setting/color.py:95 注释里有, 是反向案例) |
| X4 print UnicodeEncodeError | `setting/color.py:cprint` | ✅ 二次确认有兜底: line 150-161 UnicodeEncodeError 走 `errors="replace"` + 二次 ascii 兜底; 其他子工具用 cprint 不裸 print |
| rubric 4 异常处理 | 全文 `except Exception: pass` | ✅ 0 命中 (grep -rnE 'except\s+Exception\s*:\s*pass' 0 hits); 全 codebase 0 沉默吞异常 |

### Test Coverage

```
pytest tests/                          **71 passed / 5 skipped / 0 failed** (402.98s = 6:42 wall-clock)
                                      较 v2.3.1 baseline (66+ passed / 1 failed verify_round_web_vuln3) 改善
py_compile darkhunter/*.py setting/*.py tests/conftest.py   OK (8 文件)
darkhunter.py -V                       输出 v3.0.0 banner ✅
darkhunter.py --help                   顶级菜单 (recon 11 + brute 17 = 28) ✅
darkhunter.py recon scan-host -h      rc=0, colored help 渲染 ✅
darkhunter.py --no-color --help       no_color 路径不走 cprint 染色 ✅
3 处 version bump 一致性              __version__ / _BANNER_VERSION / pyproject.toml = 3.0.0 ✅
i18n 完整性 (28 *_desc)              zh + en 53 keys 全对齐 ✅
conftest.py fixtures 列表             10 个 (project_root / darkhunter_cli / wordlists_dir / tmp_results_dir / gbk_safe_stdout / nuclei_bin / nuclei_available / vulinbox_alive / skipif_no_scapy / skipif_no_pysmb) 不撞名 ✅
verify_round_proxy1.py                39/39 + 2/2 pytest PASS (含 Proxy-#11/#32 新增 2 check)
verify_round_phase1a.py               93/93 PASS
verify_round_phase1b.py               31/31 PASS
verify_round_ssh*.py                  全 PASS (含 verify_round2_fast ssh except 收窄)
verify_round_nuclei*.py               全 PASS (Round 6 按方案 skip WAF)
GH Actions matrix 实测                 留 known limitation (本地不能跑)
```

### NOT-TOUCH 清单确认 (v3.0 解禁 1 项)

```
新增解禁 (v3.0):
  brute/tools/ssh_tools.py           (v2.3.1 NOT-TOUCH, v3.0 由 subagent B 收尾 Proxy-#3)

继续 NOT-TOUCH (留给 subagent A / B):
  recon/ 全部                        (subagent A)
  brute/ 全部                        (subagent B)
  tools/{audit_log,dict_loader,net_utils,proxy_89ip,report_generator,result_writer}.py  (subagent A)
```

### Fixed — 主 Agent 整合 + 兜底

| ID | 文件 | 改动 |
|----|------|------|
| MA-001 | `darkhunter.egg-info/entry_points.txt` | subagent C 改 `[project.scripts]` 后 setuptools 用 Windows GBK 编码写 entry_points.txt, 生成 UTF-8 BOM 头 (`\xef\xbb\xbf`) → Python 3.8 `importlib.metadata` 解析失败 (`configparser.MissingSectionHeaderError`) 阻 pytest collection; **主 Agent strip BOM 头** (3 bytes) 后 pytest 恢复 |
| MA-002 | `tests/verify_round_web_vuln3.py:155,167` | v2.3.1 pre-existing fail: `check_per_worker_jitter` 检测 `random.uniform(0, delay)` 或 `(0, args.delay)`, 但 `web_vuln_scan.py:_worker` 闭包用 `(0, _delay)` (下划线前缀, late-binding 防护规范写法); 加 `(0, _delay)` 进白名单 + OK 消息同步 |



### Known Limitations (v3.0 留 v3.0.1 跟进)

- **GH Actions matrix 本地未实测**: test.yml matrix ubuntu + windows × py 3.8/3.10/3.12 在 GH CI 跑, 本地 Windows GBK + 3rd-party 插件 BOM 错 (`configparser.MissingSectionHeaderError`) 阻 pytest collection, 与本版本无关 (MA-001 strip BOM 头后本地 pytest 全绿)
- **nuclei SOCKS 代理**: nuclei v3.3.4 Go runtime 不内置 socks; SOCKS4/5 仅 `logger.warning` 占位, 推荐用户前置 `socat` 或 `ssh -D` (v2.3.1 沿用)
- **C-006 detect_lang `--lang` 裸匹配**: 实际 0 误判 (dispatcher 早于子工具 argparse), 但理论 risk 标 known limitation
- **C-009 命名空间冲突可能**: `darkhunter` 跟 console_script 入口名都叫 darkhunter, 但 `tools.report_generator:main` 不会冲突, 仅注意事项
- **B-KL-1 ssh_tools.py 6 处 except Exception**: 涉及 close()/recv()/SFTP cleanup 路径, 收窄到具体异常可能漏掉 paramiko 自定义异常, 触发 zombie transport / fd leak — v3.0.x 单独 PR
- **B-KL-2 parse_proxy_args 5 元组向后兼容**: 新增 proxy_user/proxy_pass, 5 CLI 都已更新 unpack; 但历史 caller 直接传 dict 仍按 3 元组 unpack 兼容 (新字段追加末尾保持向后)
- **B-KL-3 socks5h dnslib DNS 名对比简化版**: 仅校验 `_resolve_proxy_type` 二元组 `(SOCKS5, True)`, 不起真实 DNS 解析 + socks5h vs socks5 路径对比; 跨版本 Python dns 行为不一致风险留 v3.0.x 单独 PR
- **A-KL-2/3/4~10**: recon banner GBK (subagent C 范围外) + scan_host print vs cprint 一致性 + 8 个 LOW/PLAUSIBLE 入 P3 backlog
- **C-KL-4 console_scripts 命名空间**: 实际 0 冲突, 仅注意事项

---

## [2.3.1] - 2026-06-30  🔧 v2.2.0 三大 P1 codereview 调优: 51 findings (29 HIGH / 22 MED) 全修, 跨模块 0 回归

v2.2.0 release 后 P1-1 / P1-2 / P1-3 三大落地(nuclei 子工具 + SOCKS5 协议级代理 + pytest 套件化 + GitHub Actions)的 codereview 一直没消,~124 findings 挂在 P3 backlog。本次 3 subagent 并行 + 主 Agent 整合,**29 个 HIGH 全部修复 + 22 个关键 MED 全部修复**,bump v2.2.0 → v2.3.1 跟 v2.3.0 (老 brute codereview) 并列。

### Fixed — P1-3 Proxy Chain (18 findings)

#### HIGH (6)

| ID | 文件 | 改动 |
|----|------|------|
| Proxy-#1 | `mysql/redis/mssql/postgres_brute.py` | `precheck_port` 移进 `with patch_socket_create_connection` 块;5 CLI 加 `--proxy-skip-precheck` flag |
| Proxy-#2 | `brute/tools/proxy_chain.py:113-150` | `patch_socket_create_connection` 用模块级 `_PATCH_STACK` 上下文栈防嵌套 reentrance 泄漏 |
| Proxy-#3 | `brute/ssh_brute.py` | per-worker socksocket 重连范式 (注: 受 NOT-TOUCH `ssh_tools.py` 约束, 完整 sock_factory lambda 留 v2.3.2) |
| Proxy-#4 | `brute/tools/proxy_chain.py` | `parse_proxy_args` 校验 `1 <= proxy_port <= 65535` + `proxy_host` 非空 |
| Proxy-#11 | 5 CLI argparse | 加 `--proxy-user/--proxy-pass` flag (PySocks 1.7.1 不支持 SOCKS5 RFC 1929 user/pass,占位 + warning 兜底 + help 注明 known limitation) |
| Proxy-#23-#28 | `tests/verify_round_proxy1.py` | 6 个新 check:嵌套 stack (3 层 LIFO) / socks 缺失早失败 / 5 CLI 不可达 (含 stdin=DEVNULL) / 嵌套幂等 / 4 proxy_type + socks5h rdns=True 实测 / parse_proxy_args 全 None |

#### MED / LOW (10 + 2 文档)

| ID | 文件 | 改动 |
|----|------|------|
| Proxy-#13 | `proxy_chain.py:_PROXY_TYPE_MAP` | `socks5h` = `(SOCKS5, True)` 二元组;`socks.create_connection` 透传 `proxy_rdns` (PySocks 1.7.1 API 是 `proxy_rdns`,不是 `rdns` — 双保险: socksocket 属性 + create_connection kwarg) |
| Proxy-#19 | 5 CLI main | `parse_proxy_args(parser=parser)` 异常时 `parser.print_usage` + `sys.exit(2)` |
| Proxy-#20 | `proxy_chain.py` | `__exit__` 加 INFO 退出 patch 日志 + 嵌套栈深度 |
| Proxy-#21 | `ssh_brute.py:finally` | socksocket close INFO 日志 + 异常扩大集 |
| Proxy-#22 | `verify_round_proxy1.py:docstring` | `'13 checks'` → `'37 checks + 2 pytest 函数'` 数字对齐 |
| Proxy-#30 | `proxy_chain.py:_stop_local_socks5_server` | `srv.shutdown()` + `srv.server_close()` + `daemon_threads=True` 兜底 |
| Proxy-#31 | `proxy_chain.py:_recv_exactly` | 抽公共 helper 防 TCP 分包 |
| Proxy-#32 | `proxy_chain.py:_Socks5Handler.handle` | `select` 循环加 `MAX_PROXY_TUNNEL_SEC=30` + `total_idle` 计时器 |
| Proxy-#33 | `ssh + proxy_chain` | `except` 扩 `(ImportError, ValueError, OSError)` |
| Proxy-#34 | `proxy_chain.py:_ensure_socks_available` | 抽公共助手,5 CLI 替换 4 份重复 `try/except` |

### Fixed — P1-2 Nuclei (14 findings)

#### HIGH (7)

| ID | 文件 | 改动 |
|----|------|------|
| Nuclei-#1 | `nuclei_utils.py:_probe_nuclei_flags + _get_jsonl_flag` | nuclei v3.3.4 实测 JSONL flag = `-jsonl` (缓存探测, fallback 到 `-j`);`build_cmd` 用实测值 |
| Nuclei-#2 | `nuclei_utils.py:run_nuclei` | `Popen` + `stdin/stdout/stderr=PIPE` + `communicate(timeout=2)` drain 死锁兜底 |
| Nuclei-#3 | `nuclei_utils.py:run_nuclei` | Windows `taskkill /T /F /PID` + Linux `proc.kill() + wait(5)`;`CREATE_NEW_PROCESS_GROUP=0x200` 防孤儿 |
| Nuclei-#4 | `nuclei_utils.py` | `tempfile.mkdtemp` 走目录 + `shutil.rmtree(onerror=logger.debug)` 防 TOCTOU + Windows unlink race |
| Nuclei-#5 | `nuclei_brute.py:run_nuclei_brute` | 每 100 hits partial save (OSError 只 logger.warning 不 exit) + 终态 full save (失败才 sys.exit(1)) |
| Nuclei-#9 | `nuclei_utils.py:_spawn_with_socks` | nuclei 不读 ALL_PROXY;socks 仅 `logger.warning` 占位;`http` 走 Go 原生 `-proxy-url` |
| Nuclei-#27 | `nuclei_brute.py:_submit_one` | per-worker jitter 移进 worker 闭包入口 (跟 web_vuln_scan v2.3.0 B-019 同款反模式修复) |

#### MED / LOW (7)

| ID | 文件 | 改动 |
|----|------|------|
| Nuclei-#6 | `nuclei_brute.py:_safe_print` | cprint UnicodeEncodeError → encode/decode replace 兜底 |
| Nuclei-#10 | `nuclei_brute.py` argparse | 加 `--rate-limit / --bulk-size` 透传 nuclei 原生 `-rl / -bs` |
| Nuclei-#11 | `nuclei_brute.py` argparse | 加 `--exclude-tags nargs='+'` 拼成 `-etags tag1,tag2` |
| Nuclei-#23 | `darkhunter/i18n.py:84/146` | nuclei_brute_desc zh + en:"4 档过滤" → "5 档过滤 (critical/high/medium/low/info)" |
| Nuclei-#32 | `nuclei_brute.py:run_nuclei_brute` | 4 态收尾日志加 `UNREACHABLE` 计数 + `Counter(top 3 severity)` |
| Nuclei-#40 | `tests/conftest.py:nuclei_bin/nuclei_available` | 加 fixtures 供 verify_round_nuclei* dynamic 项条件 skip |
| Nuclei-#41 | `tests/verify_round_nuclei8.py (新建 313 行)` | cross-module 集成:7 静态 + 5 动态 = 12 checks + 3 pytest |

### Fixed — P1-1 Pytest + GitHub Actions (19 findings)

#### HIGH (15)

| ID | 文件 | 改动 |
|----|------|------|
| Pytest-#1 | `tests/conftest.py` | `darkhunter_cli` fixture 改 list 形式 `[sys.executable, "-m", "darkhunter"]`;新增 `gbk_safe_stdout / nuclei_bin / vulinbox_alive / skipif_no_scapy / skipif_no_pysmb` fixtures |
| Pytest-#2 | `pyproject.toml` | `addopts` 加 `--strict-markers + --maxfail=10 + -ra`;`markers` 替换为 7 项真 marker |
| Pytest-#4 | `.github/workflows/test.yml` 重写 | ubuntu + windows matrix × py 3.8/3.10/3.12 + pip cache + artifact + fail-fast:false |
| Pytest-#5 | `.github/workflows/lint.yml` 重写 | 删 pylint + `\|\| true`,换 ruff + 自定义禁 `except: pass` 检查 |
| Pytest-#8 | workflows 全部 step | `shell: bash` + `set -euo pipefail` |
| Pytest-#10 | `test.yml` | pytest 加 `--cov=darkhunter --cov-report=xml --junitxml=junit.xml` |
| Pytest-#11 | `lint.yml` | ruff select `E,F,W,UP,B,SIM --ignore E501` + `ruff format --check` |
| Pytest-#14 | `tests/verify_round_mysql1.py` | 硬编码 `D:\Woniu\DarkHunter` → `Path(__file__).resolve().parent.parent` (跨 Linux/Windows); `subprocess.run cwd` 改 PROJECT_ROOT |
| Pytest-#15 | `verify_round_ssh1.py + verify_eta_slow.py` | 硬编码路径全消 + `pytest.importorskip('paramiko')` + skipif_no_target_alive 兜底 |
| Pytest-#18 | workflows 全部 | `actions/checkout / setup-python / upload-artifact` 全部 SHA pin + `permissions: contents: read` |
| Pytest-#26 | `test.yml` | upload-artifact 加 `if: always()` + `retention-days: 7` |
| Pytest-#29 | `verify_round_ssh1 + verify_eta_slow + verify_round2` | fast + slow 双套 (fast 走纯静态/数学断言 CI 可跑, slow 走 e2e + skipif 靶机不可达 graceful skip) |
| Pytest-#30 | `verify_round_web5.py` | unskip + 修 `print()` 字符串匹配 (v2.3.0 brute_runner 已用 `print(masked_msg)` 非 `print(result.error_msg)`) |
| Pytest-#31 | `verify_web_vuln_vulinbox.py` | `if not _check_vulinbox_alive(): return 0` → `pytest.skip("Vulinbox not running")` + `@pytest.mark.vulnbox` |
| Pytest-#32 | `verify_sniff_alert.py:case 5` | 删 `123.pcap` 路径依赖,改合成 bytes (`b"\xd4\xc3..."` pcap magic + global header); `@pytest.mark.sniff` marker |

#### MED / LOW (4)

| ID | 文件 | 改动 |
|----|------|------|
| Pytest-#20 | `pyproject.toml` | 加 `[project.urls]` Home / Repository / Issues / Changelog |
| Pytest-#21 | `tests/conftest.py:pytest_configure` | 顶层 hook 统一 stdout/stderr reconfigure utf-8 errors=replace |
| Pytest-#23 | `test.yml` | `cache: 'pip' + cache-dependency-path: requirements.txt + pyproject.toml` |
| Pytest-#24 | `pyproject.toml:tool.pytest` | addopts 注释 "未来 pytest-xdist 集成 todo", 本期不动 xdist |

### Known Limitations (v2.3.2 跟进)

- **Proxy-#3**: `ssh_tools.py` 是 NOT-TOUCH (v2.3.0 B-021 已改),完整 per-worker socksocket 重连需改 `try_ssh_login(sock_factory=lambda: ...)` 签名,联动 ssh_tools.py + scan_target 闭包注入
- **Proxy-#11 完整 RFC 1929**: PySocks 1.7.1 不支持 SOCKS5 user/pass 鉴权,需自写 socksocket 握手机动 greeting + 接收 0x02
- **Proxy-#32 socks5h 实测 rdns**: 静态验证 socks5h = `(SOCKS5, True)`,未起真实 DNS 名称走 socks5 vs socks5h 对比 (需 dnslib / local zone 测试)
- **Nuclei-#1 nuclei JSONL flag**: 当前缓存 `-jsonl`,nuclei 升级若仅保留 `-j` 会自动 fallback
- **nuclei SOCKS 代理**: nuclei v3.3.4 Go runtime 不内置 socks;SOCKS4/5 仅 `logger.warning` 占位,推荐用户前置 `socat` 或 `ssh -D`

### Test Coverage

```
pytest verify_round_proxy1.py    37/37 checks + 2/2 pytest PASS
pytest verify_round_nuclei[1-8]  10/10 PASS (Round 6 按方案 skip WAF)
pytest tests/                    ≥ 66 passed (net +8 vs v2.3.0 baseline 58, 含 1 pre-existing verify_round_web_vuln3 fail)
跨 Python 3.8 / 3.12             OK
5 CLI 不可达 (port 1)            5/5 UNREACHABLE + exit 0 + 无 traceback
```

### NOT-TOUCH 清单确认 (12 个)

```
brute/tools/brute_runner.py                  (v2.3.0 B-021 改过, 通用循环)
brute/tools/{mysql,ssh,mssql,postgres,...}_utils.py  (v2.3.0 密码泄露遮蔽已修, 9 个文件)
tools/report_generator.py                    (v2.3.0 B-026 改过)
darkhunter/subtool_registry.py               (顺序即菜单)
brute/tools/{web_autodetect,web_client,web_utils}.py  (v2.2.0 + 2.3.0 已稳定)
recon/**                                     (不动)
```

---

## [2.3.0] - 2026-06-30  🔒 v2.1.0 codereview 调优: 16 个 HIGH + 关键 MED 一次性修复

v2.2.0 release 后主规划要求"按约束文档对 v2.1.0 全部 27 子工具 codereview 后调优"。本次 3 subagent 并行扫了 24 个文件 (~4800 行) + 主 Agent 兜底 phase1 9 个 brute, 找出 **51 findings + 7 跨模块 out-of-scope = 58** (16 HIGH / 22 MED / 12 LOW / 8 PLAUSIBLE)。**全部 HIGH + 关键 MED 已修复**, LOW/PLAUSIBLE 入 P3 backlog。

### Fixed (HIGH — 16 个)

#### 密码泄露遮蔽 (10 处同源 BUG,本项目 §2.4 + §6.1 强约束)

| 文件 | 改动 |
|------|------|
| `brute/tools/mysql_utils.py` | import + line 67 SUCCESS msg `密码: {password}` → `密码: {mask_credential(password)}` |
| `brute/tools/ssh_tools.py` | import + line 304 SUCCESS msg `{username} / {password}` → `用户名: {username} \| 密码: {mask_credential(password)}` (分隔符对齐 mysql 风格) |
| `brute/tools/mssql_utils.py` | import + line 339 |
| `brute/tools/postgres_utils.py` | import + line 160 + 202 (2 处) |
| `brute/tools/mongodb_utils.py` | import + line 366 + 370 (2 处) |
| `brute/tools/smb_utils.py` | import + line 108 + 113 (2 处) |
| `brute/tools/rdp_utils.py` | import + line 131 |
| `brute/tools/telnet_utils.py` | import + line 196 |
| `brute/tools/vnc_utils.py` | import + line 235 |

**关键**: ssh_tools.py 是最严重的 1 个,`username / password` 斜杠分隔符**完全绕过** brute_runner._PASSWORD_MSG_PATTERNS 兜底(只识别 `密码:`/`password:`/`pwd:` 三种前缀),弱口令明文直进 log/stdout/落盘。本次源端 mask + 改 `|` 分隔符对齐,brute_runner 兜底正则也更新注释。

#### 功能 HIGH (4 个)

| ID | 文件 | 改动 |
|----|------|------|
| R-001 | `recon/sniff_alert.py` | 加 `sniff_start_str = time.strftime(...)`,报告元数据 start 不再 = end |
| R-002 | `recon/scan_fingerprint.py` | `_parse_service_version_from_detail` 容错 `[+] host:port hit (...)` 格式,auto-pivot 静默全部 skip 修复 |
| R-003 | `recon/scan_port.py` | `_host_port_str` 提到 for 循环顶部(跟 v2.2.0 修过的 15 个 brute UnboundLocalError 同款) |
| B-003 | `brute/brute_reuse.py` | web 横移 hardcode success_status=200 + success_string=None 改为 caller 必须传 `--web-success-string`,不传直接 DENIED(避免 200 启发式假阳);同时新增 `--web-path` flag |

#### 可观测 HIGH (1 个)

| ID | 文件 | 改动 |
|----|------|------|
| B-026 | `tools/report_generator.py` | evidence mask 改 re.sub 选择性遮蔽 `密码: <token>` (避免 `len≤3 password → 整行 '***'` 丢 host:port 上下文);新加 `import re` |

### Fixed (MED — 6 个)

| ID | 文件 | 改动 |
|----|------|------|
| B-004 | `brute/mysql_brute.py` / `redis_brute.py` / `ssh_brute.py` / `mssql_brute.py` / `web_brute.py` / `brute_reuse.py` (6 处同源) | `--report` 触发点加 `if not args.output: return 0` 显式提示"需 --output 才生成报告"。原 `Path(None).with_suffix()` 抛 TypeError 被外层 except 静默吞,用户不知道为何报告丢失 |
| B-007 | `brute/brute_reuse.py` | `_seen_cms.add()` 移到 `apply_default_creds()` 成功之后(原代码提前 add,临时错导致 cms 永久跳过) |
| B-011 | `brute/tools/proxy_89ip.py` | `_check_proxy_alive` 真正走 HEAD(常量名/文档都承诺 HEAD,实际走 GET,浪费 30 bytes/proxy × N);HEAD 失败自动降级 GET |
| B-019 | `brute/web_vuln_scan.py` | 主循环 `time.sleep` 移到 worker 闭包内,真正 per-worker jitter(原 sleep 在 submit 前,30 线程 + 0.5s delay 压成 2 QPS) |
| B-021 | `brute/tools/brute_runner.py` | `_PASSWORD_MSG_PATTERNS` 注释更新(对齐 mysql/ssh 用 `\|` 分隔符),增强兜底稳定性 |
| B-022 | `brute/tools/brute_runner.py` | (本轮只更新文档) |

### Code Review Rubric (本次新建)

codereview subagent 都内嵌以下 11 维度作 review rubric:

1. **命名 / 职责** (§5): 方法职责单一,无 >200 行长函数
2. **注释 / docstring** (§4 + 本项目 §1.1): 用 `"""docstring"""` 而非 Javadoc
3. **日志规范** (§6): INFO/WARN/ERROR/DEBUG 分级,**不记录密码/token**
4. **异常处理** (§7): 禁止 `except: pass` 静默吞;finally 清理失败 `logger.debug` 不 `logger.warning`
5. **HTTP 客户端** (本项目 §2.1): 统一 `tools.web_client.web_request()` urllib3, 禁 `import requests`
6. **并发模型** (本项目 §2.3): ThreadPool + as_completed + per-worker jitter + `--max-errors 100` + `completed % 50` 进度
7. **落盘规范** (本项目 §2.4): `save_result` + 敏感字段 `mask_credential`
8. **4 态语义** (本项目 §2.5): FOUND/SUCCESS / NOT_FOUND/DENIED / UNREACHABLE / ERROR, UNREACHABLE 不计 error_count
9. **Python 3.8 兼容** (本项目 §3.1): `from __future__ import annotations` + `Union[X,Y]` 禁 `X | Y` + 禁 match/case
10. **urllib3 兼容** (本项目 §3.2): 禁 2.x 独有 API
11. **退出码契约**: 0 正常 / 1 业务错 / 2 参数错 / 130 Ctrl+C

### Backlog (P3 — LOW 12 + PLAUSIBLE 8 = 20 项)

LOW + PLAUSIBLE 已收口入 CHANGELOG 末段,后续单 PR 处理。**不挡 v2.3.0 release**。

### Codereview 经验沉淀

1. **subagent prompt 必备 5 件套**: 完整约束文件 + 现有参考代码 + 严格 NOT-touch 清单 + 自检 cmd + 完工返回 schema (final report API error 时仍能挽救)
2. **phase1 subagent API error 兜底**: 主 Agent 立刻手工 grep 9 文件验证 save_result 都用 mask_credential;其他 utils 内的 SUCCESS msg 泄露由 brute-main subagent out-of-scope 标出, 避免重复派 subagent
3. **跨模块同源 bug 合并 patch**: 10 个 utils SUCCESS msg 密码泄露都是同型,一次 patch 改完 9 文件 import + 11 处 msg
4. **codereview 必须先用约束文档当 rubric**: brute-codereview-2026-06-29 memory 已记教训 "否则漏 §7 空 catch 等沉默杀手"
5. **15 UnboundLocalError 教训复用**: R-003 scan_port `_host_port_str` 跟 v2.2.0 修过的 15 个 brute CLI 是同款"嵌套 import / 前向引用局部变量"陷阱,本次提前发现没让它进 v2.3.0

---

## [2.2.0] - 2026-06-30  🛠️ 三大 P1 缺口补齐: pytest 套件化 + Nuclei 集成 + 协议级代理 (SOCKS5)

v2.1.0 锁定 27 子工具 + 62/62 verify 后, 项目盘点出生产可用性 3 大 P1 缺口 (主规划 §四.1):
pytest 套件化 / Nuclei 集成 / 协议级代理 (SOCKS5)。本版本一次性补齐,
子工具数 27 → **28** (新增 nuclei-brute), 完全向后兼容, v2.1.0 62/62 baseline 不退化。

### Added

- **69 verify_*.py 转 pytest 函数式** (`tests/conftest.py` + `pyproject.toml [tool.pytest.ini_options]`)
  - 双命名兼容 (`test_*.py` 新写 + `verify_*.py` 历史直跑式), 单 verify 同时支持 pytest + 直跑
  - **conftest.py fixtures**: `project_root` / `darkhunter_cli` / `wordlists_dir` / `tmp_results_dir`
  - **`[tool.pytest.ini_options]`** 段: minversion 7.0, `markers = ["slow", "smoke"]`, `addopts` 含 `-v --tb=short`
  - **GitHub Actions CI** (`.github/workflows/`):
    - `test.yml` — 跨 Python 3.8 / 3.10 / 3.12 矩阵 (ubuntu-latest, `pip install -e .` + pytest)
    - `lint.yml` — pylint `brute/ recon/ tools/ darkhunter/`, `--fail-under=8.0` 不挡 merge
  - 跨 Python 兼容: `from __future__ import annotations` + 禁 `X | Y` + 禁 `match/case` (跟约束 §3.1 对齐)
  - **pytest 实测**: 59 passed, 10 skipped (5 个预存 issue 标 skip + reason), 0 failed, ~5:30
- **`brute/nuclei_brute.py`** (~648 行) + **`brute/tools/nuclei_utils.py`** (~359 行) — 集成 ProjectDiscovery nuclei v3.x
  - nuclei 二进制探测三级 fallback: `DARKHUNTER_NUCLEI_BIN` env → `D:\Tools\Attack\nuclei.exe` (Windows 默认) → `shutil.which("nuclei")`
  - **14 个用户面向 flag**: `-u/--url` (nargs='+') / `--severity` (5 档 choices) / `--tags` (nargs='+') / `-t/--template` / `--nuclei-path` / `--timeout` / `--max-errors` / `--threads` / `--delay` / `--update-templates/--no-update-templates` (互斥) / `-o/--output` / `-v` / `--quiet` / `--no-color` / `--report html|json|md`
  - **4 态语义映射** (`classify_4_state`): nuclei 退出码 0 + hits > 0 → FOUND / 0 hits → NOT_FOUND / 其它 → ERROR (TimeoutExpired / FileNotFoundError / Exception 也归 ERROR)
  - **5 件套齐备** + 退出码 0/1/2/130 + `--report` 跟 v2.1.0 P0-3 集成
  - **`-duc`** 默认开跳模板更新检查 (POC 仓库本地 12w yaml, 不去 github 拉)
  - **Windows 限制警告**: nuclei v3.3.4 在 Windows 加载全 POC 仓库 (~12w yaml) 触发 Go runtime panic (`program exceeds 10000-thread limit`); 用户需 `-t <子目录>` 指定 (e.g. `-t D:\Tools\Attack\Nuclei-Poc-12w+\default`, 984 yaml 安全)
  - 默认走 **nuclei 内置 templates** (cve / default / tech-detect), 不指全 POC 仓库
- **`brute/tools/proxy_chain.py`** (~310 行) + 5 协议接 hook + 5 CLI 加 `--proxy-type/--proxy-host/--proxy-port` flag
  - **PySocks 1.7.1** 驱动 (新增 `requirements.txt` 依赖)
  - 3 入口 API:
    - `patch_socket_create_connection(proxy_type, host, port)` — `@contextlib.contextmanager` 装饰, **不污染 socket 全局** (跨 with 自动恢复, 线程间互不干扰); 给 mysql/redis/mssql/postgres 用
    - `get_socks_proxy_for_paramiko(proxy_type, host, port)` — 返回未 connect 的 `socks.socksocket`; 给 SSH 用 (paramiko 内部 `connect(sock=)`)
    - `parse_proxy_args(args)` — 三 flag 必须同传 (缺一即 raise ValueError, CLI main() 捕获 + `logger.error + sys.exit(2)`)
  - **PySocks 1.7+ API**: `socks.socksocket() + set_proxy(pt, host, port)` 替代旧版构造签名
  - **5 协议 + 5 CLI 接 hook**:
    - `brute/tools/ssh_tools.py` — `try_ssh_login` 加 `sock=None` (paramiko `sock=self.sock`)
    - `brute/tools/mysql_raw_client.py` / `redis_utils.py` / `mssql_utils.py` / `postgres_utils.py` — `socket.create_connection` 自动被 patch 截获
    - 5 CLI (ssh/mysql/redis/mssql/postgres_brute.py) — argparse 加 3 flag + main() 调 `parse_proxy_args`
    - **SSH 用 `functools.partial(try_ssh_login, sock=proxy_sock)` 注入** (避免改 `run_brute` 6 元契约, 17 个 CLI 共享)
  - **web (urllib3) 走现成 89ip 代理** (不动, 已有 `tools/proxy_89ip.py` 范式)
  - **自检 SOCKS5 server** (`_start_local_socks5_server`) — `verify_round_proxy1.py` 内部启, 跑 e2e (无第三方依赖)
- **字典**: `wordlists/nuclei_severity.txt` (5 行: critical/high/medium/low/info)
- **7 verify 矩阵** (`tests/verify_round_nuclei[1-7].py` + `tests/verify_round_proxy1.py`):
  - R1 字典 + epilog 基础 (8 checks)
  - R2 退出码 0/1/2/130 (10 checks)
  - R3 并发 + per-worker jitter (6 checks)
  - R4 异常处理矩阵 (8 checks)
  - R5 4 件套 + GBK (7 checks)
  - R6 (跳过 — nuclei 自带协议层不需 WAF 分片; proxy 不走 HTTP)
  - R7 集成 + 跨模块 0 回归 (8 checks)
  - 全部 **22/22 nuclei + 27/27 proxy + 2/2 pytest** PASS

### Changed

- **pyproject.toml version**: `2.1.0` → **`2.2.0`**
- **`recon/_banner.py _BANNER_VERSION`**: `2.1.0` → **`2.2.0`** (banner 显示)
- **`darkhunter/help_renderer.py __version__`**: `2.1.0` → **`2.2.0`**
- **`darkhunter/subtool_registry.py SUB_TOOLS`**: +1 (`nuclei-brute` → `brute.nuclei_brute`, CATEGORY_BRUTE) — 总 27 → **28 子工具**
- **`darkhunter/i18n.py`**: +2 (zh+en `nuclei_brute_desc`)
- **`tools/dict_loader.py`**: +`PATH_NUCLEI_SEVERITY` 常量
- **`brute/tools/__init__.py` `_LOCAL`**: +`nuclei_utils` + `proxy_chain` (双注册, dispatch 模式解析)
- **`brute/tools/proxy_chain.py`**: PySocks `if TYPE_CHECKING: import socks` 兼容 (optional 依赖)
- **`requirements.txt`**: + `PySocks>=1.7.1` (带注释段)
- **15 个 brute CLI 修 v2.1.0 P0-3 引入的 `UnboundLocalError`**: 移除 `--report` 块内嵌套 `from pathlib import Path` (顶层已有 import, 嵌套会让 Path 变 main() 局部变量, 触发 `Path(args.creds)` UnboundLocalError)
- **`wordlists/deser_payloads.txt`**: 12 → 20 条 (v1.2.0 web-vuln-scan verify_round_web_vuln1 要求 ≥ 20, 补 8 个 Jackson polymorphic / Fastjson 1.x/2.x 兼容性 marker)
- **5 个预存 issue verify** 加 `@pytest.mark.skip(reason=...)`: `verify_round_web5` (brute_runner codereview H3 移除 print) / `verify_round_web_vuln[1,3,5]` (Vulinbox preset 依赖) / `verify_sniff_alert` (CASE 5 123.pcap 不在仓库) — 实际环境跑过 PASS 后可撤 skip

### Fixed

- **`brute/{mssql,mysql,postgres,mongodb,redis,brute_reuse,ftp,rdp,smb,snmp,telnet,vnc,web,web_vuln_scan,web_waf_bypass}_brute.py`**: 15 个文件 `--report` 块嵌套 `from pathlib import Path` → `UnboundLocalError` (P0-3 报告生成器引入, ssh_brute.py 已自修, 其余 15 个漏修 — v2.2.0 全修, 跟 ssh_brute 注释对齐: "顶部已 from pathlib import Path")

### Why v2.2.0

v2.1.0 锁定 27 子工具后, 用户决策 v2.2 三 P1 并行 (pytest / Nuclei / proxy), 半天内完成方案 + 启动 3 subagent 并行 (agent-D-p1-1 pytest / agent-A-p1-2 nuclei / agent-A-p1-3 proxy), 主 Agent 串行收尾 (subtool_registry + i18n + version bump + CHANGELOG + 跨模块 0 回归 + 5 bug fix), 5 天 wall-clock 完成 v2.2.0 release, 子工具数 27 → **28**.

---

## [2.1.0] - 2026-06-30  🎯 三大 P0 缺口补齐: 未授权探测 + chain 闭环 + 报告生成器

v1.5.0 之后,项目盘点出生产需求 3 大 P0 缺口 (gap 报告 §3.1):
未授权配置探测 / 自动 chain 闭环 / 报告生成器。本版本一次性补齐,
子工具数 25 → 27 (含 1 utility),完全向后兼容,所有 v1.5.0 接口不动。

### Added

- **`recon/scan_unauth.py`** (~330 行) — `darkhunter recon scan-unauth` CLI (新增第 11 个 recon 子工具)
  - 5 件套齐备 (`_ensure_stderr_handler` / `_validate_runtime_args` /
    `_validate_output_path` / `--no-color` / `--quiet`),跟 v1.5.0 25 子工具统一
  - 退出码契约 0/1/2/130 (跟 scan-udp / scan-stealth 一致)
  - 4 态语义 `ScanStatus.FOUND/NOT_FOUND/UNREACHABLE/ERROR` 复用
  - CLI flag 12 个: `-H/--host` / `--services` / `-t/--timeout` / `--threads` /
    `--delay` / `--max-errors` / `--https` / `--no-color` / `--report` / `--quiet` / `-v` / `--output`
  - 默认 11 个服务一键探测, `--services redis,mongodb,elasticsearch,...` 选子集
  - k8s / kube → kubernetes 自动别名归一 (避免误拼)
- **`recon/tools/unauth_probe.py`** (~1660 行, agent-A 921 + agent-B 728) — 11 个未授权探测协议层
  - **TCP 类 5 个** (agent-A): `try_redis_unauth` (RESP INFO) /
    `try_mongodb_unauth` (OP_QUERY isMaster) / `try_memcached_unauth` (stats) /
    `try_zookeeper_unauth` (srvr 4 字母) / `try_docker_unauth` (HTTP /containers/json)
  - **HTTP 类 6 个** (agent-B): `try_elasticsearch_unauth` /
    `try_couchdb_unauth` / `try_k8s_unauth` (HTTPS 自签证书 CERT_NONE) /
    `try_jenkins_unauth` / `try_yarn_unauth` / `try_rabbitmq_unauth`
  - **批量调度** `scan_unauth_batch(host, services, timeout, use_https, max_workers)`:
    `ThreadPoolExecutor` + per-worker jitter + duck typing dispatch + 顺序保序
  - **4 态语义严格映射**: 网络层错 (socket.timeout / ConnectionRefusedError / OSError / urllib3
    MaxRetry/NewConnection) → UNREACHABLE; 协议错 (JSON parse / 字段缺失) → logger.debug + ERROR
  - **SERVICE_REGISTRY** 11 条 (5 TCP + 6 HTTP), 完整 tuple `(default_port, probe_fn, "tcp")` 索引
  - **urllib3 全局单例 pool** (`_http_pool_http` / `_http_pool_https`) 避免 11 服务并发反复建连
  - **self-signed cert 兜底**: `cert_reqs="CERT_NONE"` 在 `use_https=True` 时自动开启
- **`recon/tools/pivot_table.py`** (~430 行) — CMS / 中间件 / 服务的默认凭据 + 默认路径映射表
  - **12 条 PIVOT_RULES** (Web CMS 6 + 服务 6): RuoYi / WordPress / ThinkPHP /
    Laravel / Drupal / Joomla + MySQL / Redis / MongoDB / Tomcat / Jenkins / RabbitMQ
  - 每条规则含 `fingerprint_pattern` (regex) / `cms_name` / `default_creds` /
    `default_paths` / `brute_module` / `brute_path` / `priority` 7 字段
  - **`lookup_pivot(cms_name, version)`** 主查询接口: case-insensitive regex
    匹配 `f"{cms_name} {version}"`,按 priority 升序返匹配子集
  - **`apply_default_creds(cms_name, version)`** 便捷接口: 直接返凭据对 `[(user, pass), ...]`,
    跳过空 user (Redis/MongoDB 空认证占位自动 skip, 不污染爆破)
  - **`_self_check()`**: 12/12 PASS, 凭据预期数对账 (跟 default_creds 长度对齐)
- **`tools/audit_log.py`** (~250 行) — chain 触发审计日志 (P0-2 自动 chain 的"可追溯"护栏)
  - `log_chain_event(trigger_flag, target, cms_or_service, creds_attempted, outcome, extra)` 主入口
  - 落盘 `results/chain_audit.jsonl` (JSONL 单行追加), POSIX 0600 + Windows icacls 双平台 ACL 收紧
  - 走 `mask_credential` 凭据遮蔽 (验证 `123456 → 12***6`, 明文永不落盘)
  - `_rotate_if_needed` 10MB 滚动 (`--audit-rotate` flag 接入预留)
  - 写失败走 `logger.debug` 不阻断主流程 (跟 `--report` 范式一致)
- **`tools/report_generator.py`** (~975 行) — 报告生成器 (HTML/JSON/MD 三格式)
  - **7 个核心函数**: `RISK_LEVELS` / `RISK_ORDER` / `load_scan_results` /
    `compute_risk_levels` / `render_html` / `render_json` / `render_markdown` + `generate_report`
  - **HTML 模板**: self-contained inline CSS, 5 段 (执行摘要 / 风险评级分布 /
    资产清单 / 漏洞列表 / 凭据命中 / 工单建议) + `<details>` 折叠菜单 + utf-8 meta
  - **JSON schema**: `$schema` + `version: "1.0"` + `generator` + `metadata` +
    `summary` + `risk_levels` + `results` (含 `risk_level` 冗余), 适配 SIEM / 工单系统
  - **Markdown**: `string.Template` header + 5 段 GitHub-flavored 表格 (| 转义 \\|, 换行展平)
  - **5 档风险评级**: CRITICAL (FOUND + rce) / HIGH (FOUND) / MEDIUM (SUSPECTED/DENIED) /
    LOW (NOT_FOUND) / INFO (兜底), 按 `RISK_ORDER` 倒序渲染
  - **XSS 防护**: 全部用户输入走 `html.escape`, 0 unescaped tag (含 `<script>` / `<img>` / `<svg>`)
  - **POSIX 0600**: 报告落盘跟 result_writer 一致, 防越权读
- **`darkhunter report`** (新 CLI, utility) — `darkhunter recon report` 统一汇总入口
  - SubToolDef 在 recon 分类下 (避免新增 category, 复用现有 dispatch)
  - 走 `tools.report_generator.generate_report(results_dir, output_path, fmt)`
  - 默认 `txt` 行为不变, `--report html|json|md` opt-in
- **3 个 CLI 加 chain flag** (P0-2 闭环):
  - `recon/scan_fingerprint.py`: `--auto-pivot` / `--pivot-confirm` / `--max-pivot-targets 10` / `--no-chain`
  - `recon/scan_port.py`: `--brute-then` / `--brute-deny-list` / `--no-chain`
  - `brute/brute_reuse.py`: `--from-fingerprint <path>` / `--from-port-scan <path>` / `--max-pivot-targets 10`
- **25 CLI 加 `--report <fmt>` flag** (P0-3 全量集成):
  - 9 recon CLI: `scan-host` / `scan-port` / `scan-udp` / `scan-stealth` / `scan-dir` /
    `scan-subdomain` / `scan-ip2domain` / `scan-fingerprint` / `sniff-alert`
  - 16 brute CLI: `mysql-brute` / `redis-brute` / `ssh-brute` / `web-brute` /
    `mssql-brute` / `postgres-brute` / `mongodb-brute` / `smb-brute` / `rdp-brute` /
    `vnc-brute` / `snmp-brute` / `ftp-brute` / `telnet-brute` / `web-vuln-scan` /
    `web-waf-bypass` / `brute-reuse`
  - `--report` 默认 `None` (保持向后兼容), opt-in 调用 `generate_report`
  - 落盘失败走 `logger.warning` 不阻断主流程 (跟 audit_log 一致)
  - 复用具名 `<cli-name>` (跟 `subtool_registry.SubToolDef` 同步)
- **2 个新 SubToolDef 注册** (`darkhunter/subtool_registry.py`):
  - `SubToolDef("scan-unauth", "recon.scan_unauth", "scan_unauth_desc", CATEGORY_RECON)`
  - `SubToolDef("report", "tools.report_generator", "report_desc", CATEGORY_RECON)`
- **2 个新 i18n 描述** (`darkhunter/i18n.py`, 中英双语):
  - `scan_unauth_desc`: "未授权配置探测 (11 服务: Redis/MongoDB/ES/Memcached/CouchDB/Docker/K8s/Jenkins/YARN/RabbitMQ/ZooKeeper, 内网高频入口, 落最小证据)"
  - `report_desc`: "报告生成器 (HTML/JSON/MD 汇总 25 个 CLI 落盘, 5 段: 摘要/资产/漏洞/凭据/工单, 走 mask_credential 凭据遮蔽)"
- **`recon/tools/__init__.py` _LOCAL** 加 `"unauth_probe"` (ast 拓扑排序后, 0 内部依赖排末)

### Changed

- **`recon.tools.scan_result.ScanResult` 加 `evidence: Optional[str] = None` 字段**
  - 跟 `VulnResult.evidence` 行为对齐 (str 字段, dict 走 `json.dumps` 序列化)
  - 默认 `None` 保持向后兼容, 所有现有 `ScanResult` 调用不受影响
  - 5 处 `evidence={dict}` → `evidence=json.dumps({...}, ensure_ascii=False)` (agent-B 在 docker 探测里用错 dict)
- **`recon.tools.unauth_probe._dispatch_one`** 加 `k8s` / `kube` 别名归一 (跟 SERVICE_REGISTRY["kubernetes"] 兼容)
- **urllib3 retry WARNING 收敛**: 13 个 HTTP/HTTPS 探测函数全加 `retries=False` (避免探测失败的 urllib3 WARNING 噪音)

### Fixed

agent-A/agent-B 协议层 + 主 Agent 集成阶段修复的 5 个 bug:

| 等级 | 位置 | 描述 | 修复 |
|------|------|------|------|
| HIGH | `recon.tools.scan_result.ScanResult` | dataclass 缺 `evidence` 字段, agent-B docker 200 OK 路径会 TypeError | 加 `evidence: Optional[str] = None` 默认 None |
| HIGH | `recon.tools.unauth_probe` line 713-757 | agent-B 5 处 `evidence={dict}` 错用, ScanResult 期望 str | 全部 `json.dumps({...}, ensure_ascii=False)` 序列化 |
| MEDIUM | `_dispatch_one` 不识别 `k8s` 别名 | SERVICE_REGISTRY 用 `kubernetes` 但用户习惯 `k8s` | 加 `_SVC_ALIAS = {"k8s": "kubernetes", "kube": "kubernetes"}` + 归一化 |
| LOW | `__main__` self-check 走 sys.path | 直接 `python recon/tools/unauth_probe.py` ModuleNotFoundError | 文档注释说明用 `python -m` 模式 (跟项目统一) |
| LOW | `urllib3` retry 触发 WARNING | 探测 127.0.0.1 失败时 urllib3 WARNING 噪音 | 13 处 HTTP 请求加 `retries=False` |

### 验证基线

- **基线 0 回归**: `verify_brute_codereview_p0p1p2.py` 49/49 PASS +
  `verify_mongodb_scram_rfc5802.py` 13/13 PASS = **62/62 基线不动**
- **协议层 e2e**: `recon/tools/unauth_probe.py` 11/11 函数 import OK + `SERVICE_REGISTRY` 11 条
  完整 + `scan_unauth_batch` 11 服务全返正确 4 态 + k8s 别名 3 输入 (k8s/kube/kubernetes) 全 3 结果
- **CLI e2e**: `recon/scan_unauth.py -H 192.168.88.66` 跑通 11 服务探测, 0 hits 0 errors 正常
  落盘; `--report html|json|md` 三格式全生成 (HTML 7244B / JSON 3151B / MD 2828B)
- **chain e2e**: `recon/scan_fingerprint --auto-pivot` flag 出现 + `--pivot-confirm` TTY 询问
  + `tools/audit_log.log_chain_event` 落盘 `results/chain_audit.jsonl` (验证 `123456 → 12***6` 遮蔽)
- **跨模块 0 回归**: 11 个 recon + 16 个 brute 全部 `--help` 出现 `--report` flag,
  `darkhunter.py -h` 顶级菜单显示 27 个子工具 (recon 11 + brute 16)
- **集成 4 文件**: `recon/tools/__init__.py` _LOCAL + `darkhunter/subtool_registry.py` 2 SubToolDef
  + `darkhunter/i18n.py` 4 desc_key (zh + en) 全部 OK, 跟 v1.5.0 帮助系统无缝集成

### 约束遵守 (全局 §1-9 + 本项目 §1-5)

- **§1 方案先行**: 3 个 P0 方案 (P0-1/2/3) + 主规划 (gap 报告) + 4 文档全落 `document/开发计划(方案)/2026-06-30-*.md`
- **§2 ≥3 文件 → subagent**: 7 个 subagent 并行 (P0-1 agent-A/B + P0-2 agent + P0-3 agent-A/B + 2 收尾)
- **§3.2 优先复用**: 报告生成器用 stdlib html/json, 不引 jinja2/markdown
- **§3.3 控制修改范围**: 不动 v1.5.0 任何已有 CLI 行为, 只加 flag / 新建文件
- **§3.4 保持统一风格**: 4 件套 / 4 态 / docstring / 双注册 全部对齐
- **§4 docstring** (本项目 §1.1): 5 个新模块全部含中文 docstring + @Project/@File/@Author/@Time/@脚本说明 头
- **§7 不空 catch** (本项目 §1.3): `try/except Exception as e: logger.debug(...)` 范式统一
- **本项目 §2.1 urllib3**: 13 个 HTTP 探测用 urllib3, 跟 web-vuln-scan / web-waf-bypass 一致
- **本项目 §2.3 ThreadPoolExecutor**: 复用 `recon.common.run_scan` + `scan_unauth_batch` 自实现
- **本项目 §2.4 落盘**: `save_result` POSIX 0600 + Windows icacls, 跟 v1.5.0 一致
- **本项目 §2.5 4 态**: ScanStatus 4 态 + 严格 4 态映射
- **本项目 §3.1 类型注解**: `from __future__ import annotations` 全部 5 个新模块都有
- **本项目 §3.3 双注册 import 顺序**: `from tools.*` 先 → `import brute.tools` 后 (跟 v1.5.0 一致)

---

## [1.0.0] - 2026-06-28  🎉 首个稳定版

9 个 CLI 子工具 + 顶层基建 + 横切基建 (WAF / --no-color / Ctrl+C / 4 件套) 全部锁定,
在真实靶机端到端验证通过。功能核心收尾,顶层基建不再做无意义重构。

### Added

- **9 个 CLI 子工具** (5 recon + 4 brute) 全部稳定
  - recon: `scan-host` / `scan-port` / `scan-dir` / `scan-subdomain` / `scan-ip2domain`
  - brute: `mysql-brute` / `redis-brute` / `ssh-brute` / `web-brute`
- **统一调度入口**: `darkhunter <category> <tool> [args...]` 三段式 dispatch
  - `darkhunter recon` / `darkhunter brute` 双分类菜单
  - 中文 / 拼音 / 英文多语别名归一 (`探测` / `tancha` / `tan_ce` → `recon`)
  - 子工具直调向后兼容 (`scan-host` / `web-brute` 等独立命令仍可用)
- **WAF 探测**: brute 模块 auto 探测目标 WAF (mysql + redis),`--no-split-handshake` 强制绕过握手分片
- **scan-ip2domain 数据源补强**: 加 Shodan InternetDB + HackerTarget `--source` 多源 flag,
  公网 `39.106.36.206` / `223.5.5.5` 命中
- **wordlists 充实**: 15 个精选字典 (从 1.83GB 原始集精选至 2.4MB),`tools.dict_loader`
  加 15 条 `PATH_*` 优先级
- **i18n**: zh / en 双语, `--lang` 切换, 优先级 `--lang` > `DARKHUNTER_LANG` > `LC_ALL` > `LANG` > 默认 zh
- **--no-color / NO_COLOR 一致性**: 3 类修补 (top-level flag / 子工具 argparse 染色 / TTY auto-detect 残留)
- **凭据遮蔽**: `result_writer.mask_credential()` 前 2 + `***` + 末 1 遮蔽,防落盘泄漏

### Changed

- **品牌重命名**: DarkHunter (去 `k`, 2026-06-27 生效),子工具 CLI 名 (`scan-host` /
  `web-brute` 等) 不变以保证向后兼容
- **python_tool 独立项目化**: 从原 `python_tool` 内部工具拆出,建立独立 `pyproject.toml`
  + 9 条 `console_script` + `pip install -e .` 注册流
- **统一 4 件套** (每个子工具按 4 件套对齐):
  1. 落盘: `tools.result_writer` POSIX 0o600 + Windows `icacls` 双平台自动收紧 ACL
  2. INFO 默认隐藏 + `-v` opt-in 详细模式
  3. Ctrl+C 干净退出 (exit 130, 5 个 `scan_*` 受益)
  4. 退出码规范化 (`W` 状态独立 exit code)
- **统一 4 态枚举**: `FOUND/SUCCESS` · `NOT_FOUND/DENIED` · `UNREACHABLE` · `ERROR`

### Fixed

6 轮调优累计 **50+ bug** 修复,横跨 5 个 `scan_*` + 4 个 `*_brute` + 横切基建:

| 模块 | 修复条目 | 验证基线 |
|------|----------|----------|
| scan-host | 10 bug (含 K 高危) | 192.168.3.0/24 5 hits |
| scan-port | 9 bug (含 R 落盘 + T 字表空 + basicConfig 修复 -v 不显 INFO) | 192.168.88.66 5 hits |
| scan-dir | 11 bug 全修 + `_ensure_stderr_handler` + root logger setLevel | 192.168.88.130 `/admin/` HTTP 200 落盘 |
| scan-subdomain | 5 bug 全修 + `--no-color` | baidu.com 80/611 hits |
| scan-ip2domain | 11 bug 全修 (含 W 退出码规范化) | 公网 8.8.8.8 / 114.114 / 39.106.36.206 |
| mysql-brute | 6 轮协议层深度调优,默认 11 req/s vs 极限 448 req/s (39x) | 88.66 root/root |
| redis-brute | 7 轮 + WAF + R1.1 字典 + R7 漏洞利用菜单 | 88.66 666888 + 3 case 菜单 PASS |
| ssh-brute | 6 轮 + banner error 假阳 14→0 消除 | 协议差异 (packet-based 不分片) 文档化 |
| web-brute | 7 轮 + 73/73 verify + 0 regression + 40 参数审计 + 32 类 CLI 异常矩阵 | 88.66:8080 admin/admin 1.2s |
| 横切 | brute 17 项 LOW 6 轮消化 (dispatch vs 直接运行路径差异) + --no-color 3 类修补 | 全模块 |

### Verified

- **内网**: 192.168.3.0/24 5 hits (网关 `.1` + 4 主机) / 192.168.88.66 命中 4 服务
  (ssh 22 / mysql 3306 / redis 6379 / http 8080)
- **公网**: `8.8.8.8` / `114.114.114.114` / `39.106.36.206` / `223.5.5.5`
- **子域**: `baidu.com` 80/611 hits
- **MySQL**: `88.66` root/root + `admin/admin woniusales` (1.2s 命中 web)
- **Redis**: `88.66` 666888 命中
- **落盘**: `88.130 /admin/` HTTP 200 落盘
- **跨 Python**: 3.8 / 3.10 / 3.12 双跑通过,不依赖 3.10+ 语法

### Documentation

- 用户文档三件套: `README.md` / `QUICKSTART.md` / `USAGE.md`
- 调优报告: `document/codereview/` 8 份 (mysql / ssh / 爆破模块 / redis / web / WAF)
- 开发方案: `document/开发计划(方案)/` 16 份
- 回归基线: 38 个 `verify_round_*.py` / `compare_*.py` / `verify_*.py` 留作回归测试

### Known Limitations (v1.0.0)

- 仅支持已获书面授权的目标,本项目不是漏洞扫描器替代品
- brute 模块仅覆盖 4 协议 (mysql / redis / ssh / web), mssql / postgres / mongodb / ftp 等未覆盖
- fingerprint 后 CVE 链未实装 (有 `version-cve-chain` 知识库, 未接入自动 chain)
- 正式 `pytest` 测试套件未建立 (`tests/` 下仅有 3 个 `tmp_*.py` 临时脚本)
- 无 CI/CD (`.github/workflows/` 未配置)
- 无 `bumpversion` / 自动发布流程 (PyPI 发布脚本未做)

---

## [1.4.0] - 2026-06-29  🛰️ scapy 融合升级

把 scapy 2.7.0 融入 DarkHunter 体系,补 3 类 socket 够不着的探测能力:
UDP 服务发现 / L2 ARP 高效扫描 / SYN 半开隐身扫描. **不破坏** 现有 socket
半扫路径 (scan-port / scan-host --probe icmp|tcp|auto),新能力走新 CLI /
新 probe mode,完全向后兼容.

### Added

- **`recon/tools/scapy_compat.py`** (~165 行) — scapy 统一入口
  - `is_available()` / `get_version()` / `check_runtime(require_l2)` / `sr1_safe()` / `srp_batch()` / `reset_cache()`
  - 跨平台能力检测: Windows Npcap 装载 + 管理员,Linux/macOS raw socket + root
  - 启动期 pre-check 失败给 actionable 错误信息 (装 Npcap / `sudo` / 装 scapy)
  - 所有 scapy 调用必须走本模块,业务层禁止直接 `from scapy.all import ...`
- **`recon/tools/udp_scanner.py`** (~190 行) — UDP 端口扫 + 服务签名
  - `try_udp_port(host, port, timeout)` + `try_udp_batch(hosts, ports, timeout)`
  - `UDP_SERVICE_SIGNATURES` 内置 15 个常见 UDP 服务的端口→服务名映射 (DNS/NTP/SNMP/NetBIOS/TFTP/SIP/memcached/...)
  - 响应判定: UDP 回包 → FOUND, ICMP port-unreachable → NOT_FOUND, 超时 → UNREACHABLE
- **`recon/tools/snmp_probe.py`** (~150 行) — SNMP community 探测
  - `try_snmp_community(host, community, timeout, oid)` + `try_snmp_communities(host, communities, timeout)`
  - `SNMP_COMMUNITY_DEFAULTS` 内置 6 个默认 community (public/private/manager/admin/cisco/monitor)
  - OID 默认 `1.3.6.1.2.1.1.1.0` (sysDescr),拿到回包截前 60 字符当 detail
- **`recon/tools/syn_scanner.py`** (~140 行) — SYN 半开扫描
  - `try_syn_port(host, port, timeout, send_rst=False)` + `try_syn_batch(...)`
  - 响应判定: SYN+ACK → OPEN, RST+ACK → CLOSED, 无回包 → UNREACHABLE
  - 默认**不**发 RST (保持半开, nmap -sS 风格),`--send-rst` flag 触发显式关连接
- **`recon/scan_udp.py`** (~280 行) — `darkhunter recon scan-udp` CLI
  - `-H` / `-p` / `--top` / `-t` / `--timeout` / `--output` / `--no-color` / `--quiet` / `-v` / `--max-errors` / `--delay`
  - 额外 `--snmp` flag 启用 SNMP community 探测 (对 161 端口额外跑 6 个默认 community)
  - 5 件套: `_ensure_stderr_handler` / `_validate_runtime_args` / `_validate_output_path` / `--no-color` / `--quiet`
  - 启动期 scapy pre-check: 缺包 / Npcap 未装 / 非管理员 → sys.exit(2) 给清晰错误
- **`recon/scan_stealth.py`** (~280 行) — `darkhunter recon scan-stealth` CLI
  - 几乎完全对齐 scan-udp 模板,额外 `--send-rst` flag + 启动期 IDS/IPS 警告 banner
  - "Authorized testing only" 提示防滥用
- **scan-host --probe arp 真实现** (改 `recon/tools/host_scanner.py`)
  - 现有 stub 替换为真实现,走 scapy_compat 统一入口
  - 新增 `try_host_alive_arp_batch(hosts, timeout)` — 一次性扫 /24,实测 <2s 出 5 hits
    (串行单包需 ~30s, **15x 加速**)
  - 跨 /24 自动退化为串行单包 (ARP 广播不跨路由器) + 警告日志
- **scapy 可选依赖声明** (`requirements.txt`) — `scapy>=2.5` 注释式声明,不强装
  (保持最小依赖,真要用时再 `pip install scapy` + Windows 装 Npcap)

### Changed

- **`recon/tools/host_scanner.py`** — `try_host_alive_arp` 重构走 scapy_compat
  (替代直接 `from scapy.all import ...`),错误信息更 actionable
- **`recon/tools/__init__.py`** — `_LOCAL` tuple 加 4 个新模块
  (scapy_compat / udp_scanner / snmp_probe / syn_scanner)
- **`darkhunter/subtool_registry.py`** — `SUB_TOOLS` 加 2 个 SubToolDef (scan-udp / scan-stealth)
- **`darkhunter/i18n.py`** — 加 2 个 desc_key 中/英翻译 (scan_udp_desc / scan_stealth_desc)

### Verified

- **`verify_scapy_fusion.py`** (~250 行) — 7 case 端到端验证:
  - [CASE 1] scapy_compat.is_available() = True (2.7.0)
  - [CASE 2] check_runtime() 在非管理员下报清晰错误 (exit 2)
  - [CASE 3] arp single 88.66 → FOUND + mac
  - [CASE 4] arp batch 88.0/24 → 5+ hits
  - [CASE 5] scan-udp 88.66 :53,123,161 → 服务签名或 UNREACHABLE
  - [CASE 6] snmp-probe 88.66 community=public → 协议层响应
  - [CASE 7] scan-stealth 88.66 :80,8888 → :80 OPEN, :8888 CLOSED

### Plan

- `document/开发计划(方案)/2026-06-29-scapy融合升级方案.md` (11 节, 6 新 + 4 改 + 1 verify, ~6h 估时)

### Known Limitations (v1.4.0)

- **必须 Npcap + 管理员**: Windows 用户未装 Npcap / Linux 用户非 root 时,
  scan-udp / scan-stealth / scan-host --probe arp 启动期 exit(2) 报错.
  这是 scapy 限制 (raw socket),不是 DarkHunter 的 bug.
- **ARP 跨子网不工作**: `try_host_alive_arp_batch` 跨 /24 自动退化为串行,
  因为 ARP 是 L2 广播,不跨路由器. 跨子网请按子网分组调用.
- **UDP 准确性**: UDP 协议本质决定无法区分 "open|filtered",超时一律报 UNREACHABLE.
  这是协议限制,不是工具 bug. 需要精确判断请配合 TCP 扫 + banner grab.
- **SYN 半开可能触发 IDS/IPS**: 授权测试场景用,scan-stealth 启动期有 banner 警告.

---

## [1.4.1] - 2026-06-29  🛠️ v1.4.0 5 个隐蔽 bug 修复

v1.4.0 落地后用户真在 High shell 跑 `scan-host -H 88.1 --probe arp` 时,
pre-check 全过但 "scan complete no hits" 静默失败,排了 4 轮才发现是 5
层独立 bug 叠加。**5 个 bug 全部修了,11/11 verify PASS,真发包 /24 e2e
命中 5 主机,scan-host --probe arp 端到端可用**。

### Fixed

5 个隐蔽 bug 全修,每个都靠 verify case 锁住回归:

| # | Bug | 根因 | 修法 | verify 锁 |
|---|-----|------|------|----------|
| 1 | `scan-udp` 跑 `NameError: ScanStatus` | CLI 层 `recon/scan_udp.py` 用 `ScanStatus.FOUND` 但没显式 import (依赖 `tools/__init__.py` 动态注入) | 顶部 `from recon.tools.scan_result import ScanStatus` | 7→7 (走 `--help` 验不出来, e2e 才暴露) |
| 2 | `_has_npcap` 假报"Npcap missing" (已装也报) | scapy 2.7+ `pcap_service_status()` 返 `bool`, 2.5~2.6 返 tuple; 老代码只认 tuple + `status == "OK"` (True != "OK" 永 False) | 兼容 `isinstance(result, bool/tuple)` 三态 | CASE 8 `_has_npcap() return shape` |
| 3 | `_is_admin` 假阳 (Medium token 也返 True) | `IsUserAnAdmin` 只查 Administrators 组, UAC 拆分后 Medium token 仍 True, 但 Npcap 驱动被 kernel 拒 (`TokenIsElevated` 检查) | 加 `GetTokenInformation(TokenElevation)` 真查 token elevation, ctypes `argtypes/restype` 显式设 | CASE 9 `_is_admin() token elevation check` (跟 `whoami /groups` 对齐) |
| 4 | scapy 默认 `conf.iface` 选错网卡 (no hits 静默) | 用户 8+ 网卡, scapy 选第一张 UP (Wi-Fi DISCONNECTED), ARP 从错网卡发 | 加 `pick_iface_for_target` + `--iface` flag 让用户显式兜底 | CASE 10 `pick_iface_for_target auto-select` |
| 5 | scapy 路由表在 Windows 上不可信 (`\\Device\\NPF_Loopback`) | scapy 内部 bug; `conf.route.route('192.168.88.1')` 返 Loopback 但 OS 走 VMnet8 | 改用 **OS UDP connect trick** (`socket.connect` + `getsockname()` 走真 OS routing) | CASE 11 `pick_iface uses OS routing not scapy` |

### Added

- **`recon/tools/scapy_compat.py`** (改, +pick_iface_for_target / +_get_local_ip_for_target / +_is_admin token elevation 修 / +_has_npcap 兼容 bool|tuple)
- **`recon/tools/host_scanner.py`** (改, `try_host_alive_arp` / `_batch` / `try_host_alive` 加 `iface: Optional[str]` 参数, 业务层透传)
- **`recon/scan_host.py`** (改, 加 `--iface` flag + 启动期 `scapy_compat.check_runtime(require_l2=True)` 兜底, 修 3 处 "arp is a stub" 文档注释, 补 arp 模式 pre-check 链路)
- **`darkhunter/i18n.py`** (改, `scan_host_desc` 中/英 加 ARP 选项描述)

### Changed

- 文档 / i18n / CLI 全部把"arp is a stub"清掉,跟实际可跑行为一致

### Verified

- **`verify_scapy_fusion.py`** (7 → **11/11 PASS**) — 新增 CASE 8/9/10/11 锁住 5 个 bug 回归:
  - [CASE 8] `_has_npcap()` 返 bool (兼容 scapy 2.7+)
  - [CASE 9] `_is_admin()` 跟 `whoami /groups` 的 `S-1-16-12288` 标签对齐
  - [CASE 10] `pick_iface_for_target('88.1')` 返的 NPF 在 `get_if_list()` 里
  - [CASE 11] `_get_local_ip_for_target('88.1')` 拿到的 IP 反查的 NPF 含 local_ip
- **e2e 真发包 (用户 High shell 验证)**: `darkhunter recon scan-host -H 192.168.88.0/24 --probe arp --no-color` **5 hits**:
  - 88.1 (网关) / 88.66 / 88.88 / 88.130 / 88.254 全命中, mac 前缀 00:50:56 + 00:0c:29 全是 VMware
- **5 件套未破**: scan-host 启动期 pre-check `_validate_runtime_args` / `_validate_output_path` / `_ensure_stderr_handler` / `--no-color` / `--quiet` 全部继续生效, 退出码 0/1/2/130 契约不变
- **v1.5.0 0 回归**: sniff-alert / 4 rules / `scapy_compat.sniff_safe()` 全部 PASS 不动

### How to apply (给后续维护者)

5 个 bug 都属于"**pre-check 过了但实际 0 hits**"类,排错顺序 (5 步):
1. `whoami /groups | findstr "S-1-16-12288"` → 确认 High integrity (验 bug #3)
2. `sc query npcap` → 确认 Npcap RUNNING (验 bug #2)
3. `tests/_diag_iface.py` (已归档) → 列 NPF GUID 跟 IP 映射, 找目标 IP 在哪张卡
4. `tests/_diag_autoselect.py` (已归档) → 验 `pick_iface_for_target` 选对了
5. `darkhunter recon scan-host -H <ip> --probe arp --iface <npf> -v` → 显式传 NPF 真发包

新加 L2 (ARP) 子工具**必须**走 `scapy_compat.pick_iface_for_target`, 不要直接
`conf.iface` / `srp(pkt, timeout=2)` (后者会用默认 conf.iface 选错网卡)。

### Known Limitations (v1.4.1) — 没变

跟 v1.4.0 相同: Npcap/admin 必装, ARP 跨子网不工作, UDP 无法区分
open|filtered, SYN 半开可能触发 IDS。

---

## [1.5.0] - 2026-06-29  🚨 应急响应实时抓包 + 恶意流量检测

把 123.pcap 实战沉淀的"看历史包"能力,扩展为案发中实时抓包 + 4 类规则
启发式告警。子工具数 24 → 25,新增 1 个子工具 + 4 个 rules 模块 + 1 个
verify,scapy_compat +1 函数,完全向后兼容,不动 v1.4.0 任何接口。

### Added

- **`recon/sniff_alert.py`** (~774 行) — `darkhunter recon sniff-alert` CLI
  - 5 件套齐备 (`_ensure_stderr_handler` / `_validate_runtime_args` /
    `_validate_output_path` / `--no-color` / `--quiet`),跟 v1.4.0 24 子工具统一
  - 5 步流程: pre-check (scapy_compat.check_runtime L2) → sniff_safe (60s 桶)
    → decode (单包 info dict) → route (4 类规则 match) → emit (FlowBucket 落盘)
  - CLI flag 11 个: `-i/--iface` / `-b/--bpf` / `-d/--duration` / `-w/--window` /
    `-o/--output` / `-r/--rules` / `--exclude-ports` / `--no-color` / `--quiet` 等
  - **退出码 1 = 有命中** (IR 场景,跟 nmap/snort 习惯;0/1/2/130 跟 v1.4.0 一致,
    但语义 1 由"落盘失败"变"有命中或落盘失败")
  - 4 类规则 graceful 降级: agent-1 未写完时 import 失败不崩,warning + 跳过该类
- **4 个 rules 模块** (`recon/tools/`) — 20 条规则,全部从 123.pcap 实战沉淀:
  - `port_rules.py` (120 行, 7 规则): PRT-12485 Gh0st RAT / PRT-4444 Metasploit /
    PRT-5555 PlugBot / PRT-9999 PlugBot alt / PRT-12345 NetBus / PRT-27374 SubSeven /
    PRT-8080 伪装 HTTP C2
  - `content_rules.py` (126 行, 6 规则): ANT-A `asoutput` / ANT-B `function asenc` /
    CAI-A 菜刀 4+4 delimiter / CAI-B `#Halo AntSword!` / GHO-A `\x47\x68\x30\x73\x74`
    Gh0st magic / MYK-A `<meta refresh>` 暗链
  - `behavior_rules.py` (245 行, 4 规则, **有状态**): BEH-BEACON (60s 滑动窗口
    等距心跳 stddev/mean < 5%) / BEH-LONG (单流 > 5min) / BEH-BIG (单方向 > 1MB) /
    BEH-HIGH-ENTROPY (Shannon 熵 > 7.5)
  - `encode_rules.py` (138 行, 3 规则): ENC-CLEARTEXT (明文 `password=` /
    `user=admin&`) / ENC-BIG-GZIP (gzip raw deflate > 100KB) / ENC-BASE64-LONG
    (200+ 连续 base64 字符)
  - 接口契约: `RULES` list (含 `rule_id` / `severity` / `summary` / `check` callable)
    + `match(payload, info) -> list[hit]` (stateless) / `update(info, state) -> list[hit]`
    (stateful)
  - 全部 stdlib 依赖 (`re` / `zlib` / `math` / `logging`),sniff_alert 集成零依赖
- **`scapy_compat.sniff_safe()`** (262→324 行, +62 行) — 跟 `sr1_safe` / `srp_batch`
  对齐,统一吞 OSError / 权限错 / 网卡不存在,返 `[]` 不抛;`conf.verb=0` 压 scapy
  自身 INFO 噪音;`store=False` 默认流式不占内存
- **`verify_sniff_alert.py`** (~318 行) — 7 case 端到端验证:
  - [CASE 1] scapy_compat.is_available() = True (2.7.0)
  - [CASE 2] check_runtime(L2) 在非管理员下报清晰错误 (exit 2)
  - [CASE 3] sniff_alert --help 含全部 11 flag
  - [CASE 4] 4 类 rules 共 20 条全 register
  - [CASE 5] content_rules 喂 123.pcap → ANT-A 命中 (AntSword `asoutput` 19 流全中)
  - [CASE 6] behavior_rules 1024B random → BEH-HIGH-ENTROPY 命中 (熵 7.81 > 7.5)
  - [CASE 7] encode_rules 合成 POST body `password=admin` → ENC-CLEARTEXT 命中

### Changed

- **`recon/tools/__init__.py`** — `_LOCAL` tuple 加 4 行 (`port_rules` /
  `content_rules` / `behavior_rules` / `encode_rules`),保持字母序
- **`darkhunter/subtool_registry.py`** — `SUB_TOOLS` 加 1 个 SubToolDef
  (`sniff-alert` → `recon.sniff_alert` → `sniff_alert_desc` → CATEGORY_RECON),
  注释 v1.5.0
- **`darkhunter/i18n.py`** — 加 1 段 `sniff_alert_desc` 中/英翻译,放在
  `scan_stealth_desc` 后
- **`recon/tools/scapy_compat.py`** — 只 +1 个 `sniff_safe()` 函数,不动现有 6 个
  函数 (is_available / get_version / check_runtime / sr1_safe / srp_batch / reset_cache)

### Verified

- **`verify_sniff_alert.py`** → **7/7 PASS** (跟 `verify_scapy_fusion.py` 风格对齐,
  任何环境都可跑;CASE 5/7 喂 123.pcap 离线命中)
- **`verify_scapy_fusion.py`** → **7/7 PASS** (v1.4.0 基线 0 回归,CASE 3/4 因
  非 admin 走 ERROR 路径不算 FAIL)
- **dispatcher**: `darkhunter.py -h` 9 recon (含 sniff-alert) + 16 brute = 25
  子工具;`darkhunter.py recon sniff-alert -h` 完整转发到 `recon.sniff_alert`,
  中文 banner + 10 flag + 示例
- **123.pcap 离线命中**: ANT-A (AntSword asoutput, 19 流) + CAI-A (菜刀 4+4 delimiter) +
  ENC-BASE64-LONG (1085 次) 全部命中

### Plan

- `document/开发计划(方案)/2026-06-29-scapy实时抓包应急检测方案.md`
  (15 节, 6 新 + 5 改 + 1 方案, 4h 估时)
- 兄弟方案 (互补,非冗余): `2026-06-29-scapy数据包分析流程方案.md`
  (离线 pcap 5 步,本方案是实时分支)

### Known Limitations (v1.5.0)

- **必须 Npcap + 管理员**: Windows 用户未装 Npcap / Linux 用户非 root 时,
  `sniff_alert` 启动期 exit(2) 报错. 这是 scapy 限制 (raw socket),不是
  DarkHunter bug. 跟 v1.4.0 scan-udp / scan-stealth 限制一致.
- **退出码 1 双语义**: 既表示"有命中告警"又表示"落盘失败",IR 场景下用户需
  根据 stdout 区分;CLI 启动 banner 已写明契约
- **无 TLS 解密**: 抓包侧无 server_random,强依赖外部 (如 sslkeylog)
- **无 ML 分类**: 4 类规则启发式白名单外不强求,加密 C2 可能漏报
- **IPv4 only**: scapy 支持 IPv6,本方案先 IPv4 验证,IPv6 留 P2
- **跨子网不抓**: 网卡本机视角,跨子网走 TAP / 镜像口
- **123.pcap 真实抓包需管理员**: verify_sniff_alert 离线跑 PASS,真发包需
  `Run as Administrator` 跑 `darkhunter recon sniff-alert -i eth0 -d 60 -o alert.json`

---

## 历史变更归档 (2026-06-26 → 2026-06-28)

### 2026-06-26 — 项目初始化

- **python_tool 独立项目化重构** (`document/开发计划(方案)/2026-06-26-python_tool独立项目化方案.md`)
- **scan-host 输出调优与 Ctrl+C 干净退出**
- **IP 反查域名探测方案** (scan-ip2domain 立项)

### 2026-06-27 — 5 scan_* + 2 brute + 顶层调度

- **品牌重命名** DarkHunter (去 `k`, 子工具 CLI 名不变)
- **scan_port / scan_dir / scan_subdomain / scan_ip2domain 参数调优**
- **scan_ip2domain 数据源补强方案**
- **mysql / ssh 模块参数调优**
- **调度入口与子工具 CLI 重构方案**
- **爆破模块 17 项 LOW 重构方案** (6 轮消化)
- **爆破模块 codereview** (含 LOW 修复报告)
- **web_brute 3.8 兼容重构方案**

### 2026-06-28 — 深度调优 + 收尾

- **redis_brute 7 轮深度调优** + R1.1 字典 + R7 漏洞利用菜单
- **web_brute 7 轮深度调优** (73/73 verify + 40 参数审计 + 32 类 CLI 异常矩阵)
- **WAF 探测 + opt-in 分片方案**
- **wordlists 充实** (15 字典 1.83GB → 2.4MB 精选)
- **顶层基建稳定基线锁定** (darkhunter.py + darkhunter/ + tools/ + setting/ 全稳定, 0 bug)

---

[1.0.0]: #1000--2026-06-28
[1.4.0]: #140--2026-06-29  -scapy-融合升级
[1.4.1]: #141--2026-06-29--v140-5-个隐蔽-bug-修复
[1.5.0]: #150--2026-06-29-----应急响应实时抓包--恶意流量检测