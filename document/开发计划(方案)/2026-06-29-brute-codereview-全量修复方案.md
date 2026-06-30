# 2026-06-29 brute 模块 codereview 全量修复方案 (P0 + P1 + P2)

> 依据:`document/codereview/2026-06-29-brute-codereview.md`(43 文件 / ~700KB, 9 CONFIRMED + 3 PLAUSIBLE + X5 新发现 82 处空 except)。
> 约束:全局约束 §1(写方案)/§2(subagent ≥3 文件)/§3(开发原则)/§6(日志不记录敏感)/§7(异常禁止吞)/§9(最终交付) +
> 本项目规范 §1.3(finally logger.debug)/§2.4(mask_credential 钉盘)/§2.5(4 态语义)/§3.1(Python 兼容)。
> **本次范围:用户已确认全量(P0+P1+P2),含 X5。**

## 一、背景与目标

brute 模块经 6 轮 tuning + Phase 1 内网爆破 + recon 跨审,2026-06-29 brute codereview(7 subagent + 6 verifier)发现:

| 严重度 | 数量 | 类别 |
|--------|------|------|
| HIGH | 4 | H1 mongo SCRAM / H2 deser 默认武器化 / H3 web 凭据 stdout 明文 / H4 success-redirect 死代码 |
| MEDIUM | 5 | M1 NO_COLOR 14 文件 / M2 save_result 8 文件 / M3 print 39 处 / M4 Phase 1 6 ship 未落地 / M5 web_* 落盘无 mask |
| PLAUSIBLE | 3 | L1 credential_pool 横移 / P1 mysql precheck_port / P2 redis 横移 username |
| 新发现 X-pattern | 1 | X5 bare except Exception 26 文件 82 处 |

**修复前复核结论**(主 Agent 串行 grep + Read 抽样):
- 4 HIGH + 5 MEDIUM + X5 共 **10 项** verbatim 验证存在;
- L1 / P1 / P2 PLAUSIBLE:凭据 / 协议细节,**修改需 1-vote verify + 真服务端回归**。

**目标**:消除协议层真 0% 命中(SCRAM)、默认 RCE 出站触发(deser)、stdout 凭据明文泄露(web mask)、X-pattern 跨文件落地(NO_COLOR / save_result / print / except),并按 4 件套 + RFC 5802 §6 + 字节级 verify 收尾,跟 recon codereview 33/35 修一致 closure。

**不在本方案范围**:
- recon 模块(2026-06-29 已 33/35 修完,见 [[project-recon-codereview-2026-06-29]]);
- 顶层基建(darkhunter.py / darkhunter/ / tools/ / setting/,见 [[project-top-infra-baseline]] 基线 v3);
- brute 之外子项目(recon / sniff-alert / scan-udp 等);
- 7 个未深审的全局约束条文(§3.3 / §3.6 / §4 / 本项目 §3.2 / §1.2 等,留作 codereview 下一轮)。

## 二、修复清单(按文件归组)

### 组 CORE-1(跨文件 pattern,主 Agent 串行收尾)

| 文件 | 改动 |
|------|------|
| `tools/result_writer.py` | 已 re-raise OSError(recon X1 落地),**brute 8 CLI 调用点补 try/except**(M2);`mask_credential` 在落盘路径已正确,只在 web_utils.py:196 stdout + web_* 落盘缺(M3/M5)。**本组主 Agent 不改,只确认 baseline OK**。 |
| `setting/color.py` | `env_disables_color()` 已 non-empty 判定(recon X3 落地),`cprint()` 已 GBK 兜底(recon X4 落地)。brute 14 CLI / 2 argparse / 39 print 调用点改走这俩(M1+M3)。**本组主 Agent 不改,只确认 baseline OK**。 |
| `brute/tools/brute_runner.py:148-154` | `print(result.error_msg)` → `print(mask_password_in_msg(result.error_msg))` 通用兜底(H3 fallback)。 |
| `brute/tools/brute_runner.py:134` | `except Exception: pass` → `except Exception as e: logger.debug(f"on_result 回调失败: {type(e).__name__}: {e}")`(X5 HIGH 全空)。 |

### 组 A(P0-H1 mongo SCRAM)— 1 subagent

| ID | 文件:行 | 改动 |
|----|---------|------|
| H1 | `brute/tools/mongodb_utils.py:246` | `_build_auth_message(client_first_bare, server_first, client_final_without_proof)` = `b",".join([client_first_bare, server_first, client_final_without_proof])`;客户端状态机存 `_server_first_message`(原始 server-first 字节,含 `r=,s=,i=`)。验证矩阵加 `verify_test_mongodb_scram_rfc5802.py`:RFC 5802 §6 例子字节级比对 + AuthMessage 字符串完全一致。 |

### 组 B(P0-H2 deser --exploit off)— 1 subagent

| ID | 文件:行 | 改动 |
|----|---------|------|
| H2-A | `wordlists/deser_payloads.txt` | **拆分**:71 条 ysoserial payload 移到 `wordlists/deser_exploits.txt`(头部加 `# ⚠️ DESTRUCTIVE` + 注释);`wordlists/deser_payloads.txt` 留无害 marker(JdbcRowSet 探测占位、`{"@type":"java.lang.Class"}`、触发前后无副作用的探测型 payload,~20 条)。 |
| H2-B | `brute/web_vuln_scan.py` argparse | 加 `--exploit {off,on}` flag,**默认 off**。`detect_deser` 走 `deser_payloads.txt` 默认;`--exploit on` 才走 `deser_exploits.txt` + WARNING banner(强制用户看见)。`--dry-run-exploit` 行为保持不变(本来走的是 marker 命中后**用户**手动确认)。 |

### 组 C(P0-H3+H4 web_utils)— 1 subagent

| ID | 文件:行 | 改动 |
|----|---------|------|
| H3 | `brute/tools/web_utils.py:196` | `密码: {password}` → `密码: {mask_credential(password)}`(跟 redis_utils.py:160 / web_brute.py:835 同款)。 |
| H3-FB | `brute/tools/brute_runner.py:154` | `print(result.error_msg)` → `print(mask_password_in_msg(result.error_msg))` 通用兜底(防止后续子工具忘加 mask)。 |
| H4 | `brute/tools/web_utils.py:182` | `_judge` 函数检测 `--success-redirect` 命中**自动**把 `follow_redirects` 设为 False;help 文案明确「隐式 --no-follow-redirect」。`web_brute.py:806` 跟着改:`_validate_runtime_args` 检测 `success_redirect` 非空时,`follow_redirects=False` 强制。 |

### 组 D(P1-M1+M2+M3 X-pattern 全员 batch)— 1 subagent

| ID | 文件数 | 改动 |
|----|--------|------|
| M1 | 14 CLI + 2 argparse | 全部 `os.environ.get('NO_COLOR') is not None` → `from setting.color import env_disables_color; env_disables_color()`(recon X3 同源,brute 是唯一遗留)。 |
| M2 | 8 CLI unwrapped | `save_result(...)` 包 `try: ... except OSError as e: logger.error(f"落盘失败: {e}"); sys.exit(1)`(对齐 1=落盘失败契约)。 |
| M3 | 8 文件 39 处 | `print(...)` → `from setting.color import cprint; cprint(...)`。**`brute/tools/__init__.py:172` 顶层 print 优先改 logger.warning**(避免 module load 期 GBK 抛错 → 所有 brute CLI 启动崩)。 |

**14 CLI NO_COLOR 位置**(`brute/brute_reuse.py:394` / `brute/web_brute.py:671` / `brute/redis_brute.py:414` / `brute/ftp_brute.py:266` / `brute/ssh_brute.py:142` / `brute/snmp_brute.py:193` / `brute/mongodb_brute.py:239` / `brute/smb_brute.py:264` / `brute/telnet_brute.py:236` / `brute/mssql_brute.py:276` / `brute/mysql_brute.py:233` / `brute/vnc_brute.py:221` / `brute/postgres_brute.py:240` / `brute/rdp_brute.py:229`)。

**8 CLI save_result unwrapped**(`brute/mysql_brute.py:269` / `brute/mongodb_brute.py:270` / `brute/mssql_brute.py:308` / `brute/postgres_brute.py:271` / `brute/rdp_brute.py:268` / `brute/smb_brute.py:306` / `brute/ssh_brute.py:183` / `brute/vnc_brute.py:253`)。

**8 文件 39 print 热点**(`brute/redis_brute.py:459-462` / `brute/web_brute.py:846-852` / `brute/ssh_tools.py` 多处 / `brute/tools/waf_detect.py:230-235` / `brute/tools/brute_runner.py` / `brute/tools/__init__.py:172` / `brute/brute_reuse.py:549` / `brute/ssh_brute.py` 1 处)。

### 组 E(P1-M4 Phase 1 6 ship)— 1 subagent

| ID | 文件:行 | 改动 |
|----|---------|------|
| M4-A-001 | `brute/tools/mssql_utils.py:102` | 删 `struct.pack(">BBHHHH", ...)` 6 字段=12 字节错 pack(verifier verbatim)。 |
| M4-A-002 | `brute/tools/mssql_utils.py:177-188` | 删 `var_users = var` / `var_passwords = ...` / `var_data_end = var_change` 8 个 dead 赋值。 |
| M4-A-003 | `brute/tools/mongodb_utils.py:50-52` | 删 `_bson_int32` placeholder 函数。 |
| M4-A-004 | `brute/tools/mongodb_utils.py:112` | `_parse_op_msg_response` dict init 加 `"done": False` key,单消息 `done` 分支可达。 |
| M4-B-007 | `brute/tools/smb_utils.py:103` | `except Exception: pass` → `except Exception as e: logger.debug(f"listShares 失败: {type(e).__name__}: {e}")`(§1.3 标准模板)。 |
| M4-C-002 | `brute/tools/telnet_utils.py:201-205` | 误归 DENIED → LoginStatus.ERROR(协议层异常,不计入 found,计入 error_count 触发停)。`brute/telnet_brute.py` 调用点同步。 |

### 组 F(P1-M5 web_* 落盘)— 1 subagent

| ID | 文件:行 | 改动 |
|----|---------|------|
| M5-A | `brute/web_vuln_scan.py` 默认 `--output` | `f"./web_vuln_scan_{host}_{ts}.jsonl"` → `f"./results/web_vuln_scan_{host}_{ts}.jsonl"`;落盘前对 headers / body / sessionid / token 走 `mask_credential` 遮蔽。 |
| M5-B | `brute/web_waf_bypass.py:147/791` | 同上,默认落 `./results/`;headers + body + sessionid 走 mask_credential。 |
| M5-C | `brute/web_vuln_scan.py:683` | `sys.stdout.write(banner)` → `cprint(banner)`(GBK 兜底)。 |

### 组 G(P1-X5 except Exception 26 文件 82 处)— 1 subagent

| 类别 | 文件数 | 标准模板 |
|------|--------|----------|
| HIGH 全空(pass) | 16 文件 proxy_89ip / smb_utils / rdp_utils / vnc_utils / ssh_tools / ftp_utils / mysql_raw_client / web_brute / vnc_brute / rdp_brute / smb_brute / brute_reuse / bypass_mutator / shiro_utils / brute_runner / mssql_brute | `except Exception as e: logger.debug(f"<ctx>: {type(e).__name__}: {e}")`(§1.3 标准模板)。 |
| MEDIUM catch 有 logger 但不归类 | 10 文件 web_brute / ssh_brute / mysql_brute 等 | `except Exception as e: logger.error(f"未分类异常: {type(e).__name__}: {e}"); return LoginResult(status=LoginStatus.ERROR, ...)`(§2.5 4 态语义)。 |
| 业务层 LoginStatus 归类 | 协议层 mongodb / mssql / smb / telnet 等 | 主协议异常走 `except <SpecificException> as e: return LoginResult(status=LoginStatus.ERROR)`;`except Exception` 只做兜底。 |

**82 处逐行模板**:主 Agent 串行生成 PER-FILE 模板,subagent 批量 apply。

### 组 H(P2-L1 + P1 + P2)— 1 subagent

| ID | 文件:行 | 改动 |
|----|---------|------|
| L1 | `brute/tools/credential_pool.py:99-127` | `load_creds_from_file` 检测到密码含 `***` mask 时,**拒绝**纳入 brute-reuse 横移(返 `None` 或 raise `MaskedCredentialError`),gate 函数 `check_unmasked_password(p)` 统一调用点。`brute_reuse.py` 调用点 try/except skip。 |
| P1 | `brute/mysql_brute.py:151-156` | `precheck_port` 双调去重:第二次调用前先看第一次结果(如第一次 UNREACHABLE,第二次不必重;反之亦然)。跟 ssh_brute.py:73 单调 1 次对齐。 |
| P2 | `brute/redis_brute.py` 横移 username | brute-reuse 横移产物中 `username=None` 时,redis 单密码认证用 `AUTH pass` 协议格式(6.x 之前 default);跟 redis_brute 直跑命中行为对齐。 |

## 三、复用点(§3.2)

- `setting/color.py:cprint`(UnicodeEncodeError 兜底)— M3 / M5-C
- `setting/color.py:env_disables_color`(no-color.org)— M1
- `tools/result_writer.save_result`(0600/icacls,已 re-raise OSError)— M2 / M5
- `tools/result_writer.mask_credential`(前 2 + `***` + 末 1)— H3 / M5
- `brute/tools/login_result.py` LoginStatus 4 态(SUCCESS/DENIED/UNREACHABLE/ERROR)— X5 业务层归类
- `brute/tools/web_utils._judge` 已有 success_string / success_status / success_redirect 三分支 — H4 沿用结构
- `wordlists/deser_payloads.txt` 既有 71 条 ysoserial — H2 拆分保留

## 四、约束自检(§3.7/§9)

| 检查项 | 范围 | 验证方式 |
|--------|------|----------|
| 空指针 / 资源泄露 | H1 SCRAM state machine / H4 follow_redirects / X5 except | py_compile + 真靶机 e2e |
| 重复代码 | M1+M2+M3 batch | grep `'os.environ.get'.*NO_COLOR\|save_result\|print('` 反例归 0 |
| 符合项目规范 | H2 拆分遵循 §3.3 importlib / §3.2 urllib3 兼容 / §1.3 except 模板 / §2.4 mask | 单点 grep + Edit 一致 |
| 跨 Python 兼容 | `from __future__ import annotations` 已 54 文件 OK | H1 / H4 改动不引入 PEP 604 |
| 退出码契约(0/1/2/130) | M2 + brute_runner | e2e 落盘失败 `exit 1` / 参数错 `exit 2` |
| 凭据 / token 落盘无明文 | H3 stdout / M5 落盘 / L1 横移 gate | grep `mask_credential` 覆盖所有落盘点 |
| 是否可提交 | P0-P2 全过 | `verify_brute_codereview_p0p1p2.py` 回归 |

## 五、Subagent 拆分与执行顺序

per 全局 §2 / `feedback-use-subagents-for-multi-file`(≥3 文件 / ≥2 模块 → fork) +
`project-darkhunter-subagent-strategy`(3-agent 并行 + 主 agent 串行收尾)。

### Batch 1:P0(3 subagent 并行)— 协议层 + 武器化防御 + web 凭据

| Subagent | 范围 | 文件数 | 输出 |
|----------|------|--------|------|
| A | H1 mongo SCRAM 重写 + RFC verify | 2(mongodb_utils.py + 新 verify 脚本) | py_compile PASS + verify_test_mongodb_scram_rfc5802.py PASS |
| B | H2 deser --exploit off + wordlist 拆分 | 2(web_vuln_scan.py + wordlists/deser_payloads.txt → 拆 2) | argparse --exploit off/on + WARNING banner + 默认走 marker |
| C | H3+H4 web mask + success-redirect 隐式 no-follow | 3(web_utils.py + brute_runner.py + web_brute.py) | mask_password_in_msg 通用兜底 + _judge success-redirect 自动 follow_redirects=False |

### Batch 2:P1(3 subagent 并行)— 跨文件 X-pattern + Phase 1 ship + web 落盘

| Subagent | 范围 | 文件数 | 输出 |
|----------|------|--------|------|
| D | M1+M2+M3 X-pattern 全员 batch | 16 CLI + 8 文件(去重后 ~16 文件) | grep 反例归 0 + 11 CLI -h / -h --no-color / 输出 / Ctrl+C e2e |
| E | M4 Phase 1 6 ship | 4(mssql_utils + mongodb_utils + smb_utils + telnet_utils)+ 1 调用点(telnet_brute) | grep `'var_users = var\|struct.pack(">BBHHHH"'\|'_bson_int32\|"done": False'\|except Exception: pass.*# B-007\|return LoginStatus.DENIED.*# C-002` 反例归 0 |
| F | M5 web_* 落盘 mask + cprint | 2(web_vuln_scan.py + web_waf_bypass.py) | 默认 CWD → ./results/ + mask_credential 落盘 + cprint banner |

### Batch 3:X5(1 subagent)— 26 文件 82 处

| Subagent | 范围 | 输出 |
|----------|------|------|
| G | X5 except Exception 批量修 | 26 文件 82 处 grep `except Exception: pass$` / `except Exception: *$` → 全替换;LoginStatus 业务层归类(10 文件)逐处审 |

### Batch 4:P2(1 subagent)— PLAUSIBLE 3 项

| Subagent | 范围 | 输出 |
|----------|------|------|
| H | L1 + P1 + P2 | credential_pool 横移 unmask gate + mysql precheck_port 去重 + redis 横移 username 兼容 |

### 主 Agent 串行收尾

1. **方案文档本文件落盘**(本任务,Step 0)
2. **跨文件 pattern baseline 确认**(`setting/color.py` / `tools/result_writer.py` 已就位,只确认)
3. **subagent 调度**:Batch 1 / 2 / 3 / 4 串行 dispatch,Batch 内部并行(3+3+1+1 = 8 subagent)
4. **冲突消解**:H1+H2+H3+H4 都改 web_utils / web_vuln_scan / mongodb_utils — subagent B/C/A 不冲突(各改不同行);X5 G 与 D/M3 重叠(同一文件多处改),X5 在 D 之后跑
5. **verify 矩阵**:`verify_brute_codereview_p0p1p2.py` — py_compile 38 文件 + 11 CLI -h + 真靶机 e2e(88.66 mongo if running / web_vuln_scan 无害 marker / web_brute success-redirect / redis_brute mask)
6. **memory 更新**:`project-brute-codereview-2026-06-29.md` 状态行 → 全量修复落地,记录 verify PASS / rollback 路径

## 六、Verify 矩阵(回归基线)

| 维度 | 验证 |
|------|------|
| py_compile | 38 文件全过 `python -m py_compile brute/{*.py,tools/*.py}` |
| 4 件套 | 11 CLI `-h / -V / --no-color / Ctrl+C` 输出符合预期 |
| exit code | 0=OK / 1=落盘失败(M2 触发)/ 2=参数错 / 130=Ctrl+C |
| RFC 5802 §6 | `verify_test_mongodb_scram_rfc5802.py` PASS(字节级) |
| 无害 marker | `web_vuln_scan.py -T http://127.0.0.1:8080/test --vuln-type deser` 不出 LDAP/进程执行类 payload;`--exploit on` 才出 ysoserial + WARNING |
| mask 兜底 | `web_brute --success-string Welcome` 命中 → stdout 无明文 password / 落盘文件 grep `password` 无明文 / `mask_credential` 包裹 |
| success-redirect | `web_brute --success-redirect /dashboard` 自动 follow_redirects=False / Spring 表单 302 → /dashboard 命中 |
| except 模板 | `grep -rn 'except Exception: pass$' brute/` 归 0 |
| NO_COLOR | `NO_COLOR=1 python brute/X.py -h` 不染 ANSI 码(grep `\x1b\[` 归 0) |
| save_result | `chmod 000 ./results/test.jsonl` 后跑 → exit 1 + stderr 落盘失败 |
| L1 gate | `credential_pool.py` 加载 `admin:66***8` 抛 `MaskedCredentialError` / brute-reuse skip 不横移 |
| P1 precheck | `mysql_brute.py` 单进程只调 `precheck_port` 1 次(strace 或 mock verify) |
| P2 redis | `brute_reuse.py` 横移 redis 命中后 `username=None` → 走 `AUTH pass` 协议 |

## 七、Rollback 策略

- 不 git commit 中间产物(保持 dirty worktree,跟 recon codereview 修复一致)
- 每 subagent 完成后输出 diff summary,主 Agent 汇总到本方案文档末(追加 `<delta>` 段)
- 任何 HIGH 验证失败 → 立即停止该 batch,review 源码,不留 dirty
- 不删 wordlists/deser_payloads.txt 旧内容(只移动到 deser_exploits.txt),git revert 可回

## 八、风险与说明

- **H1 mongo 改协议层风险**: 88.66 没跑 mongodb,**没真服务端 verify**;只能 RFC 5802 §6 字节级 + 历史 mongodb 文档(>=3.0 spec 兼容)。归 ERROR 风险: 真服务端拒识 → 单条 ERROR 触发 stop → 比 0% 命中更显眼。
- **H2 deser 默认 off 风险**: 用户跑 `web_vuln_scan` 默认**不再直接 RCE**,需要 `--exploit on` 显式。help banner 提醒。
- **X5 82 处 batch 风险**: 改 LOG 输出格式可能干扰 grep verify;每个文件改完单独 grep 验证。
- **L1 横移 gate 风险**: 误伤凭据字典里 `66***8` 这种 pattern(理论上不应有,但 `***` 是 mask_credential 输出)。需在 credential_pool.py:99-127 检测逻辑上 `re.search(r'\*+', line)` 严格。

## 九、关联

- 主 codereview 报告:[[document/codereview/2026-06-29-brute-codereview.md]]
- recon codereview 修复(对照,33/35 已 ship):[[document/开发计划(方案)/2026-06-29-recon-codereview修复方案.md]]
- Phase 1 codereview(M4 ship 落地):[[document/codereview/2026-06-29-Phase1-codereview.md]]
- memory 基线:[[project-brute-codereview-2026-06-29]] [[project-top-infra-baseline]] [[feedback-use-subagents-for-multi-file]]