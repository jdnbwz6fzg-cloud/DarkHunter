# 2026-06-29 brute 模块代码审查报告

> **范围**: `D:\Woniu\DarkHunter\brute\` 完整 brute 模块 (11 个 CLI + 32 个 tools 子模块, 共 ~700KB Python)
> **排除**: 各 tuning memory 已修过的 bug (`project-brute-low-17-tuning` / `project-mysql-tuning` / `project-ssh-tuning` / `project-web-tuning` / `project-redis-tuning` / `project-brute-reuse-tuning` / `project-phase1-internal-bruteforce`)
> **方法**: 7 个独立 subagent 并行审查 (3 correctness + 3 cleanup/altitude + 1 cross-cutting) + 6 个 1-vote verifier (含 RFC 5802 校验)
> **重点对照**:
> - recon 模块 codereview (2026-06-29, X1/X3/X4 在 brute 的覆盖情况)
> - Phase 1 codereview (2026-06-29, "已 ship" 修复的落地状态)
> - 早期 brute codereview (2026-06-27, 4 CLI + 13 tools)

---

## 一、关键结论 (TL;DR)

| 维度 | 数字 |
|------|------|
| 审查文件 | 43 (`brute/` + `brute/tools/` 共 16 CLI + 27 tools) |
| 新发现 bug 总数 (跨文件去重后) | **9 CONFIRMED + 3 PLAUSIBLE** |
| HIGH 严重度 | **4 (CONFIRMED, 含 1 个协议层必坏 bug + 1 个真实 RCE 武器化默认发包 + 2 个 HIGH X-pattern)** |
| MEDIUM 严重度 | **4 (含 3 个 HIGH X-pattern 等价 cross-cutting)** |
| LOW 严重度 | 1 + 3 PLAUSIBLE |
| 项目级 cross-cutting pattern (跨 brute 影响 ≥8 文件) | **3 个 (X3 NO_COLOR / X1 save_result / X4 print), 跟 recon 完全同源** |
| Phase 1 codereview 公告 "已 ship" 但实际**未落地**的修复 | **6 项 (A-001 / A-002 / A-003 / A-004 / B-007 / C-002)** |
| 建议修复优先级 | P0 (mongo SCRAM + deser gate + web_utils mask) → P1 (3 个 X-pattern) → P2 (Phase 1 6 项落地) |

**最严重的发现 (一句话)**: `mongodb_utils.py:246` 的 SCRAM-SHA-1 AuthMessage 构造违反 RFC 5802 §6, 丢掉 `s=<salt>,i=<iter>` 字段 → 所有真 MongoDB 3.0+/4.x/5.x brute 命中全部假阳漏报, 等于 `mongodb_brute` 子工具整个对真靶机 0% 命中率。

**第二大发现**: `wordlists/deser_payloads.txt` 装载 71+ 条 ysoserial 类 RCE payload (java.lang.Runtime/exec, JNDI ldap://, XStream ProcessBuilder), `web_vuln_scan.py` 没有 `--exploit`/`--no-exploit`/`--risk`/`--level`/`--safe-mode` 任何开关, 默认直接把武器化 payload 打到用户 `-T` 目标 — 真实出站 RCE 触发链。

**第三大发现**: recon codereview (2026-06-29) 修过的 3 个 X-pattern (NO_COLOR / save_result OSError / print UnicodeEncodeError), brute 模块一个都没接住, **14 / 8 / 8 个文件**仍踩坑 — 是 recon 报告里明写的"唯一已知遗留"。

---

## 二、HIGH 严重度 bug (4 项)

### H1. `mongodb_utils.py:246` SCRAM-SHA-1 AuthMessage 违反 RFC 5802 §6 — 整个 mongodb_brute 对真靶机 0% 命中 ⭐⭐⭐⭐⭐

**Bug**: `_build_auth_message` (或等价函数) 在 line 246 拼成 `f"{client_first_bare},r={server_nonce},{client_final_without_proof}"`, 直接丢弃 server-first 中的 `s=<salt>,i=<iter>` 段。RFC 5802 §6 要求 AuthMessage = client-first-bare + "," + server-first-message (含完整 `r=...,s=...,i=...`) + "," + client-final-without-proof。丢失 `s=` / `i=` 段 → ClientSignature HMAC 输入错 → 服务端验证永远失败。

**触发场景**: 任何内网 MongoDB 3.0+/4.x/5.x 部署, 跑 `mongodb_brute.py -H 192.168.88.66 -U admin -P correct_pass`, admin/correct_pass 凭据正确, 但工具判 DENIED, 主循环无任何 ERROR 警告, 用户以为是字典不全 / --no-split-handshake 漏配。

**为什么 6 轮调优没抓到这个**: memory `project-mysql-tuning` / `project-redis-tuning` / `project-web-tuning` 全是运行时 verify + WAF opt-in + 退出码规范化, 没人在字节层 / RFC 层 fuzz 过协议组装。Phase 1 codereview (2026-06-29) 仅跑了 `verify_phase1_smoke.py` (9 工具 × 4 维), 没碰真 MongoDB 服务端。

**修复方向**:
```python
# 正确实现 (RFC 5802 §6):
def _build_auth_message(client_first_bare: bytes, server_first: bytes, client_final_without_proof: bytes) -> bytes:
    return client_first_bare + b"," + server_first + b"," + client_final_without_proof

# 不要手工拼 server_first, 直接存服务端原始响应 (含 r=, s=, i=)
self._server_first_message = server_resp_payload  # b"r=...,s=...,i=..."
auth_message = _build_auth_message(client_first_bare, self._server_first_message, client_final_without_proof)
client_signature = hmac.new(salted_password, auth_message, hashlib.sha1).digest()
```

**Cross-cutting**: 这是 Phase 1 加的协议层, 不影响老 5 brute。Verify 矩阵加 `test_mongodb_scram_rfc5802.py`, 复刻 RFC 5802 §6 例子验证 AuthMessage 字节级一致。

---

### H2. `wordlists/deser_payloads.txt` 默认无 gate 直接发真实 ysoserial RCE payload ⭐⭐⭐⭐⭐

**Bug**: `deser_payloads.txt` (v1.2.0 加, 71+ 条) 装载 ysoserial-class 真实武器化 payload:

```
# line 8: JdbcRowSetImpl JNDI ldap://127.0.0.1:1389/exp
# line 9: BasicDataSource JNDI ldap://127.0.0.1:1389/exp
# line 39: java.lang.Runtime/exec(['id'])
# line 42: SnakeYAML ProcessBuilder
# line 45: XStream dynamic-proxy → ProcessBuilder id
# line 54: OGNL Runtime getRuntime().exec('id')
# line 57: Fastjson ProcessBuilder
# line 58: java.lang.Runtime/exec
# line 59: JdbcRowSetImpl + JNDI
# line 65: XMLDecoder → Runtime.exec
# line 68: GroovyShell → Runtime.exec
```

`web_vuln_scan.py` argparse 完全没有任何 `--exploit` / `--no-exploit` / `--risk` / `--level` / `--safe-mode` 开关 (Grep 验证 0 命中)。`--vuln-type` 默认 `"all"`, `--dry-run` 默认 False (`action="store_true"`)。`detect_deser()` 无内部 gating, 每条 payload 走 `_send()` 原样发出。

**触发场景**:
- `python brute/web_vuln_scan.py -T http://target/api --vuln-type deser` → target 是 Fastjson 1.2.24/1.2.48 → 服务端执行 `id` → RCE
- `python brute/web_vuln_scan.py -T http://target/jndi` → service 端 JNDI 出站 LDAP 反连 `127.0.0.1:1389/exp` → 攻击者 LDAP 服务器下发 Reference → 远程 Factory 加载 → RCE

**对比**: 跟 `mysql_brute` / `redis_brute` / `web_brute` 不同 — 这三个子工具**只**做密码穷举 (无副作用), 仅在命中后**才**有可选项 (`--dry-run-exploit` 等) 进入 RCE 阶段。`web_vuln_scan` **直接默认进 RCE**。

**修复方向**:
- **方案 A (推荐)**: 加 `--exploit off` / `--exploit on` 旗标, 默认 `off`。`--exploit off` 时 `detect_deser` 只发**无害 marker** (e.g. `{"@type":"java.lang.Class","val":"java.lang.String"}`), `verify_deser_exploit` 在 `--exploit on` 显式开启后才走 ysoserial payload。
- **方案 B**: 把 `deser_payloads.txt` 拆成 `deser_markers.txt` (无害探测) + `deser_exploits.txt` (武器化), `detect_deser` 默认加载 marker, 仅 `--verify-exploit` 才加载 exploit。
- **方案 C (临时)**: 在 wordlist 第一行加 `# ⚠️ DESTRUCTIVE — 必须 --exploit on 才发` 注释 + `web_vuln_scan.py:229` argparse `--vuln-type deser` 时打 WARNING + 提示。

**合规**: 任何不显式确认就发武器化 payload 的工具, 在内网安全维护场景下属于事故风险。Nuclei / sqlmap 都用 `--risk` / `--level` / `risk=1..3` 渐进, DarkHunter 不能更激进。

---

### H3. `web_utils.py:196` web 命中密码 stdout 明文泄露 — 跟 mask_credential 约束冲突 ⭐⭐⭐⭐

**Bug**:

```python
# D:\Woniu\DarkHunter\brute\tools\web_utils.py:196 (verifier 验证 verbatim)
msg = f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {password}"
return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
```

`LoginResult.error_msg` 内嵌明文 password。`brute_runner.py:148-154` 对 SUCCESS 直接 `logger.info(result.error_msg)` + `print(result.error_msg)`, 无 `mask_credential` 包裹。

**对比**:
- `brute/tools/redis_utils.py:160`: `f"[+] {host}:{port} 存在弱口令!密码: {mask_credential(password)}"` ✅
- `brute/redis_brute.py:451`: `f"{host}:{port} 密码: {mask_credential(pwd)}"` ✅ (落盘)
- `brute/web_brute.py:835`: `mask_credential(p)` ✅ (落盘)
- `brute/tools/web_utils.py:196`: ❌ 明文 password → stdout

**触发场景**: `web_brute -H target --port 8080 --path /login --success-string Welcome -u admin -p P@ssw0rd` 命中 → stdout 第一行 `[+] http://target:8080/login 存在弱口令! 用户名: admin | 密码: P@ssw0rd` (明文) → `python web_brute.py ... > hit.txt` 落盘文件含明文密码 → CI 日志 / 共享终端 / container stdout / 日志聚合服务全部拿到明文凭据。

**为什么 2026-06-27 codereview H1 没抓到这个**: 早期 codereview 只看了 mysql / ssh / redis 的 `password in error_msg`, web 是新加的 6 优先级判定分支 (`_judge` 在 1.0.0+ 加)。Phase 1 codereview 范围不含 web_*_tuning 之后改动。

**修复方向**:
```python
# web_utils.py:196
from tools.result_writer import mask_credential
msg = f"[+] {host}:{port} 存在弱口令! 用户名: {user} | 密码: {mask_credential(password)}"
```

**Cross-cutting**: 同时检查 `brute_runner.py:154 print(result.error_msg)`, 改成 `print(mask_password_in_msg(result.error_msg))` 通用兜底 — 任何后续子工具忘加 mask, 通用层兜得住。

---

### H4. `web_utils.py:182` `--success-redirect` 在 follow_redirects=True (默认) 下死代码 ⭐⭐⭐⭐

**Bug**:

```python
# web_utils.py:182 (verifier 验证 verbatim)
if not follow_redirects and 300 <= status < 400:
    loc = resp_headers.get("Location", "") or resp_headers.get("location", "")
    if success_redirect and not any(x in loc for x in success_redirect_excludes):
        msg = f"[+] {host}:{port} 命中(user={user},302→{loc})"
        return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
```

`if not follow_redirects` 在 `follow_redirects=True` 时短路, urllib3 自动跟 30x 到 200, 30x 状态码**永远不进入判定分支**。默认 `follow_redirects=True` (`web_brute.py:806` `follow_redirects = not args.no_follow_redirect`)。

**web_brute.py:341 help 文案**: `"30x 跳转到非登录页视为成功(M1:需配合 --no-follow-redirect 使用;默认 deny by default)"` — 用户必须**两个 flag 都传**才生效, 但 help 只提一次。

**触发场景**: Spring Security / Django / Flask / 几乎所有现代 SaaS 登录表单都是 POST 凭据 → 302 → /dashboard 或 /home。跑 `web_brute --success-redirect` (不加 `--no-follow-redirect`) → urllib3 自动跟随到 200 → `_judge` 走 `success_status=200` 分支, 无 `--success-string` 就 DENIED → 漏报所有这类目标。

**修复方向**:
- **方案 A**: 用户传 `--success-redirect` 自动隐式 `follow_redirects=False` (`_validate_runtime_args` 检查)
- **方案 B**: `--success-redirect` 不允许跟 default `follow_redirects=True` 同时传, argparse 启动时报错
- **方案 C**: 加一个新的 `--no-follow-redirect-302` (302 → / 跳转目标 vs 30x → 跟随, 区分), 复杂

**推荐方案 A**, 改动最小, 对用户最友好。

---

## 三、MEDIUM 严重度 (3 项 X-pattern, 跨 8-14 个文件)

### M1. X3 `os.environ.get('NO_COLOR') is not None` 在 14 个 brute CLI 仍 inline ⭐⭐⭐⭐

**Bug**: 跟 recon 报告 X3 同源, recon 已统一到 `setting/color.py:env_disables_color()` (no-color.org 规范, 非空才关色), **brute 全员未接住**。

**14 个文件位置** (verifier 实测):
```
brute_reuse.py:394          web_brute.py:671         redis_brute.py:414
ftp_brute.py:266            ssh_brute.py:142         snmp_brute.py:193
mongodb_brute.py:239        smb_brute.py:264         telnet_brute.py:236
mssql_brute.py:276          mysql_brute.py:233       vnc_brute.py:221
postgres_brute.py:240       rdp_brute.py:229
```
另有 2 处 argparse default:
```
web_vuln_scan.py:258        web_waf_bypass.py:218
```

**修复方向**: 单点改 `setting/color.py:env_disables_color()` 已存在, brute 各处把 `os.environ.get('NO_COLOR') is not None` 改为 `from setting.color import env_disables_color; env_disables_color()`, 一处改 16 处同步收口。

---

### M2. X1 `save_result` OSError 在 8 个 brute CLI 无 try/except 兜底 ⭐⭐⭐⭐

**Bug**: `tools/result_writer.py:65-81` 已 re-raise OSError (recon H1/X1 已修), 但 brute **8 个 CLI 调用点**没包 `try: save_result except OSError: sys.exit(1)`。

**8 个 unwrapped 文件位置** (verifier 实测):
```
mysql_brute.py:269      mongodb_brute.py:270     mssql_brute.py:308
postgres_brute.py:271   rdp_brute.py:268         smb_brute.py:306
ssh_brute.py:183        vnc_brute.py:253
```
**8 个已正确 wrap** (基准, 给其他未覆盖的做参考):
```
brute_reuse.py:616   ftp_brute.py:305    redis_brute.py:450   snmp_brute.py:225
telnet_brute.py:267  web_brute.py:831    web_vuln_scan.py:639 web_waf_bypass.py:676
```

**修复方向**: 每个 unwrapped 调用点包 `try: save_result(args.output, ...) except OSError as e: logger.error(f'落盘失败: {e}'); sys.exit(1)`, 跟项目 '0=OK / 1=落盘失败 / 2=参数错 / 130=Ctrl+C' 契约对齐。**Cross-cutting**: 一处模板定下来所有 unwrapped 一致粘贴。

---

### M3. X4 39 处 bare `print()` 无 UnicodeEncodeError 兜底 ⭐⭐⭐⭐

**Bug**: 跟 recon H2/X4 同源, recon 已统一 `setting/color.py:cprint()` (含 `try/except UnicodeEncodeError: ...` 兜底, GBK PowerShell 也能 print), **brute 8 个文件 39 处 print 全部裸打印**。

**热点位置** (verifier 实测):
```
redis_brute.py:459-462       (--dry-run-exploit 4 prints, 含 →/中文/特殊字符)
web_brute.py:846-852         (--dry-run-exploit 7 prints, 含中文操作建议)
ssh_tools.py 多处            (banner / WAF 提示)
waf_detect.py:230-235        (WAF 判定 6 prints, 含中文 '不明确')
brute_runner.py 1 处         (启动 banner)
__init__.py 1 处             (topo sort 警告, line 172 — module load 期 print 触发崩 import!)
brute_reuse.py:549           (logger.info 命中行, 走 stderr 也可能撞 GBK)
ssh_brute.py 1 处            (banner)
```

**触发场景**: Windows 11 CN GBK PowerShell 跑 `web_brute --dry-run-exploit` (命中打印 URL/user/操作建议带 `：(` 等 GBK 编码不出的字符) → UnicodeEncodeError → 爆破进程崩 → traceback → 用户以为是工具 bug, 实际命中已发生 (creds 已 accumulate)。

**修复方向**: 全部 print() 替换为 `from setting.color import cprint; cprint(...)`, 一致走 cprint 的 GBK fallback。`__init__.py:172` 顶层 print **优先**改 logger.warning (避免 module load 期 GBK 抛错 → 所有 brute CLI 启动崩)。

---

## 四、MEDIUM (1 项 — 跨文件 Phase 1 fix 落地审计)

### M4. Phase 1 codereview "已 ship" 6 项修复实际**未落地** ⭐⭐⭐

**Bug**: 2026-06-29 Phase1 codereview (`document/codereview/2026-06-29-Phase1-codereview.md` §二 2.1 HIGH) 列出 7 项, "已 ship" 标注。1-vote verifier 实测源码后确认 **6 项未落地**:

| codereview ID | 文件:行 | 描述 | 落地状态 |
|---|---|---|---|
| **A-001** | `mssql_utils.py:102` | `struct.pack(">BBHHHH", ...)` 6 字段=12 字节 错 pack 应删 | ❌ 行 102 仍存在 (verifier verbatim quote) |
| **A-002** | `mssql_utils.py:177-188` | dead `var_users = var` / `var_passwords = var_users + _ucs2(user)` / ... / `var_data_end = var_change` 8 个赋值应删 | ❌ 全部仍存在 (lines 177-188 verbatim quote) |
| **A-003** | `mongodb_utils.py:50-52` | `_bson_int32` placeholder 函数应删 | ❌ 仍存在, `def _bson_int32(v: int) -> bytes: return b"\x10" + b"\x00" * 1` |
| **A-004** | `mongodb_utils.py:112` | `_parse_op_msg_response` dict 应加 `done` key | ❌ dict init 仍 `{"ok": None, "errmsg": None, "conversationId": None, "payload": None}`, 缺 `done` → `sasl_start_resp.get("done")` 永远 None → 单消息 `done` 分支不可达 |
| **B-007** | `smb_utils.py:103` | `except Exception: pass` 应改 `logger.debug(f'listShares 失败: ...')` | ❌ 仍 `except Exception: pass` (B-001 codereview 未补) |
| **C-002** | `telnet_utils.py:201-205` | 应改 LoginStatus.ERROR (不是 DENIED) | ❌ 仍返 LoginStatus.DENIED, error_msg 同原 |

**为什么会出现 doc-vs-code 不一致**: Phase 1 codereview 写"已 ship"是基于"调优方案文档落地" + "9/9 smoke PASS", smoke 矩阵只测 `direct -h / dispatch / deadport` 3 维静态校验, 不测字节层 (A-001/A-002/A-004 协议层) / 不测真 ysoserial 服务端触发 (A-003 是 placeholder, 不真影响) / 不测 telnet 假死 30% (C-002 是分类语义) / 不测 SMB Win XP 旧版本 (B-007 是无 debug log).

**修复方向**: 6 项逐一 ship, 跟 codereview §二 2.1 列出的"修复方法"原样执行。**架构层面**: 下次 codereview 文档落地必须走 `verify_<round>.py` 实测源码 + 灰盒 fuzz 至少 1 项关键 bug, 而不是 smoke-only 验证。

---

## 五、MEDIUM (1 项)

### M5. `web_vuln_scan.py` + `web_waf_bypass.py` 落盘内容无 mask_credential / 敏感字段明文 ⭐⭐⭐

**Bug**: 两个工具默认 `--output` 未传时, 自动落 `CWD/web_{vuln_scan|waf_bypass}_{host}_{ts}.jsonl`:
- `web_waf_bypass.py:147/791`: 写 `headers` dict 含 X-Forwarded-For / 攻击者 IP / `body` 含 `--params` / `--path` / `sessionid` token 全明文
- `web_vuln_scan.py:683`: `sys.stdout.write banner` 含 target URL/path, 无 UnicodeEncodeError 兜底 → Windows GBK 抛错

CWD 默认 Windows ACL 给 `BUILTIN\Users:(R)` 可读, 跟 `mask_credential` 强约束冲突。

**修复方向**: 
- 默认 `--output` 时改 `--output ./results/<host>_<ts>.jsonl` + `mask_credential` wrap sessionid / token
- `sys.stdout.write banner` 改 `setting/color.py:cprint()`

---

## 六、LOW + PLAUSIBLE

| ID | 文件 | 描述 | 状态 |
|----|------|------|------|
| L1 | `credential_pool.py:99-127` | `load_creds_from_file` 识别 password 含 `***` 后**直接传给 brute-reuse 横移**当真密码用, 但 mask 后字符串 '66***8' 100% 失败, 浪费 N 次 SSH 尝试 + 触发 fail2ban | PLAUSIBLE (未 1-vote verify, infra finder 论据强但需实测横移端) |
| P1 | `mysql_brute.py:151-156` | `precheck_port` 连续调 2 次, 第二次可能因瞬时网络抖动覆盖第一次结果 | PLAUSIBLE (mysql+ssh finder 报告, 跟 ssh_brute.py:73 只调 1 次不一致) |
| P2 | `redis_brute.py` (横移 username) | brute-reuse 强制 username=cred.username, redis 单密码认证默认 username=None, 6.x 之前 AUTH user pass 拒识, 横移 0 命中 (vs redis_brute 直跑命中) | PLAUSIBLE (brute_reuse finder, redis 协议细节) |

---

## 七、排除项 (避免重复报告)

- `project-brute-low-17-tuning.md` 6 轮 17 LOW 修过的 bug (重复代码下沉 / 性能 / docstring / 安全加固)
- `project-mysql-tuning.md` 6 轮 + 4 配置基线 + `--no-split-handshake` 34x 加速 (mysql_raw_client.py 已被确认协议层字节级正确 — H-1 candidate REFUTED)
- `project-ssh-tuning.md` 6 轮 + banner error 假阳 14→0 消除
- `project-redis-tuning.md` 7 轮 + WAF + RedisProtocolMismatchError 子类化
- `project-web-tuning.md` 7 轮 + 73/73 verify + 88.66:8080 e2e
- `project-brute-reuse-tuning.md` 17/17 verify (但 credential_pool 横移真密码隐患**未在 verify 矩阵** — L1)
- `project-phase1-internal-bruteforce.md` 9/9 smoke + 0 回归 (smoke-only 视角落地状态, **不覆盖字节层 + RFC + 真服务端** — M4 全部例外项)
- `project-recon-codereview-2026-06-29.md` recon 8 文件 37 bug (X1/X3/X4 同样的 cross-cutting pattern)

---

## 八、修复 ROI 排序

| 排名 | 改动 | 影响范围 | 难度 | 推荐立即做? |
|------|------|----------|------|-------------|
| 1 | H1 mongodb_utils SCRAM AuthMessage 按 RFC 5802 §6 重写 | mongodb_brute 整工具从 0% 变 ~100% 命中 | 中 (RFC 知识 + 单点) | ✅ |
| 2 | H2 web_vuln_scan `--exploit off` 默认 + `detect_deser` 发无害 marker | 内网 RCE 触发事故防御 | 小 (argparse + 词表拆分) | ✅ |
| 3 | H3 web_utils.py:196 `mask_credential(password)` + brute_runner.py:154 通用兜底 | web_brute stdout 凭据泄露 | 5 分钟 | ✅ |
| 4 | H4 web_utils `--success-redirect` 自动隐式 `follow_redirects=False` | web_brute Spring 表单命中 | 5 分钟 | ✅ |
| 5 | M1 X3 brute 14 文件改 `env_disables_color()` 单点 + 16 处替换 | brute 颜色正确性 + no-color.org 规范 | 10 分钟 | ✅ |
| 6 | M2 X1 brute 8 文件 `save_result try/except OSError` 模板复制粘贴 | 落盘错退出码契约 | 10 分钟 | ✅ |
| 7 | M3 X4 brute 8 文件 39 处 print → cprint | GBK Windows print crash | 15 分钟 | ✅ |
| 8 | M4 Phase 1 6 修复 ship (A-001/A-002/A-003/A-004/B-007/C-002) | 文档-代码一致性 | 30 分钟 | 排期 (要求 Phase 1.1) |
| 9 | M5 web_vuln_scan/web_waf_bypass 默认 CWD 落盘 mask + cprint banner | CWD 文件 + GBK print | 20 分钟 | ✅ |
| 10 | L1 credential_pool masked 拒绝横移 (改 `check_unmasked_password` gate) | brute-reuse 横移有效性 | 30 分钟 | 排期 |

---

## 九、已知 OK 的部分 (主动验证)

- 4 件套 (--verbose/--quiet/--no-color/-h) 16 个 CLI 全部齐备 ✅
- Ctrl+C 干净退出 (exit 130) — `brute_runner.run_brute` 外层捕获 + dispatcher 双层 ✅
- LoginStatus 4 态 (SUCCESS/DENIED/UNREACHABLE/ERROR) 协议层统一 ✅
- `mask_credential` redis_utils / web_brute 落盘 / ssh_tools / mysql_brute / brute_reuse 全部正确 (除 web_utils.py:196 stdout 路径漏) ✅
- dispatch 路径 (`darkhunter.py brute X`) + 直接 `python brute/X.py` 兼容 — `brute/tools/__init__.py` sys.path inject 模式 (per project-brute-low-17-tuning memory) ✅
- Slaver probe / 漏洞利用菜单的 redis `RedisProtocolMismatchError` 子类分类 ✅
- `mysql_raw_client.py` salt 截断 — **REFUTED** (MySQL spec 决定性, `[:20]` 行为正确) ✅
- Phase 1 集成层契约 (subtool_registry / i18n / _LOCAL / PATH_* / .gitignore / requirements.txt) 9/9 ✅
- 协议层 stdlib 优先 (mssql/postgres/mongo/snmp/ftp/telnet 全 stdlib, smb/rdp/vnc 用第三方但缺包 graceful) ✅
- `WAF opt-in 分片` mysql/redis 实测生效, Phase 1 A-101 (mssql/postgres/mongo 协议层未透传) 留 P1 不在本次审查范围

---

## 十、与 recon codereview 的关系

| 维度 | recon 报告 | brute 报告 (本) |
|------|-----------|----------------|
| 审查范围 | 8 文件 | 43 文件 |
| 新发现 bug | 37 (5 HIGH + 17 MEDIUM + 15 LOW) | 9 CONFIRMED + 3 PLAUSIBLE |
| X-pattern 个数 | 4 | **3 (X1/X3/X4 同源), X2 cross-cutting 暂未波及 brute** |
| X-pattern 一致性 | recon 9 文件已修, brute 30+ 文件未修 | 一致 — brute 是唯一已知遗留 |
| H2 high 同源 (print UnicodeEncodeError) | recon common.py:154 已修 | brute 39 处 print 仍裸 |

**结论**: brute 跟 recon 共享 `tools/result_writer.py` (X1) + `setting/color.py:env_disables_color()` (X3) + `setting/color.py:cprint()` (X4) 三个单点, **brute 当前是 X-pattern 的最大遗留市场**。修一处全局获益, ROI 极高。

---

## 十一、Phase 1 codereview 落地差异

Phase 1 codereview (2026-06-29) 报告说 "9/9 smoke PASS, 0 regression, 7 HIGH 已 ship, 集成层 100% 对齐"。本次 brute codereview 的 1-vote verify 结果:

- smoke-only 视角 ✓ (9 工具 4 维静态校验 OK)
- 字节级 (A-001 mssql PRELOGIN struct.pack, A-002 死代码) ✗ (verifier 引源码 verbatim)
- RFC 5802 §6 (B SCRAM AuthMessage) ✗ (新发现, 未在 Phase 1 codereview)
- 真服务端触发 (A-003 _bson_int32 / A-004 done key) ✗ (placeholder + 不可达分支, 没真触发路径)
- 真服务端触发 (B-001 RDP 关键词匹配 / B-002 明文密码 / B-008 cb.error_msg dead) 未实测 RDP / SMB 真服务端
- 假死语义 (C-001 SNMP 假阳 / C-002 telnet 误归 DENIED) ✗ (verifier 引源码确认 DENIED 仍存在)
- Wordlist 武器化 (deser_payloads.txt) ✗ (Phase 1 报告未提及, 新发现)

**教训**: smoke test 不替代 verify, 大词表的字典 + 协议层 bytes 必须有 `verify_<round>.py` 字节级 + RFC 级 + 真服务端级测试。下次 Phase 1.x / Phase 2 codereview 落地必须扩 verify 维度。

---

报告生成于 2026-06-29, 审查方法: 7 个独立 subagent 并行 (3 correctness + 3 cleanup/altitude + 1 cross-cutting infra) + 6 个 1-vote verifier + 跨文件去重。
下次 brute 模块审查建议在 H1-H4 + M1-M5 修复后, 同时 verify 矩阵必须包括 RFC 5802 / 字节级协议 / 真服务端触发 3 维。

---

## 十二、约束映射表 (每 finding 对照全局约束 §/本项目 §)

> **方法论诚实声明**: 本报告主要审查依据是 **recon codereview** (2026-06-29) + **Phase 1 codereview** (2026-06-29), 全局约束 `C:\Users\何俊儒\.claude\claude开发约束.md` (9 节) + 本项目约束 `D:\Woniu\DarkHunter\document\开发规范(本项目).md` (5 节) **仅作为背景参考, 没有逐条用约束作 review rubric**。补充自查 (§十三) 暴露了原报告漏掉的 X5 pattern。
> **教训**: 大型 codereview 必须先用约束文档作 lens, 否则会漏掉 §7 / §1.3 这类"沉默杀手"项目级 pattern。

| Finding | 全局约束违反 | 本项目约束违反 |
|---------|--------------|-----------------|
| **H1 mongodb SCRAM** | §3.1 理解需求 (RFC 5802 §6 未读) / §3.7 自检 "是否符合项目规范" | §2.5 状态机 — 服务端真返协议错应归 ERROR 但代码无分类路径导致 DENIED 假阳 |
| **H2 deser 默认武器化** | §1 实施方案 (类 RCE 改动需方案, 未做) / §3.7 自检 / §9 最终交付 | §3.1 (RFC 不足) / 隐式 §3.7 "是否符合项目规范" (默认发武器化应明文禁止) |
| **H3 web_utils stdout 明文 password** | **§6 日志规范 §6.1 "不记录敏感信息 (密码、Token、身份证、银行卡等)"** (直接违反) | **§2.4 输出/钉盘 "业务敏感字段 (密码/token) 走 result_writer.mask_credential() 遮蔽"** (直接违反) |
| **H4 --success-redirect 死代码** | §3.7 自检 "是否影响其他模块" + §3.4 统一风格 (help 跟实际不一致) | 无直接约束对应, 是 help 文档失守 |
| **M1 X3 NO_COLOR 14 inline** | **§3.2 优先复用** (env_disables_color() 已存在未复用) / §3.4 统一风格 | 无直接对应 |
| **M2 X1 save_result 8 unwrapped** | §3.7 自检 "是否影响其他模块" / §9 最终交付 "是否存在潜在风险" | **§2.4 save_result + mask_credential** 契约失守 (退出码 1 = 落盘失败 失守) |
| **M3 X4 print 39 处无 GBK 兜底** | **§3.2 优先复用** (cprint() 已存在未复用) / §3.4 统一风格 | 无直接对应 |
| **M4 Phase 1 fix 6 项未 ship** | **§1 实施方案管理** (方案-代码一致性未跟踪) / **§9 最终交付 "是否可以提交代码"** (文档 ship 与源码不一致, **不可以直接提交**) | §2.5 状态机 4 态语义保持 |
| **M5 web_* 落盘无 mask + GBK print** | **§6.1 不记录敏感信息** (headers/body 含 sessionid) / **§3.2 优先复用** (cprint 未复用) | **§2.4 mask_credential** (直接违反) |
| **X5 新发现 except:pass 82 处** | **§7 异常处理 — 禁止直接吞掉异常** (直接违反) + **§3.7 自检 "资源泄露/并发/异常"** | **§1.3 finally 块禁止空 catch** (扩展: 项目约定 "logger.debug 而非空 except", 82 处违反) |
| **L1 credential_pool masked 横移 PLAUSIBLE** | §3.7 自检 / §9 最终交付 (横移有效性未自检) | §2.4 mask_credential 衍生 (mask 后字符串不应再喂密码协议) |
| **P1 mysql_brute precheck_port 双调 PLAUSIBLE** | **§5 代码质量 "消除重复代码"** / **§3.4 统一风格** | 无直接对应 |
| **P2 redis 横移 username PLAUSIBLE** | §3.7 自检 | §2.5 状态机 (横移产物 LoginResult shape 一致) |

**约束违反密集度**: HIGH 集中在 §6 日志 + §3.2 复用 + §7 异常 三大块。每条都对应规范条文, 印证 brace 模块长期未用约束作 review rubric。

---

## 十三、补充自查 (X5 新发现 — 来自约束导向扫描)

> **触发**: §7 "禁止直接吞掉异常" + §1.3 "finally 块禁止空 catch" + §1.3 "logger.debug 而非空 except" 三条联合 grep `^except Exception:` 在 `D:\Woniu\DarkHunter\brute\` 上, 实测:

```
$ grep -rn '^[[:space:]]*except Exception' brute/ -P | wc -l
82
$ grep -rln '^[[:space:]]*except Exception' brute/
brute/brute_reuse.py:9
brute/mongodb_brute.py:1
brute/mssql_brute.py:1
brute/mysql_brute.py:1
brute/postgres_brute.py:1
brute/rdp_brute.py:2
brute/redis_brute.py:2
brute/smb_brute.py:3
brute/ssh_brute.py:1
brute/vnc_brute.py:2
brute/web_brute.py:2
brute/web_vuln_scan.py:5
brute/web_waf_bypass.py:6
brute/tools/brute_runner.py:4
brute/tools/bypass_mutator.py:5
brute/tools/ftp_utils.py:3
brute/tools/mysql_raw_client.py:2
brute/tools/proxy_89ip.py:3
brute/tools/rdp_utils.py:2
brute/tools/redis_utils.py:8
brute/tools/shiro_utils.py:2
brute/tools/smb_utils.py:5
brute/tools/ssh_tools.py:6
brute/tools/vnc_utils.py:3
brute/tools/web_autodetect.py:2
brute/tools/web_client.py:1
(共 26 文件 / 82 处)
```

### X5. bare `except Exception:` 全员散落 — 82 处 / 26 文件 ⭐⭐⭐⭐

**Bug**: brute 全员 26 个文件里有 82 处 `except Exception:` catch 块。其中相当部分直接 `pass` (空 catch) 或只做无诊断 logger.error/logging.debug 后吞掉, **违反 §7"禁止直接吞掉异常" + §1.3"finally 块禁止空 catch + 用 logger.debug 而非空 except"**。

**代表位置** (按 violation 严重度):
```
HIGH 全空 (直接吞, 无 logger 痕迹):
- proxy_89ip.py:67-69  (裸三级 try/finally 嵌套, 4 行 pass)
- smb_utils.py:103-104 + 136-137 (B-007 已知 + 新 1 处)
- rdp_utils.py:171-172  (B-001 codereview 范围)
- vnc_utils.py:276-277
- ssh_tools.py:106-107 + 168 + 181
- ftp_utils.py:109-110 + 111 + 115-116 (C-006 已知)
- mysql_raw_client.py:234 + 414 (协议层异常吞错)
- web_brute.py:126-127
- vnc_brute.py:112-113 + 225-226
- rdp_brute.py:123-124 + 233-234
- smb_brute.py:123-124 + 268-269
- brute_reuse.py:284-285 + 398-399
- bypass_mutator.py:231 + 250 + 267 + 360 + 410 (5 处, v1.3.0 waf_bypass 的 mutation 里)
- shiro_utils.py:133 + 157
- brute_runner.py:134 (M2 已知 on_result 回调吞错)

MEDIUM catch 内有 logger (但不分类, 全归 "一般异常"):
- ssh_brute.py 等 30+ 处 catch 内只 logger.error/logging.warning 但不归 LoginStatus, 不计入 error_count 也不入 found
```

**触发场景** (示意):
- `vnc_utils.py:276-277` `except Exception: pass` 完全静默吞错 → 用户看到 VNC 命中但后面所有操作失败 (sspi 协商 / cmd 注入), 不知道哪里炸了
- `shiro_utils.py:133 + 157` 反序列化异常吞掉 → 探测工具啥都不打, 用户以为是网络问题
- `bypass_mutator.py:231 + 250 + 267 + 360 + 410` (5 处, 是 mutation worker 内) → waf_bypass 的 generate_variants 失败被吞 → fallback 不一致, 用户看到 --mode aggressive 但实际变异数 = basic

**为什么不属于 M2 (save_result OSError 8 文件)** 而是新 pattern: M2 是 **写入失败** 的吞错, X5 是 **业务异常** 的吞错, 类型不同但**违反同一条约束 (§7)**。X5 是 M2 的超集 / 项目级 pattern。

**修复方向**:
```python
# A) 不允许的空 except (B-007 / 大量 tools/):
except Exception as e:
    logger.debug(f"<context>: {type(e).__name__}: {e}")  # §1.3 标准模板

# B) 但 LoginStatus 4 态要求业务层必须归类:
except <SpecificException> as e:
    return LoginResult(status=LoginStatus.ERROR, ...)  # 协议层路径
# 然后 except Exception 是兜底, 至少:
except Exception as e:
    logger.error(f"未分类异常: {type(e).__name__}: {e}")
    return LoginResult(status=LoginStatus.ERROR, ...)  # 默认归 ERROR (计入 error_count)
```

**Cross-cutting 与 ROI**: 一处 lint 规则 (`except.*: pass$` 自动 ignore, 至少要求 logger.debug) + 一次 grep-then-Edit 全员 batch, 82 处一次修完。

---

## 十四、未受本次审查覆盖的约束条文 (透明度)

> 老实列出来, 后续轮次补:

| 约束条文 | 主题 | 本次是否审 |
|---------|------|-----------|
| 全局 §1 实施方案管理 | 重要改动需方案 | **审了** (H1/H2/M4 都建议先出方案) |
| 全局 §2 subagent | ≥3 文件改需 subagent | **审了** (本次就是 7 subagent) |
| 全局 §3.1 理解需求 | 改前读现有实现 | **审了** (调优 memory 排除已修) |
| 全局 §3.2 优先复用 | 复用已有能力 | **审了** (X3 / X4 / X5 三处复用违规) |
| 全局 §3.3 控制修改范围 | 最小影响 | 未审 (无 PR diff) |
| 全局 §3.4 统一风格 | 与项目一致 | 部分审 (X3 / X4 风格不一致) |
| 全局 §3.5 DB 变更 (DDL/迁移) | **N/A** (brute 无 DB 结构变更) | — |
| 全局 §3.6 接口变更 | 请求/返回变化 | 未审 (没动 API) |
| 全局 §3.7 自检 (8 子项) | **部分审** | 空指针/事务/SQL/资源/重复/规范 各不同程度 |
| 全局 §4 注释 + 本项目 §1.1 docstring | 类/方法/字段注释 | **未审函数级 docstring 完备度** — Phase 1 报告 A-201-205 提示协议层 docstring 单行 vs 三引号不一致, **未实测** |
| 全局 §5 代码质量 (命名/SRP/封装/重复) | **部分审** | 重复代码 (L1 / mysql precheck_port 双调) |
| 全局 §6 日志规范 | 不记录敏感信息 | **审了** (H3 / M5 直接对应) |
| 全局 §7 异常处理 (禁止吞/空 catch) | **审了** (X5 自查补足) | — |
| 全局 §8 SQL 规范 | **N/A** | — |
| 全局 §9 最终交付 (8 子项) | **部分审** | "是否影响其他模块/潜在风险/可直接提交" 三项明确点出 |
| 本项目 §1.2 异常分类单一来源 | `_classify_http_exception` 复用 | **未深审** (谁违反 / 谁 OK 未 grep 全员) |
| 本项目 §1.3 finally logger.debug | **审了** (X5 直接对应, 大量违反) | — |
| 本项目 §2.1 禁 requests | **审了** (0 hits) | — |
| 本项目 §2.2 探测走 stdlib | 部分审 (Phase 1 B 组 3 个第三方依赖 break-glass 已知) | — |
| 本项目 §2.3 并发 (TPE + jitter) | **审了** (brute_runner.py 是 TPE ✅) | — |
| 本项目 §2.4 mask_credential | **审了** (H3 / M5 / L1 直接对应) | — |
| 本项目 §2.5 状态机 4 态 | **审了** (M4 C-002 telnet 误归) | — |
| 本项目 §3.1 跨 Python 兼容 (future + Union) | **审了** (future 54 文件 ✅) | — |
| 本项目 §3.2 urllib3 版本兼容 | **未审** (1.26.x vs 2.x 类区分) | — |
| 本项目 §3.3 子项目结构 importlib 双注册 | **审了** (brute/tools/__init__.py OK) | — |

**结论**: 全局 9 节 + 本项目 5 节 (实际 ≈ 26 条) 中, **真正用作 review rubric 的 ≈ 12 条 (~46%)**。X5 自查说明其余 14 条里有 ≥1 条 (§7) 反过来暴露了 brute 严重问题。下次 codereview 必须先把约束文档当 lens 跑一遍。

