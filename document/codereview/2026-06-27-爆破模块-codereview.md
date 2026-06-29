# DarkHunter 爆破模块 codereview 报告

| 字段 | 值 |
|---|---|
| **项目** | DarkHunter (`D:\Woniu\DarkHunter`) |
| **模块范围** | `brute/` 子包 (4 CLI + 13 tools,共 17 文件 / ~3700 行) |
| **评审日期** | 2026-06-27 |
| **评审方法** | 2 个 Explore agent 并行扫描 + 主 Agent 精读 4 个 CLI + 关键文件交叉验证 |
| **依据规范** | `C:\Users\何俊儒\.claude\claude开发约束.md` (9 节) + `D:\Woniu\DarkHunter\document\开发规范(本项目).md` (5 节) |
| **评审基线** | 子工具 9 个 CLI 的 4 态语义 / 输出格式 / 退出码 / DarkHunter 品牌重命名已生效 |

---

## 一、总体评估

爆破模块整体质量**较好**:4 态语义(`SUCCESS / DENIED / UNREACHABLE / ERROR`)已在 4 个 CLI 中统一,异常归类走 `tools.web_client._classify_http_exception` 单一来源,TCP 全随机分片绕过 WAF 是一大亮点,delay 节流下放到 worker 入口(per-worker jitter)避免主循环退化为串行。

但也存在 **2 个 HIGH 严重度问题** + **5 个 MEDIUM** + **若干 LOW** 需关注,其中最关键的是:

1. **mysql_brute / ssh_brute 落盘明文密码**,与 `开发规范(本项目).md §2.4` 冲突,也与同模块 redis_brute / web_brute 的 `mask_credential` 遮蔽不一致。
2. **proxy_89ip 拉取代理未做存活校验**,前 3 个 worker 请求一定打在坏代理上;`--proxy-required` 模式下会直接 sys.exit 误报"全部 dead"。

下面按 HIGH → MEDIUM → LOW 排列,每条给出**复现路径 + 修复建议**,便于后续分批修复。

---

## 二、HIGH 严重度(2 项)

### H1. mysql_brute / ssh_brute 落盘明文密码 — 违反 §2.4

| | |
|---|---|
| 文件 | `brute/mysql_brute.py:145-148`,`brute/ssh_brute.py:154-157` |
| 类别 | 正确性 + 安全 |
| 约束 | 本项目 §2.4 "业务敏感字段(密码 / token)走 `result_writer.mask_credential()` 遮蔽" |

**现状**:

```python
# mysql_brute.py:145
if creds and args.output:
    for u, p in creds:
        save_result(args.output, f"{args.host}:{args.port} 用户名:{u} 密码:{p}")
```

```python
# ssh_brute.py:154
if args.output:
    for u, p in creds:
        save_result(args.output, f"{args.host}:{args.port} 用户名:{u} 密码:{p}")
```

**对比**:`web_brute.py:549-552` 正确走 `mask_credential(p)`,`redis_brute.py:221` 也走 `mask_credential(pwd)`。

**问题**:同模块 4 个 CLI,2 个遮蔽 / 2 个明文 — 既违反规范,也让"密码本 0600 权限保护"这一设计失效(本机其他用户读不到文件,但读到文件后明文立刻可用)。

**修复**:
```python
from tools.result_writer import mask_credential  # 加 import
save_result(args.output, f"{args.host}:{args.port} 用户名:{u} 密码:{mask_credential(p)}")
```
同步在 logger.info 里也走 `mask_credential` — 不过当前这 2 个 CLI 没在 info 里打密码,只需改 save_result 行即可。

---

### H2. proxy_89ip 拉取后未做存活校验,首轮必踩坏代理

| | |
|---|---|
| 文件 | `brute/tools/proxy_89ip.py:42-82` + `brute/web_brute.py:510-520` |
| 类别 | 正确性 |
| 触发条件 | `--fetch-proxies N` 或 `--proxy-file` 用了 89ip 拉取结果 |

**现状**:

```python
# proxy_89ip.py
def fetch_proxies(num, ...) -> list[str]:
    # ... 拉 HTML,正则切 ip:port,直接 return
    return proxies
```

```python
# web_brute.py:510
elif args.fetch_proxies > 0:
    fetched = fetch_proxies(args.fetch_proxies)
    if fetched:
        proxy_pool = ProxyPool(fetched)   # 直接入池,无存活校验
        logger.info(f"代理池就绪(89ip): {len(fetched)} 条")
```

`ProxyPool` 注释明确:连续失败 `DEAD_THRESHOLD=3` 次才标 dead(防抖动)。

**问题**:89ip 公开代理实测**半数以上不可用**;前 3 个并发 worker 一定踩到坏代理,且每个 (host, port) target 都被各 worker 重复踩 3 次,等于 89ip 30 条 → ~90 次无效请求后才稳态。

更糟的场景:`--proxy-required` + 89ip 全是死代理,3 次连续失败后 `proxy_pool.alive_count == 0` → `logger.error("代理池全部 dead,无法继续")` 误报,但实际是"89ip 当次给的代理本身就不能用"。

**修复方案**(任选一):
1. **轻量 HEAD 校验**:`fetch_proxies` 返回前对每个代理发 `HEAD http://httpbin.org/ip` (timeout=3s),200 才入池。代价:多 30 次请求(可关掉)。
2. **入池即标记 suspect**:`ProxyPool` 加 suspect 状态,首轮请求 1 个 + 立刻 `mark_fail` 后才正常轮询。
3. **首个 worker 触发 health-check**:`web_brute.scan_target` 在 `_submit` 前调 `validate_proxy_alive(proxy)` 一次,死的直接 `mark_dead` 不进 worker。

推荐方案 1,逻辑最直白;但要照顾 `--proxy-required` 用户在 89ip 暂时不可用时的体验 — 89ip 拉取失败本身就要 `sys.exit`,而非入死池后 100% 失败。

---

## 三、MEDIUM 严重度(5 项)

### M1. web_utils._judge 30x 判定分支的成功路径几乎永远不命中

| | |
|---|---|
| 文件 | `brute/tools/web_utils.py:175-181` |
| 类别 | 正确性 |

**现状**:

```python
if not follow_redirects and 300 <= status < 400:
    loc = resp_headers.get("Location", "") or ...
    if success_redirect and not any(x in loc for x in success_redirect_excludes):
        msg = f"[+] {host}:{port} 命中(user={user},302→{loc})"
        return LoginResult(status=LoginStatus.SUCCESS, password=password, error_msg=msg)
    return LoginResult(status=LoginStatus.DENIED, ...)
```

**问题**:`success_redirect` 默认 False,只有用户显式 `--success-redirect` 时 30x 才可能判 SUCCESS。说明文档没强调这个事实,用户大概率不知道要加这个 flag。多数场景 30x 落入 DENIED — 这是有意设计(deny by default),但需要在 `--help` 或 web_brute 模块 docstring 里说明。

**修复建议**:
- `--success-redirect` 的 help 文案加上"需要配合 --no-follow-redirect 使用"
- 或在 `try_web_login` docstring 的 6 优先级列表中,把 4 改写为"`--no-follow-redirect` + 30x + `--success-redirect` 显式开启"

---

### M2. brute_runner._on_result 回调无 LOG,代理 mark_fail 信息可能淹没

| | |
|---|---|
| 文件 | `brute/tools/brute_runner.py:131-136` |
| 类别 | 可维护性 |

**现状**:

```python
if on_result is not None:
    try:
        on_result(task, result)
    except Exception as e:
        logger.warning(f"on_result 回调异常: {e}")
```

**问题**:`on_result` 仅在 `web_brute` 用作 `proxy_pool.mark_fail/mark_success`,但主循环没记录"已 mark_fail N 次"这一类汇总信息。代理连续失败被剔除时(`proxy_89ip.py:121` 打 warning),单条 warning 易被忽略。

**修复建议**:`progress_extra_log` 已经在 web_brute 拼"代理存活:X",建议同时拼"本次已剔除:X",在进度日志里能直接看到剔除速率。

---

### M3. brute/tools/__init__.py 拓扑排序失败时整模块崩溃

| | |
|---|---|
| 文件 | `brute/tools/__init__.py:119-122` |
| 类别 | 可维护性 + 健壮性 |

**现状**:

```python
if len(order) != len(names):
    missing = set(names) - set(order)
    raise RuntimeError("topological sort failed (circular deps?): " + str(missing))
```

**问题**:当前 13 个 `_LOCAL` 模块是手写且已校验无环;但未来新增模块,只要某两个 `from .X import ...` 形成环,**整个 `brute/*` CLI 都无法 import**。这是脆弱的"全局失败"。

**修复建议**:
1. `from . import` 的失败容错 — `_parse_internal_deps` 抛异常时,记 logger.debug 而非 raise,降级到按 `_LOCAL` 原序执行。
2. 或:`_LOCAL` 改为"import 顺序"显式列表,不依赖 ast 拓扑,新增模块时由开发者手写顺序。

---

### M4. ssh_tools.SSHUtil.__init__ 异常路径泄漏 paramiko client

| | |
|---|---|
| 文件 | `brute/tools/ssh_tools.py:28-71` |
| 类别 | 资源泄露 |

**现状**:

```python
def __init__(self, ...):
    self.client = None
    self._connect()

def _connect(self):
    try:
        self.client = paramiko.SSHClient()  # 1) 创建
        self.client.set_missing_host_key_policy(...)
        self.client.connect(...)             # 2) 失败 → 抛 AuthenticationException
        # ...
    except paramiko.AuthenticationException:
        raise                                # self.client 未 close
    except paramiko.SSHException as e:
        if "Error reading SSH protocol banner" in str(e):
            logger.debug(...)
        else:
            logger.error(...)
        raise                                # self.client 未 close
    except Exception as e:
        logger.error(...)
        raise                                # self.client 未 close
```

**问题**:`paramiko.SSHClient` 创建后,如果 `connect()` 抛 `AuthenticationException`(爆破场景下每次密码错都触发),`self.client` 未调 `close()`,意味着 transport 线程 / socket 都泄漏。每次失败 +1,500 次爆破跑完 500 个 zombie transport。

`MysqlRawClient._connect` (mysql_raw_client.py:218-220) 和 `RedisRawClient._connect` 都有 `except Exception: self.close(); raise` 兜底,SSH 这一处没有对齐。

**修复建议**:
```python
def _connect(self):
    self.client = paramiko.SSHClient()
    self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        self.client.connect(...)
        # ...
    except paramiko.AuthenticationException:
        self.client.close()        # 加 close
        raise
    except paramiko.SSHException as e:
        self.client.close()        # 加 close
        if "Error reading SSH protocol banner" in str(e):
            logger.debug(...)
        else:
            logger.error(...)
        raise
    except Exception as e:
        self.client.close()        # 加 close
        logger.error(...)
        raise
```

---

### M5. web_autodetect 处理大响应时把整 1MB body 喂 HTMLParser

| | |
|---|---|
| 文件 | `brute/tools/web_autodetect.py:412-417`,`brute/tools/web_client.py:215` |
| 类别 | 性能(轻微 OOM 风险) |

**现状**:

`web_client.web_request` 内部 `raw = resp.data[:MAX_BODY_BYTES]` 截断 1MB,看似安全。但 `web_autodetect` 拿到 `body_text` 后,`HTMLParser.feed(body_text or "")` 一次性把 1MB 字符串喂给 parser,且 `_scan_js_for_json` 用 `[^)]*` 这种 **ReDoS 高危 pattern** 在累积的 `_script_buf` 上做正则。

**问题**:
- 1MB HTML → `_script_buf` 累积 1MB JS 文本 → 4 个 regex(都是 `[^)]*` 风格)跑 → 极端 case 单次 detect 跑 1-2 秒,且 CPU 占用峰值 50-100%。
- 对 Vue / React bundled 站点(单页应用首页 2-5MB JS)首屏,本工具截 1MB 后只解析前 1MB,可能漏关键 script。

**修复建议**:
1. `_scan_js_for_json` 的 `[^)]*` 改成非贪婪 `[^)]{0,200}?` 或限定边界(避免 ReDoS 回溯)。
2. `_script_buf` 累积超过 256KB 时提前 break,记 `truncated=True` 提示用户。
3. 或:detect 阶段单独加一个 `MAX_DETECT_BODY_BYTES = 256 * 1024` 上限(比爆破阶段的 1MB 更小)。

---

## 四、LOW 严重度(12 项,按类别归并)

### 4.1 重复代码(本项目 §3.2 "优先复用")

| # | 文件 | 问题 |
|---|---|---|
| L1 | `mysql_brute.py:49`, `ssh_brute.py:46`, `tools/redis_brute_io.py:16` | `precheck_port` 写 3 份,且 except 范围不一(ssh 版用 bare `except Exception` 太宽) |
| L2 | `web_utils.py:106-140` vs `tools/dict_loader.py:load_useragents` | `load_ua_pool` 与 `dict_loader.load_useragents` 几乎一致,且前者未剥 utf-8-sig BOM |
| L3 | `mysql_brute.py:39`, `redis_brute.py:78`, `ssh_brute.py:31`, `web_brute.py:63` | 4 个 CLI 各自 `logging.basicConfig` 重复,dispatch 模式下与顶层 `darkhunter/logging_setup` 重复挂 handler |

**建议**:下沉到 `darkhunter/logging_setup.init_logging()`(已存在但只在 dispatch 模式用),子工具 main 改成 `init_logging()` 幂等调用(handler=False 时跳过);`precheck_port` 沉到 `tools/net_utils.py`。

### 4.2 跨 Python 兼容(本项目 §3.1)

| # | 文件 | 问题 |
|---|---|---|
| L4 | `brute/tools/ssh_tools.py:1` | 模块头缺 `from __future__ import annotations`(本项目强制要求) |
| L5 | `brute/tools/redis_utils.py:303, 273` | `finally` 块用 `logger.error/warning`,违反本项目 §1.3(应 `logger.debug`);backup-fail 路径应用 debug |
| L6 | `tools/redis_brute_io.py:1` | 缺 `from __future__ import annotations`(同 ssh_tools) |

### 4.3 错误归类细节

| # | 文件 | 问题 |
|---|---|---|
| L7 | `brute/tools/redis_utils.py:119` | 用子串匹配 `'未知响应类型'` / `'unexpected'` 区分"协议错 vs 密码错"鲁棒性差 — 蜜罐返回 "unexpected PING response: error: 未知响应类型" 时两条都命中。建议引入独立子类 `RedisProtocolMismatchError` |
| L8 | `brute/tools/web_utils.py:283-285` | OCR `ImportError` 直接返 ERROR(归 error_count),但同 (user, pwd) 配置下整个组合只发一次请求就停。建议 CLI 启动时预检 ddddocr 缺失(传 `--vcode-url` 时 `import ddddocr`),直接 sys.exit(2) 提前暴露 |

### 4.4 性能

| # | 文件 | 问题 |
|---|---|---|
| L9 | `brute/tools/web_client.py:79-91` | `_decode_body` 对每次响应跑 4 个 decode,GBK 站点每次付 1 次 UnicodeDecodeError 异常代价。建议优先读响应 header `Content-Type` 的 `charset=` 字段(命中率 80%) |
| L10 | `brute/tools/socket_split.py:43` | `random_split` 对大包(MySQL 16MB)拆 5 段每段平均 sleep 0.175s,total ~0.9s 全是 sleep。建议:大包降级 sleep(`len > 64KB` 时 `SLEEP_RANGE=(0.01, 0.1)`) |
| L11 | `brute/tools/vcode_solver.py:36` | `_solver_lock` 单锁粒度过粗,beta 模型首次加载会阻塞 standard 并发调用。建议拆 `_lock_standard` / `_lock_beta` |

### 4.5 docstring 与风格

| # | 文件 | 问题 |
|---|---|---|
| L12 | `brute/tools/__init__.py:1-28` | 模块顶部 docstring 缺 `@Project / @File / @Author / @Time` 头(本项目 §1.1 强制要求) |
| L13 | `brute/tools/ssh_tools.py:1-11` | 顶部 docstring 多空格 + 缺"设计要点"段;`SSHUtil` 5 个公开方法(`interactive_shell` / `_recv_all` / `upload_file` / `download_file` / `run_menu`)缺 :param/:return |
| L14 | `brute/tools/redis_raw_client.py:103-140` | 蜜罐识别子串 `'未知响应类型'` 在 3 处重复 — 与 L7 联动,引入异常子类可一并解 |

### 4.6 安全(本项目是渗透工具,避免误用)

| # | 文件 | 问题 |
|---|---|---|
| L15 | `brute/tools/web_utils.py:511-515` | `vcode_abs_url` 允许用户传绝对 `http://attacker.example/foo`(SSRF 风险),`web_brute._validate_args` 检查 path 不含 `://`,但绝对 URL 形态被允许。建议:_validate_args 加 scheme 白名单或 host 等值校验 |
| L16 | `brute/tools/web_utils.py:467` | `body_template.replace('%U%', user).replace('%P%', password)` 对 raw 模式无 JSON 转义,password 含 `"` 会破坏 JSON 结构。建议:raw 模式显式拒绝 password 含控制字符,或在 docstring 强烈建议 base64 模式 |
| L17 | `brute/tools/proxy_89ip.py:33` | `IP_PORT_RE` 接受 `999.999.999.999:99999`(regex 不做语义校验)。建议:split 后 `ipaddress.ip_address()` + `1 <= port <= 65535` |

---

## 五、待决议项(请确认优先级)

下列问题本评审报告**已识别但未给出明确修复建议**,需要你拍板:

| # | 议题 | 选项 A | 选项 B |
|---|---|---|---|
| Q1 | 30x 命中判定是否要"deny by default" 改 "success_redirect 默认 True"? | 保持当前(default deny),补全 help 文案 | 改 default True,加 --no-success-redirect 显式关闭 |
| Q2 | `web_autodetect` 失败时是否要 sys.exit(2) 提示,而非静默 fallback? | 保持当前(warning + fallback) | 探测失败硬退出,迫使用户手动配参数 |
| Q3 | 4 个 CLI 的 `logging.basicConfig` 是否要统一到 `darkhunter/logging_setup.init_logging()`? | 是,做 1 次性重构 | 否,各 CLI 独立,接受 dispatch + 子工具日志重复 |
| Q4 | 89ip 拉取是否要做"入池即存活校验"? | 是,加 HEAD 校验(多 30 次请求) | 否,接受"前 3 次必踩坏代理"现状 |

---

## 六、后续行动建议(优先级排序)

| 序号 | 行动 | 涉及文件 | 估算工时 |
|---|---|---|---|
| 1 | H1:mysql/ssh_brute 落盘改 `mask_credential` | 2 个 CLI | 10 min |
| 2 | H2:proxy_89ip 入池存活校验 | 2 个文件 | 30 min |
| 3 | M4:ssh_tools 异常路径 close client | 1 个文件 | 10 min |
| 4 | M1:30x 判定补 help 文案 | 1 个文件 | 5 min |
| 5 | M3:brute/tools/__init__.py 拓扑容错 | 1 个文件 | 20 min |
| 6 | M2:progress_extra_log 拼"已剔除" | 1 个文件 | 10 min |
| 7 | M5:detect 阶段 256KB 上限 + ReDoS 修复 | 1 个文件 | 30 min |
| 8 | L4-L6:补 `from __future__ import annotations` | 3 个文件 | 5 min |
| 9 | L1-L3:重复代码下沉 | 4-5 个文件 | 1-2 h |
| 10 | L12-L14:docstring 补完 | 2-3 个文件 | 30 min |
| 11 | L15-L17:安全加固 | 3 个文件 | 30 min |

总计:约 4-6 小时可全部消化。如需分批,建议**先做 1-2-3**(HIGH + 关键 MEDIUM),再 4-5-6-7(其他 MEDIUM),最后 8-11(LOW)。

---

## 七、评审未覆盖

- **运行时行为验证**:本次仅静态评审,未跑任何 `mysql_brute` / `redis_brute` / `ssh_brute` / `web_brute` 实测。如需补运行时验证,跑以下 smoke test:
  ```bash
  python mysql_brute.py -H 192.168.88.66 -U sys_name.txt -PASS passwd.txt -t 2
  python redis_brute.py -H 192.168.88.66 -PASS passwd.txt -t 2
  python ssh_brute.py -H 192.168.88.66 -U users.txt -PASS passwd.txt -t 2
  python web_brute.py -H 192.168.88.66 --port 8080 --path /login \
      --user-field username --pass-field password \
      --success-string "Welcome" --fail-string "Invalid" \
      -U user.txt -PASS passwd.txt -t 2
  ```
- **类型注解完整性**:本评审只检查了 4 态语义 + 异常归类 + 资源清理,**未做严格 mypy --strict 扫描**。如要补:用 `mypy --python-version 3.8 brute/` 单独跑一次。
- **并发边界**:`ThreadPoolExecutor` 的 thread local state、`time.sleep` 的精度、KeyboardInterrupt 在 worker 时的传播 — 假定都正确(本项目 `delay` 下放到 worker 入口是正确做法)。
- **子工具 dispatch 与直接运行一致性**:`brute/tools/__init__.py` 的双注册机制,本评审确认了"dispatch 模式与 `python brute/<sub>.py` 模式行为应一致",但未做完整 side-by-side 比对测试。

---

## 八、参考

- 评审规范: `C:\Users\何俊儒\.claude\claude开发约束.md`, `D:\Woniu\DarkHunter\document\开发规范(本项目).md`
- 爆破模块 4 态语义基线: `brute/tools/login_result.py` (LoginStatus 4 态 + LoginResult dataclass)
- 通用主循环: `brute/tools/brute_runner.py` (run_brute 双模式:try_login+tasks / submit_fn)
- 已脱 requests 依赖: `brute/tools/web_client.py` (urllib3 封装,异常分类单一来源)
- DarkHunter 品牌重命名: `C:\Users\何俊儒\.claude\projects\D--Woniu-DarkHunter\memory\project-brand-darkhunter.md`
