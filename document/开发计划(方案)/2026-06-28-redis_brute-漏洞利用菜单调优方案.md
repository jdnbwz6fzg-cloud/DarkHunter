# redis_brute 漏洞利用菜单调优方案 (R7)

| 字段 | 值 |
|------|-----|
| **日期** | 2026-06-28 |
| **范围** | `brute/redis_brute.py` (exploit_menu + main() y/n prompt) + `brute/tools/redis_utils.py` (3 个 unauthorized_* timeout) + `verify_round_redis7.py` (新) |
| **目标** | 解决"非交互环境命中后菜单卡死" + "exploit 阶段 timeout 不透传" + "菜单层不服从 4 件套" 三个 UX 漏洞 |
| **前置** | 2026-06-28 R1-R6 + WAF 全部完成, 38/38 verify + 88.66 端到端命中 666888 (R1.1) |
| **触发** | 2026-06-28 88.66 实测命中 666888 后, 卡在 `input("是否对该主机进行漏洞利用?(y/n): ")` 非交互死锁 |
| **靶机** | 192.168.88.66:6379 (R1.1 命中密码 666888) |
| **依据** | 全局约束 §1(方案)/§2(subagent)/§3(开发原则)/§4(注释) + 本项目 §1.1(docstring)/§2.4(落盘遮蔽) |
| **方法** | 1 轮 (R7) + 3 项微改 (A + C + D) + 1 新 verify 脚本 + 88.66 端到端回归 |
| **参考** | `2026-06-28-redis_brute-深度调优方案.md` (R5 已加 4 件套到爆破层, R7 把利用层补齐) + `2026-06-28-WAF探测与opt-in分片方案.md` |

---

## 一、问题诊断

| # | 现象 | 根因 | 影响面 |
|---|------|------|--------|
| 1 | 88.66 命中 666888 后卡死, 必须 Ctrl+C 强杀 | `redis_brute.py:457` 裸 `input()`, 管道 / `< /dev/null` / EOF / PowerShell 非交互 全部死锁 | 批量扫描 / CI / 计划任务 必踩 |
| 2 | `--quiet` 不压制菜单 banner, 菜单照刷 | `exploit_menu` 内 7 个 `print(...)` 走 stdout, 不走 logger | `--quiet` 4 件套半失效 |
| 3 | 内网慢网络 exploit 阶段 `OSError: timed out` | `unauthorized_public_key/reverse_shell/webshell` 3 函数 timeout 写死 5s, 不读 `args.timeout` | 主爆破 `--timeout 15` 也不顶用 |

**R5 已调但未全覆盖**: SSH fingerprint / 软链审计 / IP 白名单 / 异常兜底 — 这些是"**函数内部**"加固 (R5 verify 8/8 PASS); 菜单"**包装层**" (`exploit_menu` + main() prompt) 仍裸 `input()` + `print()`。

**R6 部分覆盖**: 加了 `--dry-run-exploit` 跳过菜单, 但**默认行为还是裸 prompt**, 用户得"主动想起"加这个 flag 才能用。

---

## 二、调优项 (3 项, ~12 行代码 + 1 新 verify)

### A. 非交互环境自动跳过菜单 (必修, 1 行 if + 1 个新 flag)

**改动 1** (`redis_brute.py:457` 附近):
```python
# Before
exploit = input("是否对该主机进行漏洞利用?(y/n): ").strip().lower()
if exploit == 'y':
    exploit_menu(host, port, pwd)

# After
if not sys.stdin.isatty():
    logger.warning("[!] 非交互环境, 跳过漏洞利用菜单 (--exploit 强制进入 / --dry-run-exploit 预览)")
elif input("是否对该主机进行漏洞利用?(y/n): ").strip().lower() == 'y':
    exploit_menu(host, port, pwd)
```

**改动 2** (build_parser): 新增 `--exploit` flag (默认 False)
```python
parser.add_argument("--exploit", action="store_true",
                    help="命中弱口令后强制进入漏洞利用菜单 (默认非交互环境自动跳过)")
```

**优先级** (4 件套已就位, A 是新增项):
1. `--dry-run-exploit` (R6, 跳过 + 预览)
2. `--exploit` (R7, 强制进入) ← **新**
3. `sys.stdin.isatty()` 为 False (R7, 默认跳过 + warning) ← **新**
4. `input(y/n)` 提示 (保持 R6 之前的默认行为)

### C. unauthorized_* 函数 timeout 透传 (应做, ~6 行)

3 个函数签名加 `timeout=None` 透传:
```python
def unauthorized_public_key(host, port, password, public_key_text, timeout=None):
    timeout = timeout if timeout is not None else 5
    # ... 内部所有 try_redis_login 调用改用 timeout
```

同样模式应用到:
- `unauthorized_reverse_shell(host, port, password, lhost, lport, timeout=None)`
- `unauthorized_webshell(host, port, password, webshell_code, ..., timeout=None)`

**调用方**: `exploit_menu` 内 lambda 包一层 `timeout=args.timeout` (从 build_parser 抓出来)。

**向后兼容**: `timeout=None` → 内部 fallback 到 5s, 老调用方 (R5 之前的代码路径) 不变。

### D. 菜单层 4 件套兼容 (应做, ~5 行 print→logger)

`exploit_menu` 内 7 个 `print(...)` 全改 `logger.info(...)`:
```python
# Before
print(f"\n[*] 目标: {host}:{port}  密码: {masked}")
print("1) 写入 SSH 公钥")
# ...

# After
logger.info(f"[*] 目标: {host}:{port}  密码: {masked}")
logger.info("1) 写入 SSH 公钥")
# ...
```

**效果**:
- `--quiet` 真能压制菜单 banner
- `--no-color` 自动应用 (logger 不打 ANSI)
- `-v` 显示菜单 INFO 详情, 默认 (无 -v) 不显示 (与爆破主循环一致)
- `masked` 已经是 `mask_credential()` 产物, 复用品味一致

---

## 三、文件清单 (5 文件, ≥3 触发 subagent)

| # | 文件 | 改动 | 行数 |
|---|------|------|------|
| 1 | `brute/redis_brute.py` | A 提示改造 + D print→logger + 新增 `--exploit` flag | ~12 |
| 2 | `brute/tools/redis_utils.py` | C (3 函数 × 2 行 = 6 行 timeout 签名 + 透传) | ~6 |
| 3 | `verify_round_redis7.py` (新) | 静态验证 isatty 分支 + C 签名 + D 4 件套 | ~30 |
| 4 | `document/开发计划(方案)/2026-06-28-redis_brute-漏洞利用菜单调优方案.md` | 本方案 | (本文件) |
| 5 | `memory/project-redis-tuning.md` + `memory/MEMORY.md` | R7 段落 + 端到端新数据 | ~10 |

**触发 subagent 条件**: 跨 2 模块 (`brute/` + `brute/tools/`) + 跨 3+ 文件 → 必须 fork subagent, 主 Agent 不直接 Edit (约束 §2 + 用户反馈 "多个文件重构应该启用 subagent 吧?")。

---

## 四、验收标准

### 4.1 静态验证 (`verify_round_redis7.py`)

| 断言 | 期望 |
|------|------|
| `redis_brute.py` 含 `sys.stdin.isatty()` 检查 | ✅ |
| `redis_brute.py` 含 `--exploit` `add_argument` | ✅ |
| `redis_brute.py` `exploit_menu` 内 `print(` 个数 == 0 (或 1 保留 final banner) | ✅ |
| `redis_utils.py` 3 个 `unauthorized_*` 签名含 `timeout=None` | ✅ |
| `unauthorized_public_key` 内部 `try_redis_login` 调用传 `timeout=timeout` | ✅ |
| `exploit_menu` 调 `unauthorized_*` 时传 `args.timeout` | ✅ |

**期望**: 6/6 全 PASS

### 4.2 88.66 端到端回归 (4 case)

| 命令 | 期望 |
|------|------|
| `python redis_brute.py -H 88.66 -p 6379 --waf-mode off` (无 --exploit, 默认) | 命中 666888, **非交互自动退出 0**, warning 出现 |
| `... --dry-run-exploit` | 命中后 1/2/3 命令预览, **退出 0** |
| `... --exploit` | 命中后进入菜单 (此 case 在 88.66 需手工输 y 测试, 或者 stdin 重定向 'y' 验证) |
| `... -v` | 菜单 banner 走 INFO logger 显示 |

### 4.3 不退化

- 现有 7 个 verify_round_redis*.py + verify_round_waf.py 38/38 全 PASS 不退
- mysql_brute / ssh_brute / scan-* 不动, 不受 R7 影响

---

## 五、风险评估

| 风险 | 等级 | 缓解 |
|------|------|------|
| `exploit_menu` 改造破坏现有"输入 y 进入"用户脚本 | 🟢 低 | 默认仍走 `input(y/n)`, isatty 检查是"非交互跳过"分支, 不影响 tty 用户 |
| timeout 透传与 R5 调用方签名不兼容 | 🟢 低 | `timeout=None` 默认 fallback 5s, 现有 R5 调用方 (verify_round_redis5.py 测试 `unauthorized_public_key(host, port, password, public_key_text)`) 行为不变 |
| 改动 5 文件触发 subagent 流程延迟 | 🟡 中 | 可接受, R7 改动量小, subagent 串行完成预计 < 10 分钟 |
| 8 月新增爆破模块 (mongodb/smtp/rdp) 需要同样调优 | 🟢 低 | 本方案确立"isatty + 4 件套 + timeout 透传"模板, 后续照搬 |

---

## 六、版本历史

| 日期 | 变更 |
|------|------|
| 2026-06-28 | 初版: R7 漏洞利用菜单调优 (A + C + D) |
