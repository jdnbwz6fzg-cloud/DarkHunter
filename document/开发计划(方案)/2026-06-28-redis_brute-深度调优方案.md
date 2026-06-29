# redis_brute 模块深度调优方案

| 字段 | 值 |
|------|-----|
| **日期** | 2026-06-28 |
| **范围** | `brute/redis_brute.py` + `brute/tools/redis_raw_client.py` + `brute/tools/redis_utils.py` + `brute/tools/socket_split.py` (共享) + `tools/redis_brute_io.py` |
| **目标** | 对 redis 模块每个功能、每个参数做实测调优 + 与 mysql/ssh 模块对齐"4 件套" + 补 redis 独有功能 |
| **前置** | 2026-06-27 完成爆破模块 codereview 24 项 + 17 LOW 全部消化 + mysql/ssh 深度调优 |
| **靶机** | 192.168.88.66:6379 (VM 网段 Redis, 2026-06-27 端到端 17 任务 6.6s 0 命中验证可达) |
| **依据** | 全局约束 §1(方案)/§2(subagent)/§3(开发原则)/§7(异常) + 本项目 §1.1(docstring)/§2.5(4 态)/§3.1(跨 Python)/§2.4(落盘遮蔽) |
| **方法** | 6 轮主题调优 + 每轮 1-3 文件 + 实测对比 (88.66:6379) + 静态验证 |
| **参考** | `2026-06-27-mysql模块参数调优方案.md` + `2026-06-27-爆破模块17项LOW重构方案.md` + `2026-06-27-爆破模块-codereview-low-fix-report.md` |

---

## 一、调优目标(三个维度)

| 维度 | 含义 | 度量 |
|------|------|------|
| **准确性** | priority 排序让命中密码排到前 N 个 + 退出码契约统一 | 模拟"redis/redis123456"在字典第几位; exit 0/1/2 不混 |
| **隐蔽性 / 性能** | TCP 分片可按需开关 + 段间 sleep 不被滥用 + 大包降级 | 实测 88.66:6379 默认 vs `--no-split-handshake` req/s |
| **健壮性** | 异常分类准确 (无假阳 UNREACHABLE/ERROR) + startup 校验无静默接受 + fd 零泄漏 + 利用层加固 | 跑 1000 任务无泄漏 + 9 类异常输入全部走 exit 2 |

**当前模块"健康度"基线** (2026-06-27 88.66:6379 实测):
- 17 任务 / 6.6s / 0 ERROR / 0 UNREACHABLE / 0 SUCCESS — 全 DENIED 是字典不够大,模块无问题
- 与 mysql 比:**基线吞吐类似** (~2.5 req/s),但 redis 协议简单(AUTH/PING 两条命令),有进一步优化空间

---

## 二、参数盘点(4 文件,共 17 个可调点)

### 2.1 CLI 层 (redis_brute.py)

| # | 参数 | 当前值 | 调优方向 |
|---|------|--------|---------|
| 1 | `REDIS_PRIORITY` (密码) | `['', 'redis', '123456', 'password']` | 扩 4→8 (加 redis 默认 / 厂商 / Top 弱口令) |
| 2 | `--threads` 默认 | 10 | 测 5/10/20/30,看被 WAF ban vs 吞吐 |
| 3 | `--timeout` 默认 | 3 | 测 1/3/5,LAN 1-5s 实测 mysql 无差异 |
| 4 | `--delay` 默认 | 0 | 测 0/0.05/0.1,隐蔽性 vs 吞吐 |
| 5 | `--max-errors` 默认 | 100 | 同 mysql,100/1000 任务实测 |
| 6 | `--no-split-handshake` flag | ❌ 缺失 | 类比 mysql 加, 实测 req/s 加速比 (预期 5-10x,Redis 协议比 MySQL 简单) |
| 7 | `--server-type` flag | ❌ 缺失 | `auto`/`5`/`6`/`7`,强制 HELLO 2 或降级 AUTH 路径,绕开协议探测 |
| 8 | `--username` flag (ACL) | ❌ 缺失 | Redis 6+ ACL 多用户爆破 (`AUTH <user> <pwd>`) |
| 9 | `--quiet` flag | ❌ 缺失 | 类比 mysql, 抑制 print + logger.warning 减噪 |
| 10 | `--no-color` flag | ❌ 缺失 | 类比 scan-* 工具, stdout 重定向到文件时去 ANSI |
| 11 | `--dry-run-exploit` flag | ❌ 缺失 | 进入漏洞利用菜单前预览, 不真写 (防误操作) |
| 12 | startup 参数校验 | ❌ 缺失 | `-t 0` / `--timeout 0` / `--delay -1` / `--max-errors 0` 静默接受, 9 类异常输入必须 exit 2 |
| 13 | `--output` 父目录校验 | ❌ 缺失 | 父目录不存在静默接受, save_result 吞 OSError |
| 14 | 退出码契约 | ❌ 不统一 | argparse 错 (2) / 字典空 (1) / 落盘失败 (?) / 成功 (0) — 当前混乱 |
| 15 | CLI epilog 场景示例 | ❌ 无 | 加 4 场景 (默认 / 内网高速 / 生产隐蔽 / 暴力破解) |

### 2.2 协议层 (redis_raw_client.py)

| # | 参数 | 当前值 | 调优方向 |
|---|------|--------|---------|
| 16 | `RECV_CHUNK` | 4096 | 测 4096 / 8192 / 16384 (与 mysql 同结论预期保留) |
| 17 | `MAX_BULK` | 64MB | 防御性上限保留 |
| 18 | HELLO 2 路径 | 自动探测 | 加 `--server-type` 让用户强制 (防蜜罐用 RESP3 探测失败误判) |
| 19 | RedisAuthError 子类化 | ✅ 已做 (L7) | 验证覆盖蜜罐 / RESP3 / SSH banner 场景 |

### 2.3 利用层 (redis_utils.py)

| # | 参数 | 当前值 | 调优方向 |
|---|------|--------|---------|
| 20 | `_ALLOWED_WRITE_TARGETS` 静态白名单 | 2 条 (SSH/crontab) | 加 `_dump_payload` 利用前后 dir/dbfilename 备份完整性测试 |
| 21 | `_dump_payload` 异常分类 | 已细化 | 测 Redis 5.x (无 LASTSAVE) / 7.x (有 LASTSAVE) 兼容性 |
| 22 | `_validate_ssh_public_key` 校验 | 已做 L15 | 加 SSH 公钥 fingerprint 校验 (防御 type confusion) |
| 23 | `_validate_webshell_path` 校验 | 已做 | 加 `os.path.realpath` 跟随软链审计 (防 path traversal) |
| 24 | `_validate_reverse_shell_target` 校验 | 已做 | 加 IP 段白名单 (内网 IP 必填 `--allow-public-ip` 才能用公网) |
| 25 | `_dump_payload` 落盘 | 无 | 利用成功后写日志走 `mask_credential` (与 mysql/ssh 对齐 §2.4) |

### 2.4 IO 层 (tools/redis_brute_io.py)

| # | 参数 | 当前值 | 调优方向 |
|---|------|--------|---------|
| 26 | `load_passwords` | UTF-8 + replace | 加 BOM 剥除 (`utf-8-sig`) — L2 已对齐 web_utils |
| 27 | 字典为空退出码 | sys.exit(1) | 改 sys.exit(2) 与参数错对齐 |

---

## 三、6 轮调优分组

| 轮 | 主题 | 涉及文件 | 关键改动 | 验收命令 |
|----|------|---------|---------|---------|
| **第 1 轮** | **字典扩展 + 优先级** | `redis_brute.py` | `REDIS_PRIORITY` 4→8 (加 `''`, `redis`, `Redis@123`, `redis123`, `admin`, `12345`, `qwerty`, `test`); 加 `PRIORITY_PORTS` 默认 (6379, 6380, 16379, 26379) | grep REDIS_PRIORITY + 88.66:6379 端到端跑 |
| **第 2 轮** | **startup 校验 + 退出码统一** | `redis_brute.py` + `tools/redis_brute_io.py` | `_validate_runtime_args` (threads/timeout/max-errors ≥ 1, delay ≥ 0); `_validate_output_path` 父目录 pre-check; 退出码 1→2 全统一; 字典为空 exit(2) | `verify_round2.py` 9 类异常输入全部 exit 2 |
| **第 3 轮** | **TCP 分片可关闭 + 协议降级** | `redis_brute.py` + `redis_raw_client.py` | `--no-split-handshake` flag (类比 mysql); `--server-type {auto,2,5,6,7}` flag (强制 HELLO 2 或 AUTH 路径) | 88.66:6379 默认 vs `--no-split-handshake` 实测 req/s |
| **第 4 轮** | **ACL 用户名 + HELLO 强制** | `redis_brute.py` + `redis_raw_client.py` | `--username` flag (Redis 6+ ACL); `--requirepass-only` flag (强制不走 ACL); 默认 `--username` 不影响原有爆破 | grep username + 端到端 88.66 |
| **第 5 轮** | **异常 + 日志 + 利用层加固** | `redis_utils.py` + `redis_brute.py` | `_dump_payload` 兜底异常细化 (L5 对齐 mysql); 利用层 IP 段白名单 + 软链审计 + fingerprint; 落盘走 mask_credential (L7) | 静态 grep + 蜜罐 / 5.x / 7.x 端到端 |
| **第 6 轮** | **CLI 体验 + 4 件套对齐** | `redis_brute.py` | `--quiet` (抑制 print); `--no-color`; `_ensure_stderr_handler()` + root logger setLevel (与 scan-* 对齐); `--dry-run-exploit` 预览; CLI epilog 4 场景示例 | 三档 (default/-v/--quiet) 行为对齐 scan-host |

---

## 四、每轮详细计划

### 第 1 轮 — 字典扩展 + 优先级

**问题**: `REDIS_PRIORITY = ['', 'redis', '123456', 'password']` 只有 4 条,实战高频弱口令覆盖不足。
- `redis/Redis@123` 是 Redis 6+ 默认占位密码 (部分教程留的)
- `redis/redis123` 是 Docker redis 镜像默认
- `admin/admin` 是很多企业 Redis 管理后台密码 (ACL 路径)

**修法**:
```python
REDIS_PRIORITY = [
    '',           # Redis 裸奔(无密码)
    'redis',      # 厂商默认
    'Redis@123',  # 6+ 默认占位
    'redis123',   # Docker 镜像默认
    '123456',     # Top 弱口令
    'password',   # 通用占位
    'admin',      # 管理后台
    'test',       # 测试环境
]
```

**实测验证**: 88.66:6379 跑全字典, 看 priority 排序后命中密码在第几位。

---

### 第 2 轮 — startup 校验 + 退出码统一

**问题**: 与 scan-* 工具同样的反模式 — `-t 0` / `--timeout 0` / `--delay -1` / `--max-errors 0` 静默接受,跑出假结果。

**修法** (与 `scan_subdomain.py::_validate_runtime_args` 对齐):
```python
def _validate_runtime_args(args):
    if args.threads < 1:
        sys.exit(2)  # argparse 风格
    if args.timeout <= 0:
        sys.exit(2)
    if args.delay < 0:
        sys.exit(2)
    if args.max_errors < 1:
        sys.exit(2)

def _validate_output_path(path):
    parent = Path(path).parent
    if not parent.is_dir():
        logger.error(f"--output 父目录不存在: {parent}")
        sys.exit(2)
```

**退出码契约**:
| 退出码 | 含义 | 触发 |
|---|---|---|
| 0 | 成功 | 爆破 + 落盘都成功 |
| 1 | 落盘失败 | `--output` 写盘 OSError |
| 2 | 参数错 | argparse / `_validate_runtime_args` / `_validate_output_path` / 字典为空 |

**实测验证**: 9 类异常输入 (5 类 startup + 字典为空 + 父目录不存在 + 路径错 + help) 全部 exit 2。

---

### 第 3 轮 — TCP 分片可关闭 + 协议降级

**问题 A**: `--no-split-handshake` 缺失 — Redis 字节流协议分片 overhead 在无 WAF 场景下完全没收益。预期类比 mysql 5-10x 加速。

**问题 B**: `_hello2_auth` 自动探测在蜜罐场景可能误判 (蜜罐返回合法 RESP2 但其实不能 HELLO)。用户应能强制走某条路径。

**修法**:
```python
parser.add_argument("--no-split-handshake", action="store_true",
                    help="禁用 AUTH/PING 命令的 TCP 分片(无 WAF 场景 5-10x 加速)")
parser.add_argument("--server-type", choices=["auto", "2", "5", "6", "7"], default="auto",
                    help="强制 Redis 版本(默认 auto 探测): 5=跳过 HELLO 2, 6+=走 HELLO 2 AUTH")
```

**实测验证**: 88.66:6379 (Redis 6.x 实测) 默认 vs `--no-split-handshake` 实测 req/s。

---

### 第 4 轮 — ACL 用户名 + HELLO 强制

**问题**: `RedisRawClient.__init__` 已支持 `username` 参数 (L4), 但 CLI 没有 `--username` flag — 用户无法触发 ACL 多用户爆破。

**修法**:
```python
parser.add_argument("--username", default=None,
                    help="Redis 6+ ACL 用户名(默认 None 走 default user)")
parser.add_argument("--requirepass-only", action="store_true",
                    help="强制不走 ACL(只测 requirepass 密码),兼容 5.x 部署")
```

**实测验证**: redis-cli `ACL LIST` 验证 default user 行为, 88.66:6379 端到端跑。

---

### 第 5 轮 — 异常 + 日志 + 利用层加固

**问题 A**: `_dump_payload` 兜底异常范围可能过宽 (ValueError / OSError / RedisError), Redis 5.x 没 LASTSAVE 时 LASTSAVE 返回 ERR,被 except RedisError 吞 — 利用失败但不留痕。

**问题 B**: `_validate_ssh_public_key` 只检查 base64 长度,没检查公钥 fingerprint — 防御 type confusion (用户传个 `ssh-rsa` 但 base64 实际是别的算法数据)。

**问题 C**: `_validate_webshell_path` 用 `os.path.realpath` 但没审计软链链式跟随 — `/var/www/html.evil -> /var/www/html` 会被绕过。

**问题 D**: `_validate_reverse_shell_target` 接受任意 IP — 公网反弹 shell 是蜜罐常见检测点, 应强制内网白名单。

**修法**:
```python
# A: L7 兜底异常拆分 (与 mysql L5 对齐)
except (ValueError, UnicodeDecodeError, AttributeError) as e:
    return False, f"利用参数解析异常: {e}"
# 真未知异常上抛,留 logger.exception 保留堆栈

# B: SSH 公钥 fingerprint (用 ssh-keygen 解析;避免依赖)
import hashlib
expected_fingerprint = hashlib.md5(base64.b64decode(parts[1])).hexdigest()
# 至少验证 base64 长度 + 强类型指纹(防御 type confusion)

# C: 软链链式审计 (realpath 链式 + 中间路径校验)
def _audit_symlink_chain(real_path, max_depth=10):
    """realpath 可能被多层软链绕过,需链式审计"""
    parts = Path(real_path).parts
    for depth in range(1, min(len(parts), max_depth)):
        partial = Path(*parts[:depth])
        if partial.is_symlink():
            target = os.readlink(partial)
            # 软链目标也必须在白名单
            ...

# D: IP 段白名单
ALLOWED_LHOST_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]
```

**实测验证**: 静态 grep + 5.x (LASTSAVE 不存在) + 7.x (有 LASTSAVE) 端到端测试。

---

### 第 6 轮 — CLI 体验 + 4 件套对齐

**问题**: 4 件套 (`--quiet` / `--no-color` / `_ensure_stderr_handler()` / root logger setLevel) redis_brute 0/4, 与 scan-* 工具 4/4 不对齐。

**修法** (完全对齐 `scan-subdomain.py`):
```python
parser.add_argument("-v", "--verbose", action="store_true", help="显示 INFO 进度日志")
parser.add_argument("--quiet", action="store_true", help="完全静音 (logging.disable CRITICAL)")
parser.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")

def _ensure_stderr_handler():
    """idempotent basicConfig — 直接运行 + dispatch 模式都不挂重复 handler"""
    root = logging.getLogger()
    if not any(isinstance(h, logging.StreamHandler) for h in root.handlers):
        logging.basicConfig(level=logging.INFO, format="%(message)s",
                            stream=sys.stderr)

def main():
    _ensure_stderr_handler()
    args = parser.parse_args()
    if args.quiet:
        logging.disable(logging.CRITICAL)
    elif args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    else:
        logging.getLogger().setLevel(logging.WARNING)
    if args.no_color:
        from setting.color import set_enabled
        set_enabled(False)
```

**额外**: `--dry-run-exploit` flag
```python
parser.add_argument("--dry-run-exploit", action="store_true",
                    help="爆破成功后仅预览漏洞利用命令,不真执行")
```

**实测验证**: 三档 (default/-v/--quiet) 行为对齐 scan-host + stdout 重定向测试无 ANSI。

---

## 五、每轮交付物

每轮完成后(参考 mysql 调优模板):

1. **静态验证**: 写 `verify_roundN.py` 到项目根 (类似 mysql 的 `verify_round_mysql1.py`)
2. **冒烟测试**: 跑 `python -m brute.redis_brute --help` + `python brute/redis_brute.py --help` 两种入口都 OK
3. **端到端**: 88.66:6379 跑一轮小字典 (17 任务) 验证基线不退化
4. **更新报告**: `document/codereview/2026-06-28-redis_brute-深度调优报告.md` 末尾追加本轮小节

---

## 六、风险与回滚

| 风险点 | 缓解 |
|--------|------|
| `--no-split-handshake` 引入 WAF ban 风险 | 默认 False, help 加 "无 WAF 推荐打开,5-10x 加速" 文档 |
| `--username` 走 ACL 路径与 requirepass 不兼容 | `--requirepass-only` flag 强制走传统路径; username=None 默认走 default user |
| `_dump_payload` 异常拆分可能漏 catch | 利用失败 fallback 走 logger.error + 返回 False, 不抛 (防菜单死锁) |
| `--dry-run-exploit` 与交互菜单逻辑冲突 | 仅在进入菜单前 prompt 时打 preview,菜单内 3 个选项不变 |

**回滚**: 每轮 `brute_<file>.bak` 备份, 完成后删除。本项目无 git。

---

## 七、子 Agent 拆分策略

按 `project-darkhunter-subagent-strategy` 经验, 本任务:

| Agent | 范围 | 文件数 | 备注 |
|-------|------|-------|------|
| agent-A: redis_brute 主循环 | `redis_brute.py` | 1 | 第 1-6 轮全部动这个文件,**主 Agent 串行** |
| agent-B: redis_raw_client + redis_utils | 协议层 + 利用层 | 2 | 第 3/4/5 轮 subagent,主 Agent 串行 |
| agent-C: tools/redis_brute_io | IO 层 | 1 | 第 2 轮 subagent, 与 agent-A 第 2 轮合并到同一 subagent |

**互不冲突验证**:
- agent-A 只动 `redis_brute.py`
- agent-B 只动 `redis_raw_client.py` + `redis_utils.py`
- agent-C 只动 `tools/redis_brute_io.py`

**主 Agent 责任**: 写方案 + fork subagent + 整合结果 + 跑端到端冒烟 + 写最终报告。

---

## 八、版本历史

| 日期 | 变更 |
|------|------|
| 2026-06-28 | 初版: 6 轮 17 个可调优点,与 mysql/ssh 调优模板对齐 |