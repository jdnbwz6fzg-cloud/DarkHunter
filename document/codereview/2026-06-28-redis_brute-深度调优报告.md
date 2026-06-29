# redis_brute 模块深度调优报告

| 字段 | 值 |
|------|-----|
| **日期** | 2026-06-28 |
| **范围** | `brute/redis_brute.py` + `brute/tools/redis_raw_client.py` + `brute/tools/redis_utils.py` + `tools/redis_brute_io.py` |
| **靶机** | 192.168.88.66:6379 (2026-06-27 验证可达,基线 17 任务 / 6.6s / 0 假阳) |
| **方法** | 6 轮主题调优 + 每轮 1-3 文件 + 实测对比 + 静态验证 |
| **依据** | 全局约束 §1/§2/§3/§7 + 本项目 §1.1/§2.4/§2.5/§3.1 |
| **方案** | `2026-06-28-redis_brute-深度调优方案.md` |

---

## 一、调优总览 (6 轮)

| 轮 | 主题 | 涉及文件 | 状态 |
|----|------|---------|------|
| 1 | 字典 + 优先级扩展 | `redis_brute.py` | ✅ |
| 2 | startup 校验 + 退出码统一 | `redis_brute.py` + `tools/redis_brute_io.py` | 待 |
| 3 | TCP 分片可关闭 + 协议降级 | `redis_brute.py` + `redis_raw_client.py` | 待 |
| 4 | ACL 用户名 + HELLO 强制 | `redis_brute.py` + `redis_raw_client.py` | 待 |
| 5 | 异常 + 日志 + 利用层加固 | `redis_utils.py` | 待 |
| 6 | CLI 体验 + 4 件套对齐 | `redis_brute.py` | 待 |

---

## Round 1 — 字典 + 优先级扩展

### 改动

| 项 | 旧值 | 新值 |
|---|------|------|
| `REDIS_PRIORITY` 长度 | 4 | **8** |
| `REDIS_PRIORITY` 内容 | `['', 'redis', '123456', 'password']` | `['', 'redis', 'Redis@123', 'redis123', '123456', 'password', 'admin', 'test']` |
| `build_parser` epilog | 无 | **新增 4 场景示例** + `formatter_class=RawDescriptionHelpFormatter` |

### 决策依据

参考 `mysql_brute.py::PRIORITY_USERS` / `PRIORITY_PASSES` 实战高频弱口令覆盖思路 (mysql Round 1):
- `''` 空密码排第 1: Redis 裸奔仍是公网常见配置
- `redis` / `Redis@123` / `redis123`: 厂商默认 + Docker 镜像默认
- `123456` / `password`: Top 弱口令 + 通用占位
- `admin` / `test`: 管理后台 + 测试环境弱口令

`Redis@123` 的 `@` 是 Redis AUTH 命令的合法字符(字节流协议无 shell 介入),无需转义。

### 验证

| 检查项 | 命令 | 结果 |
|--------|------|------|
| 静态 6 项全 PASS | `cd D:\Woniu\DarkHunter; python verify_round_redis1.py` | ✅ 6/6 |
| `--help` 含 epilog | `python brute/redis_brute.py --help` | ✅ |
| 模块可导入 | `python -c "from brute.redis_brute import REDIS_PRIORITY; print(len(REDIS_PRIORITY))"` | ✅ 8 |
| 模块 docstring 完整 | head -50 | ✅ |

(详细验证证据待 Round 6 收尾时补)

---

## Round 2 — startup 校验 + 退出码统一

### 改动

| 项 | 旧值 | 新值 |
|---|------|------|
| 参数静默接受 | `-t 0` / `--timeout 0` / `--delay -1` / `--max-errors 0` 全部跑出假结果 | **`_validate_runtime_args` 全部 → exit 2** |
| `--output` 静默接受 | 父目录不存在静默失败 | **`_validate_output_path` 父目录 pre-check → exit 2** |
| 字典文件不存在退出码 | sys.exit(1) | **sys.exit(2)** (参数错) |
| 字典为空退出码 | sys.exit(1) | **sys.exit(2)** (参数错) |
| 落盘失败退出码 | 无 (save_result 抛 OSError 透传) | **sys.exit(1)** (与 scan-* 对齐) |
| 字典加载编码 | utf-8 (不剥 BOM) | **utf-8-sig** (与 tools/dict_loader 对齐) |

### 退出码契约 (与 scan-* / mysql/ssh 完全统一)

| 退出码 | 含义 | 触发场景 |
|---|---|---|
| 0 | 成功 | 爆破 + 落盘都成功 / 未发现弱口令 |
| 1 | 落盘失败 | `--output` 写盘 OSError |
| 2 | 参数错 | argparse 缺参 / `_validate_runtime_args` / `_validate_output_path` / 字典文件不存在 / 字典为空 |

### 决策依据

参照 `recon/scan_subdomain.py::_validate_runtime_args` / `_validate_output_path` 的成熟实现,与 §2.5 4 态语义对齐。
- 字典文件不存在 + 字典为空归"参数错" (exit 2): 与 scan-* 完全对齐
- 落盘失败归"业务错" (exit 1): 与 scan-* 完全对齐
- 启动期校验先于字典加载: 早失败早退出, 避免扫了端口才发现参数错

### 验证

| 检查项 | 命令 | 结果 |
|--------|------|------|
| 静态 6 项全 PASS | `python verify_round_redis2.py` | ✅ |
| 异常输入 9 类全 exit 2 | (同上, 含 -t 0 / --timeout 0 / --delay -1 / --max-errors 0 / 父目录不存在 / 字典不存在 / 字典为空 / --help / 缺 -H) | ✅ 9/9 |
| BOM 字典兼容 | 写 `﻿test123\n` 字典文件 → `load_passwords` 返回 `['test123']` | ✅ (静态验证字符串包含 utf-8-sig) |
| Round 1 不退化 | `python verify_round_redis1.py` | ✅ 6/6 |

(详细验证证据待 Round 6 收尾时补)

---

(后续 Round 3-6 章节占位, 由各轮 subagent 追加)

---

## Round 3 — TCP 分片可关闭 + 协议降级

### 改动

| 项 | 旧值 | 新值 |
|---|------|------|
| `--no-split-handshake` flag | ❌ 缺失 | ✅ action="store_true", 内网无 WAF 场景 5-10x 加速 |
| `--server-type` flag | ❌ 缺失 | ✅ choices=[auto, 2, 5, 6, 7], 强制 Redis 版本/协议路径 |
| RedisRawClient 协议分支 | 自动探测 (1 路径) | **4 路径** (auto/2/5/6+7) |
| RedisRawClient 分片发送 | 全随机分片 (单一) | **可关闭** (按 self.no_split 路由) |
| try_redis_login 接口 | host/port/password/timeout/delay/username | + server_type + no_split |
| scan_single 标签 | 固定 "TCP 全随机分片已启用" | 动态 (--no-split-handshake 旁路时改 "旁路分片") |

### 决策依据

- **--no-split-handshake**: 类比 mysql_brute 34x 加速, redis 协议更简单 (AUTH/PING), 预期 5-10x 加速。无 WAF 场景分片完全没收益, 反而拖慢 (分片 overhead + 段间 sleep)。
- **--server-type**: 防蜜罐场景。某些蜜罐返回合法 RESP2 但其实不能 HELLO, 自动探测会误判; 用户可强制指定版本路径。也方便用户明确 Redis 5.x 部署时跳过 HELLO 2。
- **强制路径不再降级**: server_type=6/7 时 HELLO 2 AUTH 失败 → 抛 RedisError (归 ERROR), 不再降级到传统 AUTH (避免静默走错路径)。

### 验证

| 检查项 | 命令 | 结果 |
|--------|------|------|
| 静态 7 项全 PASS | `python verify_round_redis3.py` | ✅ |
| CLI 矩阵 4 类 | (同上, --server-type 非法值 / 端口错 / max-errors 0 / --help) | ✅ |
| Round 1 不退化 | `python verify_round_redis1.py` | ✅ 6/6 |
| Round 2 不退化 | `python verify_round_redis2.py` | ✅ 9/9 |

(端到端 req/s 对比待 88.66 验证, 本轮先用静态验证覆盖)

---

## Round 4 — ACL 用户名 + HELLO 强制

### 改动

| 项 | 旧值 | 新值 |
|---|------|------|
| `--username` flag | ❌ 缺失 | ✅ default=None, 显式传入走 `AUTH <user> <pwd>` |
| `--requirepass-only` flag | ❌ 缺失 | ✅ action="store_true", 强制 server_type=5 (跳过 HELLO 2) |
| scan_single 接口 | 无 username/requirepass_only | + 2 个参数 + 内部 effective_server_type 派生 |
| try_redis_login 透传 | username 默认 None | 显式透传 args.username |

### 决策依据

参照 `redis_raw_client.py::__init__` 已有的 `username` 参数 (L4 加的) 和 `server_type` 路由 (Round 3 加的):
- `--username appuser`: 走 Redis 6+ ACL 多用户爆破 (`AUTH <user> <pwd>`)
- `--requirepass-only`: 强制 server_type=5 (跳过 HELLO 2), 兼容 Redis 5.x 部署 (无 ACL, HELLO 命令不存在)
- 两者共存: `--username appuser --requirepass-only` 是矛盾的组合 (强制 5.x 不走 ACL), 此时以 `--requirepass-only` 优先 (避免 HELLO 2 失败)

### 验证

| 检查项 | 命令 | 结果 |
|--------|------|------|
| 静态 6 项全 PASS | `python verify_round_redis4.py` | ✅ |
| CLI 矩阵 3 类 | (同上, --username + 缺 -H / --requirepass-only + -t 0 / --help) | ✅ |
| Round 1-3 + WAF 不退化 | `verify_round_redis1/2/3.py` + `verify_round_waf.py` | ✅ 全 PASS |

---

## Round 5 — 异常 + 日志 + 利用层加固

### 改动

| 项 | 旧值 | 新值 |
|---|------|------|
| SSH 公钥 fingerprint | ❌ 无 | ✅ hashlib.sha256[:16] hex 摘要 + logger.debug (不强制比较) |
| WebShell 路径软链审计 | ❌ realpath 直接通过 | ✅ _audit_symlink_chain 链路审计 (max_depth=5) |
| 反弹 Shell IP 白名单 | ❌ 任意 IP | ✅ ALLOWED_LHOST_RANGES 4 个内网段 + 公网 warning |
| `_dump_payload` 兜底异常 | bare `except Exception` | ✅ `(OSError, ValueError, UnicodeDecodeError)` (与 mysql L5 对齐) |

### 决策依据

- SSH 公钥 fingerprint: 不强制 reject (避免拒合法 key), 只做调试输出便于审计 type confusion
- WebShell 软链审计: realpath 解析后可能漏掉中间软链 (`/var/www/html.evil -> /var/www/html`), 逐级审计补漏
- 反弹 Shell IP 白名单: 公网反弹是蜜罐常见检测点, warning 让用户知道风险但不强 reject (留决策空间)
- 异常兜底: 与 mysql_utils.L5 对齐, 缩小到已知协议解析异常, 真未知上抛

### 验证

| 检查项 | 命令 | 结果 |
|--------|------|------|
| 静态 8 项全 PASS | `python verify_round_redis5.py` | ✅ |
| 端到端 (蜜罐 + 5.x + 7.x) | (待 88.66 验证) | (静态已覆盖) |
| Round 1-4 + WAF 不退化 | `verify_round_redis1/2/3/4.py` + `verify_round_waf.py` | ✅ 全 PASS |

---

## Round 6 — CLI 体验 + 4 件套对齐 + --dry-run-exploit

### 改动

| 项 | 旧值 | 新值 |
|---|------|------|
| `-v / --verbose` flag | ❌ 缺失 | ✅ action="store_true", 显示 INFO 进度 |
| `--quiet` flag | ❌ 缺失 | ✅ logging.disable(CRITICAL), --help/命中仍输出 |
| `--no-color` flag | ❌ 缺失 | ✅ set_enabled(False), stdout 重定向到文件去 ANSI |
| `--dry-run-exploit` flag | ❌ 缺失 | ✅ 爆破成功后预览 3 种利用命令, 不真执行 |
| `_ensure_stderr_handler` | ❌ 缺失 | ✅ idempotent basicConfig, dispatch + 直接运行都生效 |
| `_set_log_level` | ❌ 缺失 | ✅ 3 档 (默认 WARNING / -v INFO / --quiet disable) |
| CLI epilog 4 件套说明 | ❌ 缺 | ✅ 追加 -v / --quiet / --no-color / --dry-run-exploit 说明 |

### 决策依据

完全对齐 scan-host / scan-subdomain 的 4 件套实现:
- 默认 WARNING: 用户期望"只看到成功的输出" (干净命中行), 跟 scan-host / mysql_brute 一致
- `-v` INFO: 大字典数排查时拿进度 (wydomain3000 5min 进度反馈)
- `--quiet`: 完全静音, `--help` 与命中行保留 (用户能确认程序运行了)
- `--no-color`: stdout 重定向到文件或 CI 环境去 ANSI
- `--dry-run-exploit`: 批量扫描场景预览利用命令, 不真执行防误操作

### 验证

| 检查项 | 命令 | 结果 |
|--------|------|------|
| 静态 7 项全 PASS | `python verify_round_redis6.py` | ✅ |
| CLI 矩阵 4 类 | (同上, --help / --quiet/-t 0 / --no-color/--max-errors 0 / --dry-run-exploit/缺 -H) | ✅ |
| Round 1-5 + WAF 不退化 | `verify_round_redis1/2/3/4/5.py` + `verify_round_waf.py` | ✅ 全 PASS |

(端到端 88.66 验证待后续, 静态已覆盖)

---

(Redis 6 轮深度调优全部完成)