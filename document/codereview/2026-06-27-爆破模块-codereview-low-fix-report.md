# 爆破模块 17 LOW 项修复报告

| 字段 | 值 |
|---|---|
| **日期** | 2026-06-27 |
| **范围** | 6 轮 / 17 项 LOW + dispatch 路径加固 |
| **前置** | `2026-06-27-爆破模块-codereview.md` 的 17 项 LOW finding |
| **前置修复** | `2026-06-27-爆破模块-codereview-fix-report.md` 已修 7 项 HIGH+MEDIUM |
| **方法** | 每轮 1-3 subagent 并行/串行,主 Agent 整合 + 静态验证 |

---

## 一、6 轮修复总览

| 轮 | finding | 主题 | 涉及文件 | 状态 |
|---|---|---|---|---|
| 第 2 轮 | L1-L3 | 重复代码下沉 | 7 文件(新建 net_utils.py) | ✅ |
| 第 3 轮 | L4-L6 | 跨 Python 兼容 | 3 文件 | ✅ |
| 第 4 轮 | L7-L8 | 错误归类细化 | 2 文件 | ✅ |
| 第 5 轮 | L9-L11 | 性能优化 | 4 文件 | ✅ |
| 第 6 轮 | L12-L14 | docstring 补完 | 2 文件(L14 由 L7 解决,只验证) | ✅ |
| 第 7 轮 | L15-L17 | 安全加固 | 3 文件 | ✅ |

**17/17 全部完成**(L14 由 L7 子类化顺带解决,本轮无新代码,仅验证)。

---

## 二、每轮交付物

### 第 2 轮 (L1-L3) — 重复代码下沉

| finding | 文件 | 改动 |
|---|---|---|
| L1 | `brute/tools/net_utils.py` (新) | 单一 `precheck_port` 定义 + 类型注解 + 严格 except |
| L1 | `brute/tools/__init__.py` | 加 `"net_utils"` 到 `_LOCAL` |
| L1 | `brute/mysql_brute.py`, `brute/ssh_brute.py` | 删本地 def,改 import;ssh 顺带修裸 except |
| L1 | `tools/redis_brute_io.py` | 删 precheck_port |
| L1 | `brute/redis_brute.py`, `brute/web_brute.py` | import 源改 `tools.net_utils` |
| L2 | `brute/tools/web_utils.py` | `load_ua_pool` 改 `encoding="utf-8-sig"` (修 BOM 剥除 bug) |
| L2 | `tools/dict_loader.py` | 删 `load_useragents` (功能已被 `load_ua_pool` 覆盖) |
| L2 | `brute/web_brute.py` | 改 import + 简化 try/except (load_ua_pool 自带 fallback) |
| L3 | `brute/mysql_brute.py`, `brute/redis_brute.py`, `brute/ssh_brute.py`, `brute/web_brute.py` | `logging.basicConfig` → `configure_root_logger()` (幂等) |
| L3 (路径加固) | `brute/tools/__init__.py` | sys.path 注入项目根,让直接运行下 `from darkhunter.X` 可解析 |

**验证**: `verify_round2.py` 8 项全 PASS;SSH 端到端命中 root/root < 1 秒。

### 第 3 轮 (L4-L6) — 跨 Python 兼容

| finding | 文件 | 改动 |
|---|---|---|
| L4 | `brute/tools/ssh_tools.py` | 头部加 `from __future__ import annotations` |
| L5 | `brute/tools/redis_utils.py:273-274, 303-307` | finally 块 `logger.error/warning` → `logger.debug` (+ type(e).__name__) |
| L6 | `tools/redis_brute_io.py` | 头部加 `from __future__ import annotations`;`load_passwords` 加 `filepath: str -> list[str]` 注解 |

**验证**: 6 项全 PASS;finally 块 logger.error/warning 计数 0。

### 第 4 轮 (L7-L8) — 错误归类细化

| finding | 文件 | 改动 |
|---|---|---|
| L7 | `brute/tools/redis_raw_client.py` | 新增 `RedisProtocolMismatchError(RedisError)` 子类;2 处 `'未知响应类型' in str(e)` / `'unexpected' in msg` 改 `isinstance(e, RedisProtocolMismatchError)`;`raise` 改用新类 |
| L8 | `brute/web_brute.py:main()` | 启动期预检 `import ddddocr`(仅当 `--vcode-url` 传了),缺失 `sys.exit(2)` |

**验证**: 8 项全 PASS;redis_brute 端到端跑通。

### 第 5 轮 (L9-L11) — 性能优化

| finding | 文件 | 改动 |
|---|---|---|
| L9 | `brute/tools/web_client.py:_decode_body` | 加 `content_type` 参数,优先解析 `charset=` 字段 (80% 命中率,跳过启发式);`web_request` + `web_utils` 2 调用点都传 Content-Type |
| L10 | `brute/tools/socket_split.py` | 新增 `LARGE_PACKET_THRESHOLD = 64KB` + `LARGE_PACKET_SLEEP_RANGE = (0.01, 0.1)`;`send_with_split` 大包 (>64KB) 走降级 sleep,小包走默认 |
| L11 | `brute/tools/vcode_solver.py` | 单锁 `_solver_lock` 拆 `_lock_standard` + `_lock_beta`;`get_ocr` 两个分支用各自锁 |

**验证**: 9 项全 PASS;`_decode_body` charset=GBK 命中测试 OK;SSH 端到端命中 root/root。

### 第 6 轮 (L12-L14) — docstring 补完

| finding | 文件 | 改动 |
|---|---|---|
| L12 | `brute/tools/__init__.py` | 文件头补 `@Project: DarkHunter / @File: brute/tools/__init__.py / @Author / @Time / @脚本说明` + 【职责】/【实现步骤】/【修复的 bug】三段 |
| L13 | `brute/tools/ssh_tools.py` | 文件头补 `@Project: DarkHunter` + 【设计要点】6 条;SSHUtil 5 个公开方法 (`interactive_shell` / `_recv_all` / `upload_file` / `download_file` / `run_menu`) docstring 全部补 `:param/:return/:raises` (190/198/177/153/217 字符) |
| L14 | (无新代码) | L7 子类化已解决 `redis_raw_client.py` 蜜罐识别子串 3 处重复,验证 `isinstance(e, RedisProtocolMismatchError)` 出现 2 次,控制流字符串匹配 0 次 |

**验证**: 6 项全 PASS;SSH 端到端命中 root/root。

### 第 7 轮 (L15-L17) — 安全加固

| finding | 文件 | 改动 |
|---|---|---|
| L15 | `brute/tools/web_utils.py:511-514` | vcode 绝对 URL 必须 host:port 等值,不等返 ERROR(防 SSRF 喂凭据到 attacker.example) |
| L16 | `brute/tools/web_utils.py:476` | raw 模式新增 `_has_unsafe_chars(s)` 嵌套函数,拒绝控制字符 (0x00-0x1F 除 TAB/LF/CR) + DEL + `\` + `"`;建议改用 json 模式 |
| L17 | `brute/tools/proxy_89ip.py` | 新增 `import ipaddress`;89ip 拉取循环里 regex 命中后追加语义校验:IP 段 ≤255、端口 1-65535、拒绝 multicast/unspecified (内网仍合法) |

**验证**: 9 项全 PASS(12 单元测试用例 + 9 边界测试 + SSH/Web 端到端)。

---

## 三、综合验证

### 静态验证

| 命令 | 结果 |
|---|---|
| 4 CLI `--help` 直跑 (非 dispatch) | 4/4 PASS(直接运行兼容性问题已修) |
| SSH `192.168.88.66` 端到端 | 命中 root/root < 1s |
| Web `woniusales` 端到端 | `vcode 配置: ...` 启动成功 |

### 文件改动总数

| 类别 | 文件数 | 行数 (估) |
|---|---|---|
| 新建 | 1 (`brute/tools/net_utils.py`) | +32 |
| 修改 | 12 个工具/CLI 文件 | +约 250 行, -约 80 行(净 +170) |

涉及文件清单:

```
brute/tools/net_utils.py               (新)
brute/tools/__init__.py                (L1 _LOCAL + L3 sys.path 注入 + L12 文档头)
brute/tools/ssh_tools.py               (L4 + L13)
brute/tools/redis_utils.py             (L5)
brute/tools/redis_raw_client.py        (L7)
brute/tools/redis_brute_io.py          (tools/, L6)
brute/tools/web_client.py              (L9)
brute/tools/web_utils.py               (L9 + L15 + L16)
brute/tools/socket_split.py            (L10)
brute/tools/vcode_solver.py            (L11)
brute/tools/proxy_89ip.py              (L17)
brute/mysql_brute.py                   (L1 + L3)
brute/ssh_brute.py                     (L1 + L3)
brute/redis_brute.py                   (L1 + L3)
brute/web_brute.py                     (L1 + L2 + L3 + L8)
tools/dict_loader.py                   (L2)
```

---

## 四、连带发现的问题 (已修)

1. **直接运行兼容**(L3 配合): `python brute/<cli>.py --help` 之前会因 `from darkhunter.X` 找不到而 `ModuleNotFoundError`。修复方案是在 `brute/tools/__init__.py` 加载时主动把项目根注入 `sys.path`(L3 改动覆盖了 dispatch + 直接运行两种模式)。
2. **SSH 裸 except** (L1 顺带): ssh_brute.py 原 `precheck_port` 用 `except Exception:` 太宽,新版本统一收窄为 `(socket.timeout, ConnectionRefusedError, OSError)`。

---

## 五、未做事项 (后续可考虑)

1. **`web_brute.py:42` 死 import** (`import socket` 但文件内无 `socket.` 任何用法): 不在 17 项 LOW 范围,后续 cleanup 轮次处理。
2. **`brute/__init__.py` 可注入项目根到 sys.path** 与 `brute/tools/__init__.py` 重复: 当前只在后者注入,前者保持轻量;如果未来直接 `python -c "import brute"` 跑别的脚本可能需要再注入。
3. **Redis `RedisProtocolMismatchError` 暴露面**: 当前只有 `redis_raw_client.py` 内部用,redis_brute 主循环通过 `except RedisError` 间接捕获得住(因为子类化)。如果未来要把错误细分到 caller 层(比如 `_read_response` 区分 `RedisProtocolMismatchError` 与 `RedisAuthError`),需要在 `redis_utils.py:115-117` 加细分。

---

## 六、参考

- 评审报告: `D:\Woniu\DarkHunter\document\codereview\2026-06-27-爆破模块-codereview.md`
- HIGH+MEDIUM 修复报告: `D:\Woniu\DarkHunter\document\codereview\2026-06-27-爆破模块-codereview-fix-report.md`
- 本次 LOW 修复方案: `D:\Woniu\DarkHunter\document\开发计划(方案)\2026-06-27-爆破模块17项LOW重构方案.md`
- 第 2 轮验证脚本: `D:\Woniu\DarkHunter\verify_round2.py`
- 靶机详情: `C:\Users\何俊儒\.claude\projects\D--Woniu-DarkHunter\memory\project-test-target-88.66.md`
- Subagent 拆分模式: `C:\Users\何俊儒\.claude\projects\D--Woniu-DarkHunter\memory\project-darkhunter-subagent-strategy.md`