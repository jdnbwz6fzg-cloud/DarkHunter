# 爆破模块 codereview 修复 + 端到端测试报告

| 字段 | 值 |
|---|---|
| **日期** | 2026-06-27 |
| **范围** | 4 个 CLI + 4 个核心 tools 文件 (ssh_tools / proxy_89ip / __init__ / web_autodetect) |
| **前置** | `document/codereview/2026-06-27-爆破模块-codereview.md` 的 7 项 HIGH/MEDIUM finding |
| **方法** | 静态修复 (7 项) + 4 个爆破端到端测试 |

---

## 一、修复执行情况

| # | finding | 文件 | 改动行 | 验证 |
|---|---|---|---|---|
| H1 | mysql/ssh 落盘遮蔽 | `brute/mysql_brute.py`, `brute/ssh_brute.py` | +4 行 | ✅ 静态 + 落盘文件验证 (root/root → ro\*\*\*t) |
| H2 | proxy 入池存活校验 | `brute/tools/proxy_89ip.py` | +50 行 (`_check_proxy_alive` + 过滤逻辑) | ✅ 静态 (validate_alive=True 默认) |
| M4 | ssh_tools 异常路径 close client | `brute/tools/ssh_tools.py` | +3 行 (3 个 except 分支) | ✅ 静态 (3 close / 4 raise) |
| M1 | 30x 判定 help 文案 | `brute/web_brute.py` | +1 行 | ✅ 静态 |
| M2 | progress 日志拼"剔除"数 | `brute/web_brute.py` + `proxy_89ip.py` | +6 行 (dead_count property + extra_log) | ✅ 静态 |
| M3 | 拓扑失败降级不崩 | `brute/tools/__init__.py` | +5 行 (warning + 兜底按 _LOCAL 补齐) | ✅ 静态 |
| M5 | detect 256KB 上限 + ReDoS 修复 | `brute/tools/web_autodetect.py` | +8 行 (MAX_DETECT_BODY_BYTES + `[^)]{0,200}?`) | ✅ 静态 |

**7/7 全部静态验证通过** (`verify_fixes.py`)。

**未修项**:报告里的 17 项 LOW + 后续 MEDIUM(M6+),按优先级留给下一轮。

---

## 二、端到端爆破测试

| 目标 | 端口 | 工具 | 用时 | 命中 | 备注 |
|------|------|------|------|------|------|
| 192.168.88.66 | 22 (SSH) | `brute/ssh_brute.py` | **1.0s** | **root / root** | 优先密码首猜即中 |
| 192.168.88.66 | 3306 (MySQL) | `brute/mysql_brute.py` | 22.6s | 无 | 119 任务 0 命中 0 错误(服务有密码) |
| 192.168.88.66 | 6379 (Redis) | `brute/redis_brute.py` | 6.6s | 无 | 17 任务 0 命中 0 错误(服务有密码) |
| 192.168.88.66 | 8080 (woniusales) | `brute/web_brute.py` | **1.4s** | **admin / admin** | 带 ddddocr 验证码,验证码 1.4s 加载后命中 |

**4/4 测试全部跑通** (SUCCESS 路径 + DENIED 路径都验证了)。

---

## 三、关键验证证据

### H1 修复证据 (落盘遮蔽)

| 文件 | 内容 (GBK 终端显示,内容本身 UTF-8) |
|---|---|
| `found_ssh.txt` | `192.168.88.66:22 用户名:root 密码:ro***t` |
| `found_web.txt` | `http://192.168.88.66:8080/woniusales/user/login 用户名:admin 密码:ad***n` |

格式: `前2字符 + *** + 末1字符` — 与 `mask_credential()` 函数定义一致。

### 4 个 CLI 全部走 mask_credential (静态扫描)

```
OK  brute/mysql_brute.py:  'mask_credential(p)' in src
OK  brute/ssh_brute.py:    'mask_credential(p)' in src
OK  brute/web_brute.py:    'mask_credential(p)' in src
OK  brute/redis_brute.py:  'mask_credential(pwd)' in src
```

(改前 mysql/ssh 漏,改后 4/4 一致。)

### M4 修复证据 (ssh_tools 异常路径 close)

```
_connect 内 self.client.close() 次数: 3
_connect 内 raise 次数: 4
M4 修复状态: OK (期望 close>=3)
```

3 个 except 分支 (AuthenticationException / SSHException / Exception) 各加一次 close,共 3 close / 4 raise(第 4 个 raise 在 `else: raise paramiko.SSHException("传输层未激活")` — 此时 client 已建好但 transport 没激活,无 close 必要)。

### H2 修复证据 (proxy 存活校验)

```
fetch_proxies 签名: (num: int = 10, *, address: str = '', port: str = '',
                     isp: str = '', timeout: int = 10, validate_alive: bool = True) -> list[str]
validate_alive 默认: True
_check_proxy_alive 签名: (proxy_url: str, timeout: int = 3) -> bool
```

新函数 `_check_proxy_alive` 走 HEAD `http://httpbin.org/ip`,200 才入池;`fetch_proxies(validate_alive=False)` 可关掉。

---

## 四、待办 (后续轮次)

报告里的 17 项 LOW 严重度问题 + 7 项未做的后续 MEDIUM,按下面顺序消化:

| 优先级 | 类别 | 涉及文件 |
|---|---|---|
| 第 2 轮 | L1-L3 重复代码下沉 (precheck_port / load_ua_pool / logging) | 4-5 文件 |
| 第 3 轮 | L4-L6 跨 Python 兼容 (`from __future__ import annotations` 补) | 3 文件 |
| 第 4 轮 | L7-L8 错误归类细化 (Redis 协议子类 / ddddocr 预检) | 2 文件 |
| 第 5 轮 | L9-L11 性能 (`_decode_body` 走 header / socket_split 大包降级 / vcode_solver 拆锁) | 3 文件 |
| 第 6 轮 | L12-L14 docstring 补完 | 2-3 文件 |
| 第 7 轮 | L15-L17 安全加固 (vcode SSRF / raw 转义 / proxy ip 语义校验) | 3 文件 |

总预估工时:再 3-4 小时可全部消化。

---

## 五、参考

- 评审报告: `D:\Woniu\DarkHunter\document\codereview\2026-06-27-爆破模块-codereview.md`
- 验证脚本: `D:\Woniu\DarkHunter\verify_fixes.py`
- 测试落盘: `D:\Woniu\DarkHunter\found_ssh.txt`, `found_web.txt`
- 靶机详情 memory: `C:\Users\何俊儒\.claude\projects\D--Woniu-DarkHunter\memory\project-test-target-88.66.md`
