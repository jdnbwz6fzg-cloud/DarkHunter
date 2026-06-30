# 2026-06-29 recon 模块代码审查报告

> 范围: `recon/` 目录下 8 个 recon 文件 (scan_host / scan_subdomain / scan_port / scan_dir / scan_ip2domain / scan_fingerprint / scan_stealth / common.py) + 关联的 `tools/result_writer.py` / `setting/color.py` / `recon/tools/__init__.py`。
> 排除: 各文件已有的 tuning memory 中修过的 bug (`project-scan-*-tuning.md` / `project-scapy-fusion-2026-06-29.md` / `project-nocolor-enforcement.md`)。
> 方法: 8 个独立 subagent 并行审查 + 跨文件去重,每个 agent 都读过相关 tuning memory 排除已知 bug。

---

## 一、关键结论 (TL;DR)

| 维度 | 数字 |
|------|------|
| 审查文件 | 8 (含 common.py + 7 个 scan_* 子工具) |
| 新发现 bug 总数 | 49 (跨文件去重前) / **37 (去重后)** |
| HIGH 严重度 | **5** (其中 2 个项目级 pattern 跨 6 个文件) |
| MEDIUM 严重度 | 17 |
| LOW 严重度 | 15 |
| 项目级 cross-cutting pattern | 4 个 (X1 ~ X4), 影响 ≥3 个文件 |
| 建议修复优先级 | P0 (HIGH) → P1 (MEDIUM 含 --top/HTTPS/iface) → P2 (LOW) |

**最严重的发现 (一句话)**: 用户跑 `scan-host --output X.txt` + 落盘失败时拿到 **exit 0**, 跟"1 = 落盘失败"的退出码契约矛盾 — 7 个 scan_* 工具全部中招, 是 2026-06-27 调优 Bug F/R 的"假修"。

---

## 二、HIGH 严重度 bug (5 个)

### H1. `save_result` 静默吞 OSError → 退出码契约失效 (跨 6 文件) ⭐⭐⭐

| 文件 | 行 | 跨文件 pattern 标识 |
|------|---|---------------------|
| `recon/scan_host.py` | 374-379 | scan-host |
| `recon/scan_subdomain.py` | 412-418 | scan-subdomain |
| `recon/scan_port.py` | 580 | scan-port |
| `recon/scan_dir.py` | 492-498 | scan-dir |
| `recon/scan_fingerprint.py` | (同款 pattern) | scan-fingerprint |
| `recon/scan_stealth.py` | 455-461 | scan-stealth |

**Bug**: 各 scan_* 工具都用 `try: save_result(...) except OSError: sys.exit(1)` 兜底落盘失败。但 `tools/result_writer.py:65-81` 的 `save_result` 内部 `try: ... except FileNotFoundError / PermissionError / Exception: logger.error(...); return` 把 OSError 全部吞掉不 re-raise。所以外层 try 永远接不到任何异常。

**触发场景**: `--output` 指向 readonly 文件 / 锁定文件 / ENOSPC / 权限被撤销 / NTFS 受限 ACL / `_validate_output_path` 没覆盖到的边缘场景。结果: 用户看到 `[+] ... alive` 命中 + 静默 exit 0, 实际什么都没写。

**修复方向**:
- 方案 A (推荐): 改 `tools/result_writer.py:65-81` 让 `save_result` 在 logger.error 后 re-raise 原异常 (或加 `raise=True` 参数)。
- 方案 B: 给 `save_result` 加 `success: bool` 返回值, 让 caller 据此 `sys.exit(1)`。
- 一处改动, 8+ 个调用方受益。

---

### H2. `recon/common.py:155/157` 裸 `print()` 不处理 UnicodeEncodeError (影响 7 个 scan_*) ⭐⭐⭐

```python
# recon/common.py:154-157
if color_hits and _color_module.enabled:
    print(f"{Colors.BRIGHT_GREEN}{line}{Colors.RESET}")
else:
    print(line)
```

**Bug**: Windows PowerShell 默认 stdout 是 GBK (cp936)。如果某个 probe 的 `_format_hit` 返回含中文/emoji/特殊字符的 detail (如未来 fingerprint 加中文 CMS 名), print 抛 UnicodeEncodeError, **整个 run_scan 进程死掉**, 不会走 `except Exception` 计数, 用户看到 stacktrace 而非"命中 + error_count"。

**已知自卫**: `scan_fingerprint.py` 内部已有 `_sanitize_for_print` 防御, 但只 sanitize 它自己的 detail, **不保护 common.py 这一层**。其他 7 个 scan_* 工具完全没防御。

**修复方向**:
- 把 `common.py` 的 print 换成 `setting/color.py:cprint` (line 136-147 已有 `encode(enc, errors='replace').decode(enc)` 兜底)。
- 或本地加 `try/except UnicodeEncodeError: print(line.encode(file.encoding, errors='replace').decode(file.encoding))`。

---

### H3. `scan-port --top 100` 实际返回 **579 个端口**, 5.79x 偏差 ⭐⭐

| 文件 | 行 |
|------|---|
| `recon/scan_port.py` | 93 (`_TOP100_EXTRA`) |

**Bug**: `_TOP100_EXTRA` 含 527 个端口 (不是 100 个 extra), 跟 `_TOP10/_TOP50_EXTRA` 串联去重后 `TOP_PORTS[100] = dict.fromkeys(_TOP10 + _TOP50_EXTRA + _TOP100_EXTRA) = 579` 个端口。argparse help 写"扫 TOP-N 常见端口 (支持 [10, 50, 100])", 误导用户。

**修复方向**:
- 方案 A: 把 `_TOP100_EXTRA` 截到 ~40 个端口让总数到 100, 贴近用户心智模型。
- 方案 B: 改名 `_TOP1000_EXTRA`, help 文案改为 "扫约 580 个常见端口 (扩展集)"。

---

### H4. `scan_dir` 用 `from tools.*` 桥接, `python -m recon.scan_dir` 失败 ⭐⭐

| 文件 | 行 |
|------|---|
| `recon/scan_dir.py` | 50 (双重桥接脆弱) |

**Bug**: `scan_dir.py:43-50` 用 `from tools.dict_loader / dir_scanner / result_writer import ...`, 但 `dir_scanner.py / scan_result.py` 实际位置在 `recon/tools/`, 不在 `tools/`。靠 `recon/tools/__init__.py:126-152` 走 `importlib.util.spec_from_file_location` 动态把 `recon/tools/*.py` 注册到 `sys.modules['tools.*']`。这层桥接:
1. 对 dispatcher 路径 (`darkhunter.py → recon.tools.__init__`) 有效。
2. 直接 `python -m recon.scan_dir` 在某些 CWD 顺序下 sys.path 不含项目根, `recon/tools/__init__` 不会被加载, ImportError。
3. `dir_scanner.py` 自己又用 `from tools.scan_result import ...`, 双重桥接。
4. 任何上游 brute/*.py 想 `from recon.scan_dir import ...` 会因 `tools.dir_scanner` 已注册的 module 指向 `recon/tools/dir_scanner.py`, 跟名字直觉不符。

**修复方向**:
- 方案 A: 所有子工具统一改 `from recon.tools.dir_scanner import ...` 绝对路径, 删 `recon/tools/__init__.py` 的双注册。
- 方案 B: 真把 `dir_scanner.py / scan_result.py` 移到 `tools/` 下, 删 `recon/tools/` 重复实现。

---

### H5. `scan-fingerprint --scheme https` 对自签证书直接 UNREACHABLE ⭐⭐

| 文件 | 行 |
|------|---|
| `recon/tools/fingerprint_scanner.py` | 98 (`_http_probe`) |

**Bug**: `_http_probe` 用默认 `urllib.request.urlopen`, HTTPS 走系统 CA 校验。渗透测试中自签证书 / 过期证书 / hostname mismatch 是常态, SSL 错抛 `ssl.SSLCertVerificationError` (URLError 子类) 后 `_http_probe` 返回 `(0, '')`, `try_fingerprint` 判 UNREACHABLE。

**触发场景**: 用户 `--scheme https` 测内网靶机, 大概率全部 UNREACHABLE, 没有任何降级到无校验或 HTTP 的路径。跟其他 brute 工具 (ssh/mysql/redis) 不一致 — 那些都 "continue on error"。

**修复方向**:
```python
# scheme=='https' 时
import ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
urlopen(req, context=ctx, ...)
```
仅 fingerprint 探测类降级, 不影响 web_brute 等需要真正校验的模块。

---

## 三、MEDIUM 严重度 bug (17 个)

### M1. `_resolve_hosts` exit(1) for arg error 违反退出码契约
- **文件**: `recon/scan_host.py:84, 87`
- **现象**: CIDR 解析失败用 `sys.exit(1)`, 但 1 = 落盘失败, 应是 2 = 参数错。
- **修复**: `sys.exit(1)` → `sys.exit(2)`, 跟 `_validate_runtime_args / _validate_output_path` 对齐。

### M2. `_validate_probe_mode` 漏掉 `auto` 模式的 ping 检查
- **文件**: `recon/scan_host.py:112`
- **现象**: 只 `mode == "icmp"` 时检查 `shutil.which('ping')`。`mode == "auto"` 不预检, 在无 ping 系统 (Windows Server Core / minimal container) 上 ICMP ERROR 后不 fallback 到 TCP。
- **修复**: `if mode in ("icmp", "auto"): 加 ping 检查`。

### M3. `--max-errors` help 写 "连续协议错误上限" 但实际是累计
- **文件**: `recon/scan_subdomain.py:303` + `recon/common.py:121/139/160/167`
- **现象**: `error_count` 全程只增不减 (FOUND/NOT_FOUND/UNREACHABLE 都不 reset), 但 help 写"连续"。common.py:167 日志更写 "consecutive protocol errors, abort scan" — 双重误导。
- **修复**: 二选一: (a) help 改为 "协议错误累计上限", 日志改 "cumulative protocol errors exceeded max, abort scan"; (b) 真正实现 consecutive (FOUND/NOT_FOUND 分支 reset)。

### M4. `_resolve_ports` 优先级与 docstring 矛盾: `--top` 覆盖 `--port`
- **文件**: `recon/scan_port.py:220`
- **现象**: docstring 写"优先级: wordlist > port > top > 默认字典", 实际 wordlist > top > port。用户同时传 `--top 10` 和 `-p 6379` 时, `-p 6379` 被静默忽略。
- **修复**: (a) 调代码顺序为 wordlist > port > top; 或 (b) 用 `argparse.add_mutually_exclusive_group()` 让 `-p / --top / --wordlist` 互斥。

### M5. `[!] CVE 行被染成 BRIGHT_GREEN, 应是 BRIGHT_RED
- **文件**: `recon/common.py:154`
- **现象**: `print(f"{Colors.BRIGHT_GREEN}{line}{Colors.RESET}")` 整行包色。当 `_format_hit` 返多行字符串 (含 `[!] CVE` warning 行), 整段被染绿, 语义错位。
- **修复**: `line.split('\n')` 循环, 首行 BRIGHT_GREEN, `[!]` 开头的行用 BRIGHT_RED。

### M6. service detect 同一端口被调两次, timeout 还不同
- **文件**: `recon/scan_port.py:562`
- **现象**: `--service/--cve + --output` 启用时, 第一次 probe() timeout=args.timeout(0.5s), 第二次落盘循环 timeout=2.0s, 两次都开新 socket + 第二次串行。stdout 显示无 service / 文件有 service 的不一致; N hits × 2s = 2N 秒串行。
- **修复**: 复用 probe() 里算出的 `result.detail`, save 循环不再 `_probe_service_and_cve`。

### M7. `_validate_path` 漏检 path traversal / 协议相对 URL
- **文件**: `recon/scan_dir.py:200`
- **现象**: 只检"以 / 开头" + "不含 ://"。但 urllib.parse.urljoin 静默归一化:
  - `/admin/../etc/passwd` → `/etc/passwd` (路径遍历被展开)
  - `//evil.com/admin` → `http://evil.com/admin` (协议相对 URL, SSRF)
- **修复**: 拒绝 `//` 开头, 拒绝 `..` 段, 或改成字符串拼接 `f"{base_url}{path}"` 不用 urljoin。

### M8. base_url 拼接不支持 IPv6 literal / 凭据 / 内嵌端口
- **文件**: `recon/scan_dir.py:438` + `_validate_host:289-308`
- **现象**: `--host ::1` 拼成 `http://::1:8080` (urllib 解析失败); `--host user:pass@x.com` 凭据泄露到 stdout / 日志; `--host x.com:8080 --port 9090` 拼成 `http://x.com:8080:9090` 非法。
- **修复**: `_validate_host` 用 `ipaddress.ip_address()` 区分 IPv4/IPv6, IPv6 自动加方括号; 拒绝含 `@` 的 host。

### M9. urllib 自动跟随 30x, FOUND 详情丢失原始 URL
- **文件**: `recon/tools/dir_scanner.py:78-89`
- **现象**: `[+] http://x.com/login exists (HTTP 200)` 实际是 /login 302 → /home/ 后 status=200, 真实重定向链被掩盖。308 (Permanent Redirect) 落 ERROR (不在 _FOUND_STATUS = {200,301,302,401,403})。
- **修复**: 创建 `HTTPRedirectHandler(disable follow)` + 30x 走 FOUND with Location header 详情; 把 308 加进 _FOUND_STATUS。

### M10. `--source` 启动期不校验, 未知源被静默丢弃
- **文件**: `recon/scan_ip2domain.py:236`
- **现象**: argparse 把 `--source` 当任意字符串, 没用 `choices=`, 也没在 `_validate_runtime_args` 跟 `VALID_SOURCES=('ptr','shodan','crt','hackertarget-neighbor')` 比对。错值如 `--source foo,bar` 每 IP 调一次 logger.warning 跳过, /24 扫描 254 IP × 2 错源 = 508 行告警, `--quiet` 下全静音。
- **修复**: main() 解析后 split → 跟 VALID_SOURCES 比对 → 错值 fail-fast exit 2。

### M11. `-F` / `--output` 不展开 `~` (home dir)
- **文件**: `recon/scan_ip2domain.py:230`
- **现象**: argparse 直接把 `~/ips.txt` 当字面量, `Path / os.path.abspath` 把 ~ 视为普通目录字符, 触发 `_validate_output_path` 报"父目录不存在: D:\Woniu\DarkHunter\~"。
- **修复**: `argparse type=os.path.expanduser`。

### M12. 全 UNREACHABLE 静默 0 hits, 无任何总结反馈
- **文件**: `recon/scan_ip2domain.py:369`
- **现象**: Shodan 429 时, run_scan 不打 ERROR (UNREACHABLE 不计入 error_count), 也不打 WARNING (common.py:169-171 只 logger.debug 首 5 条, 默认 WARNING 屏蔽)。用户看到 0 hits exit 0 无法判断是限流还是无 PTR。
- **修复**: 改 run_scan 返 `(found, stats)` NamedTuple 含 `unreachable_count`, main() 末尾检测全 UNREACHABLE 时 `logger.warning(...)`。

### M13. `_split_target` 不能解析 IPv6 地址 (rpartition 错误拆分)
- **文件**: `recon/scan_fingerprint.py:146`
- **现象**: `host, _, port_str = target.rpartition(':')` 对 IPv6 `2001:db8::1` 拆成 host=`2001:db8:`, port=`1`, 后续 base_url 拼出非法 URL `http://2001:db8::1:80`。
- **修复**: 用 `urllib.parse.urlparse('//' + target)` 或先识别 IPv6 含 `::` 的情况用 `[]` 包裹。

### M14. `_collect_probe_data` 串行发包, `--threads=50` 名不副实
- **文件**: `recon/tools/fingerprint_scanner.py:125`
- **现象**: 23 个探测路径串行, `--threads=50` 只并发 host 不并发 host 内 probe。一个不可达 host 累计最坏 23 × timeout = 115s。
- **修复**: 分片给 ThreadPoolExecutor 并发, 或 fast-fail (前 3-5 个 UNREACHABLE 即跳)。

### M15. SYN 探测走 scapy 默认 conf.iface, 多网卡 Windows 上 0 hits 静默复发
- **文件**: `recon/scan_stealth.py:421` (via `recon/tools/syn_scanner.py:101`)
- **现象**: `sr1_safe(pkt, ...)` 内部 `sr1(pkt, ...)` 无 `iface=` kwarg, 走 `conf.iface` 默认网卡。memory v1.4.1 已修 "scapy conf.iface 在多网卡 Windows 上选错 (WLAN DISCONNECTED vs VMnet8 host-only)" bug, 只修在 `scan-host --probe arp` 路径 (pick_iface_for_target)。scan-stealth SYN 路径不复用 `pick_iface_for_target`, **同样的 0 hits 静默 bug 复发**。
- **修复**: try_syn_port packet build 阶段用 `pick_iface_for_target(args.host)` 选 iface, 传给 `sr1_safe` 新增的 `iface=` 参数。

### M16. Ctrl+C 反馈被 executor.shutdown(wait=True) 阻塞
- **文件**: `recon/common.py:198`
- **现象**: docstring 承诺 "立即给用户反馈 [!] interrupted by user", 实际 `executor.shutdown(wait=True)` 会等所有 in-flight probe 跑完 (max wait ≈ --timeout, 默认 2s; `--delay 5s` 时更长)。长 timeout (5s) + `--threads 200` 体感卡住几秒再出消息。
- **修复**: 把 print(feedback) 提到 executor.shutdown 之前, 或用 `daemon=True` Thread 替代 ThreadPoolExecutor。

### M17. service info 'version=' 末尾空串 + 落盘格式 'version=' 字面量
- **文件**: `recon/scan_port.py:291/575`
- **现象**: `f"service={svc} version={ver}".rstrip()` 当 ver='' 末尾留 `version=` 字面量; 落盘文件里是 `192.168.88.66:22 OpenSSH version=7.4`, `version=` 是字面量不是分隔符, 跟 stdout `(service: OpenSSH version=7.4)` 不一致。
- **修复**: 条件拼接 `[f'service={svc}'] + ([f'version={ver}'] if ver else [])`; 落盘改成 `{host}:{port} {svc}/{ver}` (e.g. `OpenSSH/7.4`)。

---

## 四、LOW 严重度 bug (15 个)

| ID | 文件 | 行 | 标题 |
|----|------|---|------|
| L1 | scan_host.py | 157 | `--output` 静默追加, 重跑累积重复 |
| L2 | scan_host.py | 200 | `--delay` 无上限, `--delay 999999` 可达 11 天 |
| L3 | scan_host.py | 380 | `logger.info "results saved"` 默认隐藏, 无用户确认 |
| L4 | scan_host.py | 357 | `scan_name` 回显原始 args.host, 长输入让日志膨胀 |
| L5 | scan_host.py | 391 | auto mode detail 字符串不一致 (icmp vs tcp:auto) |
| L6 | scan_port.py | 575 | 落盘格式 'version=' 字面量写进文件 |
| L7 | scan_port.py | 291 | ver 为空时末尾留 'version=' |
| L8 | scan_port.py | 244 | _format_hit docstring 跟实际不符 |
| L9 | scan_port.py | 304 | `[!] CVE` 行重复 host:port |
| L10 | scan_port.py | 365 | _validate_output_path 不检查 --output 是目录 |
| L11 | scan_dir.py | 282 | Windows 上 os.access(W_OK) 对受限 ACL 返回 True |
| L12 | scan_dir.py | 174 | wordlist 含 ? / # 时 urljoin 把路径语义当成 query/fragment |
| L13 | scan_ip2domain.py | 319 | `--source` 大小写敏感, `--source SHODAN` 静默 0 hits |
| L14 | scan_ip2domain.py | 319 | `--source ''` 空串或全逗号产生静默 0-hits 扫描 |
| L15 | scan_ip2domain.py | 356 | scan_name 日志误导 (显示 crt= 跟实际 sources 列表脱钩) |
| L16 | scan_fingerprint.py | 121 | `--port 0` 注释说 auto 实际没实现 |
| L17 | scan_fingerprint.py | 186 | `_format_cve_lines` 缺 _sanitize_for_print 兜底 |
| L18 | scan_fingerprint.py | 294 | `NO_COLOR=''` (空字符串) 误判 set |
| L19 | scan_fingerprint.py | 401 | 'all 404' 短路 NOT_FOUND 语义混乱 |
| L20 | scan_subdomain.py | 177 | `_normalize_host` 接受 IP 字面量 / 空标签 / 多点畸形 |
| L21 | scan_stealth.py | 414 | RST 收包超时硬编码 0.5s, 跟 --timeout<0.5 冲突 |
| L22 | common.py | 5 | 模块 docstring 过时 (写 "5 scan_*.py CLIs", 实际 8) |

(注: X3 `NO_COLOR=''` 跨 scan_fingerprint / scan_dir, 已计入 L18; X2 `consecutive vs 累计` 已计入 M3; X1 / X4 跨文件已计入 H1 / H2。)

---

## 五、项目级 cross-cutting pattern (跨文件修复)

| Pattern ID | 描述 | 跨文件 | 推荐修复点 |
|------------|------|--------|------------|
| **X1** | `save_result` 吞 OSError | 6 个 scan_* | `tools/result_writer.py:65-81` 一处改, 8+ 调用方受益 |
| **X2** | "consecutive vs 累计" 语义错位 | scan_subdomain + common.py | `common.py:121/167` + scan_subdomain help 文案 |
| **X3** | `NO_COLOR=''` 空串误判 set | scan_fingerprint + scan_dir + dispatcher | `setting/color.py:_should_disable_via_env()` 单点 + 各调用方 |
| **X4** | print() 无 UnicodeEncodeError 兜底 | common.py → 7 scan_* | `common.py:154-157` 换 cprint 或本地 try/except |

---

## 六、建议修复优先级

| 优先级 | bug 数 | 修复策略 |
|--------|--------|----------|
| **P0** (HIGH) | 5 | 立即修, 修复 H1 (X1 save_result) 是单点改动效益最大 |
| **P1** (MEDIUM) | 17 | 排期修, M3 / M15 是 user-facing 体验, M4 / M5 / M6 是端口扫描核心功能 |
| **P2** (LOW) | 15 | 顺带修, 大多是文案/格式/边缘 case |

---

## 七、主动审查但未发现新 bug 的部分 (确认已 OK)

- `_ensure_stderr_handler` 幂等性 — 各文件实现一致
- 染色/IO 双重门 (`color_hits` + `_color_module.enabled`) — common.py 正确
- `_parse_port_spec` 4 种格式 (单/范围/列表/all) + 1-65535 校验
- `_validate_runtime_args` 4 维数值校验 (threads/timeout/delay/max_errors)
- `try_port_open` 4 态 ScanResult + finally 关 socket
- KeyboardInterrupt 双层捕获 (run_scan + dispatcher)
- `_color_module` 运行时读取
- import 路径 (`setting.color` / `tools.scan_result` via 双注册) — 已存在但 H4 仍是脆弱

---

## 八、排除项 (避免重复报告)

- 各 `project-scan-*-tuning.md` 中已修过的 50+ bug (K 高危 / 4 件套 / INFO 隐藏 / Ctrl+C 干净退出 / W 退出码规范化 / 静态规则表 / Shodan 数据源补强 等)
- `project-scapy-fusion-2026-06-29.md` v1.4.0→v1.4.1 修过的 5 个漏修 (syn_scanner / scapy_compat / scan-stealth)
- `project-nocolor-enforcement.md` 主项目级 NO_COLOR 一致性修补
- `project-scan-ip2domain-source-boost.md` Shodan / HackerTarget 数据源补强

---

## 九、修复 ROI 排序

| 排名 | 改动 | 影响范围 | 难度 | 推荐立即做? |
|------|------|----------|------|-------------|
| 1 | H1: `tools/result_writer.py` 改 raise OSError | 8+ 调用方受益 | 5 分钟 | ✅ |
| 2 | H2: `common.py:154-157` print 换 cprint | 7 scan_* 受益 | 5 分钟 | ✅ |
| 3 | M3: `common.py:121/167` consecutive→cumulative | 7 scan_* 受益 | 10 分钟 | ✅ |
| 4 | H4: `recon/tools/__init__.py` 删双注册, 改 `from recon.tools.*` 绝对路径 | 7 scan_* + recon/tools/*.py | 30 分钟 | ✅ |
| 5 | H3: `_TOP100_EXTRA` 改名 + 截到 ~40 ports | scan-port 体验 | 5 分钟 | ✅ |
| 6 | H5: HTTPS fingerprint `ctx.check_hostname=False, ctx.verify_mode=CERT_NONE` | fingerprint 命中率 | 5 分钟 | ✅ |
| 7 | M15: scan-stealth `pick_iface_for_target` 兜底 | scan-stealth 多网卡 | 10 分钟 | ✅ |
| 8 | M1/M2/M4/M5/M6/M7-M14 | 单文件 | 中等 | 排期 |
| 9 | L1-L22 | 单文件 | 小 | 顺带 |

---

报告生成于 2026-06-29, 审查方法: 8 个独立 subagent 并行 + 跨文件去重。
下次 recon 模块审查建议在 v1.6.0+ 完成 H1-H5 修复后。

---

## 十、修复状态 (2026-06-29 落地)

> 修复方案: `document/开发计划(方案)/2026-06-29-recon-codereview修复方案.md`。
> 执行方式: 5 个并行 subagent (组 A-E) + 主 Agent 串行收尾跨文件 pattern (组 CORE)。
> 全部改动 `py -3.8 -m py_compile` 通过; 关键项已 e2e / 单测验证。

### 已修

| 类别 | 已修 |
|------|------|
| HIGH | H1/X1 (save_result re-raise, e2e exit 1 ✓) · H2/X4 (common.py 改 cprint 兜底 + 逐行染色) · H3 (--top 文案) · H5 (HTTPS CERT_NONE) |
| MEDIUM | M1 M2 M3(log+help) M4 M6 M7 M8 M9 M10(exit 2 ✓) M11 M12 M13(IPv6 ✓) M14 M15 M16 M17 |
| LOW | L1 L2 L6 L7 L8 L9 L10 L11 L12 L15 L16(1-65535 ✓) L17 L19 L20 L21 L22 |
| 跨文件 pattern | X1 · X2 · X3(env_disables_color 单点, 空串→不关色 ✓) · X4 |

### 排除 (2 项)

- **H4** (删 `recon/tools` 双注册桥接): 与**本项目规范 §3.3** (强制子项目复制 importlib
  双注册模式) 冲突, 是既定架构非 bug → **用户确认跳过**, 桥接保留。
- **L18** (`scan_fingerprint` `NO_COLOR=''`): 实测 `is not None` 已是正确保守行为 →
  **不单独改** (并入 X3 统一为 no-color.org 非空语义)。

### X3 扩展说明

实测发现 `os.environ.get("NO_COLOR") is not None` 跨 ~20 文件 (recon + brute + dispatcher)。
本次**单点化**: 新增 `setting/color.py:env_disables_color()` (非空才关色),
`_detect` / `darkhunter/color_flags.py` / 9 个 recon 子工具门控全部改用它。
**brute/\* 的同款门控本次未动** (recon codereview 范围外), 留作后续一并统一。

### 验证摘要

- `py_compile`: 17 改动文件全 OK (Python 3.8)。
- e2e: H1 (scan-host 命中后落盘失败 → exit 1) · M10 (--source FOO → exit 2) ·
  M13 (`_split_target('[::1]:80')` → `('::1', 80)`) · H3·M3·L16 help 文案 · X3 空串保色。
- 回归: `verify_scapy_fusion` 11/11 · `verify_fingerprint` PASS · `verify_service_detect` 4/4。