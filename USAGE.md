# python_tool 使用文档

> 探测 + 弱口令爆破工具集,自写协议 + ThreadPool + per-worker jitter。
> **仅限授权测试使用** — 未经授权对系统进行攻击属违法行为。

---

## 目录

- [1. 快速开始](#1-快速开始)
- [2. 目录结构](#2-目录结构)
- [3. 依赖与环境](#3-依赖与环境)
- [4. recon/ — 探测项目](#4-recon--探测项目)
- [5. brute/ — 爆破项目](#5-brute--爆破项目)
- [6. 共享 tools/](#6-共享-tools)
- [7. 字典文件](#7-字典文件)
- [8. 行为约定与退出语义](#8-行为约定与退出语义)
- [9. 已知约束与坑](#9-已知约束与坑)
- [10. 修复历史](#10-修复历史)

---

## 1. 快速开始

> 已验证 Python 3.8.8 / 3.12.9 双版本可同时跑 (2026/6 重构 web 模块)

```powershell
# 探测(进入 recon/ 子目录运行)
cd recon
python scan_host.py -H 192.168.88.0/24 -t 100
python scan_port.py -H 192.168.88.66 -p 1-1000 -t 200
python scan_dir.py -H 192.168.88.66 --port 8080
python scan_subdomain.py -H microsoft.com -t 100
python scan_ip2domain.py -H 8.8.8.8            # PTR 单 IP
python scan_ip2domain.py -H 192.168.88.0/24 -c  # 整段 + crt.sh 增强

# 爆破(进入 brute/ 子目录运行)
cd ..\brute
python mysql_brute.py -H 192.168.88.66 -U user.txt
python redis_brute.py -H 192.168.88.66
python ssh_brute.py -H 192.168.88.66
python web_brute.py -H 192.168.88.66  # 需 Python 3.10+
```

字典不指定时:
- 探测默认走 `wordlists/` 下 12 个文件(见 §7)
- 爆破密码字典: `passwd.txt`(~730 条)
- 爆破用户名字典: `user.txt`(22 条);SSH 不传 `-U` 时**只试 `root`**

---

## 2. 目录结构

```
python_tool/
├── recon/                         ← 探测项目(cd recon 运行)
│   ├── scan_host.py               ICMP 主机存活(跨平台 ping)
│   ├── scan_port.py               TCP 端口扫描
│   ├── scan_dir.py                HTTP 目录/路径扫描(urllib)
│   ├── scan_subdomain.py          DNS 子域枚举
│   └── tools/                     6 个探测专用模块
│       ├── __init__.py            re-export 父目录共享 3 模块
│       ├── address_tool.py        IP/网段/范围解析
│       ├── host_scanner.py        跨平台 ICMP ping 封装
│       ├── port_scanner.py        TCP connect 封装
│       ├── dir_scanner.py         urllib HTTP 请求封装
│       ├── subdomain_scanner.py   gethostbyname 封装
│       └── scan_result.py         ScanStatus 4 态 + ScanResult dataclass
│
├── brute/                         ← 爆破项目(cd brute 运行)
│   ├── mysql_brute.py             MySQL 弱口令(v10 协议 + 分片)
│   ├── redis_brute.py             Redis 弱口令(RESP2 + 分片 + 利用)
│   ├── ssh_brute.py               SSH 弱口令(paramiko + 后利用)
│   ├── web_brute.py               Web 弱口令(实验性,需 py3.10+)
│   └── tools/                     12 个爆破专用模块
│       ├── __init__.py            re-export 父目录共享 3 模块
│       ├── socket_split.py        TCP 全随机分片
│       ├── login_result.py        LoginStatus 4 态 + LoginResult
│       ├── redis_raw_client.py    手写 RESP2 客户端
│       ├── redis_utils.py         Redis 业务 + 利用函数
│       ├── mysql_raw_client.py    手写 MySQL v10 客户端
│       ├── mysql_utils.py         MySQL 轻量入口
│       ├── ssh_tools.py           paramiko 封装
│       ├── web_client.py          HTTP 客户端(urllib3)
│       ├── web_utils.py           Web 业务工具
│       ├── web_autodetect.py      form 字段自动嗅探
│       ├── vcode_solver.py        验证码(实验性,未完成)
│       └── proxy_89ip.py          89ip 代理池
│
├── tools/                         ← 跨类共享核心(3 个)
│   ├── __init__.py                空
│   ├── result_writer.py           落盘 + 凭据遮蔽 + 0600/icacls
│   ├── dict_loader.py             4 种字典 parser + 路径常量
│   └── redis_brute_io.py          通用 load_passwords + precheck_port
│
├── wordlists/                     12 个字典(从通用密码本加载)
├── USAGE.md                       本文档
└── *.log / *.txt                  运行时日志与命中落盘
```

### 子项目如何 import 父目录 tools

`recon/tools/__init__.py` 和 `brute/tools/__init__.py` 用 `importlib.util` 把父目录的 3 个共享模块加载到 `sys.modules['tools.<name>']`,这样:
- 子项目脚本 `from tools.address_tool import parse` → 走子目录 `tools/` 包,找到本子目录的 `address_tool.py`
- 子项目脚本 `from tools.result_writer import save_result` → 走子目录 `tools/` 包,在 `__init__` 找 `result_writer` 属性(已 re-export)

---

## 3. 依赖与环境

### Python 版本

测试通过: **Python 3.8 / 3.10 / 3.12** (2026/6 重构: web_brute 同样支持 3.8)

### 第三方库

```powershell
python -m pip install paramiko
```

- `paramiko` 5.x — SSH 客户端(ssh_brute.py)
- 顺带拉 `bcrypt / cryptography / pynacl / invoke`
- `web_brute` 已脱 `requests` 依赖,走 `urllib3`(1.26.x / 2.x 通用;Python 3.8 / 3.12 双跑通)

**MySQL / Redis / 探测类不依赖任何第三方库** — 全部手写或纯标准库。

### 字符编码(PowerShell GBK 环境必看)

```powershell
$env:PYTHONIOENCODING='utf-8'
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
```

或 `chcp 65001` 切到 UTF-8。

---

## 4. recon/ — 探测项目

4 个扫描脚本 + 6 个 tools/ 模块,统一架构:
- `ThreadPoolExecutor + as_completed + stop_flag`
- delay jitter 在 worker 内,主循环不 sleep
- `max_errors` 触顶自动停
- `--output` 走 `result_writer`,POSIX 0600 / Windows icacls 收紧 ACL

### 4.1 `scan_host.py` — ICMP 主机存活

跨平台 `ping`(Windows `ping -n 1 -w`,Linux `ping -c 1 -W`),支持 CIDR / 范围 / 单 IP。

```powershell
cd recon
python scan_host.py -H 192.168.88.0/24 -t 100
python scan_host.py -H 192.168.88.1-192.168.88.100 --output alive.txt
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | CIDR / 范围 / 单 IP(用 `address_tool.parse` 解析,范围上限 65536) |
| `-t / --threads` | 100 | 并发线程数 |
| `--timeout` | 2 | 单次 ping 超时秒 |
| `--delay` | 0 | per-worker jitter |
| `--max-errors` | 100 | 连续 ERROR 上限 |
| `--output` | 无 | 落盘 |

### 4.2 `scan_port.py` — TCP 端口扫描

`socket.create_connection`,支持 4 种端口格式:单值 / range / 列表 / "all"。`ConnectionRefusedError` → NOT_FOUND,`socket.timeout / OSError` → UNREACHABLE。

```powershell
cd recon
python scan_port.py -H 192.168.88.66 -p 1-1000 -t 200
python scan_port.py -H 192.168.88.66 -p 80,443,3306,6379,8080
python scan_port.py -H 192.168.88.66 --top 100
python scan_port.py -H 192.168.88.66 -p all  # 1-65535,慢
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | 目标 |
| `-p / --port` | 必填 | `80` / `1-1024` / `22,80,443` / `all` |
| `--top` | 0 | `10` / `50` / `100`(从内置 TOP_PORTS 选) |
| `--wordlist` | 无 | 端口字典(默认 `wordlists/nmap-ports-top1000.txt`) |
| `-t / --threads` | 200 | 并发 |
| `--timeout` | 0.5 | connect 超时 |
| `--delay` | 0 | per-worker jitter |
| `--service` | off | 命中后抓 banner 解析服务/版本 (走 `recon/tools/service_detect`) |
| `--cve` | off | 在 `--service` 基础上查 `tools.cve_match` 静态 CVE 规则 |
| `--output` | 无 | 落盘 (`--service` 时附 `service/version` 段) |

### 4.3 `scan_dir.py` — HTTP 目录/路径扫描

`urllib.request` GET,默认走 `wordlists/dirs_400.dict`(362 路径)。SSRF 校验:路径必须以 `/` 开头、不能含 `://`。

```powershell
cd recon
python scan_dir.py -H 192.168.88.66 --port 8080
python scan_dir.py -H target.com --scheme https -t 50 --wordlist paths.txt
python scan_dir.py -H 192.168.88.66 --delay 0.1 --output found.txt
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | 目标主机 |
| `--port` | 0 | 端口(0 按 --scheme 推断) |
| `--scheme` | http | `http` / `https` |
| `--wordlist` | 无 | 路径字典(默认 `dirs_400.dict`) |
| `-t / --threads` | 50 | 并发 |
| `--timeout` | 5 | 单次超时 |
| `--delay` | 0 | per-worker jitter |
| `--ua` | 兼容 UA | 自定义 User-Agent |
| `--output` | 无 | 落盘 |

### 4.4 `scan_subdomain.py` — DNS 子域枚举

`socket.gethostbyname`(无原生超时,靠线程池挤出)。默认走 `wordlists/subdomains_top200.txt`(200 常见前缀)。

```powershell
cd recon
python scan_subdomain.py -H microsoft.com -t 100
python scan_ip2domain.py -H 8.8.8.8            # PTR 单 IP
python scan_ip2domain.py -H 192.168.88.0/24 -c  # 整段 + crt.sh 增强
python scan_subdomain.py -H target.com --wordlist subs.txt -t 50 --delay 0.05
python scan_subdomain.py -H target.com --output subs.txt
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | 主域(形如 `target.com`) |
| `--wordlist` | 无 | 前缀字典(默认 `subdomains_top200.txt`) |
| `-t / --threads` | 100 | 并发(DNS 缓存命中 < 1ms) |
| `--timeout` | 2 | 软超时参考 |
| `--delay` | 0 | per-worker jitter |
| `--output` | 无 | 落盘,格式 `sub → ip` |

### 4.5 recon/tools/ 独立使用

```python
# 必须在 recon/ 子目录或 sys.path 含 recon/
from tools.address_tool import parse
from tools.host_scanner import try_host_alive
from tools.port_scanner import try_port_open
from tools.dir_scanner import try_dir_exists, DEFAULT_UA
from tools.subdomain_scanner import try_subdomain_resolve
from tools.scan_result import ScanStatus, ScanResult

# IP 段解析
hosts = parse("192.168.88.0/24")        # CIDR
hosts = parse("192.168.88.1-100")       # 范围(上限 65536)
hosts = parse("192.168.88.66")          # 单 IP

# 4 态枚举(对齐 brute 的 LoginStatus)
# FOUND / NOT_FOUND / UNREACHABLE / ERROR
# is_continuable: 只 ERROR 计入 error_count
```

---

### 4.5 scan_ip2domain — IP 反查域名

**数据源**
- **PTR** (默认): `socket.gethostbyaddr()` 走系统 resolver, 返回主本机名 + 别名 (CNAME of PTR)
  跨平台, 本地 DNS 缓存命中 < 1ms, 适合大批量 IP
- **crt.sh** (`-c/--crt` 启用): 证书透明度日志, 公开 API 无需 key
  能查到未配 PTR 的 CDN 共享 IP 上的历史域名, 但单次 ~2-5s, 建议加 `--delay 0.3+`

**输入格式** (三选一或组合)
- `-H 8.8.8.8` — 单 IP
- `-H 192.168.88.0/24` — CIDR (复用 `tools.address_tool.parse`)
- `-H 10.0.0.1-10.0.0.50` — 范围
- `-F ips.txt` — 文件, 每行一个 IP/CIDR/范围, 支持 `#` 注释

**典型使用**
```powershell
# PTR 单 IP
python scan_ip2domain.py -H 8.8.8.8

# 整网段 PTR 扫描
python scan_ip2domain.py -H 192.168.88.0/24 -t 100 --output ptr.txt

# 启用 crt.sh (会查证书透明度日志, 适合没配 PTR 的 CDN IP)
python scan_ip2domain.py -H 1.2.3.4 -c --delay 0.3

# 文件批量 + crt.sh
python scan_ip2domain.py -F ips.txt -c --delay 0.5 --output result.txt
```

**输出格式** (--output 钉盘, 权限 0600)
```
8.8.8.8 -> dns.google
1.2.3.4 -> example.com,cdn.example.com,api.example.com
```

**判定语义** (与 scan_subdomain / scan_host 对齐)
- `FOUND`: 找到至少一个域名 (PTR 或 crt)
- `NOT_FOUND`: 名字解析失败 (herror / gaierror) — 目标 IP 没配 PTR
- `UNREACHABLE`: 网络层错 (URLError / OSError / ENETUNREACH) — 不计入 error_count
- `ERROR`: 协议错 / 未知异常 — 计入 error_count, 达到 `--max-errors` 自动停

**已知限制**
- 系统 resolver 无原生 timeout, 仅靠线程池排队 + jitter 控速
- crt.sh 公开 API ~5 qps, 启用时强烈建议 `--delay 0.3+` 否则容易被 429
- crt.sh 单次响应最大 4MB, 极少数热门 IP 会被截断 (忽略, 不报错)

### 4.6 `scan_fingerprint.py` — Web 应用指纹

`urllib.request` 抓首页 + 15 个特征路径 → 9 类 CMS / 框架 / 版本识别
(RuoYi / WordPress / SpringBoot / ThinkPHP / Laravel / Struts2 / Drupal /
Joomla / Tomcat). 单一信号不报, 至少 2 个特征才报 FOUND. 命中后可选
`--cve` 走 `tools.cve_match` 静态规则查 CVE (跟 `scan-port --cve`
同源规则表 `data/cve_rules.json`).

```powershell
cd recon
python scan_fingerprint.py -H 192.168.88.66 --port 8080
python scan_fingerprint.py -H target.com --scheme https --port 443 --cve
python scan_fingerprint.py -F hosts.txt -t 50 --delay 0.1 --output cms.txt
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | 目标主机 (IP / 域名 / CIDR / 范围, 走 `address_tool.parse`) |
| `--port` | 80 | 目标端口 (`-H` 不含 `host:port` 时生效, `-F` 每行 `host:port` 优先) |
| `--scheme` | http | `http` / `https` |
| `-F / --host-file` | 无 | 主机列表文件, 每行 `host[:port]`, `#` 开头 / 空行跳过 |
| `-t / --threads` | 50 | 并发 (urllib 串行发包, 默认 50 防被 ban) |
| `--timeout` | 5 | 单次 HTTP 超时秒 |
| `--delay` | 0 | per-worker jitter |
| `--max-errors` | 100 | 连续 ERROR 上限 |
| `--ua` | 随机 | 自定义 User-Agent, 默认从 `wordlists/useragents.dict` 随机选 1 个 |
| `--cve` | off | 命中 CMS 后查 `tools.cve_match` 静态规则 |
| `--output` | 无 | 落盘 (权限 0600, 格式: `host:port CMS: framework version: X`) |

**输出**
```
[+] 192.168.88.66:8080  hit (CMS: RuoYi version: 4.7.4)
[+] blog.example.com:80  hit (CMS: WordPress version: 6.2)
[!] 192.168.88.66:8080  CVE: CVE-2023-49371 (HIGH) RuoYi-Vue arbitrary file download
```

**退出码**
- 0 成功 (含 precheck 失败视为正常结束)
- 1 落盘失败 (`--output` 写盘 OSError)
- 2 参数错 (argparse / `--port` 非法 / 主机列表空)

**已知限制**
- HTTPS 当前只发明文 HEAD, `443/8443` 等端口会探失败但不影响其它端口 (`http` 服务正常命中)
- 框架特征依赖关键词 + 路径, HTML 大改版可能误报 (但单一信号不会报, 至少 2 特征)
- CVE 规则是静态内置, 不连 NVD API, 数据时效到 2024 年 (本项目不主动同步)

---

## 5. brute/ — 爆破项目

4 个爆破脚本 + 12 个 tools/ 模块。共同架构:TCP 全随机分片绕过 WAF/IDS。

### 5.1 `mysql_brute.py` — MySQL 弱口令

自写 MySQL v10 协议 + mysql_native_password 认证 + TCP 全随机分片。命中后打印用户名/密码/版本。

```powershell
cd brute
python mysql_brute.py -H 192.168.88.66 -U user.txt
python mysql_brute.py -H 192.168.88.66 -U user.txt -PASS passwd.txt -t 20 --timeout 5 --delay 0.1 --max-errors 50 --output found.txt
python mysql_brute.py -H 192.168.88.66 -U user.txt --no-split-handshake -t 30 --delay 0.05  # 加速(WAF 不匹配握手时)
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | 目标 IP / 域名 |
| `-P / --port` | 3306 | 端口 |
| `-U / --users` | `user.txt` | 用户名字典 |
| `-PASS / --passwords` | `passwd.txt` | 密码字典 |
| `-t / --threads` | 10 | 并发 |
| `--timeout` | 3 | 连接超时 |
| `--delay` | 0 | per-worker jitter |
| `--max-errors` | 100 | 连续 ERROR 上限 |
| `--no-split-handshake` | False | 跳过握手分片(加速 ~1.5s/连接) |
| `--output` | 无 | 落盘(权限 0600) |

**输出**: `[+] 192.168.88.66:3306 存在弱口令! 用户名: root | 密码: <pwd> | 版本: 10.1.38-MariaDB`

### 5.2 `redis_brute.py` — Redis 弱口令

自写 RESP2 协议 + 全随机分片 + 利用菜单(SSH 公钥 / crontab 反弹 / WebShell)。

```powershell
cd brute
python redis_brute.py -H 192.168.88.66
python redis_brute.py -H 192.168.88.66 -PASS passwd.txt -t 10 --delay 0.1
python redis_brute.py -H 192.168.88.66 -PASS passwd.txt -t 20 --output found.txt
```

**利用菜单** — 命中后问 `是否对该主机进行漏洞利用?(y/n)`,输 `y` 进入:
1. 写入 SSH 公钥(白名单 `/root/.ssh/authorized_keys`)
2. 写入 crontab 反弹 Shell(白名单 `/var/spool/cron/root`)
3. 写入 WebShell(白名单 + 强制小写单点 .php)

所有利用走 `socket_split.send_with_split` 全随机分片,前后自动备份/恢复 `CONFIG SET dir / dbfilename`。

**协议兼容**:
- RESP3 锁定:首次 `HELLO 2 AUTH <pwd>` 锁定 RESP2,服务端 < 6.0 降级传统 `AUTH <pwd>`
- Redis 6+ ACL:暂未暴露 `--username` CLI,代码层可传 `try_redis_login(..., username='your_user')`

### 5.3 `ssh_brute.py` — SSH 弱口令

**SSH 协议层不支持 TCP 分片** —— paramiko 封装 SSH packetizer,无法注入 send hook;userauth 后密文 WAF 无明文可匹配。

```powershell
cd brute
python ssh_brute.py -H 192.168.88.66                    # 只试 root
python ssh_brute.py -H 192.168.88.66 -U user.txt        # 多用户
python ssh_brute.py -H 192.168.88.66 -U user.txt -PASS passwd.txt -t 20 --all --delay 0.1 --output found.txt
python ssh_brute.py -H 192.168.88.66 -p 2222 -U user.txt
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `-H / --host` | 必填 | 目标 IP |
| `-p / --port` | 22 | 端口 |
| `-U / --users` | 无 | 用户名字典(不传只试 root) |
| `-PASS / --passwords` | `passwd.txt` | 密码字典 |
| `-t / --threads` | 10 | 并发 |
| `--timeout` | 3 | 连接超时 |
| `--delay` | 0 | per-worker jitter |
| `--all` | False | 找全部弱口令(默认找到一个停) |
| `--output` | 无 | 落盘 |

**后利用菜单** — 命中后问 `是否进入后利用终端?(y/n)`,输 `y` 进入:
1. 命令交互(Win 用 `recv_ready` 轮询)
2. 文件上传(SFTP)
3. 文件下载(SFTP)

### 5.4 `web_brute.py` — Web 弱口令(实验性,需 py3.10+)

⚠️ 当前 Python 3.8 上 import 失败(web_utils 用 `X | Y` PEP 604 语法)。需 3.10+。

```powershell
cd brute
python web_brute.py -H 192.168.88.66
python web_brute.py -H target.com --wordlist subs.txt
```

UA 池走 `wordlists/useragents.dict`(447 条);form 字段自动嗅探走 `web_autodetect`。

### 5.5 brute/tools/ 独立使用

```python
# 必须在 brute/ 子目录或 sys.path 含 brute/
from tools.login_result import LoginStatus, LoginResult
from tools.socket_split import send_with_split, enable_tcp_nodelay
from tools.redis_raw_client import RedisRawClient
from tools.mysql_raw_client import MysqlRawClient
from tools.ssh_tools import SSHUtil, try_ssh_login
from tools.redis_utils import try_redis_login, unauthorized_public_key
from tools.mysql_utils import try_mysql_login

# 4 态登录结果(redis/mysql 共享)
# SUCCESS / DENIED / UNREACHABLE / ERROR
# is_continuable: 只 ERROR 计入 error_count

# TCP 分片
sock = socket.create_connection(('host', 6379))
enable_tcp_nodelay(sock)
send_with_split(sock, b'AUTH mypassword\r\n')
# 3-6 段随机切割 + 段间 sleep 0.05-0.3s
```

### 5.6 核心特性:TCP 全随机分片

针对依赖"完整命令匹配"的 WAF/IDS,**所有发往 Redis / MySQL 服务端的字节流**都走全随机分片:
- **随机切割**:每次发送拆为 3-6 段,切割位置随机选(短包降级为整包)
- **段间随机 sleep**:0.05-0.3s
- **TCP_NODELAY**:禁用 Nagle,确保每段立即 flush

实现:`tools/socket_split.py`(redis_raw_client + mysql_raw_client 共用)。

### 5.7 `brute_reuse.py` — 凭据横移复用 (P0, 2026-06-28 加)

把一个或多个命中凭据 (`--cred` / `--from-hit`) 自动投到目标网段的所有支持端口
(ssh / mysql / redis / web). 不重写 4 个现有 brute 协议层, 直接 `import` 它们
的 `try_*_login` 函数, 复用了 7 轮调优的稳定实现.

```powershell
cd brute
python brute_reuse.py --cred root:666888 --target 192.168.88.66 --ports 22,3306,6379
python brute_reuse.py --from-hit found.txt --target 192.168.88.0/24 --ports 22,3306
python brute_reuse.py --cred admin:admin --target 10.0.0.0/24 --protocols ssh -t 30
python brute_reuse.py --from-hit found.txt --target 192.168.88.66 -v --output reuse.txt
```

| 参数 | 默认 | 含义 |
|---|---|---|
| `--cred` | 必填或 `--from-hit` | 凭据, 格式 `user:pass[:source]`, 可多次传 |
| `--from-hit` | 必填或 `--cred` | `result_writer` 落盘文件, 自动提取 user/username + pass/password 键值对 (宽容匹配 mysql/redis/ssh/web 4 种历史格式) |
| `-H / --target` | 必填 | 目标 IP / CIDR / 范围 / **域名** (含字母走域名直通, 跟 scan_fingerprint 对齐) |
| `--ports` | TOP 凭据端口 | 逗号分隔, 支持范围. 默认 22,3306,6379,8080,80,443,8000,8443,2222,6380,8888,9090,33060,16379 |
| `--protocols` | auto | 强制协议白名单 (逗号分隔), 例 `--protocols ssh,mysql`. 默认按端口自动路由 |
| `-t / --threads` | 20 | 并发 (横移场景 10-30 推荐) |
| `--timeout` | 5 | 单次连接超时秒 |
| `--delay` | 0.1 | per-worker jitter, 横移要慢防 fail2ban |
| `--max-errors` | 100 | 连续 ERROR 上限 |
| `--all` | False | 收齐所有命中 (默认: 第一个 SUCCESS 即停, 跟现有 4 个 brute 对齐) |
| `--output` | 无 | 落盘命中凭据 (POSIX 0600 + Windows icacls, 走 `result_writer.save_result`) |

**协议路由表** (port -> protocol):

| 端口 | 协议 | 调用的 `try_*_login` |
|---|---|---|
| 22, 2222 | ssh | `brute.tools.ssh_tools.try_ssh_login` |
| 3306, 33060 | mysql | `brute.tools.mysql_utils.try_mysql_login` (no_split_handshake=False 保守) |
| 6379, 6380, 16379 | redis | `brute.tools.redis_utils.try_redis_login` (username=None default) |
| 80, 443, 8080, 8443, 8000, 8888, 9090 | web | `brute.tools.web_utils.try_web_login` (path='/' 默认) |

**输出**
```
[+] 192.168.88.130:3306  hit (cred: root/***d from 192.168.88.66:22)
[+] 192.168.88.130:6379  hit (cred: root/***d from 192.168.88.66:22)
```

**落盘格式**
```
192.168.88.66:22  ->  192.168.88.130:3306  mysql  cred(root/***d)
```

**退出码**
- 0 成功 (含无命中, 跟现有 4 个 brute 对齐)
- 1 落盘失败
- 2 参数错 (argparse / --target 非法 / 凭据解析失败 / 端口非法)

**已知限制**
- 不支持 SMB / RDP / MSSQL / PostgreSQL / ES / CouchDB 等 P1 协议, 传对应端口会跳过
- Web 协议横移复杂, P0 范围用 `path='/'` + `success_string=None` 兜底, 命中率预期低. 后续 P1 加 `--web-path` / `--web-success` 参数
- Ctrl+C 不干净退出 (跟现有 4 个 brute 一致, P0 不改造, 方案明确)
- `--from-hit` 加载的密码若已被 `mask_credential` 遮蔽 (`***d` 形式), 横移时传 `***d` 实际尝试 mask 字符串而非原密码, 不会命中. 用户传错自己负责, 文档化提示

**典型工作流**
```powershell
# 1. 扫网段 + 服务探测 (scan-port --service 抓 banner)
scan-port -H 192.168.88.0/24 -p 22,3306,6379 --service --output ports.txt

# 2. 单服务爆破命中凭据 (比如 Redis 666888)
redis-brute -H 192.168.88.66 --output found.txt

# 3. 凭据横移到整个网段所有支持协议
brute-reuse --from-hit found.txt --target 192.168.88.0/24 --ports 22,3306,6379 --output reuse.txt
```

---

## 6. 共享 tools/

3 个跨类模块,**recon 和 brute 都用**。位于父目录 `tools/`,由各子目录的 `tools/__init__.py` 用 importlib 加载到子目录 `tools.<name>` 命名空间。

### 6.1 `tools.result_writer` — 落盘 + 凭据遮蔽

```python
from tools.result_writer import save_result, mask_credential

# 追加保存(原子追加,权限收紧)
save_result("found.txt", "192.168.88.66:3306 root:p***d")
# POSIX: 0o600
# WinNT: icacls /inheritance:r /grant:r <user>:(R,W)

# 凭据遮蔽
mask_credential("")            # '<empty>'
mask_credential("ab")          # '***'
mask_credential("hello123")    # 'he***3'
```

### 6.2 `tools.dict_loader` — 通用字典解析

```python
from tools.dict_loader import (
    load_ports, load_subdomains, load_dirs, load_useragents,
    PATH_SUBDOMAINS_TOP200, PATH_DIRS_400,
    PATH_PORTS_NMAP_TOP1000, PATH_USERAGENTS, ...,
)

# 4 个 parser
load_ports("wordlists/nmap-ports-top1000.txt")        # -> list[int]
load_subdomains("wordlists/subdomains_top200.txt")   # -> list[str]
load_dirs("wordlists/dirs_400.dict")                  # -> list[str],归一化 //
load_useragents("wordlists/useragents.dict")          # -> list[str]

# 11 个路径常量(默认字典)
PATH_SUBDOMAINS_TOP200    = wordlists/subdomains_top200.txt
PATH_SUBDOMAINS_TOP1000   = wordlists/subdomains_top1000.txt
PATH_DIRS_400             = wordlists/dirs_400.dict
PATH_DIRS_1000            = wordlists/dirs_1000.dict
PATH_PORTS_NMAP_TOP1000   = wordlists/nmap-ports-top1000.txt
PATH_USERAGENTS           = wordlists/useragents.dict
...
```

### 6.3 `tools.redis_brute_io` — 通用加载 + 端口预检

(命名沿用历史,实际已与 redis 解耦,被 scan 工具复用)

```python
from tools.redis_brute_io import load_passwords, precheck_port

# 通用密码加载(去空/去重)
passwords = load_passwords("passwd.txt")  # -> list[str]

# 端口预检
if precheck_port("192.168.88.66", 6379, timeout=2):
    print("Redis 端口开放")
```

---

## 7. 字典文件

`wordlists/` 下 12 个字典(从 `D:\Tools\渗透测试资产\通用密码本` 复制):

| 文件 | 条数 | 用在哪 |
|---|---|---|
| `subdomains_top200.txt` | 200 | scan_subdomain 默认 |
| `subdomains_top1000.txt` | 1000 | scan_subdomain --wordlist |
| `subdomains_wydomain_3000.txt` | 3000 | scan_subdomain --wordlist |
| `dirs_400.dict` | 362 | scan_dir 默认 |
| `dirs_1000.dict` | 1425 | scan_dir --wordlist |
| `dirs_api.txt` | 212 | scan_dir --wordlist |
| `dirs_springboot_actuator.txt` | 115 | scan_dir --wordlist |
| `nmap-ports-top1000.txt` | 1000 | scan_port 默认 |
| `common-http-ports.txt` | 33 | scan_port --wordlist |
| `rce_ports.txt` | 44 | scan_port --wordlist |
| `tcp_ports.txt` | 432 | scan_port --wordlist |
| `useragents.dict` | 447 | web_brute UA 池 |

`passwd.txt`(~730 条)与 `user.txt`(22 条)在 brute 子目录内,不是 wordlists/。

### 自定义字典

- 行内注释用 `#` **不支持**(每行都会被当字典)
- 空行自动跳过
- 重复行 `dict.fromkeys` 去重
- 路径可相对(cwd)或绝对

---

## 8. 行为约定与退出语义

### 命中后行为

| 脚本 | 找到一个 | 连续 ERROR ≥ 阈值 | 命中后利用菜单 |
|---|---|---|---|
| `scan_*` | 继续 | 立即停(`--max-errors` 100) | ❌ |
| `mysql_brute.py` | 立即停 | 立即停 | ❌ |
| `redis_brute.py` | 立即停 | 立即停 | ✅ |
| `ssh_brute.py` | 立即停(除非 `--all`) | 立即停 | ✅ |
| `web_brute.py` | 立即停 | 立即停 | ❌ |

### 4 态语义

| 状态 | 触发条件 | 计入 error_count |
|---|---|---|
| `SUCCESS / FOUND` | 命中 | N/A |
| `DENIED / NOT_FOUND` | 凭证错 / 端口关 | ❌ |
| `UNREACHABLE` | 网络层错(socket.timeout / OSError) | ❌ |
| `ERROR` | 协议错 / 未知异常 | ✅ |

### 日志输出

- 默认 `INFO`;`Access denied` 等已降到 `DEBUG`
- 看完整细节: `logging.basicConfig(level=logging.DEBUG)`

### 中断与取消

- `recon/scan_*` (5 个工具) —— `Ctrl+C` 干净退出: 取消 pending futures,
  立即打 `[!] interrupted by user (Ctrl+C)` 到 stderr, 退出码 `130`
  (128 + SIGINT). 在飞线程仍跑完当前 probe (Python ThreadPoolExecutor
  不能 kill thread, 最多等 `--timeout` 秒). 见 §9.7 (2026-06-27 修).
- `brute/*` (4 个工具) —— **不能用 `Ctrl+C` 干净退出** (历史遗留, 各自
  ThreadPoolExecutor, 没接 KeyboardInterrupt). 要中止直接关终端窗口.

### 退出码

- 找到弱口令 / 命中: `exit=0`
- 没找到: `exit=0`
- 端口不可达 / 字典缺失: `exit=1`
- `--help`: `exit=0`

---

## 9. 已知约束与坑

### 9.1 编码(PowerShell GBK)

见 §3 字符编码。

### 9.2 `user.txt` 含 SQLi 风格条目

无害(走参数化登录),但爆破时会多试几次。需要纯净字典自己编辑。

### 9.3 MySQL 8.0 默认 `caching_sha2_password` 不支持

MySQL 8.0+ 默认 `default_authentication_plugin=caching_sha2_password`,握手 greeting 检测到非 native 立即 raise `MysqlAuthError`。修复方法:
```ini
[mysqld]
default_authentication_plugin=mysql_native_password
```
或对已存在用户单独切换: `ALTER USER user@host IDENTIFIED WITH mysql_native_password BY 'pwd'`

实现 `caching_sha2_password` 需 RSA + cache 协议,当前未支持。

### 9.4 Redis 6+ ACL 多 user 未暴露 CLI

`try_redis_login` 接受 `username` 参数(走 `AUTH <user> <pwd>`),`redis_brute.py` 默认 `username=None`(走 default user)。需在代码层显式传 username 才能爆破非 default user。

### 9.5 MySQL handshake auth 阶段分片默认启用

`--no-split-handshake` 跳过握手分片(仅适用 WAF 不匹配握手明文场景),大幅加速 ~1.5s/连接。

### 9.6 Redis 7.x SAVE 后台化防御

`_dump_payload` 在 SAVE 后用 `LASTSAVE` 时间戳确认 RDB 实际落盘(返回 0 视为未落盘,抛 `RuntimeError`)。

### 9.7 `recon/` 5 个 `scan_*` 工具现已支持 `Ctrl+C` 干净退出 (2026-06-27 修)

之前 `recon/common.py::run_scan` 用 `with ThreadPoolExecutor(...)` + `as_completed` 循环,
`KeyboardInterrupt` 抛在主线程时 `__exit__` 调 `shutdown(wait=True)` 等所有 worker
跑完 (旧行为对 /24 来说要把 254 个 future 全 join 完才退). 现改:

```python
with ThreadPoolExecutor(...) as executor:
    future_to_item = {...}
    try:
        for future in as_completed(future_to_item):
            ...
    except KeyboardInterrupt:
        executor.shutdown(wait=True, cancel_futures=True)
        print("\n[!] interrupted by user (Ctrl+C)", file=sys.stderr)
        sys.exit(130)  # 128 + SIGINT 2
```

行为:
- `cancel_futures=True` 让尚未起的 future 直接取消 (Python 3.9+), 不再塞新
  probe 进队列. 在飞线程 (最多 `threads` 个) 仍跑完当前 probe (Python 不能
  kill thread), 最坏等 `--timeout` 秒 (默认 2s).
- 退出码 `130` (128 + SIGINT 2, shell 惯例, 跟 bash / git 一致).

注意 `brute/*` 4 个工具**没改** (各用各自的 ThreadPoolExecutor, 不走 common.py),
仍有关窗口的老问题. 如要把 brute 也接上, 需在每个 `*_brute.py` 模板里复制同样
的 try/except, 或抽出 brute 共享 run_scan (类似 common.py). 现在不动.

### 9.8 SSH 爆破无速率限制(默认 delay=0)

高并发跑 SSH 容易被目标 `fail2ban` 拉黑。建议 `--delay 0.1` 或更低并发。

### 9.9 利用功能的风险

- `unauthorized_*` 直接写目标文件系统,会留痕迹(虽然利用前后自动恢复 `dir/dbfilename`)
- `SSHUtil.upload_file` 走 SFTP,大文件会卡住

### 9.10 没做反向代理 / 跳板支持

- HTTP/SOCKS 代理要手动改 `try_*_login` 内部
- 跳板 SSH 用 `paramiko.Transport` 手动建隧道,工具模块没内置

### 9.11 SSH 不支持 TCP 分片

paramiko 封装 SSH packetizer 无法注入 send hook,userauth 后密文 WAF 无意义。SSH 路径**不走分片**。

### 9.12 scan_subdomain 的 `--timeout` 是软参数

`socket.gethostbyname` 在 Windows 上无原生超时,实际超时靠线程池排队挤出。

### 9.13 scan_host 在 Windows 上靠 `ping -n 1 -w`

系统自带 ping,如被防火墙拦 ICMP 全部会显示 UNREACHABLE。

### 9.14 web_brute 需 Python 3.10+

`web_utils.py` 用了 PEP 604 `X | Y` 语法,Python 3.8 / 3.9 不支持。需 3.10+。

---

## 10. 修复历史

### 2026-06-28 内网扫描 4 大 P0 缺口补齐 + 子工具从 9 个扩到 12 个

按 `document/开发计划(方案)/2026-06-28-内网扫描缺口补齐方案.md` 实施, 2 subagent 并行, 主 Agent 整合.

| 改动 | 说明 |
|---|---|
| `recon/tools/service_detect.py` (新) | `detect_service()` + `ServiceInfo` dataclass, 5 协议族实现 (SSH / MySQL / Redis / HTTP / 其它) |
| `recon/tools/fingerprint_scanner.py` (新) | `try_fingerprint()` + 9 框架特征匹配 (RuoYi / WordPress / SpringBoot / ThinkPHP / Laravel / Struts2 / Drupal / Joomla / Tomcat), 单一信号不报 |
| `recon/scan_fingerprint.py` (新) | CLI 入口, 仿 scan-port, 调 `recon.common.run_scan` |
| `tools/cve_match.py` (新) | `lookup()` + 自写 `parse_version()` (无 packaging 依赖) |
| `data/cve_rules.json` (新) | 静态规则表, 14 服务/框架 × ~200 条高危 CVE |
| `recon/scan_port.py` (改) | 加 `--service` / `--cve` flag (默认 off, 0 回归), 命中 FOUND 后追加二次连接 |
| `brute/brute_reuse.py` (新) | 凭据横移 CLI, 复用 4 个现有 `try_*_login`, 不重写协议层 |
| `brute/tools/credential_pool.py` (新) | 凭据解析 (`--cred` / `--from-hit`) + 落盘文件宽容匹配 (兼容 mysql/redis/ssh/web 4 种历史格式) |
| `darkhunter/subtool_registry.py` (改) | 加 `scan-fingerprint` + `brute-reuse` 2 条注册 |
| `darkhunter/i18n.py` (改) | 加 4 个 i18n key (中英文) |
| `pyproject.toml` (改) | 加 2 行 console_script |
| `README.md` (改) | 子工具一览表加 2 行 (recon 5→6, brute 4→5), 9 个 CLI → 12 个 |
| `USAGE.md` (改) | 加 §4.6 scan_fingerprint + §5.7 brute_reuse |
| `document/开发计划(方案)/2026-06-28-内网扫描缺口补齐方案.md` (新) | 实施方案 |
| `verify_service_detect.py` (新) | 4 协议族预期 hit, 88.66 不可达降级 SKIP |
| `verify_fingerprint.py` (新) | RuoYi 命中 + 公网站兜底 (example.com 走通) |
| `verify_cve_match.py` (新) | 5 case 静态规则覆盖度, 5/5 PASS (含 RuoYi 4.7.4 → CVE-2023-49371) |
| `verify_brute_reuse.py` (新) | 17/17 case PASS, 4 维度 (解析 / 文件 / CLI / 退出码) |

**主 Agent 修的 2 个 subagent 遗漏 bug**:
- `recon/scan_fingerprint.py` 域名支持: `_resolve_targets` 之前把域名直接给 `address_tool.parse()` 被 `segment 含非法字符` 拒绝. 改: 启发式判断 `any(c.isalpha() for c in host)`, 含字母走域名直通 (跟 `scan_dir` / `scan_subdomain` 一致)
- `brute/brute_reuse.py` 域名支持: 同样启发式修
- `recon/tools/fingerprint_scanner.py` GBK 编码错: `_http_probe` decode 用 `errors="ignore"` 替代 `"replace"` (避免 U+FFFD 残留), 加 `_sanitize_for_print()` 对最终 detail 兜底 (GBK 试编 + ascii 兜底)

**未做 (P1/P2 留二期)**: UDP 端口扫描 / SNMP public / SMB / NetBIOS / LDAP / Web 截图 / HTML 报告生成 / AD 域内 / Metasploit 联动

### 2026-06-27 scan-host 输出调优 + Ctrl+C 干净退出

| 改动 | 说明 |
|---|---|
| `recon/scan_host.py` | 加 `-v / --verbose` argparse 参数; 默认隐藏 INFO 进度日志 (`logging.getLogger("recon").setLevel(WARNING)`), 只显示 `[+]` 命中 + WARNING/ERROR; `--quiet` 保留原语义 (完全静音); 模块顶部 docstring 加 "输出策略" 段 |
| `recon/common.py` | `import sys`; `run_scan` 内 `as_completed` 循环外包 `try/except KeyboardInterrupt`; `Ctrl+C` → `executor.shutdown(wait=True, cancel_futures=True)` (Py 3.9+, `try/except TypeError` 退化到 `shutdown(wait=True)` 兼容 Py 3.8) + 打 `[!] interrupted by user (Ctrl+C)` 到 stderr + `sys.exit(130)`; 模块顶部 docstring + 函数 docstring 加 `Behavior` 段 |
| `USAGE.md` §8 "中断与取消" | 拆为 scan_* (干净退出) + brute/* (仍关窗口) 两段 |
| `USAGE.md` §9.7 | 整段改写, 加代码示例 + 3.9+ 优化 + 3.8 fallback + brute/* 未改说明 |
| `document/开发计划(方案)/2026-06-27-scan-host输出调优与Ctrl+C干净退出方案.md` (新) | 实施方案 (追溯补档), 含问题描述/方案设计/文件改动/验证/风险 |

**受益范围**: scan-host 输出策略只影响 scan-host; Ctrl+C 干净退出影响 5 个 `scan_*` 工具 (scan_host / scan_port / scan_dir / scan_subdomain / scan_ip2domain). brute/* 4 个工具不在范围 (不走 common.py).

**未做**: brute/* Ctrl+C 干净退出 (需独立方案); 其他 4 个 scan_* 工具也改默认输出 (等用户单独要求).

### 2026-06-26 项目拆分

| 改动 | 说明 |
|---|---|
| `python_tool/` 拆为 `recon/` + `brute/` 两个子项目 | 探测/爆破各管各的,共享 3 个 modules 留父目录 |
| `tools/` 一分为三 | `recon/tools/` 6 个探测 + `brute/tools/` 12 个爆破 + 顶层 `tools/` 3 个共享 |
| 子目录 `__init__.py` 用 importlib re-export 父目录共享 3 模块 | `result_writer` / `dict_loader` / `redis_brute_io` |
| `scan_dir.py` 删 "(HTTP HTTP,)" 重复日志 | base_url 已含 http:// |
| `tools/result_writer.py` 兼容 Windows | NTFS 忽略 0o600,补 icacls 收紧 ACL |

### 2026-06-25 brute 类(老 USAGE.md §11)

| 日期 | 文件 | 修复 |
|---|---|---|
| 2026-06-25 | `tools/login_result.py`(新) | 抽 `LoginStatus` 4 态枚举 + `LoginResult` dataclass,redis/mysql 共享 |
| 2026-06-25 | `tools/socket_split.py`(新) | 通用 TCP 全随机分片模块:`random_split` / `enable_tcp_nodelay` / `send_with_split` |
| 2026-06-25 | `tools/redis_raw_client.py`(改) | 移除内嵌分片逻辑,改 import 自 socket_split;`_connect` 调 `enable_tcp_nodelay`;加 `_hello2_auth` / `_hello2_plain` 锁定 RESP2;支持 username |
| 2026-06-25 | `tools/mysql_raw_client.py`(新) | 手写 MySQL v10 协议客户端:`MysqlError` / `MysqlAuthError` / handshake / native_password auth / 零长包 / 64MB 内存上限 / `no_split_handshake` 参数 |
| 2026-06-25 | `tools/mysql_utils.py`(改) | 删除 `DBUtil` 死代码;`try_mysql_login` 返回 `LoginResult`;加 `delay` jitter;支持 `no_split_handshake` |
| 2026-06-25 | `tools/redis_utils.py`(改) | 移除本地 `LoginStatus`/`LoginResult`,改 import 自 login_result;加 `_ALLOWED_WRITE_TARGETS` 集中白名单;WebShell 正则改小写 + 单点;`_dump_payload` 加 `LASTSAVE=0` 校验;`orig_dir is not None` 替代 truthy;兜底 Exception 缩小到协议解析已知类型;`_connect` 区分蜜罐 vs 密码错 |
| 2026-06-25 | `tools/socket_split.py` | `send_with_split` 单包路径跳过 sleep |
| 2026-06-25 | `mysql_brute.py` | 加 `--max-errors` CLI 默认 100;加 `--no-split-handshake`;`save_result` chmod 0600;主循环 delay 下放到 worker;`try_mysql_login` 返回 `LoginResult` |
| 2026-06-25 | `redis_brute.py` | 行为不变(原本就全随机分片 + LoginResult) |
| 2026-06-25 | `tools/mysql_raw_client.py:204` | **意外捕获 Compat F4 真 bug**:`max(13, auth_data_len - 8)` 在 8.x 下多读 1 字节,导致 `auth_plugin_name` 首字符 `c` 被吞(变成 `aching_sha2_password`)。改为 `max(0, auth_data_len - 8)` |
| 2026-06-25 | `tools/mysql_raw_client.py` | `caching_sha2_password` 拒绝时附 `default_authentication_plugin=mysql_native_password` 配置示例 + `ALTER USER` SQL 修复指引 |
| 2026-06-25 | `tools/mysql_raw_client.py` | `_connect` 异常路径加 `close()` 防止 fd 泄漏;`query()` 加 `MAX_RESULT_BYTES=64MB` 内存上限;`query()` 入口加零长包显式 `MysqlError`;ERR packet 字段偏移加 `len(resp) >= 9` 校验 + SQL state 提取 |

### 2026-06-24 旧修复

| 日期 | 文件 | 修复 |
|---|---|---|
| 2026-06-24 | `ssh_brute.py:26` | import 路径 `ssh_utils` → `ssh_tools` |
| 2026-06-24 | `tools/address_tool.py` | 加 65536 IP 范围上限;`except` 拼接原始消息;`elif "-"` 加 `count == 1` |
| 2026-06-24 | `tools/redis_utils.py:36` | (旧版,已删)加 `protocol=2` 兼容 Redis 6.x — 后续完全迁移至自写 RESP2 客户端 |
| 2026-06-24 | `tools/__init__.py` + `tools/redis_utils.py` | docstring `@File : xxx.py.py` → `xxx.py` 笔误 |
| 2026-06-24 | memory: `redis-py-protocol-2-compat.md` | 把 RESP3/RESP2 兼容坑记到全局 memory |

---

**仅限授权测试**。所有脚本头部都有「仅限授权测试」声明。
