# DarkHunter 5 分钟速查表

> 每个工具的详细参数请 `darkhunter <子工具> --help` 或查 `USAGE.md`。
> 本表只列最常用的 3-5 个例子。

## 探测 (5 个)

### scan-host — 主机存活扫描 (ICMP ping)
```powershell
# 扫一个 /24 网段
darkhunter scan-host -H 192.168.88.0/24 -t 200

# 范围 + 慢速 + 落盘
darkhunter scan-host -H 192.168.88.1-192.168.88.50 --delay 0.05 -t 50 --output alive.txt

# 单 IP
darkhunter scan-host -H 8.8.8.8
```

### scan-port — TCP 端口扫描
```powershell
# 常见 TOP 100 端口
darkhunter scan-port -H 192.168.88.66 --top 100 -t 200

# 单端口快扫
darkhunter scan-port -H 192.168.88.66 -p 80 -t 50

# 自定义端口范围 + 落盘
darkhunter scan-port -H 192.168.88.66 -p 1-1024 -t 200 --output open.txt
```

### scan-dir — HTTP 目录扫描
```powershell
# 内置字典 (30+ 常见后台/敏感路径)
darkhunter scan-dir -H 192.168.88.66 --port 8080

# 自带字典
darkhunter scan-dir -H target.com --scheme https -t 50 --wordlist paths.txt

# 慢速 + 落盘
darkhunter scan-dir -H 192.168.88.66 --delay 0.1 --output found.txt
```

### scan-subdomain — 子域 + DNS 解析
```powershell
# 内置 TOP 子域字典 (200+)
darkhunter scan-subdomain -H target.com -t 100

# 自带字典
darkhunter scan-subdomain -H target.com --wordlist subs.txt -t 50 --delay 0.05

# 落盘
darkhunter scan-subdomain -H target.com -t 100 --output subs.txt
```

### scan-ip2domain — IP 反查域名
```powershell
# 单 IP PTR 查询
darkhunter scan-ip2domain -H 8.8.8.8

# 整个网段 (PTR 通常 1s 回, 50 线程够用)
darkhunter scan-ip2domain -H 192.168.88.0/24 -t 100

# 文件列表 + crt.sh 增强 + 落盘 (建议加 --delay 0.3+)
darkhunter scan-ip2domain -F ips.txt -c --output result.txt
```

## 爆破 (4 个)

> 凭据文件:
> - `-U users.txt` 用户名列表 (默认 `user.txt`)
> - `-P passwd.txt` 密码列表 (默认 `passwd.txt`)
> - **不复制顶层 `passwd.txt` / `user.txt`** — 用户需自行准备并放到项目根目录

### mysql-brute — MySQL 弱口令
```powershell
# 默认端口 3306, 默认字典 user.txt + passwd.txt
darkhunter mysql-brute -H 192.168.88.66

# 自定义端口 + 字典
darkhunter mysql-brute -H target.com --port 3307 -U users.txt -P passwd.txt

# 慢速 + 落盘
darkhunter mysql-brute -H 192.168.88.66 --delay 0.1 --output hits.txt
```

### redis-brute — Redis 弱口令
```powershell
# 默认无密码探测 + 常见弱口令
darkhunter redis-brute -H 192.168.88.66

# 自定义字典
darkhunter redis-brute -H 192.168.88.66 -P passwd.txt -t 20
```

### ssh-brute — SSH 弱口令
```powershell
# 默认字典
darkhunter ssh-brute -H 192.168.88.66

# 自定义端口 + 用户名 (单 user 模式)
darkhunter ssh-brute -H target.com --port 2222 -U root -P passwd.txt

# 慢速 + 落盘
darkhunter ssh-brute -H 192.168.88.66 --delay 0.2 -t 10 --output hits.txt
```

### web-brute — Web 表单登录
```powershell
# 基础: POST /login 表单, 期望响应含 "Welcome" 不含 "Invalid"
darkhunter web-brute -H 192.168.88.66 --port 8080 --path /login ^
  --success-string "Welcome" --fail-string "Invalid" ^
  -U user.txt -PASS passwd.txt

# HTTPS + 自定义字段名
darkhunter web-brute -H target.com --scheme https --path /api/login ^
  --user-field email --pass-field pwd ^
  --success-string "登录成功"

# JSON body + MD5 密码 (JS 端常见)
darkhunter web-brute -H target.com --path /api/login ^
  --body-format json ^
  --body-template ''"{"u":"%U%","p":"%P%"}"'' ^
  --password-transform md5

# 验证码场景 (需先装 ddddocr: pip install ddddocr)
darkhunter web-brute -H target.com --path /login ^
  --vcode-url /verifycode --vcode-field verifycode ^
  --success-string "成功"
```

## 落盘与凭据

- 所有 `--output FILE` 写入的文件自动 0600 权限 (POSIX) / icacls 收紧 (Windows NTFS)
- 命中的**密码/token** 在结果中自动 mask: `ab***x` (保留首 2 + 末 1)
- 用户凭据文件 (`passwd.txt` / `user.txt`) **不**在仓库中, 用户自行准备

## 通用参数

| 参数 | 含义 | 默认 |
|------|------|------|
| `-H` / `--host` | 目标 IP / 域名 / 网段 (必填) | — |
| `-t` / `--threads` | 并发线程数 | 200 (scan-*) / 10 (web-brute) |
| `--timeout` | 单次超时 (秒) | 1-5 |
| `--delay` | 每次尝试间隔 (per-worker jitter) | 0 |
| `--max-errors` | 连续协议错误上限, 达限自动停 | 100 |
| `--output` | 落盘文件 (0600 / icacls 收紧) | None |

## 退出码

| 码 | 含义 |
|----|------|
| 0 | 正常完成 / 找到目标 |
| 1 | 一般错误 (参数错误 / IO 错误) |
| 2 | dispatcher 收到未知子工具 |
| 130 | Ctrl-C 终止 |
