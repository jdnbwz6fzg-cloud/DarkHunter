# scan_ip2domain 数据源补强方案

> 状态: 待落地 (2026-06-27)
> 范围: `tools/ip2domain_scanner.py` (改 try_ip2domain 签名 + 加 2 个源) + `recon/scan_ip2domain.py` (加 --source flag)
> 触发: 用户测试 Baidu IP (220.181.38.148) + 39.106.36.206 + 223.5.5.5 全部 0 hits, 用户原话 "这个工具不完善, 完全不符合我的需求".

---

## 一、问题诊断

当前工具仅 2 个数据源: PTR (socket.gethostbyaddr) + crt.sh. 实测对国内 IP 命中率极低:

| 目标 | PTR | crt.sh |
|------|-----|--------|
| 39.106.36.206 (阿里云 ECS) | ❌ herror | ❌ 空 |
| 220.181.38.148 (百度) | ❌ herror | ❌ 空 |
| 223.5.5.5 (AliDNS) | ❌ herror | ❌ 空 |
| 8.8.8.8 (Google DNS) | ✅ dns.google | (未测, 不需要) |

**根因**:
- 国内大型互联网公司 / 云厂商通常**不写 PTR 记录** (反垃圾邮件策略, PTR 是垃圾邮件源的特征)
- crt.sh 是被动 CT log, 只覆盖**该 IP 出现在证书里的历史**; 国内厂商不常提交证书到 CT log

**解决方案**: 加 2 个无 key 公开 API 数据源:

| 新源 | API | 数据语义 | 实测命中率 (3 目标) |
|------|-----|---------|---------------------|
| **Shodan InternetDB** | `GET https://internetdb.shodan.io/<ip>` | **该 IP 的 hostnames** (Shodan 主动扫描过的) | 39.106.36.206 ✅, 223.5.5.5 ✅, 百度 ❌ (Shodan 没扫过) |
| **HackerTarget reverseiplookup** | `GET https://api.hackertarget.com/reverseiplookup/?q=<ip>` | **同 /24 邻居 IP 反查** (语义不同) | 39.106.36.206 ✅, 223.5.5.5 ✅ (但含大量邻居杂域), 百度 ✅ |

---

## 二、API 规格 (无 key, 直连)

### 2.1 Shodan InternetDB

```
GET https://internetdb.shodan.io/{ip}
Headers: User-Agent: Mozilla/5.0  (有些 CDN 会拒 UA-less)
Timeout: 10s

200 OK  →  {
  "ip": "39.106.36.206",
  "ports": [22, 80, 443, 9000],
  "cpes": ["cpe:/a:openbsd:openssh:8.0", ...],
  "hostnames": ["www.xzgl.shuoyuansoft.com", "xzgl.shuoyuansoft.com"],
  "tags": ["eol-product"],
  "vulns": ["CVE-2023-51767", ...]
}
404 Not Found  →  {"detail": "No information available"}
其他 5xx     →  transient, 视作 UNREACHABLE
```

Rate limit: 公开文档写"无限制"但实际有限速, 加 `--delay 0.1` 兜底

### 2.2 HackerTarget reverseiplookup

```
GET https://api.hackertarget.com/reverseiplookup/?q={ip}
Timeout: 15s

200 OK  →  text/plain, 每行一个域名, 无域名时返 "No DNS A records found"
         ⚠️ 重要: 这是"同 C 段邻居 IP 的反查", 不是该 IP 自己的 PTR
500 / 错误  →  transient, 视作 UNREACHABLE
```

**语义警告**: 邻居 IP 共享服务在共享主机 / 商业 CDN / 弹性云网段下非常普遍 (返回大量无关域名). **必须独立 source label**, 让用户能区分.

---

## 三、设计决策

### 3.1 argparse 设计

**新加 `--source` flag, 多选逗号分隔**:
```
--source ptr,shodan           # 默认 (ptr 是基础, shodan 是关键补强)
--source ptr,shodan,crt       # 包含原 -c 行为
--source ptr,shodan,hackertarget-neighbor   # 全源
--source ptr                  # 只 PTR (退到老行为)
```

**保留 `-c/--crt` 兼容**:
```
-c == --source crt  (自动注入 crt 到 sources)
```
两者不冲突: `-c` 把 `crt` 加入 sources 列表.

### 3.2 source 标签

每个 source 返回的域名带独立标签, hit 行格式:

```
[+] 39.106.36.206 -> xzgl.shuoyuansoft.com,www.xzgl.shuoyuansoft.com [shodan]
[+] 223.5.5.5 -> public1.alidns.com [shodan]
[+] 8.8.8.8 -> dns.google [ptr]
[+] 220.181.38.148 -> aa400.cn,itsite.cn,... [hackertarget-neighbor]
```

**为什么带 source**:
- 用户一看就知道数据从哪来, 信任度不同 (ptr > shodan > hackertarget-neighbor)
- `hackertarget-neighbor` 是邻居反查, 不是 IP 自己的域名, 必须标清楚
- 多源都命中同一域名时, 合并 detail 但保留 source 标签列表

### 3.3 错误分类扩展

4 态语义保持不变 (FOUND / NOT_FOUND / UNREACHABLE / ERROR):
- Shodan 404 → NOT_FOUND (该 IP 未被 Shodan 索引)
- Shodan 5xx / TimeoutError / OSError → UNREACHABLE
- HackerTarget 5xx / TimeoutError / OSError → UNREACHABLE
- HackerTarget 200 + "No DNS A records found" → NOT_FOUND
- JSON parse error → ERROR

---

## 四、改动清单

### 4.1 `tools/ip2domain_scanner.py`

**新增**:
```python
_SHODAN_URL = "https://internetdb.shodan.io/{ip}"
_HACKERTARGET_URL = "https://api.hackertarget.com/reverseiplookup/?q={ip}"
_SHODAN_TIMEOUT = 10.0
_HACKERTARGET_TIMEOUT = 15.0
_SHODAN_UA = "Mozilla/5.0 (compatible; python_tool-scan_ip2domain/1.1)"

def _try_shodan_internetdb(ip: str, timeout: float) -> tuple[list[str], str | None]:
    """Shodan InternetDB 不需要 key, 返回 IP 的 hostnames + 端口 + CPE + CVE"""
    url = _SHODAN_URL.format(ip=urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": _SHODAN_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return [], None  # NOT_FOUND 语义, 无错误
        return [], f"HTTPError: {e.code}"
    except (urllib.error.URLError, OSError) as e:
        return [], f"{type(e).__name__}: {e}"[:200]

    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        return [], f"json: {e}"[:200]

    if not isinstance(data, dict):
        return [], "unexpected: not a dict"

    hostnames = data.get("hostnames", [])
    if not isinstance(hostnames, list):
        return [], "hostnames: not a list"

    domains: list[str] = []
    seen: set[str] = set()
    for h in hostnames:
        if not isinstance(h, str):
            continue
        d = h.strip().rstrip(".").lower()
        if d and d not in seen:
            seen.add(d)
            domains.append(d)
    return domains, None


def _try_hackertarget(ip: str, timeout: float) -> tuple[list[str], str | None]:
    """HackerTarget reverseiplookup - 邻居 IP 反查, 数据脏"""
    url = _HACKERTARGET_URL.format(ip=urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": _SHODAN_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip()
    except (urllib.error.URLError, OSError) as e:
        return [], f"{type(e).__name__}: {e}"[:200]

    if body.lower() in ("", "no dns a records found", "error"):
        return [], None if body == "" else None  # NOT_FOUND 语义

    domains: list[str] = []
    seen: set[str] = set()
    for line in body.splitlines():
        d = line.strip().rstrip(".").lower()
        # 过滤 ip6.arpa 等无效记录
        if not d or d.endswith(".ip6.arpa") or d.endswith(".in-addr.arpa"):
            continue
        if d not in seen:
            seen.add(d)
            domains.append(d)
    return domains, None
```

**改 `try_ip2domain()` 签名**:
```python
def try_ip2domain(
    ip: str,
    timeout: float = 10.0,
    sources: tuple[str, ...] = ("ptr",),
) -> ScanResult:
    """IP -> domain reverse lookup, returns ScanResult

    :param ip: target IP (IPv4 / IPv6)
    :param timeout: per-source timeout (PTR 用作 log 参考, crt/shodan/hackertarget 真正用)
    :param sources: 数据源列表, 任选 ptr / shodan / hackertarget-neighbor / crt
                    (空 tuple = 只 PTR, 跟老行为一致)
    """
```

**返回值**: ScanResult.detail 改为带 source 标签的格式:
- 命中时: `"domains [src1,src2]"`, 多源合并保留所有 source
- 未命中: 保留现有的 error_msg 格式

### 4.2 `recon/scan_ip2domain.py`

**argparse 改**:
```python
p.add_argument("-c", "--crt", action="store_true",
               help="[兼容 flag] 启用 crt.sh (等价于 --source crt)")
p.add_argument("--source", default="ptr,shodan",
               help="数据源, 逗号分隔, 可选: ptr / shodan / "
                    "hackertarget-neighbor / crt "
                    "(默认 'ptr,shodan', -c 自动追加 crt)")
```

**main() 处理**:
```python
sources = [s.strip() for s in args.source.split(",") if s.strip()]
if args.crt and "crt" not in sources:
    sources.append("crt")

def probe(ip, timeout):
    return try_ip2domain(ip, timeout=timeout, sources=tuple(sources))
```

**`_format_hit()` 不需要改**: ScanResult.detail 已经带 source 标签, 直接拼接.

### 4.3 落盘格式兼容

现有格式: `[+] ip -> domains`
新格式: `[+] ip -> domains [src1,src2]`

旧脚本读老格式仍然能解析 IP 和域名 (从 `->` 后 `[` 前切), 兼容.

---

## 五、验证矩阵

| 测试 | 命令 | 期望 |
|------|------|------|
| 39.106.36.206 默认 | `-H 39.106.36.206` | `[+] 39.106.36.206 -> xzgl.shuoyuansoft.com,www.xzgl.shuoyuansoft.com [shodan]`, exit 0 |
| 39.106.36.206 全源 | `-H 39.106.36.206 --source ptr,shodan,hackertarget-neighbor` | hit + 多源标签 |
| 8.8.8.8 默认 | `-H 8.8.8.8` | `[+] 8.8.8.8 -> dns.google [ptr]`, exit 0 |
| 223.5.5.5 默认 | `-H 223.5.5.5` | `[+] 223.5.5.5 -> public1.alidns.com [shodan]`, exit 0 |
| 220.181.38.148 默认 | `-H 220.181.38.148` | 仍然 0 hits (Shodan 没扫过 Baidu IP), exit 0 |
| 220.181.38.148 +ht | `-H 220.181.38.148 --source hackertarget-neighbor` | `[+] ... -> aa400.cn,... [hackertarget-neighbor]` |
| -c 兼容 | `-H 39.106.36.206 -c` | hit 跟 --source ptr,shodan,crt 一致 |
| 老行为 | `-H 39.106.36.206 --source ptr` | 0 hits, 跟老 try_ip2domain(use_crt=False) 行为一致 |

---

## 六、风险与回滚

- **风险**: HackerTarget 数据脏, 用户可能误以为是该 IP 自己的域名. 缓解: source 标签明确 `[hackertarget-neighbor]` + 工具 --help 文案解释.
- **风险**: Shodan InternetDB rate limit 实测 ~5 req/s, 1000 IP 跑会限速. 缓解: 默认 `--delay 0` 不变, 用户手动 `--delay 0.2` 即可.
- **风险**: 第三方 API 突然挂掉 (Shodan / HackerTarget 偶发 503). 缓解: UNREACHABLE 分类, 不计入 error_count, 不阻塞扫描.
- **回滚**: 改 try_ip2domain 的 sources 默认值为 `("ptr",)` 即回到老行为.

---

## 七、不在本次范围

- 不加 Censys / VirusTotal / FOFA / Quake 等**需 key** 的源 (每个都需要用户配 key, 单独方案)
- 不实现被动 DNS 历史 (SecurityTrails / RiskIQ 需 key)
- 不实现 ASN WHOIS 关联域枚举 (跨 ASN 数据太多, 不精准)
- 不加 TLS SNI / HTTP Host 试探 (在 scan-dir / scan_subdomain 范畴, 单独方案)