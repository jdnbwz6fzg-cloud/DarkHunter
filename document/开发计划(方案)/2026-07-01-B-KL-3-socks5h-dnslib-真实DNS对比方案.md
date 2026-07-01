# v3.0.1.x — B-KL-3 socks5h 真实 dnslib DNS 名对比方案

> **触发原因**: v3.0.1 release notes 留 v3.0.1.x 单独 PR 处理 B-KL-3 (CHANGELOG v3.0.1 §"Known Limitations" 第 1 条)
> **范围**: 1 个新依赖 (dnslib) + 1 个新 check (check_socks5h_real_dns_resolution) 替换/扩展 v3.0 静态断言 (check_socks5h_dns_remote_resolution)
> **目标版本**: 3.0.1.x (patch bump, 沿用 v3.0.1 commit 策略 = working tree dirty, 等下个 release commit)

---

## 一、目标

把 v3.0 留的 `check_socks5h_dns_remote_resolution` 静态断言 (仅校验 `_PROXY_TYPE_MAP['socks5h'] == (SOCKS5, True)` 二元组) 升级为**真实 DNS 路径对比**:

| 场景 | 期望 SOCKS5 server 收到的 ATYP | 期望 |
|------|-------------------------------|------|
| `socks5` + `rdns=False` | `0x01` (IPv4) | 本地 `getaddrinfo` 解析为 IP, server 收到 IP |
| `socks5h` + `rdns=True` | `0x03` (domain) | 域名透传给 server, server 自己解析 |

**判定 PASS**: socks5 路径 server 收到 IPv4, socks5h 路径 server 收到原始 domain 字符串。

---

## 二、实现路径 (3 文件)

### 2.1 `requirements.txt` + `pyproject.toml` 加 `dnslib`

| 文件 | 改动 |
|------|------|
| `requirements.txt` | 加 `dnslib>=2.0` + 注释, 仅 verify_round_proxy1 单测用 |
| `pyproject.toml [project.dependencies]` | 同步加 `dnslib>=2.0` (跟 paramiko/urllib3 同位置) |

**为什么加到主 dependencies 而不是 dev**: 避免新 marker, 全 dev/ci 都装, 跨 Python 一致。dnslib 是纯 Python, 无 C 扩展, 体积 < 100KB, 3.8+ 兼容。

### 2.2 `tests/verify_round_proxy1.py` 新增 `check_socks5h_real_dns_resolution()`

**思路** (不依赖起 DNS server, 测的是 PySocks + proxy_chain 协作):

1. 起本地 SOCKS5 server (`_start_local_socks5_server`), 加 `last_connect_packet` 字段记录最近一个 CONNECT 包
2. socks5 + rdns=False 路径: 通过 `socks.socksocket().set_proxy(SOCKS5, host, port, rdns=False)` 连到本 server, 拿 server 收到的 `last_connect_packet` 字节
3. socks5h + rdns=True 路径: 同样, `rdns=True`
4. 解析 CONNECT 包 (RFC 1928 §4): `[ver, cmd, rsv, atyp, addr, port]`
   - atyp=0x01 (IPv4) → 4 字节地址
   - atyp=0x03 (domain) → 1 字节长度 + N 字节域名
5. 断言:
   - socks5 路径: atyp=0x01 (IP), addr 是 `127.0.0.1` 或本机 IP
   - socks5h 路径: atyp=0x03 (domain), addr 是原 host 字符串
6. **不依赖 dnslib DNS server** (本地 DNS 解析可能因为 resolver 缓存不稳定), 直接看 PySocks 是否"按预期把 domain 透传给 server"

**为什么不用 dnslib 起 DNS server 测端到端**: 测的是 PySocks 的 rdns 行为, 真实 DNS 解析在 PySocks 1.7.1 内部是 `socket.getaddrinfo` 调用 — 用 `last_connect_packet` 直接断言 PySocks 传给 server 的字节, 是更直接、更稳定的测试。

**修正方案命名**: 把原方案 "起 DNS server" 改成 "记录 SOCKS5 CONNECT 包" — 更精准、更简单、不依赖外部 DNS。dnslib 不需要装, 改用 `unittest.mock.MagicMock` 或纯 stdlib。

### 2.3 `requirements.txt` / `pyproject.toml` 取消 dnslib 依赖

**修正**: 因 §2.2 改为纯 stdlib 验证 (记录 CONNECT 包字节), **dnslib 不再需要**, 撤掉 §2.1 的依赖添加。

---

## 三、自检判据

### 跑通条件

```bash
# 1. 静态检查
cd D:/Woniu/DarkHunter
python -m py_compile tests/verify_round_proxy1.py

# 2. 完整 proxy1 verify
python tests/verify_round_proxy1.py
# 期望: 21/21 checks PASS (含新加的 check_socks5h_real_dns_resolution)

# 3. pytest 模式
python -m pytest tests/verify_round_proxy1.py -v
# 期望: smoke + import_proxy_chain + new_dns_resolution 全 PASS
```

### PASS 标准

- `socks5` 路径: server.last_connect_packet 解出 atyp=0x01, addr bytes = 4 字节 IP
- `socks5h` 路径: server.last_connect_packet 解出 atyp=0x03, addr = 字符串 "dns-test.darkhunter.local" (一个 RFC 2606 reserved TLD, 不会真去解析, 也不会被本地 cache 影响)
- 任何路径 raise (PySocks 异常 / 协议错) → FAIL + 详细 stdout

---

## 四、风险与缓解

| 风险 | 缓解 |
|------|------|
| PySocks 1.7.1 行为变化 (rdns kwarg 不生效) | 校验 CONNECT 包字节, 直接观察, 不依赖 PySocks 文档承诺 |
| 本地 DNS 缓存导致 socks5 路径 atyp 不稳 | 用 RFC 2606 保留域名 `*.darkhunter.local`, 强制走 SOCKS5 时不真解析 |
| SOCKS5 server 跨平台行为差异 | `_start_local_socks5_server` 已跨平台跑过 (v2.2 ~ v3.0.1 21/21 PASS) |
| 测试阻塞其它 verify | 单文件单 check, pytest 单独跑也 0.5s 内结束 |

---

## 五、版本 bump

本次**不 bump 版本** — 是 v3.0.1.x 范围, 沿用现有 3.0.1, 等用户明确时再 commit。

---

## 六、完工清单

- [ ] 1 个新 check (`check_socks5h_real_dns_resolution`) 加到 `tests/verify_round_proxy1.py`
- [ ] `main()` 注册新 check (Round 4 / v3.0.1.x 区段)
- [ ] `python tests/verify_round_proxy1.py` 全 PASS
- [ ] `pytest tests/verify_round_proxy1.py -v` 全 PASS
- [ ] CHANGELOG.md v3.0.1 段补 "B-KL-3 已收尾" (待 commit 时再写)
