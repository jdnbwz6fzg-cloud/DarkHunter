# Changelog

DarkHunter 所有显著变更记录于此。

格式遵循 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)，
版本遵循 [Semantic Versioning](https://semver.org/spec/v2.0.0.html)。

---

## [1.0.0] - 2026-06-28  🎉 首个稳定版

9 个 CLI 子工具 + 顶层基建 + 横切基建 (WAF / --no-color / Ctrl+C / 4 件套) 全部锁定,
在真实靶机端到端验证通过。功能核心收尾,顶层基建不再做无意义重构。

### Added

- **9 个 CLI 子工具** (5 recon + 4 brute) 全部稳定
  - recon: `scan-host` / `scan-port` / `scan-dir` / `scan-subdomain` / `scan-ip2domain`
  - brute: `mysql-brute` / `redis-brute` / `ssh-brute` / `web-brute`
- **统一调度入口**: `darkhunter <category> <tool> [args...]` 三段式 dispatch
  - `darkhunter recon` / `darkhunter brute` 双分类菜单
  - 中文 / 拼音 / 英文多语别名归一 (`探测` / `tancha` / `tan_ce` → `recon`)
  - 子工具直调向后兼容 (`scan-host` / `web-brute` 等独立命令仍可用)
- **WAF 探测**: brute 模块 auto 探测目标 WAF (mysql + redis),`--no-split-handshake` 强制绕过握手分片
- **scan-ip2domain 数据源补强**: 加 Shodan InternetDB + HackerTarget `--source` 多源 flag,
  公网 `39.106.36.206` / `223.5.5.5` 命中
- **wordlists 充实**: 15 个精选字典 (从 1.83GB 原始集精选至 2.4MB),`tools.dict_loader`
  加 15 条 `PATH_*` 优先级
- **i18n**: zh / en 双语, `--lang` 切换, 优先级 `--lang` > `DARKHUNTER_LANG` > `LC_ALL` > `LANG` > 默认 zh
- **--no-color / NO_COLOR 一致性**: 3 类修补 (top-level flag / 子工具 argparse 染色 / TTY auto-detect 残留)
- **凭据遮蔽**: `result_writer.mask_credential()` 前 2 + `***` + 末 1 遮蔽,防落盘泄漏

### Changed

- **品牌重命名**: DarkHunter (去 `k`, 2026-06-27 生效),子工具 CLI 名 (`scan-host` /
  `web-brute` 等) 不变以保证向后兼容
- **python_tool 独立项目化**: 从原 `python_tool` 内部工具拆出,建立独立 `pyproject.toml`
  + 9 条 `console_script` + `pip install -e .` 注册流
- **统一 4 件套** (每个子工具按 4 件套对齐):
  1. 落盘: `tools.result_writer` POSIX 0o600 + Windows `icacls` 双平台自动收紧 ACL
  2. INFO 默认隐藏 + `-v` opt-in 详细模式
  3. Ctrl+C 干净退出 (exit 130, 5 个 `scan_*` 受益)
  4. 退出码规范化 (`W` 状态独立 exit code)
- **统一 4 态枚举**: `FOUND/SUCCESS` · `NOT_FOUND/DENIED` · `UNREACHABLE` · `ERROR`

### Fixed

6 轮调优累计 **50+ bug** 修复,横跨 5 个 `scan_*` + 4 个 `*_brute` + 横切基建:

| 模块 | 修复条目 | 验证基线 |
|------|----------|----------|
| scan-host | 10 bug (含 K 高危) | 192.168.3.0/24 5 hits |
| scan-port | 9 bug (含 R 落盘 + T 字表空 + basicConfig 修复 -v 不显 INFO) | 192.168.88.66 5 hits |
| scan-dir | 11 bug 全修 + `_ensure_stderr_handler` + root logger setLevel | 192.168.88.130 `/admin/` HTTP 200 落盘 |
| scan-subdomain | 5 bug 全修 + `--no-color` | baidu.com 80/611 hits |
| scan-ip2domain | 11 bug 全修 (含 W 退出码规范化) | 公网 8.8.8.8 / 114.114 / 39.106.36.206 |
| mysql-brute | 6 轮协议层深度调优,默认 11 req/s vs 极限 448 req/s (39x) | 88.66 root/root |
| redis-brute | 7 轮 + WAF + R1.1 字典 + R7 漏洞利用菜单 | 88.66 666888 + 3 case 菜单 PASS |
| ssh-brute | 6 轮 + banner error 假阳 14→0 消除 | 协议差异 (packet-based 不分片) 文档化 |
| web-brute | 7 轮 + 73/73 verify + 0 regression + 40 参数审计 + 32 类 CLI 异常矩阵 | 88.66:8080 admin/admin 1.2s |
| 横切 | brute 17 项 LOW 6 轮消化 (dispatch vs 直接运行路径差异) + --no-color 3 类修补 | 全模块 |

### Verified

- **内网**: 192.168.3.0/24 5 hits (网关 `.1` + 4 主机) / 192.168.88.66 命中 4 服务
  (ssh 22 / mysql 3306 / redis 6379 / http 8080)
- **公网**: `8.8.8.8` / `114.114.114.114` / `39.106.36.206` / `223.5.5.5`
- **子域**: `baidu.com` 80/611 hits
- **MySQL**: `88.66` root/root + `admin/admin woniusales` (1.2s 命中 web)
- **Redis**: `88.66` 666888 命中
- **落盘**: `88.130 /admin/` HTTP 200 落盘
- **跨 Python**: 3.8 / 3.10 / 3.12 双跑通过,不依赖 3.10+ 语法

### Documentation

- 用户文档三件套: `README.md` / `QUICKSTART.md` / `USAGE.md`
- 调优报告: `document/codereview/` 8 份 (mysql / ssh / 爆破模块 / redis / web / WAF)
- 开发方案: `document/开发计划(方案)/` 16 份
- 回归基线: 38 个 `verify_round_*.py` / `compare_*.py` / `verify_*.py` 留作回归测试

### Known Limitations (v1.0.0)

- 仅支持已获书面授权的目标,本项目不是漏洞扫描器替代品
- brute 模块仅覆盖 4 协议 (mysql / redis / ssh / web), mssql / postgres / mongodb / ftp 等未覆盖
- fingerprint 后 CVE 链未实装 (有 `version-cve-chain` 知识库, 未接入自动 chain)
- 正式 `pytest` 测试套件未建立 (`tests/` 下仅有 3 个 `tmp_*.py` 临时脚本)
- 无 CI/CD (`.github/workflows/` 未配置)
- 无 `bumpversion` / 自动发布流程 (PyPI 发布脚本未做)

---

## 历史变更归档 (2026-06-26 → 2026-06-28)

### 2026-06-26 — 项目初始化

- **python_tool 独立项目化重构** (`document/开发计划(方案)/2026-06-26-python_tool独立项目化方案.md`)
- **scan-host 输出调优与 Ctrl+C 干净退出**
- **IP 反查域名探测方案** (scan-ip2domain 立项)

### 2026-06-27 — 5 scan_* + 2 brute + 顶层调度

- **品牌重命名** DarkHunter (去 `k`, 子工具 CLI 名不变)
- **scan_port / scan_dir / scan_subdomain / scan_ip2domain 参数调优**
- **scan_ip2domain 数据源补强方案**
- **mysql / ssh 模块参数调优**
- **调度入口与子工具 CLI 重构方案**
- **爆破模块 17 项 LOW 重构方案** (6 轮消化)
- **爆破模块 codereview** (含 LOW 修复报告)
- **web_brute 3.8 兼容重构方案**

### 2026-06-28 — 深度调优 + 收尾

- **redis_brute 7 轮深度调优** + R1.1 字典 + R7 漏洞利用菜单
- **web_brute 7 轮深度调优** (73/73 verify + 40 参数审计 + 32 类 CLI 异常矩阵)
- **WAF 探测 + opt-in 分片方案**
- **wordlists 充实** (15 字典 1.83GB → 2.4MB 精选)
- **顶层基建稳定基线锁定** (darkhunter.py + darkhunter/ + tools/ + setting/ 全稳定, 0 bug)

---

[1.0.0]: #1000--2026-06-28