# 2026-06-29 recon 模块 codereview 修复方案

> 依据:`document/codereview/2026-06-29-recon-codereview.md`(8 子工具二次审查,37 bug)。
> 约束:全局约束 §1(写方案)/§2(subagent)/§3(开发原则)/§4(docstring)/§7(异常) +
> 本项目规范(docstring 非 Javadoc / 标准库 / 跨 Python 兼容 / 4 态语义 / save_result 钉盘)。

## 一、背景与目标

codereview 报告列出 recon 8 子工具的 37 个新 bug(5 HIGH / 17 MEDIUM / 15 LOW + 4 跨文件
pattern)。本方案把这些发现按开发约束**落地修复**,目标是消除退出码契约失效、GBK 终端崩溃、
IPv6 解析错、自签证书漏报、多网卡选错等真实缺陷,同时不破坏既有扫描基线。

### 修复前实测复核结论(Explore 三 agent 并行)

- 35/37 确认存在于当前代码。
- **排除 2 项**:
  - **L18**(`scan_fingerprint` `NO_COLOR=''`):`is not None` 已正确(空串关色保守且无害),**不改**。
  - **H4**(删 `recon/tools` 双注册桥接):与**本项目规范 §3.3**(强制子项目复制 importlib
    双注册)冲突 → **跳过**,桥接保留。

### 范围(用户确认)

- 修全部 HIGH + MEDIUM + LOW,**唯独跳过 H4**。

## 二、修复清单(按文件归组)

### 组 CORE(跨文件 pattern,主 Agent 串行收尾)
`tools/result_writer.py` / `recon/common.py` / `setting/color.py`

| ID | 位置 | 修复 |
|----|------|------|
| H1/X1 | result_writer.py:59-81 | `save_result` 吞异常 → logger.error 后 `raise` 原异常;7 个 scan_* 外层 `except OSError: exit(1)` 自动生效 |
| H2/X4 | common.py:154-157 | 裸 print → 复用 `setting/color.py:cprint`(已含 UnicodeEncodeError 兜底) |
| M5 | common.py:154-155 | 多行 hit 整段染绿 → 逐行染:命中行绿、`[!]` 行红 |
| M3(log) | common.py:167 | `"consecutive..."` → `"cumulative protocol errors exceeded max, abort scan"` |
| M16 | common.py:198/204-205 | Ctrl+C 反馈 print 提到 `executor.shutdown(wait=True)` 之前 |
| L22 | common.py:5-6/42-43/153 | 「5 scan_*」过时 → 「8 scan_*」 |
| X3 | color.py:79 | `NO_COLOR is not None` → 非空才关(no-color.org spec);全项目共用,单独冒烟 |

### 组 A:`recon/scan_host.py` + `recon/scan_subdomain.py`

| ID | 修复 |
|----|------|
| M1 | scan_host CIDR/参数错 `exit(1)` → `exit(2)`(对齐 1=落盘失败/2=参数错) |
| M2 | `_validate_probe_mode` ping 预检 `icmp` → `mode in ("icmp","auto")` |
| L1 | `--output` 追加语义:help 注明 + 末尾打印 entries 数 |
| L2 | `--delay` 加上限(>3600 拒绝) |
| L3/L4/L5 | results-saved 文案 / 长 host 回显截断 / auto detail 串一致 |
| M3(help) | scan_subdomain `--max-errors` help「连续」→「累计」(与 CORE log 用词一致) |
| L20 | `_normalize_host` 拒 IP 字面量 + 空标签/连续点校验 |

### 组 B:`recon/scan_port.py`

| ID | 修复 |
|----|------|
| H3 | `--top` help 文案消除「100=100 个」误导(保留端口集,不动数据) |
| M4 | `_resolve_ports` docstring 改为与代码一致 `wordlist > top > port > 默认` |
| M6 | service detect 复用 probe 阶段 `result.detail`,落盘不二次探测 |
| M17/L6/L7 | 空 ver 不留字面量 `version=`;落盘 `{svc}/{ver}` |
| L8/L9/L10 | docstring / 重复 host:port / `--output` 是目录 小修 |

### 组 C:`recon/scan_dir.py` + `recon/tools/dir_scanner.py`

| ID | 修复 |
|----|------|
| M7 | `_validate_path` 拒 `//` 开头 + `..` 段 |
| M8 | `_validate_host` 用 `ipaddress` 识别 IPv6 加 `[]`;拒 `@`(凭据)/内嵌端口 |
| M9 | 自定义 `HTTPRedirectHandler` 不自动跟随 30x(FOUND 带 Location);`_FOUND_STATUS` 补 308 |
| L11/L12 | Windows ACL W_OK 误判提示 / wordlist 含 `?#` urljoin 语义 |

### 组 D:`recon/scan_ip2domain.py`

| ID | 修复 |
|----|------|
| M10/L13/L14 | `--source` 与 `VALID_SOURCES` 比对,未知/大小写错/空串 → fail-fast `exit(2)` |
| M11 | `-F`/`--output` 加 `type=os.path.expanduser` |
| M12 | 全 UNREACHABLE 时 main 末 `logger.warning(...)`(UNREACHABLE 仍不计 error_count) |
| L15 | scan_name 显示真实 sources 列表(不再脱钩 `crt=`) |

### 组 E:`recon/scan_fingerprint.py` + `fingerprint_scanner.py` + `scan_stealth.py` + `syn_scanner.py` + `scapy_compat.py`

| ID | 修复 |
|----|------|
| H5 | `_http_probe` https 传 `CERT_NONE` ctx,自签证书可命中(仅探测类降级) |
| M14 | 22 条 probe 串行 → fast-fail(前 N 个 UNREACHABLE 即跳) |
| M13 | `_split_target` rpartition 破 IPv6 → urlsplit/`[...]` 识别 |
| L16/L17/L19 | `--port 0` 文案/auto、`_format_cve_lines` 加 sanitize、'all 404' 注释(L18 不改) |
| M15 | `sr1_safe` 增 `iface=` 参数;SYN/stealth 复用 `pick_iface_for_target` |
| L21 | RST `timeout=0.5` 硬编码 → `min(timeout, 0.5)` |

## 三、复用点(§3.2)

- `setting/color.py:cprint`(UnicodeEncodeError 兜底)— H2/X4
- `scapy_compat.pick_iface_for_target`(已用于 host arp)— M15
- `result_writer.save_result`(0600/icacls)— 只让其 re-raise
- `ip2domain_scanner.VALID_SOURCES` — M10
- `common.run_scan` — 仅改 print/log/Ctrl+C 三处,不动结构

## 四、约束自检(§3.7/§9)

- docstring 风格、inline `#`;缺注释一并补
- 跨版本:禁 `X|Y`(用 Optional/Union)、禁 `match/case`;确认 `from __future__ import annotations`
- 异常 re-raise 不空吞;finally 清理失败走 logger.debug
- 4 态语义:UNREACHABLE 不计 error_count

## 五、实施顺序

1. 本方案文档(本文件)
2. 并行 fork 组 A/B/C/D/E(文件集互不相交)
3. 主 Agent 串行收尾组 CORE(全局共用文件,防互踩 + 防 X3 回归)
4. 主 Agent 整合 + 最终测试

## 六、验证

1. `py -3.8 -m py_compile` 所有改动文件
2. H1: `scan-host --output 无效路径` → exit 1
3. H3: `scan-port --help` 文案
4. M5/H2: 含 `[!]` 行 hit 染色 + GBK 不崩
5. M10: `scan-ip2domain --source FOO` → exit 2
6. M13: `_split_target('[::1]:80')`
7. 基线回归:192.168.3.0/24=5 hits / 88.66 端口 / baidu.com 611
8. `tests/verify_fingerprint.py` / `verify_service_detect.py` / `verify_scapy_fusion.py`
9. X3 专项:`NO_COLOR=` 空串仍有色 / `NO_COLOR=1` 无色

## 七、交付物

- 代码改动(12 文件,跳过 H4)
- 本方案文档
- codereview 报告尾部追加「修复状态」小节
- 验证结果汇总(基线对照 + verify PASS 数)
