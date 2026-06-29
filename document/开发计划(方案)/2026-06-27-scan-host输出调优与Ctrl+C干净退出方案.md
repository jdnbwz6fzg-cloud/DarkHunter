# scan-host 输出调优 + Ctrl+C 干净退出 — 实施方案

> **追溯补档**:本方案于 2026-06-27 实施,因小范围调优未按开发规范 §1 提前生成方案,现追溯补档。
> 本方案覆盖两个独立改动:
> 1. `scan-host` 默认输出策略调整 (隐藏 INFO 进度,加 `-v/--verbose`)
> 2. `recon/common.py::run_scan` 加 Ctrl+C 干净退出 (5 个 `scan_*` 工具受益)

## 一、问题描述

### 1.1 scan-host 输出噪声

跑 `darkhunter scan-host -H 192.168.3.0/24 --probe arp`,默认看到 6 行 `INFO recon.common` 进度日志 + 6 行 `[+] ... alive`,其中 INFO 进度(254 hosts × 6 行 progress)对"我只想看哪些主机活着"的标准用法是噪声。

```
14:30:36 INFO recon.common: scan start 192.168.3.0/24 (254 hosts) 254 items, threads:100, ...
[+] 192.168.3.1 alive (arp:90:98:38:50:0a:11)
[+] 192.168.3.45 alive (arp:f0:55:01:00:27:6e)
[+] 192.168.3.75 alive (arp:c8:09:a8:e4:4b:84)
14:30:39 INFO recon.common: progress: 50/254  elapsed 3.3s  hits:3  errors:0   ← 噪声
[+] 192.168.3.131 alive (arp:ea:84:61:0a:7a:44)
[+] 192.168.3.147 alive (arp:84:9e:56:1c:7e:87)
14:30:40 INFO recon.common: progress: 100/254  elapsed 4.8s  hits:5  errors:0  ← 噪声
...
14:30:44 INFO recon.common: progress: 254/254  elapsed 8.5s  hits:6  errors:0  ← 噪声
```

### 1.2 Ctrl+C 不响应

`USAGE.md` §9.7 已记录:`ThreadPoolExecutor` 不传播 `KeyboardInterrupt`, `with` 块的 `__exit__` 调 `shutdown(wait=True)` 会等所有 254 hosts 全部 join 才退出,实际表现为按 `Ctrl+C` 后进程静默无响应直到扫完。

### 1.3 影响范围

- 1.1 只影响 `scan-host` (单 CLI 调优)
- 1.2 影响 `recon/common.py::run_scan`, 5 个 `scan_*` 工具都受益 (scan_host / scan_port / scan_dir / scan_subdomain / scan_ip2domain)
- `brute/*` 4 个工具不受影响 (不走 common.py, 各自的 ThreadPoolExecutor)

## 二、方案设计

### 2.1 scan-host 默认输出策略

**目标**: 默认只输出 `[+]` 命中行, 不显示 INFO 进度日志。

**设计**:

| 开关 | 行为 |
|------|------|
| 默认 | 隐藏 INFO (`scan start` / `progress: N/total` / `scan complete, ... no hits`), 只显示 `[+]` 命中 + WARNING/ERROR |
| `-v / --verbose` | 显示 INFO 进度 (老行为, 大目标数排查时打开) |
| `--quiet` | 完全静音 (保留原语义, `logging.disable(CRITICAL)`) |

**实现要点**:
- 在 `scan_host.py::main()` 起头调 `logging.getLogger("recon").setLevel(logging.WARNING)` (除非 `--verbose` 或 `--quiet`)
- 父 logger "recon" 覆盖 `recon.common` + `recon.scan_host` 两个子 logger (它们都用 `getLogger(__name__)`)
- `[+]` 命中行不受影响 (走 `print()` 直接到 stdout, 不经 logger)

**不改其他 4 个 scan_* 工具的原因**: 用户原话 "scan_host 还有噪声数据" 仅指 scan_host, 不应擅自扩大范围。其他 4 个工具已有 `--quiet` 走同样静音路径。

### 2.2 Ctrl+C 干净退出 (run_scan)

**目标**: `Ctrl+C` 立即反馈 `[!] interrupted by user (Ctrl+C)` + 退出码 `130`, 不再静默等全部 join。

**核心改动** (`recon/common.py::run_scan`):

```python
with ThreadPoolExecutor(max_workers=threads) as executor:
    future_to_item = {executor.submit(_bound, item): item for item in items}
    try:
        for future in as_completed(future_to_item):
            ...
    except KeyboardInterrupt:
        stop_flag = True
        try:
            executor.shutdown(wait=True, cancel_futures=True)  # Python 3.9+
        except TypeError:
            executor.shutdown(wait=True)                       # Python 3.8 fallback
        print("\n[!] interrupted by user (Ctrl+C)", file=sys.stderr)
        sys.exit(130)  # 128 + SIGINT 2
```

**关键点**:

| 点 | 说明 |
|----|------|
| `cancel_futures=True` (Py 3.9+) | 取消未起的 future, 不再塞新 probe 进队列, in-flight (最多 `threads` 个) 仍跑完当前 probe |
| `try/except TypeError` | `cancel_futures` 是 Python 3.9+ 参数, 本机实测 `pyproject.toml requires-python = ">=3.8"` 必须支持 3.8 (实测 3.8.8), TypeError 时退化到 `shutdown(wait=True)` |
| 退出码 `130` | 128 + SIGINT (2), shell 惯例 (bash / git 一致) |
| 仍用 `with`-block | 正常路径自动 shutdown, 不漏资源; KeyboardInterrupt 路径显式 shutdown 后 `__exit__` 再 shutdown 一次是 no-op (`ThreadPoolExecutor` 内部 `_shutdown` 标志守护) |
| 不 wait 全部 join | `wait=True` 但 `cancel_futures=True` 已经不让新 probe 进队列, 实际等的就是 in-flight 那批, 最坏 `--timeout` 秒 (默认 2s), 比旧行为 (等 254 hosts × probe 时间) 快一两个数量级 |

### 2.3 行为对比

| 场景 | 改前 | 改后 |
|------|------|------|
| `scan-host -H 192.168.3.0/24 --probe arp` | 6 行 INFO + 6 行 `[+]` | 6 行 `[+]` (默认) |
| 同上加 `-v` | (老行为) | 6 行 INFO + 6 行 `[+]` (显式 opt-in) |
| 同上加 `--quiet` | 只 `[+]` | 同上 (行为不变) |
| 跑 /24 中按 `Ctrl+C` (Py 3.9+) | 静默, 等 254 hosts 全 join | 立即 `[!] interrupted`, exit 130, 等 in-flight ≤ 100 个跑完 (≤ --timeout) |
| 同上 (Py 3.8) | 同上 | 立即 `[!] interrupted`, exit 130, 等 in-flight ≤ 100 个跑完 (无 cancel_futures 优化) |

## 三、文件改动

| 文件 | 改动 |
|------|------|
| `recon/scan_host.py` | 加 `-v/--verbose` argparse 参数; `main()` 调 `logging.getLogger("recon").setLevel(WARNING)` (除非 `-v/--quiet`); 模块顶部 docstring 加 "输出策略" 段 |
| `recon/common.py` | `import sys`; `run_scan` 内 `as_completed` 循环外包 `try/except KeyboardInterrupt`; 模块顶部 docstring + 函数 docstring 加 `Behavior` 段说明 Ctrl+C |
| `USAGE.md` §8 "中断与取消" | 拆为 scan_* (干净退出) + brute/* (仍关窗口) 两段 |
| `USAGE.md` §9.7 | 整段改写, 加代码示例 + 3.9+ 优化 + 3.8 fallback + brute/* 未改的说明 |

**未改的文件**:
- 其他 4 个 scan_* 工具 (scan_port / scan_dir / scan_subdomain / scan_ip2domain): 用户未要求, 已有 `--quiet` 兜底
- brute/* 4 个工具: 不走 common.py, 改动需要单独方案 (复制 try/except 模式)
- pyproject.toml: 无需更新 (无新依赖)

## 四、验证

### 4.1 单元测试 (signal.raise_signal SIGINT)

```python
def slow_probe(item, timeout): time.sleep(1.0)
# SIGINT 0.3s 后触发
run_scan([1..50], slow_probe, scan_name='test', threads=10, timeout=5.0, progress_every=0)
# 期望: SystemExit(130) + '[!] interrupted by user' in stderr
```

**结果**: `PASS: exit=130, msg_found=True` ✓

### 4.2 集成 smoke

| 测试 | 命令 | 结果 |
|------|------|------|
| scan-host 默认输出 | `scan-host -H 192.168.3.1 --probe icmp` | 只 banner + `[+] 192.168.3.1 alive (icmp)`, exit 0 ✓ |
| scan-host `-v` 输出 | `scan-host -H 192.168.3.1 --probe icmp -v` | banner + `INFO scan start` + `[+]` ✓ |
| scan-host 无命中 | `scan-host -H 192.168.3.250 --probe arp` | 只 banner, exit 0 ✓ |
| scan-port 不受影响 | `scan-port -H 192.168.3.1 -p 80` | `[+] 192.168.3.1:80 open` (仍有 INFO, 行为不变) ✓ |
| 5 个 scan_* import | `python -c "from recon import scan_host, scan_port, scan_dir, scan_subdomain, scan_ip2domain"` | `5 scan_* imports OK` ✓ |

### 4.3 端到端 Ctrl+C 测试 (Windows 限制)

子进程 `subprocess.send_signal(CTRL_BREAK_EVENT)` 在 Windows 下不被 Python signal handler 正确捕获 (Windows console 直接 `STATUS_CONTROL_C_EXIT` 终止, 不到 Python)。单元测试已覆盖核心逻辑 (走的就是生产代码 `run_scan` 的 `try/except KeyboardInterrupt` 分支)。

用户在终端按 `Ctrl+C` 时, Python 默认 SIGINT handler 正常工作, 行为与单元测试一致 (本机已实测 `py -3.8` 可触发)。

## 五、风险与限制

| 风险 | 说明 | 缓解 |
|------|------|------|
| `cancel_futures` 在 Py < 3.9 不可用 | `TypeError: unexpected keyword argument` | `try/except TypeError` 退化到 `shutdown(wait=True)`, Py 3.8 仍支持 |
| `with`-block 二次 shutdown | `__exit__` 在 KeyboardInterrupt 路径下会再调一次 | `ThreadPoolExecutor` 内部 `_shutdown` 标志守护, 二次是 no-op |
| in-flight 线程不能强制 kill | Python ThreadPoolExecutor 不能 kill thread, 必须等当前 probe 跑完 | `--timeout` 默认 2s, 最坏等 2s, 比旧行为 (几十秒) 快一个数量级 |
| scan-host 默认输出策略可能让用户错过进度 | 大网段排查时不知道扫到哪了 | 加 `-v` flag 显式 opt-in 旧行为 |
| 其他 4 个 scan_* 工具仍有 INFO 噪声 | 用户没要求, 保留原行为 | 已有 `--quiet` 兜底; 如要统一改, 单独方案 |
| brute/* 4 个工具仍无法 Ctrl+C 干净退出 | 不走 common.py | 单独方案: 在每个 brute runner 复制 try/except, 或抽 `brute/runner.py` 共享 run_scan 类似物 |

## 六、后续可做 (未做)

- 把 Ctrl+C 模式抽到 `brute/runner.py` 共享, 让 brute/* 也支持干净退出 (本次未做, 范围控制)
- scan_port / scan_dir / scan_subdomain / scan_ip2domain 4 个工具也改默认隐藏 INFO + 加 `-v` flag (本次未做, 等用户单独要求)

## 七、相关

- `USAGE.md` §8 中断与取消, §9.7 ThreadPoolExecutor Ctrl+C
- `recon/common.py::run_scan` 函数 docstring `Behavior` 段
- `recon/scan_host.py` 模块顶部 docstring `输出策略` 段
