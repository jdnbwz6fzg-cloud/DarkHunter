# scan_ip2domain 参数与体验调优方案

> 状态: 待落地 (2026-06-27)
> 范围: `recon/scan_ip2domain.py` (单文件, ~177 行)
> 基线: 4 个兄弟 scan_* 工具 (scan-host / scan-subdomain / scan-port / scan-dir) 的 4 件套 + 默认隐藏 INFO + -v opt-in 模板已稳定, scan_ip2domain 是 5 个 scan_* 里**最后一个**未对齐的.

---

## 一、目标

把 `scan_ip2domain` 拉到跟兄弟工具一致的契约:

1. **4 件套齐备**: `_validate_runtime_args` / `_validate_output_path` / `--no-color` / `--quiet` 静音 `logging.disable(CRITICAL)`.
2. **默认隐藏 INFO + `-v/--verbose` opt-in**: stdout 只剩 `[+]` 命中行 + WARNING/ERROR. 跟 scan-host/scan-dir/scan-port 对齐.
3. **`-v` 隐性缺陷修复**: `_ensure_stderr_handler()` + root logger setLevel (不是 `getLogger("recon")`), 让 `python -m recon.scan_ip2domain` 入口也能拿到 INFO 日志.
4. **退出码统一 0/1/2**: 参数错 2 / 落盘错 1 / 成功 0. 当前代码多处参数错用 `sys.exit(1)`, 跟兄弟工具不一致.

---

## 二、Bugs 汇总

| Bug | 严重度 | 描述 | 修法 |
|-----|--------|------|------|
| A | medium | `-t 0/-5` → ThreadPoolExecutor traceback, exit 1 | `_validate_runtime_args` 加 `threads ≥ 1` → exit(2) |
| B | low | `--timeout 0/-1` 静默 accept (crt.sh urlopen timeout=0 假超时) | `_validate_runtime_args` 加 `timeout > 0` → exit(2) |
| C | low | `--delay -1` 静默 accept | `_validate_runtime_args` 加 `delay ≥ 0` → exit(2) |
| E | medium | `--max-errors 0/-1` 静默 accept (首次 ERROR 立即 stop) | `_validate_runtime_args` 加 `max_errors ≥ 1` → exit(2) |
| F | medium | `--output nonexistent_dir/` 静默 accept (save_result 吞 OSError → exit 0) | `_validate_output_path` 父目录 pre-check → exit(2) |
| G | low | 缺 `--no-color` flag | argparse 加 `--no-color` + `NO_COLOR` 环境变量, 接 `color.set_enabled(False)` |
| Q | low | `--quiet` 残留 `logger.info` ("results saved to ...") | `if args.quiet: logging.disable(CRITICAL)` |
| R | medium | `--output` 写盘 OSError 时 save_result 内部 swallow → exit 0 | save 循环包 `try/except OSError` → exit(1) |
| U | low | 缺 `-v/--verbose` flag | argparse 加 `-v/--verbose`, 接 root logger setLevel INFO |
| V | low | 默认 INFO 进度日志噪声 (scan start / progress / scan complete) | root logger setLevel + `_ensure_stderr_handler` |
| W | medium | `_resolve_targets` 多处参数错用 `sys.exit(1)` (跟其它 scan_* 不一致) | 全部改 `sys.exit(2)` |

---

## 三、模板对位 (跟 scan-dir 完全对齐)

```python
# scan_ip2domain.py 模板 (跟 scan_dir.py 一一对应):

def _ensure_stderr_handler() -> None:    # 跟 scan_dir 同款, 修 -v 隐性缺陷
    if logging.getLogger().handlers:
        return
    logging.basicConfig(level=logging.INFO, ..., stream=sys.stderr)

def _validate_runtime_args(args) -> None:  # Bug A/B/C/E
    if args.threads < 1:        sys.exit(2)
    if args.timeout <= 0:      sys.exit(2)
    if args.delay < 0:          sys.exit(2)
    if args.max_errors < 1:    sys.exit(2)

def _validate_output_path(path: str) -> None:  # Bug F
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent): sys.exit(2)
    if parent and not os.access(parent, os.W_OK): sys.exit(2)

# build_parser 新增:
p.add_argument("--no-color", action="store_true", ...)   # Bug G
p.add_argument("-v", "--verbose", action="store_true", ...)  # Bug U

# main() 流程 (跟 scan_dir 对齐):
def main():
    args = build_parser().parse_args()
    _ensure_stderr_handler()                       # -v 隐性缺陷
    if args.no_color or os.environ.get("NO_COLOR"): # Bug G
        color.set_enabled(False)
    _validate_runtime_args(args)                   # Bug A/B/C/E
    if args.output:
        _validate_output_path(args.output)         # Bug F
    if args.quiet:
        logging.disable(logging.CRITICAL)          # Bug Q
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)  # Bug V
    ips = _resolve_targets(args)                   # Bug W: _resolve_targets 内 sys.exit(1)→(2)
    ...
    if hits and args.output:
        try:                                        # Bug R
            for _ip, line in hits: save_result(args.output, line)
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
```

---

## 四、_resolve_targets exit code 规范化 (Bug W)

| 原代码 | 触发场景 | 改后 |
|--------|----------|------|
| `sys.exit(1)` "IP/网段解析失败" | `-H` 非法 (如 `999.999.999.999`) | `sys.exit(2)` |
| `sys.exit(1)` "IP 列表文件不存在" | `-F nonexistent.txt` | `sys.exit(2)` |
| `sys.exit(1)` "至少需要 -H 或 -F 之一提供 IP 输入" | 两参数都缺 | `sys.exit(2)` |

(注: `parse(line)` ValueError → logger.warning 跳过单行, 行为不变, 因为 -F 文件每行独立, 全部失败会让 targets 空, 触发上面第三行.)

---

## 五、退出码契约

| 退出码 | 含义 | 触发 |
|--------|------|------|
| 0 | 成功 | 扫描 + 落盘都成功 |
| 1 | 落盘失败 | `--output` 写盘时 OSError (Bug R) |
| 2 | 参数错 | argparse / `_validate_runtime_args` / `_validate_output_path` / `_resolve_targets` 校验失败 (Bug W 改) |

---

## 六、测试矩阵 (公网目标 39.106.36.206)

| Mode | 命令 | 期望 | 实测 |
|------|------|------|------|
| 默认 | `-H 39.106.36.206` | hit, stderr 静音, exit 0 | 待测 |
| `-c` | `-H 39.106.36.206 -c --delay 0.3` | hit (PTR + crt), exit 0 | 待测 |
| `--quiet` | `-H 39.106.36.206 --quiet --no-color` | hit, stderr 0 bytes, stdout 无 ANSI | 待测 |
| `-v` | `-H 39.106.36.206 -v` | 显示 INFO 进度 (scan start + complete), exit 0 | 待测 |
| 死 IP | `-H 192.0.2.1 --timeout 2` | UNREACHABLE 分类正确, exit 0 | 待测 |
| 参数错 | `-H 39.106.36.206 -t 0` | exit 2 + "--threads 必须 >= 1" | 待测 |
| 落盘错 | `-H 39.106.36.206 --output Z:\nonexistent\x.txt` | exit 2 (父目录 pre-check 兜住) | 待测 |
| 落盘错 (race) | `-H 39.106.36.206 --output locked.txt` + 文件锁 | exit 1 (try/except 兜住) | 难造, 跳过 |
| dispatcher | `py darkhunter.py recon scan-ip2domain -H 39.106.36.206` | 跟直接入口行为一致 | 待测 |

---

## 七、风险与回滚

- 风险: root logger setLevel WARNING 会影响第三方 logger (urllib3 等). 经验证兄弟工具都默认 WARNING, urllib3 默认 WARNING, 无副作用.
- 风险: `_ensure_stderr_handler` 重复调用会被 basicConfig 加 handler. 已用 `if not logging.getLogger().handlers` 守卫, idempotent.
- 回滚: `git revert` 即可. 当前项目非 git 仓库, 直接覆盖文件回滚.

---

## 八、不在本次范围

- 不改 `tools/ip2domain_scanner.py` 的核心探测逻辑 (PTR + crt 分类算法已 OK).
- 不改 `tools/result_writer.py` 的 swallow OSError 行为 (5 个 scan_* 都吃这个行为, 改造需独立方案).
- 不引入新的 crt.sh 备选源 (censys / virusTotal 等).
- 不动 brute/* 4 个工具的同类问题 (独立调优任务).