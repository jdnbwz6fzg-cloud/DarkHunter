#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Shared scan loop for the recon subsystem.

Replaces the duplicated ThreadPoolExecutor template that used to live in each
of the 8 scan_*.py CLIs.

Design:
    run_scan(items, probe, *, scan_name, threads, timeout, delay, max_errors,
             format_hit, progress_every, state_db, state_cli_name, state_extra)
    Centralizes:
      - per-worker jitter (delay pushed into worker entry, not main loop)
      - FOUND hits printed to stdout, wrapped in BRIGHT_GREEN via setting.color
        (saved line in `found[]` stays plain text for file output)
      - ERROR counts toward error_count; stops scan at max_errors
      - UNREACHABLE does NOT count, does NOT print
      - progress line every `progress_every` items
      - KeyboardInterrupt (Ctrl+C) clean exit: cancel pending futures, give
        immediate feedback "[!] interrupted by user", exit 130 (128+SIGINT).
        USAGE.md §9.7 2026-06-27 修.
      - 断点恢复 (P1-4 v3.0.1.x, 2026-07-01): state_db 非空时打开
        ScanStateDB, 用 signature(scan_cli + items + key params) 区分
        重跑, load_done 跳过已完成 item, 主循环每条 mark_done.
        不开 state 时 0 行为变化 (向下兼容).

Caller contract:
    probe(item, timeout) -> ScanResult
    format_hit(item, result) -> str   (optional; default "[+] {item} ({detail})")
    state_db / state_cli_name / state_extra: 断点恢复参数 (optional,
        全部给齐才启用; state_db 非空 + state_cli_name 非空时启用).
"""
from __future__ import annotations

import logging
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, List, Optional, Sequence, Tuple

from setting import color as _color_module  # noqa: F401  re-export for color.enabled read in run_scan
from setting.color import Colors, cprint
from tools.scan_result import ScanResult, ScanStatus
from tools.scan_state import ScanStateDB
from ._banner import print_banner

logger = logging.getLogger(__name__)

# Default progress granularity (aligned with mysql_brute template; all 8 scan_*
# tools use 50). Per-tool CLIs can override via the progress_every argument.
DEFAULT_PROGRESS_EVERY = 50


def run_scan(
    items: List[Any],
    probe: Callable[[Any, float], ScanResult],
    *,
    scan_name: str,
    threads: int = 100,
    timeout: float = 1.0,
    delay: float = 0,
    max_errors: int = 100,
    format_hit: Optional[Callable[[Any, ScanResult], str]] = None,
    progress_every: int = DEFAULT_PROGRESS_EVERY,
    color_hits: bool = True,
    state_db: Optional[str] = None,
    state_cli_name: Optional[str] = None,
    state_extra: Optional[Sequence[Tuple[str, Any]]] = None,
    max_runtime: Optional[float] = None,  # Bug #7 二轮: 总 wall-clock 上限 (秒), 到点 set stop_flag
) -> List[Tuple[Any, str]]:
    """Multi-threaded scan loop; returns FOUND list [(item, formatted_line), ...]

    Args:
        items: target list (port / path / subdomain / IP / ...)
        probe: probe function (item, timeout) -> ScanResult
        scan_name: log/progress prefix, e.g. "192.168.3.147" / "baidu.com"
        threads, timeout, delay, max_errors: concurrency and throttle params
        format_hit: hit formatter; default "[+] {item} ({detail})"
        progress_every: progress line frequency; <=0 disables progress
        color_hits: wrap FOUND hits in BRIGHT_GREEN ANSI in stdout
            (default True; saved line in `found[]` is always plain text)
        state_db: 断点恢复 db 路径 (None = 不启用, 默认).
        state_cli_name: 断点恢复 cli 名 (e.g. "scan-host"), 给 signature
                       用; state_db 非空时必填.
        state_extra: signature 额外键值对 (e.g. [("probe", "icmp")]),
                    state_db 非空时建议给 (影响 hit 集合的参数都加进去).
        max_runtime: 总 wall-clock 上限 (秒, None=不启用). 到点时在主
                     循环下一次 as_completed 触发时 set stop_flag, 已
                     在飞 probe 继续跑完 (最坏等 --timeout, 跟 Ctrl+C
                     路径一致). 旧调用方传 None 行为 0 变化 (向下兼容).

    Behavior:
        Ctrl+C (SIGINT / KeyboardInterrupt) → cancel pending futures via
        ``executor.shutdown(wait=True, cancel_futures=True)``, print
        ``[!] interrupted by user (Ctrl+C)`` to stderr, exit 130 (128 + SIGINT).
        In-flight threads still finish their current probe (Python can't kill
        threads, max wait ≈ --timeout). Replaces the old "with ThreadPoolExecutor"
        pattern whose __exit__ did ``shutdown(wait=True)`` with no cancel_futures,
        making Ctrl+C silently queue all 254 /24 hosts into the executor pool.

        断点恢复 (state_db 非空):
            启动期: 打开 ScanStateDB, 算 signature, load_done 拿 done_set;
                    过滤 pending (logger.info "resume: skip N done, M pending");
                    db 里没有任何同 scan_name 前缀记录 → warning (db 错配/换 cli).
            主循环: 每条 result 处理完调 mark_done (status 来自
                    result.status.name; detail 走 json.dumps 落 detail 字段).
            KeyboardInterrupt: in-flight mark_done 不会丢 (autocommit +
                    已 INSERT 即落盘); 但已 mark_done 的会被 exit 130 后的
                    resume 视为 done. 这是预期行为, 不丢进度.
    """
    # 头部 banner: 每个进程只打一次 (print_banner 内部 once-only 守卫).
    # 既覆盖 darkhunter 派发路径, 也覆盖直接 python recon/scan_*.py 路径.
    print_banner()

    total = len(items)
    if total == 0:
        logger.info(f"{scan_name}: no targets, skip")
        return []

    def _fmt(item: Any, result: ScanResult) -> str:
        """Format a FOUND hit line.

        :param item: the target item that was probed
        :param result: the ScanResult returned by the probe
        :return: formatted hit line (with optional detail suffix)
        """
        if format_hit is not None:
            return format_hit(item, result)
        detail = f" ({result.detail})" if result.detail else ""
        return f"[+] {item} hit{detail}"

    def _bound(item: Any) -> ScanResult:
        """Worker wrapper that applies per-worker jitter then calls probe.

        :param item: the target item to probe
        :return: the ScanResult from probe(item, timeout)
        """
        if delay > 0:
            time.sleep(random.uniform(0, delay))
        return probe(item, timeout)

    # Bug #25 修 (2026-07-01, webui 验收): scan-host 走 console_script (webui 子进程
    # 路径) 没有 dispatcher 的 logging_setup, 默认 root logger = WARNING
    # (scan_host.py:309-313 setLevel WARNING), logger.info 被 filter 掉, webui
    # process_runner._parse_progress 永远找不到 "progress: X/Y" 行, on_progress
    # 从未触发, JSON progress 永远 {0,0,0}, 详情页进度条卡 0%.
    # 改: scan start / progress / scan complete 行走 print(stderr) 直接绕过
    # logger filter, 跟 banner (cprint 直 stdout) 一致. --quiet 尊重: scan-host
    # main() 调 logging.disable(CRITICAL) → manager.disable 提到 CRITICAL,
    # 这三个 print 跳过即可.
    if not _is_quiet():
        print(
            f"[*] scan start {scan_name} {total} items, threads:{threads}, "
            f"timeout:{timeout}s (delay={delay})",
            file=sys.stderr,
        )

    found: List[Tuple[Any, str]] = []
    stop_flag = False
    completed = 0
    start_time = time.time()
    error_count = 0
    # Bug #7 二轮: 总 wall-clock 上限. max_runtime=None 或 <=0 时不启用
    # (走原行为, 0 变化). deadline 是 wall-clock 到点秒数, 主循环每次
    # as_completed 触发时检查, 到点 set stop_flag, 已在飞 probe 继续跑
    # (最坏等 --timeout), 跟 KeyboardInterrupt 路径行为一致.
    deadline: Optional[float] = (
        (start_time + max_runtime) if (max_runtime and max_runtime > 0) else None
    )

    # === 断点恢复 (P1-4) ===
    # state_db 非空 + state_cli_name 非空时启用. 把 done items 从 items 里
    # 摘掉, 主循环只跑 pending; 每条 result 处理完 mark_done. 不开 state
    # 时 state_obj=None, 走原 4 态路径 (向下兼容, 0 行为变化).
    state_obj: Optional[ScanStateDB] = None
    sig: Optional[str] = None
    if state_db and state_cli_name:
        try:
            state_obj = ScanStateDB(state_db, cli_name=state_cli_name)
            sig = ScanStateDB.signature(
                state_cli_name, items,
                threads=threads, timeout=timeout, extra=state_extra,
            )
            done_set = state_obj.load_done(sig)
            if done_set:
                # Warning: db 里有同 cli (主键前缀) 但不是本次 signature,
                # 即"换过参数 (e.g. --threads 改了)" 或 "上次的 db".
                # 仍可走 done_set 过滤, 但提示用户知道.
                if not state_obj.has_signature(sig):
                    logger.warning(
                        f"state-db: {state_db} 含 {state_cli_name} 同 cli "
                        f"但不是本次 signature, 仅跳过 done_set 内匹配"
                    )
                pending = [it for it in items if str(it) not in done_set]
                logger.info(
                    f"resume: skip {len(done_set)} done, "
                    f"{len(pending)} pending (signature={sig})"
                )
                items = pending
                total = len(items)
                if total == 0:
                    logger.info(f"scan complete, {scan_name} 全部 done (resume)")
                    state_obj.close()
                    return []
            else:
                logger.info(
                    f"state-db: {state_db} 首次跑此 signature={sig} (0 done)"
                )
        except (OSError, FileNotFoundError) as e:
            # 启动期打开 db 失败: 不让整个扫描死, 走无 state 模式 (原行为).
            # 警告一次, 让用户知道. 这是 fail-soft (跟方案 §3.1 决策 2 兼容).
            logger.error(
                f"state-db 打开失败, 走无 state 模式: "
                f"{type(e).__name__}: {e}"
            )
            state_obj = None
            sig = None
        except Exception as e:
            # 未知异常: 同上 fail-soft, 不阻断主扫描.
            logger.error(
                f"state-db 初始化失败, 走无 state 模式: "
                f"{type(e).__name__}: {e}"
            )
            state_obj = None
            sig = None

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_item = {executor.submit(_bound, item): item for item in items}
        try:
            for future in as_completed(future_to_item):
                # Bug #7 二轮: wall-clock 到点检查, 比 stop_flag 优先
                # (即便 stop_flag 没被其它源 set, deadline 单独也能 abort).
                if deadline is not None and time.time() >= deadline:
                    logger.error(
                        f"max-runtime {max_runtime}s reached, "
                        f"abort scan ({scan_name})"
                    )
                    stop_flag = True
                if stop_flag:
                    for f in future_to_item:
                        f.cancel()
                    break

                item = future_to_item[future]
                completed += 1

                try:
                    result = future.result()
                except Exception as e:
                    logger.error(f"worker exception ({item}): {e}")
                    error_count += 1
                    continue

                if result.status is ScanStatus.FOUND:
                    line = _fmt(item, result)
                    # FOUND hits emit colored ANSI in stdout when both
                    # color_hits (per-tool opt-out, default True) and
                    # setting.color.enabled (global flag, set by --no-color or
                    # NO_COLOR env, also auto-disabled when stdout isn't a TTY)
                    # agree. Saved line in `found[]` stays plain so save_result
                    # writes clean text to file.
                    #
                    # Bug fix (2026-06-27): 之前只检查 color_hits, 不检查
                    # color.enabled, 导致 dispatcher 路径下 --no-color / NO_COLOR
                    # 都会失效 (hits 仍然带 ANSI). 8 个 scan_* 工具都受影响.
                    #
                    # Bug fix (2026-06-29 codereview H2/X4 + M5):
                    #   - 逐行染色: 命中行 BRIGHT_GREEN, "[!]" 开头的告警行
                    #     (如 scan_port CVE 多行 detail) 染 BRIGHT_RED, 不再把
                    #     整段(含 [!] 行)一律染绿。
                    #   - 走 setting.color.cprint (自带 UnicodeEncodeError 兜底):
                    #     GBK 终端遇中文 CMS 名 / emoji 不再整进程崩, 而是 ?
                    #     替换继续跑。原裸 print() 无兜底。
                    use_color = color_hits and _color_module.enabled
                    for sub in line.split("\n"):
                        hit_color = ""
                        if use_color:
                            hit_color = (
                                Colors.BRIGHT_RED
                                if sub.lstrip().startswith("[!]")
                                else Colors.BRIGHT_GREEN
                            )
                        cprint(sub, hit_color)
                    found.append((item, line))
                elif result.is_continuable:
                    error_count += 1
                    if error_count <= 5:
                        logger.warning(
                            f"protocol error ({error_count}/{max_errors}): "
                            f"{result.error_msg}"
                        )
                    if error_count >= max_errors:
                        logger.error("cumulative protocol errors exceeded max, abort scan")
                        stop_flag = True
                elif result.status is ScanStatus.UNREACHABLE:
                    if completed <= 5:
                        logger.debug(f"network unreachable ({item}): {result.error_msg}")

                # === 断点恢复: 每条 result mark_done (P1-4) ===
                # autocommit + 单条 INSERT, mark_done 失败时 fail-soft: 仅
                # logger.error, 不阻断主扫描 (跟 scan_result 4 态"scan
                # 继续"语义一致). mark_done 抛 sqlite3.OperationalError
                # (e.g. db 文件被外部删除) 时, 下次 resume 跟首次跑
                # 行为一致 (load_done 返空 set, 不丢命中 — 命中已 stdout).
                if state_obj is not None and sig is not None:
                    try:
                        # status.name 是 enum 字符串名 (FOUND / NOT_FOUND /
                        # UNREACHABLE / ERROR), 跟方案 §2.2 schema 字符串匹配.
                        # detail 走 json.dumps 保 null 结构; result.detail 是
                        # str/None, json.dumps 处理 str 仍能落 (e.g. "Apache 2.4.49"
                        # -> "\"Apache 2.4.49\""); None 时走空串占位.
                        import json as _json
                        _detail = _json.dumps(result.detail or "")
                        state_obj.mark_done(
                            sig, str(item), result.status.name, _detail,
                        )
                    except Exception as e:
                        logger.error(
                            f"state-db mark_done 失败 ({item}): "
                            f"{type(e).__name__}: {e} (fail-soft, "
                            f"下次 resume 仍会重跑此 item)"
                        )

                if progress_every > 0 and (completed % progress_every == 0 or completed == total):
                    elapsed = time.time() - start_time
                    # Bug #25 (2026-07-01): print(stderr) 直走, 跟 scan start 一致,
                    # 不依赖 root logger level, webui _RE_PROGRESS 必能匹配.
                    if not _is_quiet():
                        print(
                            f"[*] progress: {completed}/{total}  elapsed {elapsed:.1f}s  "
                            f"hits:{len(found)}  errors:{error_count}",
                            file=sys.stderr,
                        )
        except KeyboardInterrupt:
            # Ctrl+C 干净退出 (USAGE.md §9.7 修, 2026-06-27):
            #   1. cancel_futures=True 取消未起的 future, 不再塞新 probe 进队列
            #   2. 在飞线程继续跑完当前 probe (Python ThreadPoolExecutor 不能
            #      kill thread, 最多等 --timeout, 默认 2s)
            #   3. 立即给用户反馈 "[!] interrupted by user", 退出码 130
            #      (128 + SIGINT 2, shell 惯例)
            #
            # 仍用 with-block 走正常路径 (自动 shutdown), 但 KeyboardInterrupt
            # 路径下必须显式 shutdown(wait=True, cancel_futures=True) 才能拿到
            # cancel_futures=True 的优化 (with __exit__ 只调 shutdown(wait=True),
            # 旧行为: 254 hosts 全塞进队列再一个个 join, 等到天荒地老).
            # 后续 with __exit__ 再 shutdown 一次是 no-op (ThreadPoolExecutor
            # 内部 _shutdown 标志守护).
            stop_flag = True
            # M16 (2026-06-29 codereview): 先打即时反馈, 再 shutdown。
            #   executor.shutdown(wait=True) 会阻塞到在飞 probe 跑完 (最坏等
            #   --timeout, --delay 大时更久), 把反馈 print 提到 shutdown 之前,
            #   避免长 timeout / 高并发下体感卡几秒才出 "interrupted" 消息。
            print("\n[!] interrupted by user (Ctrl+C)", file=sys.stderr)
            try:
                # Python 3.9+: cancel_futures=True 让未起的 future 直接取消,
                # 不再塞新 probe 进队列, in-flight (最多 threads 个) 仍跑完
                # 当前 probe (最坏等 --timeout 秒).
                executor.shutdown(wait=True, cancel_futures=True)
            except TypeError:
                # Python < 3.9: cancel_futures 不可用, 退化为 wait=True.
                # pyproject.toml 写 requires-python = ">=3.8", 所以 3.8 也得支持.
                executor.shutdown(wait=True)
            # 断点恢复: 显式 close state_obj, 防止 Windows 文件锁 (默认锁
            # 至 GC); autocommit 模式下数据已落盘, close 仅释放 fd.
            if state_obj is not None:
                state_obj.close()
            sys.exit(130)

    # 正常路径: close state_obj (idempotent, finally-free 简化).
    if state_obj is not None:
        state_obj.close()

    if not found:
        # Bug #25 (2026-07-01): scan complete 也走 print(stderr) 跟 start/progress 对齐.
        if not _is_quiet():
            print(f"[*] scan complete, {scan_name} no hits", file=sys.stderr)
    return found


def _is_quiet() -> bool:
    """检测 ``--quiet`` 是否生效 (scan-host 等 CLI 调 ``logging.disable(CRITICAL)``).

    :return: True = 全局 disable >= CRITICAL, 调用方应跳过非 logger 路径的 print.
    """
    try:
        return logging.root.manager.disable >= logging.CRITICAL
    except AttributeError:
        return False