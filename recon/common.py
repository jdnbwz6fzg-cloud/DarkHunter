#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Shared scan loop for the recon subsystem.

Replaces the duplicated ThreadPoolExecutor template that used to live in each
of the 8 scan_*.py CLIs.

Design:
    run_scan(items, probe, *, scan_name, threads, timeout, delay, max_errors,
             format_hit, progress_every)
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

Caller contract:
    probe(item, timeout) -> ScanResult
    format_hit(item, result) -> str   (optional; default "[+] {item} ({detail})")
"""
from __future__ import annotations

import logging
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, List, Optional, Tuple

from setting import color as _color_module  # noqa: F401  re-export for color.enabled read in run_scan
from setting.color import Colors, cprint
from tools.scan_result import ScanResult, ScanStatus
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

    Behavior:
        Ctrl+C (SIGINT / KeyboardInterrupt) → cancel pending futures via
        ``executor.shutdown(wait=True, cancel_futures=True)``, print
        ``[!] interrupted by user (Ctrl+C)`` to stderr, exit 130 (128 + SIGINT).
        In-flight threads still finish their current probe (Python can't kill
        threads, max wait ≈ --timeout). Replaces the old "with ThreadPoolExecutor"
        pattern whose __exit__ did ``shutdown(wait=True)`` with no cancel_futures,
        making Ctrl+C silently queue all 254 /24 hosts into the executor pool.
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

    logger.info(
        f"scan start {scan_name} {total} items, threads:{threads}, "
        f"timeout:{timeout}s (delay={delay})"
    )

    found: List[Tuple[Any, str]] = []
    stop_flag = False
    completed = 0
    start_time = time.time()
    error_count = 0

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_item = {executor.submit(_bound, item): item for item in items}
        try:
            for future in as_completed(future_to_item):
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

                if progress_every > 0 and (completed % progress_every == 0 or completed == total):
                    elapsed = time.time() - start_time
                    logger.info(
                        f"progress: {completed}/{total}  elapsed {elapsed:.1f}s  "
                        f"hits:{len(found)}  errors:{error_count}"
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
            sys.exit(130)

    if not found:
        logger.info(f"scan complete, {scan_name} no hits")
    return found