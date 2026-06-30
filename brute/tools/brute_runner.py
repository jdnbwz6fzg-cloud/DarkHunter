#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : brute_runner.py
@Author : 星澄河阮
@Time : 2026/6/26
@脚本说明 : 通用爆破主循环(R1 — 把 4 个 *_brute.py 的同构 ThreadPool+as_completed 抽出来)

设计要点:
1. 双模式:简单模式(传 try_login + tasks) / 自定义模式(传 submit_fn 自己构造 future_to_task)
   - 简单模式覆盖 mysql/redis/ssh 三条路径(每条 task 形如 (host, port, user, pwd, timeout, delay))
   - 自定义模式覆盖 web_brute(每个 task 前要 acquire 代理、partial 绑 proxy)
2. result-like duck typing:不强制 LoginResult 类型,只看 .status.name / .is_continuable / .error_msg
3. 进度日志可挂额外字段(代理存活数等)
4. on_result 回调:每次完成后给 caller 一个 hook 做副作用(代理 mark_fail 等)
5. find_all / max_errors / stop_flag 行为对齐 mysql/redis/ssh_brute
"""
from __future__ import annotations

import logging
import re
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from typing import Any, Callable, Iterable, Optional

from tools.result_writer import mask_credential

logger = logging.getLogger(__name__)


# === H3 通用兜底:SUCCESS 命中的 error_msg 内嵌明文 password 时强制遮蔽 ===
# 业务层 (web_utils / redis_utils / mysql_utils / ssh_utils) 应该已经在生成
# error_msg 时走 mask_credential,但任何子工具新增时漏写都会被这条兜住。
# 仅 SUCCESS 状态 mask;DENIED/UNREACHABLE/ERROR 不动 (那些 error_msg 不应含 password)。
# 注:Py3.8 narrow-build 在 CJK 前缀后 \S+ 不匹配(已知 quirk),改用 (.+?) + 行尾/空白边界,跨版本一致。
# v2.3.0 codereview B-021:兜底同时支持 "密码:" / "password:" / "pwd:" (mysql/ssh/mssql/pg/mongo/smb/rdp/telnet/vnc 11 处源端已 mask + 这里再兜一次)。
_PASSWORD_MSG_PATTERNS = re.compile(
    r'(密码:|password:|pwd:)(.+?)(?=\s|$)', re.IGNORECASE
)


def _mask_password_in_msg(msg: str) -> str:
    """通用兜底:LoginResult.error_msg 内嵌明文 password → mask。

    检测 "密码:" / "password:" / "pwd:" 后面到行尾/空白分隔符的 token 用 mask_credential 包裹。
    仅用于 SUCCESS 命中(其他 status 调用就是 no-op,error_msg 本就无 password)。
    """
    if not msg:
        return msg or ""

    def _replace(m):
        return f"{m.group(1)}{mask_credential(m.group(2))}"

    return _PASSWORD_MSG_PATTERNS.sub(_replace, msg)


# 进度日志中额外的字段(可选,例如 web_brute 拼 "代理存活:X")
ProgressExtraLog = Callable[[int, int, int, int, float], str]
# 每次完成后的副作用回调(可选,例如 web_brute 的 proxy mark_fail/mark_success)
OnResult = Callable[[tuple, Any], None]
# 自定义 submit 回调(可选,例如 web_brute 每个 task 前 acquire 代理)
SubmitFn = Callable[[ThreadPoolExecutor], dict]


def run_brute(
    *,
    try_login: Optional[Callable[..., Any]] = None,
    tasks: Optional[Iterable[tuple]] = None,
    threads: int = 10,
    max_errors: int = 100,
    find_all: bool = False,
    host_port_label: str = "",
    progress_log_every: int = 50,
    submit_fn: Optional[SubmitFn] = None,
    on_result: Optional[OnResult] = None,
    progress_extra_log: Optional[ProgressExtraLog] = None,
    suppress_print: bool = False,
) -> dict:
    """通用爆破主循环

    Args:
        try_login: 简单模式下必填;签名 try_login(*task) -> result-like
                   result-like 需有 .status.name(str)/.is_continuable(bool)/.error_msg(str|None)
        tasks: 简单模式下必填;每个元素是 tuple,会被 executor.submit(try_login, *t) 提交
        threads: 并发线程数(默认 10)
        max_errors: 连续协议错误上限(只数 ERROR;UNREACHABLE/DENIED/SUCCESS 不计)
        find_all: True=收所有命中;False=第一个 SUCCESS 即停(默认 False)
        host_port_label: 日志前缀,如 "192.168.88.66:3306" / "http://host:8080/login"
        progress_log_every: 进度日志每隔 N 个任务打一次(默认 50)
        submit_fn: 自定义 submit 回调,签名 submit_fn(executor) -> {future: task}
                   提供时覆盖 try_login + tasks(用于 web_brute 的代理 acquire)
        on_result: 每次完成时回调,签名 on_result(task, result) -> None
                   用于 web_brute 的 proxy mark_fail/mark_success
        progress_extra_log: 进度日志额外字段回调,
                   签名 (completed, total, found, error_count, elapsed) -> str
                   返回的字符串会拼到进度日志末尾(例如 "  代理存活:5")
        suppress_print: True=不 print 命中消息到 stdout(只 logger.info);默认 False
                   Round 6:对应 CLI --quiet 开关

    Returns:
        dict {
            'completed': int,        # 实际完成的任务数
            'total': int,            # 任务总数
            'found': list[tuple],    # 命中的 task 列表(顺序按完成序)
            'error_count': int,      # 累计协议错误数(达到 max_errors 会停)
            'elapsed': float,        # 总耗时秒
        }

    Raises:
        ValueError: try_login / tasks / submit_fn 都没传(简单模式缺参)
    """
    # ===== 入参校验:必须有 try_login+tasks 或 submit_fn 之一 =====
    if submit_fn is None and (try_login is None or tasks is None):
        raise ValueError(
            "run_brute: 必须传 (try_login + tasks) 或 submit_fn 之一"
        )

    # 简单模式:把 tasks 物化成 list(后面要 len() + 多次迭代)
    if submit_fn is None:
        tasks_list = list(tasks)
        total = len(tasks_list)
    else:
        total = 0  # submit_fn 模式由 caller 自己负责统计,这里给 0 占位

    found: list = []
    stop_flag = False
    completed = 0
    error_count = 0
    start_time = time.time()

    label = host_port_label or "target"
    logger.info(f"开始爆破 {label},任务:{total or '?'},线程:{threads}")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        # ===== 1) submit 阶段 =====
        if submit_fn is not None:
            future_to_task = submit_fn(executor)
            # submit_fn 自管理 total;补一次进度日志需要
            if total == 0:
                total = len(future_to_task)
        else:
            future_to_task = {executor.submit(try_login, *t): t for t in tasks_list}

        # ===== 2) as_completed 消费阶段 =====
        for future in as_completed(future_to_task):
            if stop_flag:
                # cancel 只对未启动的 future 有效;已运行的等 with 退出收敛
                for f in future_to_task:
                    f.cancel()
                break

            task = future_to_task[future]
            completed += 1

            try:
                result = future.result()
            except Exception as e:
                # Round 5: 异常日志也可能含不可编码字符 (如 �), 兜底
                try:
                    err_repr = repr(e).encode("ascii", errors="replace").decode("ascii")
                    logger.error(f"future.result() exception (framework bug): {err_repr}")
                except Exception as inner_e:
                    logger.error(f"future.result() exception (framework bug, serialize failed): {type(inner_e).__name__}: {inner_e}")
                error_count += 1
                continue

            # on_result 副作用回调(代理 mark 等)
            if on_result is not None:
                try:
                    on_result(task, result)
                except Exception as e:
                    logger.warning(f"on_result 回调异常: {e}")

            # ===== 3) 状态分发 =====
            if result.status.name == "SUCCESS":
                if result.error_msg:
                    # H3 兜底:任何子工具忘加 mask_credential 都由这里补齐 (web_utils 已自带 mask,
                    # 但保险起见再过一遍 _mask_password_in_msg, 二重保险, 幂等)
                    masked_msg = _mask_password_in_msg(result.error_msg)
                    logger.info(masked_msg)
                    if not suppress_print:
                        # Round 5: 防 stdout latin-1 / GBK 下中文 print 抛 UnicodeEncodeError
                        # 用 errors="replace" 兜底, 替换不可编码字符为 � (不会中断爆破)
                        try:
                            print(masked_msg)
                        except UnicodeEncodeError:
                            sys.stdout.write(masked_msg.encode("utf-8", errors="replace").decode("utf-8", errors="replace") + "\n")
                found.append(task)
                if not find_all:
                    stop_flag = True
            elif getattr(result, "is_continuable", False):
                error_count += 1
                if error_count <= 5:
                    logger.warning(f"协议错误 ({error_count}/{max_errors}): {result.error_msg}")
                if error_count >= max_errors:
                    logger.error(f"{label} 连续协议错误，终止扫描")
                    stop_flag = True
            elif result.status.name == "UNREACHABLE":
                # 网络层错误不计入 error_count,继续爆破
                if completed <= 5:
                    logger.debug(f"网络不可达: {result.error_msg}")

            # ===== 4) 进度日志 =====
            if completed % progress_log_every == 0 or completed == total:
                elapsed = time.time() - start_time
                extra = ""
                if progress_extra_log is not None:
                    try:
                        extra = progress_extra_log(completed, total, len(found), error_count, elapsed) or ""
                    except Exception as e:
                        logger.debug(f"progress_extra_log 异常: {e}")
                # Round 6:ETA = 剩余任务数 / 当前速率(completed/elapsed)
                # 前 5 个任务完成时 elapsed 可能极小,ETA 抖动大,跳过 ETA 显示
                eta_str = ""
                if completed >= 5 and elapsed > 0:
                    remaining = max(0, total - completed)
                    rate = completed / elapsed
                    eta_sec = remaining / rate if rate > 0 else 0
                    if eta_sec < 60:
                        eta_str = f"  剩余 ~{eta_sec:.0f}s"
                    elif eta_sec < 3600:
                        eta_str = f"  剩余 ~{eta_sec/60:.1f}min"
                    else:
                        eta_str = f"  剩余 ~{eta_sec/3600:.1f}h"
                logger.info(
                    f"进度: {completed}/{total}  耗时 {elapsed:.1f}s  "
                    f"命中:{len(found)}  错误:{error_count}{eta_str}{extra}"
                )

    elapsed = time.time() - start_time
    if not found:
        logger.info(f"扫描完成，未发现弱口令: {label}")

    return {
        "completed": completed,
        "total": total,
        "found": found,
        "error_count": error_count,
        "elapsed": elapsed,
    }
