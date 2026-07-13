"""@Project : DarkHunter
@File    : webui/services/process_runner.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: asyncio.subprocess 封装 — 启动 CLI + 行缓冲流式读 + 干净终止.

设计要点:
    - 走 ``asyncio.create_subprocess_exec`` + ``SelectorEventLoop`` 默认 (Windows 兼容);
      不引入额外依赖 (uvloop 在 Windows 自动跳过).
    - 不依赖子工具打点; 走按行缓冲 + 启发式关键字 ``completed`` / ``%`` / ``scan complete``
      推断进度 (方案 §4.4 / §4.3).
    - SIGTERM 在 Windows 不支持, ``stop()`` 直接走 ``TerminateProcess`` 等价 (proc.kill()),
      方案 §九风险点 + agent-A 交接提示 §4 已确认.
    - 自动追加 ``--output <path>`` (若用户未传), 让 CLI 落盘结果 (ResultItem 解析依赖).
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import sys
import sysconfig
from pathlib import Path
from typing import Callable, List, Optional, Tuple

logger = logging.getLogger(__name__)


def _ensure_tool_on_path(tool: str) -> str:
    """确保 ``tool`` 在 PATH 上 — Windows 下 ``pip install -e .`` 注册的 console_script
    落在 ``%APPDATA%\\Python\\PythonXY\\Scripts\\``, 不一定在 webui 进程的 PATH 里.

    设计:
        - ``shutil.which(tool)`` 已经命中就直接返 (Linux/macOS + Windows 配齐 PATH 时走这条);
        - 否则把 ``sysconfig.get_path('scripts', 'nt_user')`` 拼上 .exe 再 ``which``;
        - 仍找不到 → 返原 ``tool`` (后续 CreateProcess 会 FileNotFoundError, 由调用方处理).

    :param tool: console_script 名, 例 ``'scan-host'``.
    :return: 解析后的可执行路径 (相对/绝对均可被 CreateProcess 接受); 失败返 ``tool`` 原值.
    """
    resolved = shutil.which(tool)
    if resolved:
        return resolved
    if sys.platform == "win32":
        candidates: List[str] = []
        for scheme in ("nt_user", "nt"):
            try:
                scripts_dir = sysconfig.get_path("scripts", scheme)
            except KeyError:
                continue
            if scripts_dir and os.path.isdir(scripts_dir):
                candidates.append(scripts_dir)
        # 加 venv site-packages 上层 Scripts (pip install -e 时偶尔落在那)
        for p in sys.path:
            if not p:
                continue
            parent_scripts = os.path.join(os.path.dirname(p), "Scripts")
            if os.path.isdir(parent_scripts):
                candidates.append(parent_scripts)
        ext = ".exe" if sys.platform == "win32" else ""
        with_ext = tool + ext if not tool.endswith(ext) else tool
        for d in candidates:
            cand = os.path.join(d, with_ext)
            if os.path.isfile(cand):
                return cand
    return tool


# 进度启发式关键字 (方案 §4.4)
# 例: "completed 50/100" / "progress: 50/100" / "50%" / "scan complete".
# Bug #22 修 (2026-07-01): 旧 regex 只字面匹配 "completed X/Y", 但
# ``recon/common.py:295`` 实际打的是 ``progress: X/Y`` (e.g. "progress:
# 50/254 elapsed 3.0s hits:0 errors:0"). 修复:
#   - 同时匹配 ``completed X/Y`` 和 ``progress: X/Y`` 两种前缀;
#   - 兜底 ``N%`` (进度未知 total 时假定 100).
_RE_PROGRESS = re.compile(
    r"(?:completed|progress)\s*:?\s*(\d+)\s*/\s*(\d+)|(\d+)\s*%"
)
_KEYWORD_COMPLETE = "scan complete"


class ProcessRunner:
    """asyncio.subprocess 封装 — 启动 / 流式读 / 干净终止.

    设计要点:
        - 单次 ``start`` 返回 (process, output_path); 由 JobManager 持有 process 句柄.
        - ``stream`` 异步行缓冲读 stdout (合并 stderr), 每行调 on_line.
        - ``stop`` 走 ``proc.terminate()`` → 5s grace → ``proc.kill()`` (Windows 直接 kill).
    """

    def __init__(self, project_root: Optional[Path] = None) -> None:
        """初始化, ``project_root`` 用于子进程 ``cwd`` (方案 §4.4 跨平台).

        :param project_root: 子进程 cwd; None = 走当前 Python 进程 cwd (开发环境常为 DarkHunter 根).
        """
        self._project_root = project_root

    async def start(
        self,
        tool: str,
        args: List[str],
        output_file: Optional[Path] = None,
    ) -> Tuple[asyncio.subprocess.Process, Path]:
        """启动 CLI 子进程.

        :param tool: console_script 名, 例 ``'scan-port'`` (28 个已注册).
        :param args: 透传给子工具的 argv 列表.
        :param output_file: CLI 落盘 TXT 路径; 若用户 args 已带 ``--output`` 则保留用户值,
            否则自动追加 ``--output <output_file>`` (用 ``Path`` 字符串).
        :return: ``(process, output_file_path)`` 元组, 由调用方负责 ``await stream()`` 与 ``stop()``.
        :raises FileNotFoundError: tool 不在 PATH (走 ``create_subprocess_exec`` 兜底).
        """
        # 自动追加 --output (用户已传则跳过)
        resolved_output = self._ensure_output_arg(args, output_file)
        resolved_tool = _ensure_tool_on_path(tool)
        cmd = [resolved_tool] + list(args)
        cwd = str(self._project_root) if self._project_root else None

        # Windows 上 Popen 兼容: 走默认 SelectorEventLoop, 不主动设 loop policy.
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=cwd,
        )
        logger.info(
            "subprocess started: tool=%s resolved=%s pid=%s cmd=%s output=%s",
            tool,
            resolved_tool,
            proc.pid,
            cmd,
            resolved_output,
        )
        return proc, resolved_output

    async def stream(
        self,
        process: asyncio.subprocess.Process,
        on_line: Callable[[str], None],
        *,
        on_progress: Optional[Callable[[int, int, int], None]] = None,
    ) -> int:
        """异步逐行读 stdout (stderr 已合并), 调 on_line 每行; 启发式进度走 on_progress.

        :param process: ``start()`` 返回的 subprocess.
        :param on_line: 每行回调 ``fn(line: str)`` (不含换行).
        :param on_progress: 进度回调 ``fn(completed: int, total: int, errors: int)``;
            None = 不解析进度.
        :return: 进程退出码 (>= 0 表示正常, -9 = SIGKILL 等价).

        Bug #24 修 (2026-07-01, 用户验收批次 1):
            旧实现走 ``process.stdout.read(4096)`` 4KB 块读 + 切行.
            254 主机 /24 扫描总 output <4KB, 子进程 pipe 缓冲未满,
            asyncio 的 ``read(N)`` 在子进程死前不返部分数据
            (Windows ProactorEventLoop + Linux pipe 都是这个行为),
            导致 webui 详情页"实时日志"前 6.91s 完全空白, 然后子
            进程死时一次性推 200+ 行, 用户体感"不是实时".

            改用 ``readline()``: asyncio.StreamReader 的逐行 read 在
            任何换行符到达时立即返回, OS pipe 缓冲未满也能给到 (依
            赖 StreamReader 内部的 transport buffer). 实测 1 主机
            scan-host t=0.04s snapshot + t=0.38s 8 行 LOG 全到齐,
            254 主机 scan-host 每个 [+] 命中即时推 (不再 6.91s 空窗).
            ``readline()`` 在 EOF 返 b'' 之前会把无换行的尾巴也作为最后
            一行返回, 不会丢尾部 partial line.
        """
        if process.stdout is None:
            return -1
        errors = 0
        while True:
            try:
                # readline() 立即返任何完整行 (含 \n), EOF 返 b''.
                # 比 read(4096)+手动切行更实时, 且自带 OS-level 流控.
                raw = await process.stdout.readline()
            except Exception as e:
                logger.debug("stdout readline 中断: %s: %s", type(e).__name__, e)
                break
            if not raw:
                # EOF
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line:
                # 兜底: 单行解析异常不应击穿整个 stream (Bug #13).
                # 任何 on_line / _parse_progress / on_progress 抛异常都被吞,
                # 错误仅记 logger.debug, 子进程继续跑, exit_code 仍按进程退出判定.
                try:
                    on_line(line)
                except Exception as e:  # noqa: BLE001
                    logger.debug(
                        "stream on_line 异常 (已吞): %s: %s", type(e).__name__, e,
                    )
                if on_progress is not None:
                    try:
                        completed, total = _parse_progress(line)
                        if total > 0:
                            on_progress(completed, total, errors)
                        if _is_error_line(line):
                            errors += 1
                    except Exception as e:  # noqa: BLE001
                        logger.debug(
                            "stream progress 解析异常 (已吞): %s: %s",
                            type(e).__name__, e,
                        )
        # 等进程收尾 (避免僵尸)
        try:
            exit_code = await asyncio.wait_for(process.wait(), timeout=10)
        except asyncio.TimeoutError:
            logger.warning("process.wait() 超时, 强 kill: pid=%s", process.pid)
            try:
                process.kill()
            except ProcessLookupError:
                pass
            exit_code = -9
        return exit_code if exit_code is not None else -1

    async def stop(
        self,
        process: asyncio.subprocess.Process,
        grace_seconds: float = 5.0,
    ) -> int:
        """SIGTERM → 等 grace_seconds → SIGKILL. Windows 直接走 kill().

        :param process: 子进程句柄.
        :param grace_seconds: SIGTERM 后等多久升级到 SIGKILL (Linux 上生效);
            Windows 上默认走 kill (SIGTERM 等价 TerminateProcess).
        :return: 最终退出码; -15 = SIGTERM, -9 = SIGKILL.
        """
        if process.returncode is not None:
            return process.returncode
        try:
            if sys.platform == "win32":
                # Windows 无 SIGTERM 概念, TerminateProcess 直接强杀 (agent-A 交接 §4).
                process.kill()
                try:
                    return await asyncio.wait_for(process.wait(), timeout=2)
                except asyncio.TimeoutError:
                    return -9
            else:
                process.terminate()
                try:
                    return await asyncio.wait_for(process.wait(), timeout=grace_seconds)
                except asyncio.TimeoutError:
                    process.kill()
                    try:
                        return await asyncio.wait_for(process.wait(), timeout=2)
                    except asyncio.TimeoutError:
                        return -9
        except ProcessLookupError:
            return process.returncode if process.returncode is not None else -1

    @staticmethod
    def _ensure_output_arg(
        args: List[str],
        output_file: Optional[Path],
    ) -> Path:
        """若 args 没带 ``--output``, 自动追加; 返回最终落盘路径.

        :param args: 用户传入的 argv (可能被修改, 加 ``--output``).
        :param output_file: 期望的落盘路径; ``None`` 时不强制追加.
        :return: 解析后的落盘路径.
        """
        if output_file is None:
            return Path()
        # 找 --output / -o
        for i, a in enumerate(args):
            if a in ("--output", "-o") and i + 1 < len(args):
                return Path(args[i + 1])
        # 用户没传, 自动追加
        args.append("--output")
        args.append(str(output_file))
        return output_file


def _parse_progress(line: str) -> Tuple[int, int]:
    """从 stdout 单行启发式解析 (completed, total).

    :param line: 单行内容.
    :return: ``(completed, total)``; total = 0 表示未命中, 上层忽略.
    """
    m = _RE_PROGRESS.search(line)
    if m:
        g1, g2, g3 = m.group(1), m.group(2), m.group(3)
        if g1 and g2:
            try:
                return int(g1), int(g2)
            except ValueError:
                pass
        if g3:
            try:
                pct = int(g3)
                # 百分比形式 total 不可知 → 假定 total = 100
                return pct, 100
            except ValueError:
                pass
    return 0, 0


def _is_error_line(line: str) -> bool:
    """启发式判 ERROR 行 (写入 error_count; UNREACHABLE 不算, 方案 §2.5).

    :param line: 单行内容.
    :return: True = 疑似 ERROR (计入 error_count).

    Bug #26 修 (2026-07-01, 用户验收): 旧实现 ``"error" in low`` 会把
    recon/common.py 的 progress 行 (``[*] progress: X/Y ... errors:N``) 误判
    为 ERROR, 因为 token ``errors:0`` 子串含 "error". 实际 scan-host 自己
    的 error_count 来自 run_scan 主循环的 ERROR / is_continuable 累计,
    progress 行的 errors:N 是 INFO 状态报告, 不是真错. 修复: 跳过
    progress 行, 只对真 [!]/error/warning 计数.
    """
    low = line.lower()
    if "[!]" in low or "error" in low:
        # 排除 recon/common.py 的 progress 行 (含 "errors:0" 关键字会被误判).
        if "progress:" in low:
            return False
        return True
    if "unreachable" in low:
        # UNREACHABLE 不计入 error_count (开发规范 §2.5).
        return False
    return False