"""@Project : DarkHunter
@File    : webui/services/job_manager.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 任务生命周期管理 — JobManager + JobRecord (核心调度).

设计要点:
    - 全局单例, 挂在 ``app.state.job_manager`` (lifespan 创建 + 销毁).
    - 内存索引 ``Dict[str, JobRecord]`` + JSON 文件持久化 ``cfg.jobs_dir_path/<id>.json``.
    - 并发上限走 ``asyncio.Semaphore(config.max_concurrent)``, 默认 3 (方案 §1.3 / §6.3).
    - 启动期 ``_load_existing()`` 把 PENDING / RUNNING 标 ``UNKNOWN`` (Phase 1 不做断点恢复).
    - Job JSON uses 0600 tmp write + ``replace`` and reuses result_writer
      permission tightening; ``.log`` lines still reuse ``tools.result_writer.save_result``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from tools.result_writer import save_result, tighten_file_permissions

from webui.config import WebUIConfig
from webui.models.job import JobStatus
from webui.services.credential_mask import mask_argv
from webui.services.process_runner import ProcessRunner
from webui.services.result_parser import parse_cli_line

logger = logging.getLogger(__name__)


@dataclass
class JobRecord:
    """内部任务记录 (落盘 JSON; 与 ``JobResponse`` 字段对齐 + 运行时扩展).

    :param id: UUID4 hex.
    :param tool: 子工具名.
    :param args: 透传 argv.
    :param status: 当前 JobStatus.
    :param created_at: 创建时间 (UTC).
    :param started_at: 子进程启动时间; PENDING 时为 None.
    :param finished_at: 子进程退出时间; 未结束时为 None.
    :param exit_code: 子进程退出码.
    :param output_file: 落盘 TXT 路径 (从 --output 提取).
    :param progress: ``{"completed": N, "total": M, "errors": K}`` 实时进度.
    :param proc: 运行时 asyncio.subprocess.Process 句柄; 不落盘.
    :param output_path: ``Path(output_file)``, 解析用.
    :param subscribers: WebSocket 订阅队列; 不落盘.
    """

    id: str
    tool: str
    args: List[str]
    status: JobStatus = JobStatus.PENDING
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    exit_code: Optional[int] = None
    output_file: Optional[str] = None
    progress: Optional[Dict[str, int]] = None

    # 运行时字段 (不落盘)
    proc: Optional[asyncio.subprocess.Process] = field(default=None, repr=False)
    output_path: Optional[Path] = field(default=None, repr=False)
    subscribers: List[asyncio.Queue] = field(default_factory=list, repr=False)

    def to_persisted_dict(self) -> Dict[str, Any]:
        """转 dict 用于落盘 (排除运行时字段 ``proc`` / ``subscribers`` / ``output_path``).

        :return: 纯 dict, datetime 走 ``isoformat()``.
        """
        return {
            "id": self.id,
            "tool": self.tool,
            "args": mask_argv(self.args),
            "status": self.status.value if isinstance(self.status, JobStatus) else self.status,
            "created_at": _iso(self.created_at),
            "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at),
            "exit_code": self.exit_code,
            "output_file": self.output_file,
            "progress": dict(self.progress) if self.progress else None,
        }

    def snapshot_for_ws(self) -> Dict[str, Any]:
        """当前状态快照 (WebSocket ``type=snapshot`` 用).

        :return: 与 ``to_persisted_dict()`` 类似, 但 ``progress`` / ``exit_code`` 字段保留.
        """
        return self.to_persisted_dict()


class JobManager:
    """任务生命周期管理 (单进程单例).

    设计要点:
        - 启动期 ``startup()`` 扫 jobs_dir, PENDING/RUNNING 标 ``UNKNOWN`` (不重启动进程).
        - ``create()`` 立即 spawn 子进程 + asyncio.Task; 不阻塞 HTTP 返回.
        - WS 推送用 ``asyncio.Queue`` per-connection (无全局状态).
    """

    def __init__(self, config: WebUIConfig, *, project_root: Optional[Path] = None) -> None:
        """初始化.

        :param config: ``WebUIConfig`` (含 jobs_dir / max_concurrent).
        :param project_root: 子进程 ``cwd``; None = 当前进程 cwd (含 pyproject.toml 即可).
        """
        self._cfg = config
        self._jobs: Dict[str, JobRecord] = {}
        self._tasks: Dict[str, asyncio.Task] = {}
        self._semaphore = asyncio.Semaphore(config.max_concurrent)
        self._runner = ProcessRunner(project_root=project_root)
        self._started = False

    # === 生命周期 ===

    async def startup(self) -> None:
        """启动期: 扫 jobs_dir, 把 PENDING/RUNNING 标 UNKNOWN.

        :return: 无.
        """
        if self._started:
            return
        self._started = True
        self._load_existing()

    async def shutdown(self) -> None:
        """关闭期: 终止所有 RUNNING 子进程 (Phase 1 best-effort).

        :return: 无.
        """
        for job_id, record in list(self._jobs.items()):
            if record.status == JobStatus.RUNNING and record.proc is not None:
                try:
                    await self._runner.stop(record.proc)
                except Exception as e:
                    logger.debug("shutdown: stop %s 失败: %s: %s", job_id, type(e).__name__, e)
            task = self._tasks.get(job_id)
            if task is not None and not task.done():
                task.cancel()

    # === 业务接口 ===

    async def create(self, tool: str, args: List[str]) -> JobRecord:
        """创建任务, 立即启动子进程 (非阻塞).

        :param tool: 子工具 CLI 名.
        :param args: argv 列表.
        :return: ``JobRecord`` (status 已翻 RUNNING, ``proc`` 句柄已挂上).
        :raises ValueError: tool 不在批次 1 注册表 / args 含非字符串.
        :raises RuntimeError: 并发已满 + 创建失败.
        """
        if not isinstance(tool, str) or not tool:
            raise ValueError("tool 必须是 1-64 字符的非空字符串")
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ValueError("args 必须是 list[str]")
        if tool not in _ALLOWED_TOOLS:
            raise ValueError(f"tool 不在批次 1 注册表: {tool}")

        record = JobRecord(
            id=uuid.uuid4().hex,
            tool=tool,
            args=list(args),
            status=JobStatus.PENDING,
        )
        # 提取 --output 路径 (不修改 args, 只读)
        for i, a in enumerate(args):
            if a in ("--output", "-o") and i + 1 < len(args):
                record.output_file = args[i + 1]
                record.output_path = Path(args[i + 1])
                break

        self._jobs[record.id] = record
        self._persist(record)

        # 异步启动子进程 (不 await)
        task = asyncio.create_task(self._run(record), name=f"job-{record.id[:8]}")
        self._tasks[record.id] = task
        return record

    def get(self, job_id: str) -> Optional[JobRecord]:
        """按 id 查任务.

        :param job_id: UUID4 hex.
        :return: 找到返 ``JobRecord``, 否则 ``None``.
        """
        return self._jobs.get(job_id)

    def list_jobs(
        self,
        status: Optional[JobStatus] = None,
        tool: Optional[str] = None,
        page: int = 1,
        size: int = 20,
    ) -> List[JobRecord]:
        """分页 + 过滤.

        :param status: 状态过滤; None = 全部.
        :param tool: 工具名过滤; None = 全部.
        :param page: 1-based 页码.
        :param size: 每页大小.
        :return: 过滤后的 JobRecord 列表 (按 created_at 降序, 已分页).
        """
        if page < 1:
            page = 1
        if size < 1:
            size = 20
        if size > 200:
            size = 200
        items = list(self._jobs.values())
        if status is not None:
            items = [j for j in items if j.status == status]
        if tool is not None:
            items = [j for j in items if j.tool == tool]
        items.sort(key=lambda j: j.created_at, reverse=True)
        start = (page - 1) * size
        return items[start:start + size]

    async def stop(self, job_id: str) -> bool:
        """终止任务 (两阶段: CANCELLING → CANCELLED).

        设计要点 (P2 Cancel batch, subagent A, 2026-07-01):
            - 入口立刻翻 ``CANCELLING`` + 推 ``cancelling`` WS 帧 + 持久化, 让前端
              在 SIGTERM 等待窗口内就能拿到状态.
            - PENDING 任务走 ``task.cancel()`` 触发 ``CancelledError`` (B5._run),
              翻 ``CANCELLED`` (R1 缓解, 即使 stop 路径异常最终落盘也是 CANCELLED).
            - 调 ``_runner.stop()`` (SIGTERM → 5s → SIGKILL 升级链), 然后根据
              exit_code (-15=SIGTERM / -9=SIGKILL) 翻 ``CANCELLED``.
            - 不再硬翻 ``FAILED`` 也不硬写 ``exit_code=-1``; 留真实值 (来自
              process_runner.stop) + WS 帧改用 ``"cancelled"`` event type (前端
              jobs_ws.js 已支持).

        :param job_id: 任务 id.
        :return: True = 已发停止信号; False = 任务不存在 / 已结束.
        """
        record = self._jobs.get(job_id)
        if record is None:
            return False
        if record.status in (JobStatus.SUCCESS, JobStatus.FAILED, JobStatus.TIMEOUT, JobStatus.CANCELLED):
            return False
        # PENDING: 取消 asyncio.Task (子进程可能还没启动); CancelledError 路径
        # 在 _run 内仍会标 CANCELLED (与 stop 入口一致, R1 缓解最终盘).
        task = self._tasks.get(job_id)
        if record.status == JobStatus.PENDING and task is not None and not task.done():
            task.cancel()
        # === 入口: 立刻翻 CANCELLING (中间态) + 推 WS + 持久化 ===
        record.status = JobStatus.CANCELLING
        record.finished_at = None
        self._persist(record)
        self._notify_subscribers(record, "cancelling", {"status": "CANCELLING"})
        # === 真停子进程 (SIGTERM → 5s → SIGKILL 升级链; 捕异常保留旧风格) ===
        stop_exit_code: Optional[int] = None
        if record.proc is not None:
            try:
                stop_exit_code = await self._runner.stop(record.proc)
            except Exception as e:
                logger.debug("stop %s 子进程失败: %s: %s", job_id, type(e).__name__, e)
        # === 收尾: stop() 主动调用过 → 必翻终态 CANCELLED ===
        # 设计 (2026-07-01 修订): stop 路径已经主动 kill 了子进程, 即便
        # ``record.exit_code`` 是 None / 0 / 1 / -9 / -15 / 137 / 143 都
        # 应翻 CANCELLED — 这是用户主动取消的语义, 跟子进程原本会 exit code
        # 无关. 仅当 stop_exit_code == 0 (极少见, 子进程恰好在 stop 到达时
        # 自然 SUCCESS 退出) 才保留原 status. 这是更强的契约.
        if stop_exit_code == 0:
            # 子进程在 stop 到达时正好自然 SUCCESS 退出 — 接受
            pass
        else:
            record.status = JobStatus.CANCELLED
            if stop_exit_code is not None:
                record.exit_code = stop_exit_code
        record.finished_at = datetime.utcnow()
        self._persist(record)
        self._notify_subscribers(record, "cancelled", {
            "exit_code": record.exit_code,
            "output_file": record.output_file,
        })
        return True

    def count_terminal(self) -> int:
        """统计终态任务数 (SUCCESS / FAILED / TIMEOUT / CANCELLED).

        设计 (P2 UX batch, 2026-07-02): 列表页 /jobs 的清空按钮仅在有终态
        任务时显示, 避免用户点击 "清空" 后 0 删除的尴尬反馈. 公开此方法
        让模板渲染层调, 不必穿透 ``_jobs`` 私访.

        :return: 终态任务总数 (按 in-memory 索引全量统计, 不分页).
        """
        terminal_states = (
            JobStatus.SUCCESS,
            JobStatus.FAILED,
            JobStatus.TIMEOUT,
            JobStatus.CANCELLED,
        )
        return sum(1 for r in self._jobs.values() if r.status in terminal_states)

    def clear_terminal(self) -> "Tuple[int, int]":
        """批量删除终态任务 (SUCCESS / FAILED / TIMEOUT / CANCELLED).

        设计 (P2 UX batch, 2026-07-01):
            - 只清终态, **保留** PENDING / RUNNING / CANCELLING (用户视角:
              进行中的任务不能误删).
            - 三件套文件全删: ``{id}.json`` (状态) + ``{id}.log`` (stdout tail)
              + ``{id}.txt`` (结果落盘); 缺失文件静默跳过.
            - ``_tasks`` 字典里终态任务的 asyncio.Task 应该都已 done, 跳过清理.
            - 删后内存索引同步减一; 重新走 ``GET /api/v1/jobs`` 即见列表空.
            - 同步操作, 无 async. 文件 IO 走 ``Path.unlink(missing_ok=True)`` (Python 3.8+).

        :return: ``(deleted_count, kept_running_count)`` 元组.
        """
        terminal_states = (
            JobStatus.SUCCESS,
            JobStatus.FAILED,
            JobStatus.TIMEOUT,
            JobStatus.CANCELLED,
        )
        deleted = 0
        kept = 0
        jobs_dir = self._cfg.jobs_dir_path
        # 收集待删 id (避免边迭代 dict 边删, RuntimeError: dictionary changed size during iteration)
        to_delete: List[str] = []
        for jid, record in list(self._jobs.items()):
            if record.status in terminal_states:
                to_delete.append(jid)
            else:
                kept += 1
        for jid in to_delete:
            record = self._jobs.pop(jid, None)
            if record is None:
                continue
            # 三件套文件: json (状态) + log (stdout) + txt (结果)
            for ext in (".json", ".log", ".txt"):
                fp = jobs_dir / f"{record.id}{ext}"
                try:
                    fp.unlink(missing_ok=True)
                except OSError as e:
                    logger.debug(
                        "clear_terminal 删 %s 失败: %s: %s",
                        fp.name, type(e).__name__, e,
                    )
            deleted += 1
        logger.info(
            "clear_terminal: 删除 %d 个终态任务, 保留 %d 个运行中",
            deleted, kept,
        )
        return deleted, kept

    # === WebSocket 订阅 ===

    def subscribe(self, job_id: str) -> Optional[asyncio.Queue]:
        """订阅任务进度 (per-connection queue).

        :param job_id: 任务 id; 不存在返 ``None``.
        :return: ``asyncio.Queue`` 实例 (调用方负责 ``unsubscribe``).
        """
        record = self._jobs.get(job_id)
        if record is None:
            return None
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        record.subscribers.append(q)
        return q

    def unsubscribe(self, job_id: str, queue: asyncio.Queue) -> None:
        """取消订阅.

        :param job_id: 任务 id.
        :param queue: ``subscribe()`` 返回的 queue 实例.
        :return: 无.
        """
        record = self._jobs.get(job_id)
        if record is None:
            return
        try:
            record.subscribers.remove(queue)
        except ValueError:
            pass

    # === 内部: 子进程执行 + 状态流转 ===

    async def _run(self, record: JobRecord) -> None:
        """单任务执行体 (asyncio.Task 入口).

        :param record: JobRecord.
        :return: 无.
        """
        try:
            async with self._semaphore:
                await self._run_inner(record)
        except asyncio.CancelledError:
            logger.info("job %s 被取消 (PENDING 阶段)", record.id)
            # R1 缓解 (P2 Cancel batch, subagent A, 2026-07-01): stop 入口已翻
            # CANCELLING, 即使 task.cancel 触发这里, 最终落盘也是 CANCELLED.
            # 避免 PENDING 取消被前端误读为 FAILED.
            record.status = JobStatus.CANCELLED
            record.finished_at = datetime.utcnow()
            record.exit_code = record.exit_code if record.exit_code is not None else -1
            self._persist(record)
            self._notify_subscribers(record, "cancelled", {
                "exit_code": record.exit_code,
                "output_file": record.output_file,
            })
        except Exception as e:
            # Bug #13 兜底: 顶层异常仍标 FAILED (启动阶段真挂), 但要带
            # 详细 type+msg 给前端, 让用户区分 "子进程退出非零" 和 "调度异常".
            logger.error(
                "job %s 调度异常: %s: %s", record.id, type(e).__name__, e,
            )
            record.status = JobStatus.FAILED
            record.finished_at = datetime.utcnow()
            record.exit_code = -1
            self._persist(record)
            self._notify_subscribers(record, "error", {"message": f"{type(e).__name__}: {e}"})

    async def _run_inner(self, record: JobRecord) -> None:
        """执行体核心 (在 semaphore 内部).

        :param record: JobRecord.
        :return: 无.
        """
        # 默认 output 路径: jobs_dir/<id>.log + .txt (若用户没传 --output)
        if record.output_path is None:
            record.output_file = str(self._cfg.jobs_dir_path / f"{record.id}.txt")
            record.output_path = Path(record.output_file)

        # === 启动子进程 ===
        proc: asyncio.subprocess.Process
        try:
            proc, output_path = await self._runner.start(
                record.tool, record.args, record.output_path,
            )
        except FileNotFoundError as e:
            record.status = JobStatus.FAILED
            record.finished_at = datetime.utcnow()
            record.exit_code = 127  # command not found
            record.progress = {"completed": 0, "total": 0, "errors": 1}
            self._persist(record)
            self._notify_subscribers(record, "error", {
                "message": f"tool not found: {record.tool} ({e})",
            })
            return

        # 启动成功 → RUNNING
        record.proc = proc
        record.status = JobStatus.RUNNING
        record.started_at = datetime.utcnow()
        record.progress = {"completed": 0, "total": 0, "errors": 0}
        self._persist(record)
        self._notify_subscribers(record, "progress", dict(record.progress))

        # === 准备 log 文件 (.log 复用 save_result 的 ACL 收紧) ===
        log_path = self._cfg.jobs_dir_path / f"{record.id}.log"
        log_lock = asyncio.Lock()
        # Bug #24 修 (2026-07-01): on_line 同步 save_result 写文件 (POSIX 0600
        # chmod + Windows icacls) 在 asyncio event loop 里阻塞. 254 主机扫
        # /24 → 254 次同步 IO → 单次 1-10ms → 累计 254-2540ms 阻塞, process_
        # runner.stream 的 readline 循环被卡, WS 推送延迟数秒, 客户端看到
        # "日志突然一起出现". 改: log 落盘走独立 asyncio.Task (后台排队
        # 写), 不阻塞主 stream 循环. WS 推送 (notify_subscribers) 仍同步 —
        # 因为它只是 put_nowait 进 asyncio.Queue, 几乎无开销.

        def _flush_log_bg(line: str) -> None:
            """后台 log 落盘. 异步任务包装, 失败仅 logger.debug (best-effort)."""
            try:
                save_result(str(log_path), line)
            except OSError as e:
                logger.debug("log 写入失败: %s: %s", type(e).__name__, e)

        def on_line(line: str) -> None:
            """每行回调: 推 WS (立即) + 后台落盘 (异步).

            :param line: 单行 stdout (无换行).
            :return: 无.
            """
            self._notify_subscribers(record, "log", {"line": line})
            # 落盘异步丢后台 thread pool executor, 不阻塞 stream loop.
            # fire-and-forget; 异常由 _flush_log_bg 内部 logger.debug 兜底.
            try:
                loop = asyncio.get_event_loop()
                loop.run_in_executor(None, _flush_log_bg, line)
            except RuntimeError:
                # no running loop (理论上不应该, on_line 总是从 _run_inner
                # 内部 await stream 触发); fallback sync.
                _flush_log_bg(line)

        def on_progress(completed: int, total: int, errors: int) -> None:
            """进度回调: 更新 record + 推 WS + 持久化.

            :param completed: 已完成数.
            :param total: 总数.
            :param errors: 累计 ERROR 数.
            :return: 无.
            """
            record.progress = {"completed": completed, "total": total, "errors": errors}
            self._persist(record)
            self._notify_subscribers(record, "progress", dict(record.progress))

        # === 异步行缓冲读 stdout ===
        exit_code = await self._runner.stream(
            proc, on_line, on_progress=on_progress,
        )

        # === 收尾 ===
        # 关键 (P2 Cancel batch, subagent A, 2026-07-01): 若 stop() 已经把
        # 状态翻 CANCELLING / CANCELLED, 这里不要再覆盖成 SUCCESS / FAILED.
        # 否则 stream 自然结束时会把 stop() 写的 CANCELLED 抢回去, 前端
        # 看到状态从 CANCELLING → FAILED 抖动. R1 缓解的核心.
        record.exit_code = exit_code
        record.finished_at = datetime.utcnow()
        if record.status in (JobStatus.CANCELLING, JobStatus.CANCELLED):
            # stop() 已经在 stop 路径上把 status 翻 CANCELLED; 保留它.
            # 仅同步 exit_code / finished_at.
            self._persist(record)
            return
        if exit_code == 0:
            record.status = JobStatus.SUCCESS
        else:
            record.status = JobStatus.FAILED
        self._persist(record)
        self._notify_subscribers(record, "done", {
            "exit_code": exit_code,
            "output_file": record.output_file,
        })

    # === 内部: 持久化 + 通知 ===

    def _persist(self, record: JobRecord) -> None:
        """落盘 ``data/webui_jobs/<id>.json`` (原子写: tmp.replace).

        :param record: JobRecord.
        :return: 无.
        """
        path = self._cfg.jobs_dir_path / f"{record.id}.json"
        tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
        try:
            payload = json.dumps(record.to_persisted_dict(), ensure_ascii=False, indent=2)
            if tmp.exists():
                _tighten_job_json_permissions(tmp)
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(payload)
                    f.write("\n")
            except Exception:
                os.close(fd)
                raise
            _tighten_job_json_permissions(tmp)
            if path.exists():
                _tighten_job_json_permissions(path)
            tmp.replace(path)
            _tighten_job_json_permissions(path)
        except OSError as e:
            logger.error(
                "持久化失败 %s: %s: %s", record.id, type(e).__name__, e,
            )

    def _load_existing(self) -> None:
        """启动期: 扫 jobs_dir/*.json, 把 PENDING/RUNNING 标 ``CANCELLED`` (Phase 1 不做断点恢复).

        设计: 不向 JobStatus 加 UNKNOWN (会破坏 agent-A 的 enum 契约), 把孤儿
        任务标 ``CANCELLED`` + exit_code=-1 + finished_at=now, 由前端按 status 字段渲染.
        WebUI 重启 = 用户视角的"主动取消" (D8), 标 CANCELLED 比 FAILED 更准确.
        加载时同时填入 ``self._jobs`` 内存索引, 让 ``GET /api/v1/jobs/{id}`` 命中.

        :return: 无.
        """
        jobs_dir = self._cfg.jobs_dir_path
        if not jobs_dir.exists():
            return
        for path in jobs_dir.glob("*.json"):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as e:
                logger.debug("jobs_dir 跳过 %s: %s: %s", path.name, type(e).__name__, e)
                continue
            status_raw = raw.get("status")
            try:
                status_enum = JobStatus(status_raw)
            except ValueError:
                continue
            raw_changed = _mask_persisted_job_args(raw)
            # 孤儿标记 (D8: webui 重启 = 用户主动取消)
            if status_enum in (JobStatus.PENDING, JobStatus.RUNNING):
                raw["status"] = JobStatus.CANCELLED.value
                raw["finished_at"] = _iso(datetime.utcnow())
                raw["exit_code"] = -1
                raw_changed = True
            # 装入内存索引
            record = _record_from_persisted(raw)
            if record is not None:
                self._jobs[record.id] = record
                if raw_changed:
                    self._persist(record)
                else:
                    _tighten_job_json_permissions(path)

    def _notify_subscribers(
        self,
        record: JobRecord,
        event_type: str,
        data: Dict[str, Any],
    ) -> None:
        """推 WS 帧到所有订阅者 (best-effort, 满队列丢弃最旧).

        :param record: JobRecord.
        :param event_type: ``progress`` / ``log`` / ``done`` / ``error`` / ``snapshot``.
        :param data: 事件 payload dict.
        :return: 无.
        """
        if not record.subscribers:
            return
        evt = {
            "type": event_type,
            "timestamp": _iso(datetime.utcnow()),
            "data": data,
        }
        for q in record.subscribers:
            if q.full():
                # drop oldest (Phase 1: best-effort; Phase 2 可考虑可配置策略)
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:
                pass


# === 工具: tool 白名单 ===

# 批次 1 注册表 (与 webui/models/tool.py::BATCH1_TOOLS 同步).
# 写死避免循环依赖 (models import services 也会成环).
_ALLOWED_TOOLS = frozenset({
    "scan-host",
    "scan-port",
    "scan-fingerprint",
    "scan-dir",
})


# === 工具: 时间戳序列化 ===

def _mask_persisted_job_args(raw: Dict[str, Any]) -> bool:
    """Mask legacy persisted argv values in a loaded job JSON dict.

    :param raw: Loaded job JSON dictionary.
    :return: True when ``raw`` was changed and should be written back.
    """
    args = raw.get("args")
    if not isinstance(args, list):
        return False
    masked = mask_argv([str(a) for a in args])
    if args == masked:
        return False
    raw["args"] = masked
    return True


def _tighten_job_json_permissions(path: Path) -> None:
    """Best-effort permission tightening for persisted job JSON files.

    :param path: Job JSON or temporary JSON path.
    :return: None.
    """
    try:
        tighten_file_permissions(str(path))
    except OSError as e:
        logger.debug(
            "job JSON permission tighten failed %s: %s: %s",
            path.name, type(e).__name__, e,
        )


def _iso(dt: Optional[datetime]) -> Optional[str]:
    """datetime → ISO 8601 str; ``None`` 透传.

    :param dt: datetime or None.
    :return: ISO 8601 字符串, 或 None.
    """
    if dt is None:
        return None
    return dt.replace(microsecond=0).isoformat()


# === 工具: Pydantic JobResponse 转换 ===

def to_job_response(record: JobRecord) -> Dict[str, Any]:
    """``JobRecord`` → 跟 ``JobResponse`` 字段对齐的 dict (供 API 层 ``**kwargs`` 用).

    :param record: JobRecord.
    :return: dict, ``status`` 是 ``JobStatus`` 枚举.
    """
    return record.to_persisted_dict()


def to_job_summary(record: JobRecord) -> Dict[str, Any]:
    """``JobRecord`` → ``JobSummary`` 字段对齐的 dict (轻量).

    :param record: JobRecord.
    :return: dict, 含 ``id`` / ``tool`` / ``status`` / ``created_at`` / ``finished_at``.
    """
    d = record.to_persisted_dict()
    return {
        "id": d["id"],
        "tool": d["tool"],
        "status": record.status,
        "created_at": record.created_at,
        "finished_at": record.finished_at,
    }


def _record_from_persisted(raw: Dict[str, Any]) -> Optional[JobRecord]:
    """从落盘 dict 还原 ``JobRecord`` (启动期加载用).

    :param raw: JSON dict.
    :return: 成功返 ``JobRecord``, 失败 (字段缺失) 返 ``None``.
    """
    try:
        status = JobStatus(raw.get("status", "FAILED"))
        return JobRecord(
            id=raw["id"],
            tool=raw["tool"],
            args=list(raw.get("args", [])),
            status=status,
            created_at=_parse_iso(raw.get("created_at")) or datetime.utcnow(),
            started_at=_parse_iso(raw.get("started_at")),
            finished_at=_parse_iso(raw.get("finished_at")),
            exit_code=raw.get("exit_code"),
            output_file=raw.get("output_file"),
            progress=dict(raw["progress"]) if raw.get("progress") else None,
            output_path=Path(raw["output_file"]) if raw.get("output_file") else None,
        )
    except (KeyError, ValueError, TypeError) as e:
        logger.debug("记录反序列化失败: %s: %s", type(e).__name__, e)
        return None


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    """ISO 8601 str → datetime; ``None`` / 非法输入返 ``None``.

    :param value: ISO 8601 字符串 (允许 ``Z`` 后缀).
    :return: datetime 或 None.
    """
    if not value:
        return None
    try:
        # Python 3.10 不再需要 fromisoformat 兜底, 但 3.8 对 'Z' 不友好
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None
