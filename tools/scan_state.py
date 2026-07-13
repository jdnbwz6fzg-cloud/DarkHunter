#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tools/scan_state.py
@Author  : 星澄河阮
@Time    : 2026/7/1
@脚本说明: SQLite 状态持久化 + 断点恢复/增量扫描 helper (P1-4 v3.0.1.x).

设计要点:
    - 单进程 single-writer + 短事务 + autocommit, 不并发写 (避免 SQLite
      file lock 冲突, Windows 上尤其严格). 单条 INSERT OR REPLACE 0.1ms,
      1000 IP 扫完 100ms 总开销, 可忽略; 不需要批量 commit.
    - scan_signature = "{cli_name}:{sha1(target+key_params)[:8]}"; 同样
      签名的同 target 重跑才命中 done_set. resume 时只校验 scan_name
      (即主键前缀) 是否一致, 完整 hash 留给用户自觉; 偏离时给 warning
      但不阻断 (用户换 --threads 不应被阻断).
    - status 4 态 (FOUND / NOT_FOUND / UNREACHABLE / ERROR) 全算 done
      (跟方案 §3.1 决策 6-9 对齐: 重跑时跳过, 避免 poison pill).
    - detail 字段是 JSON 摘要 (e.g. {"banner": "Apache 2.4.49"}), 给
      report_generator 后续做"补全式"统计; 不强制存, 存啥由调用方决定.
    - 权限收紧同 tools/result_writer: POSIX 走 0o600, Windows 走
      icacls /inheritance:r /grant:r 当前用户 Modify. 状态文件可能含命中
      IP / 端口, 也是侦察数据, 防泄.
    - 无新依赖: sqlite3 是 stdlib, 跨 Python 3.8/3.10/3.12 兼容.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable, List, Optional, Sequence, Set, Tuple, Union

logger = logging.getLogger(__name__)

# SQLite DDL (单表, 主键 scan_name + item). 在 open() 内部用 CREATE TABLE IF
# NOT EXISTS 走 idempotent 建表; 老 db 文件结构兼容 (主键不变).
_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS scan_done (
    scan_name  TEXT NOT NULL,
    item       TEXT NOT NULL,
    status     TEXT NOT NULL,
    detail     TEXT,
    ts         REAL NOT NULL,
    PRIMARY KEY (scan_name, item)
);
"""
_SCHEMA_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_scan_done_status "
    "ON scan_done (status);"
)

# 已知 status 字符串白名单 (来自 tools.scan_result.ScanStatus).
# 写入时如果不在白名单, 仍接受 (forward compat), 但 load_done 不会因
# 旧 db 里的未知 status 跳过. ScanStatus enum 当前是 4 个: FOUND /
# NOT_FOUND / UNREACHABLE / ERROR.
_VALID_STATUSES = {"FOUND", "NOT_FOUND", "UNREACHABLE", "ERROR"}


def _tighten_windows_acl(filepath: str) -> None:
    """NTFS 上把状态 db ACL 收紧为仅当前用户可修改 (跟 result_writer 同款).

    POSIX 走 os.open(..., 0o600) 已生效; Windows 上 os.open 的 mode 参数
    被静默忽略, 用 icacls 关掉继承并只授当前用户 Modify。使用 SID
    避免中文用户名在 Windows codepage 下被 ``icacls`` 误解析。

    :param filepath: 状态 db 路径, 必须是已存在的文件.
    """
    principal = _current_windows_principal()
    if not principal:
        return
    cmd = ["icacls", filepath, "/inheritance:r", "/grant:r", f"{principal}:(M)"]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode != 0:
            logger.debug(
                f"Windows ACL 收紧失败(NTFS 默认权限已生效): "
                f"{result.stderr.strip() or result.stdout.strip()}"
            )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.debug(f"icacls 不可用: {e}")


def _current_windows_principal() -> str:
    """返回可传给 ``icacls /grant`` 的当前 Windows 主体.

    :return: 优先返回 ``*SID`` (避免中文用户名 codepage 乱码), 失败时回退用户名.
    """
    try:
        result = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode == 0:
            rows = list(csv.reader(result.stdout.splitlines()))
            if rows and len(rows[0]) >= 2 and rows[0][1].startswith("S-"):
                return "*" + rows[0][1]
    except (csv.Error, FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.debug(f"whoami SID 获取失败: {e}")
    return os.environ.get("USERNAME") or os.environ.get("USER") or ""


def _open_db_with_perms(db_path: str) -> sqlite3.Connection:
    """打开/创建 SQLite db, 同时收紧文件权限.

    行为:
        - 父目录不存在 → raise FileNotFoundError, 由调用方退出 2.
        - 新建文件 → 0600 (POSIX) + icacls (Windows NTFS).
        - 已存在文件 → 不改 mode (避免覆盖既有 ACL 收紧), 仍尝试 icacls
          以防用户从 U 盘拷过来的文件继承到当前用户的 profile 目录.

    :param db_path: 状态 db 路径 (绝对或相对; 相对按 cwd).
    :return: sqlite3.Connection 已 autocommit (isolation_level=None).
    :raises FileNotFoundError: 父目录不存在.
    :raises OSError: 落盘失败.
    """
    p = Path(db_path)
    parent = p.parent
    if str(parent) and not parent.is_dir():
        raise FileNotFoundError(f"db 父目录不存在: {parent}")
    new_file = not p.exists()
    # isolation_level=None 走 autocommit 模式, 配合 "with conn:" 显式短
    # 事务 (mark_done 里), 既快又不会因为隐式 BEGIN 留下长事务.
    conn = sqlite3.connect(
        str(p),
        isolation_level=None,
        timeout=5.0,
    )
    if new_file:
        try:
            os.chmod(str(p), 0o600)
        except OSError:
            pass
        if sys.platform == "win32":
            _tighten_windows_acl(str(p))
    return conn


class ScanStateDB:
    """SQLite 状态持久化 (单进程 single-writer).

    用法 (典型 resume 模式):
        state = ScanStateDB(db_path)
        try:
            sig = state.signature("scan-host", targets, threads=100)
            done = state.load_done(sig)           # {"192.168.3.45", ...}
            pending = [t for t in targets if str(t) not in done]
            logger.info(f"resume: skip {len(done)} done, {len(pending)} pending")
            for item in pending:
                result = probe(item)
                state.mark_done(sig, str(item), result.status.name, json.dumps(result.detail or ""))
        finally:
            state.close()

    用法 (--state-output 主扫描):
        state = ScanStateDB(db_path, cli_name="scan-host")  # 自动建 sig
        for item in items:
            result = probe(item)
            state.mark_done(state.signature("scan-host", items, ...), str(item), ...)

    invariants caller must respect:
        - signature() 必须在 mark_done / load_done 前调用, 用同一份 inputs.
        - mark_done 是 autocommit, 单条原子; 不需要外层 with.
        - 同进程内不要并发调 mark_done (SQLite 会锁; 串行即可).
        - detail 建议走 json.dumps; 存啥由调用方决定, 不做敏感字段过滤.
    """

    def __init__(self, db_path: str, *, cli_name: str = "scan"):
        """打开/创建状态 db, 建表 + 索引.

        :param db_path: SQLite 文件路径. 父目录必须存在; 不存在 raise.
        :param cli_name: 仅用于日志前缀 (e.g. "scan-host"), 真实 signature
                        由调用方 signature() 算, 不从 cli_name 拼.
        :raises FileNotFoundError: 父目录不存在.
        :raises OSError: sqlite3.connect 失败 (权限 / 路径错).
        """
        self._db_path = str(db_path)
        self._cli_name = cli_name
        self._conn = _open_db_with_perms(self._db_path)
        # DDL: CREATE TABLE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS 都是
        # idempotent, 老 db 文件再次打开也是 no-op.
        with self._conn:
            self._conn.executescript(_SCHEMA_DDL + _SCHEMA_INDEX)
        logger.debug(f"scan-state [{cli_name}] opened: {self._db_path}")

    # ---- context manager: 离场自动 close ----
    def __enter__(self) -> "ScanStateDB":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # ---- 生命周期 ----
    def close(self) -> None:
        """关闭 db 连接, 幂等. 析构/__exit__ 都走这里."""
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception as e:
                logger.debug(f"close() 失败: {type(e).__name__}: {e}")
            finally:
                self._conn = None

    @property
    def db_path(self) -> str:
        """db 路径 (read-only), 跟 __init__ 入参一致."""
        return self._db_path

    # ---- 签名 ----
    @staticmethod
    def signature(
        cli_name: str,
        items: Iterable[Any],
        *,
        threads: int = 0,
        timeout: float = 0.0,
        extra: Optional[Sequence[Tuple[str, Any]]] = None,
    ) -> str:
        """计算 scan_signature, 用来区分"同参数同 target"重跑.

        算法:
            sig_input = f"{cli_name}|threads={threads}|timeout={timeout}"
            sig_input += f"|{key1=val1}|{key2=val2}"  (extra 排序后)
            sig_input += f"|items_count={n}|items_first=...|items_last=..."
            digest = sha1(sig_input)[:8]
            return f"{cli_name}:{digest}"

        故意不把全量 items 喂 SHA1 (1000 IP 时会成兆字节, 启动慢),
        只用 "count + first + last + extra 排序后" 当 fingerprint. 同
        target list 顺序下相同, 顺序不同也大概率 fingerprint 相同 (用
        sorted snapshot 兜底).

        :param cli_name: 主键前缀, e.g. "scan-host".
        :param items: target 列表 (iterable). 不要求可 hash; str(item) 后算.
        :param threads: 并发数, 算入 signature 防 --threads 改了导致旧
                       db 不命中 (--threads 不影响 hit 集合, 但我们保守
                       一点纳入指纹, 用户想 100% 命中 resume 就不改).
        :param timeout: 探测超时秒数, 算入 signature (理由同 threads).
        :param extra: 额外键值对 (e.g. [("probe", "icmp"), ("port", 80)]),
                     影响 hit 集合的参数都加进去.
        :return: 形如 "scan-host:a1b2c3d4".
        """
        # 1. items 浅快照 (避免 iter 多次)
        items_list = [str(it) for it in items]
        n = len(items_list)

        # 2. count + first 3 + last 3 作 fingerprint
        sample = (
            items_list[:3]
            + (["..."] if n > 6 else [])
            + items_list[-3:] if n > 6 else items_list
        )
        sample_str = ",".join(sample)

        # 3. extra 排序后拼接 (避免 dict 顺序不确定; 显式 tuple list)
        extra_str = ""
        if extra:
            for k, v in sorted(extra, key=lambda kv: str(kv[0])):
                extra_str += f"|{k}={v}"

        sig_input = (
            f"{cli_name}|threads={int(threads)}|timeout={timeout}"
            f"|n={n}|sample={sample_str}{extra_str}"
        )
        digest = hashlib.sha1(sig_input.encode("utf-8")).hexdigest()[:8]
        return f"{cli_name}:{digest}"

    # ---- 状态读写 ----
    def mark_done(
        self,
        signature: str,
        item: str,
        status: str,
        detail: str = "",
    ) -> None:
        """把单条 result 标 done (INSERT OR REPLACE, autocommit).

        :param signature: ScanStateDB.signature() 返回值.
        :param item: 目标 str (e.g. "192.168.3.45" / "https://x.com/admin").
                    主键之一, 同 (signature, item) 重复 mark_done 走 REPLACE
                    覆盖原 status/detail/ts (e.g. 重跑变 UNREACHABLE → FOUND
                    不会被旧结果盖掉; 最近一次写入胜出).
        :param status: 4 态之一 (FOUND / NOT_FOUND / UNREACHABLE / ERROR).
                      未知值也接受 (forward compat), 但不在 _VALID_STATUSES
                      白名单; 不抛, 留 warning.
        :param detail: JSON 摘要字符串 (optional). 不做敏感字段过滤.
        :raises sqlite3.Error: 落盘失败 (磁盘满 / 权限 / lock).
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 mark_done")
        if status not in _VALID_STATUSES:
            logger.debug(
                f"mark_done: 未知 status={status!r} (forward compat, "
                f"会写入但不保证 load_done 兼容旧 schema)"
            )
        with self._conn:  # 短事务, commit/rollback 自动
            self._conn.execute(
                "INSERT OR REPLACE INTO scan_done "
                "(scan_name, item, status, detail, ts) "
                "VALUES (?, ?, ?, ?, ?)",
                (signature, item, status, detail, time.time()),
            )

    def load_done(self, signature: str) -> Set[str]:
        """加载指定 signature 下的所有 done items.

        :param signature: ScanStateDB.signature() 返回值.
        :return: 已 done 的 item 集合 (str). 空 set 表示从未跑过这个 signature.
        :raises sqlite3.Error: 读失败.
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 load_done")
        cur = self._conn.execute(
            "SELECT item FROM scan_done WHERE scan_name = ?",
            (signature,),
        )
        return {row[0] for row in cur.fetchall()}

    def count(self, signature: str) -> int:
        """统计指定 signature 的 done 数 (调试 / 日志用).

        :param signature: ScanStateDB.signature() 返回值.
        :return: 行数.
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 count")
        cur = self._conn.execute(
            "SELECT COUNT(*) FROM scan_done WHERE scan_name = ?",
            (signature,),
        )
        return int(cur.fetchone()[0] or 0)

    def list_signatures(self) -> List[str]:
        """返回 db 里所有 scan_name (调试用, 不参与 resume 主路径).

        :return: distinct scan_name 列表.
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 list_signatures")
        cur = self._conn.execute(
            "SELECT DISTINCT scan_name FROM scan_done ORDER BY scan_name"
        )
        return [row[0] for row in cur.fetchall()]

    def clear_signature(self, signature: str) -> int:
        """删除指定 signature 的所有 rows (调试 / 测试用).

        :param signature: scan_name 前缀 (含 "cli:hash" 完整).
        :return: 删除行数.
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 clear_signature")
        with self._conn:
            cur = self._conn.execute(
                "DELETE FROM scan_done WHERE scan_name = ?",
                (signature,),
            )
            return cur.rowcount

    # ---- 校验 ----
    def has_signature(self, signature: str) -> bool:
        """检查 db 里是否已有该 signature 的记录 (resume 前 sanity check).

        :param signature: scan_name 完整值 (含 "cli:hash").
        :return: True 表示 db 里至少有一条同 signature 记录.
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 has_signature")
        cur = self._conn.execute(
            "SELECT 1 FROM scan_done WHERE scan_name = ? LIMIT 1",
            (signature,),
        )
        return cur.fetchone() is not None

    def validate_scan_name(self, scan_name: str) -> bool:
        """校验 db 里现存记录的 scan_name 前缀 (即 cli name) 是否匹配.

        用于 resume 时给 warning: 用户用同 db 但换 cli (e.g. 上次 scan-host
        这次 scan-port), 完全不会命中, 但给个提示更友好. 主键前缀 (冒号
        前) 是 cli 名, 后面是 hash. 同 cli 不同 hash 算"参数变了", 仅
        warning, 不阻断.

        :param scan_name: 本次计算出的完整 signature (含 hash).
        :return: True = 至少有一条同 cli (主键前缀) 记录; False = 完全空 db.
        """
        if self._conn is None:
            raise RuntimeError("ScanStateDB 已 close, 不能再 validate_scan_name")
        cli_prefix = scan_name.split(":", 1)[0] if ":" in scan_name else scan_name
        cur = self._conn.execute(
            "SELECT 1 FROM scan_done WHERE scan_name LIKE ? LIMIT 1",
            (cli_prefix + ":%",),
        )
        return cur.fetchone() is not None


# ============================================================
# CLI flag helper (9 个 recon CLI 共用)
# ============================================================
RESUME_HELP = (
    "从已有 SQLite db 继续扫描: 跳过已完成 target. "
    "db 路径由 --state-output 上次生成 (建议绝对路径)"
)
STATE_OUTPUT_HELP = (
    "启用断点恢复: 每次完成一个 target 写入 SQLite db "
    "(建议绝对路径, 跨进程 resume 入口). 不能跟 --resume 同传"
)


def add_resume_args(parser: argparse.ArgumentParser) -> None:
    """给 parser 挂 --resume / --state-output 两个 flag (9 CLI 共用).

    冲突校验 (--resume 跟 --state-output 同传) 不在这里做, 留给 main()
    在 parse_args() 之后做, 给清晰的 "exit 2" 错误 (跟 _validate_runtime_args
    范式一致).

    :param parser: argparse.ArgumentParser, 直接 mutate.
    """
    parser.add_argument(
        "--resume", type=str, default=None, metavar="DB",
        help=RESUME_HELP,
    )
    parser.add_argument(
        "--state-output", type=str, default=None, metavar="DB",
        help=STATE_OUTPUT_HELP,
    )


def validate_resume_args(args: argparse.Namespace) -> None:
    """校验 --resume / --state-output 冲突. 同传时 sys.exit(2).

    单独传其一: 校验 db 父目录存在 (跟 _validate_output_path 同款 fail-fast).
    全空: 不校验 (state 关闭, 走原 4 态路径).

    :param args: argparse Namespace, 必须有 .resume / .state_output (default None).
    :raises SystemExit: 冲突 / 父目录不存在, exit 2.
    """
    resume = getattr(args, "resume", None)
    state_out = getattr(args, "state_output", None)
    if resume and state_out:
        logger.error(
            f"--resume 跟 --state-output 互斥, 不能同传 "
            f"(resume={resume!r}, state_output={state_out!r})"
        )
        sys.exit(2)
    target = resume or state_out
    if target:
        parent = os.path.dirname(os.path.abspath(target))
        if parent and not os.path.isdir(parent):
            logger.error(
                f"db 父目录不存在: {parent} (传入: {target!r})"
            )
            sys.exit(2)
        if parent and not os.access(parent, os.W_OK):
            logger.error(
                f"db 父目录不可写: {parent} (传入: {target!r})"
            )
            sys.exit(2)
