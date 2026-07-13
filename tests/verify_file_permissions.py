#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_file_permissions.py
@脚本说明: 验证敏感结果文件与断点数据库的权限收紧行为。
"""

from __future__ import annotations

import os
import sqlite3
import stat
import subprocess
import tempfile
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import result_writer
from tools import scan_state
from tools.scan_state import ScanStateDB


def _assert_posix_permissions() -> None:
    """验证 POSIX 结果文件和 SQLite 文件使用 0600。"""
    if result_writer.sys.platform == "win32":
        return
    with tempfile.TemporaryDirectory() as tmp:
        result_path = Path(tmp) / "result.jsonl"
        result_writer.save_result(str(result_path), "secret")
        assert stat.S_IMODE(result_path.stat().st_mode) == 0o600

        db_path = Path(tmp) / "state.db"
        state = ScanStateDB(str(db_path))
        state.mark_done("scan:1", "item", "FOUND")
        state.close()
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600


def _assert_existing_db_roundtrip() -> None:
    """验证既有 SQLite 数据库仍可读写。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "existing.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE sample (value TEXT)")
        conn.commit()
        conn.close()
        state = ScanStateDB(str(db_path))
        state.mark_done("scan:2", "item", "NOT_FOUND")
        assert state.load_done("scan:2") == {"item"}
        state.close()


def _assert_scan_state_reuses_helper() -> None:
    """验证新建 SQLite 时直接调用统一权限 helper。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "mocked.db"
        with patch.object(scan_state, "tighten_file_permissions") as tighten:
            conn = scan_state._open_db_with_perms(str(db_path))
            conn.close()
        tighten.assert_called_once_with(str(db_path))


def _assert_windows_acl_commands() -> None:
    """验证 Windows whoami/icacls 参数以及失败降级。"""
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command[0] == "whoami":
            return subprocess.CompletedProcess(command, 0, '"user","S-1-5-21-test"\n', "")
        return subprocess.CompletedProcess(command, 0, "", "")

    with tempfile.TemporaryDirectory() as tmp, patch.object(
        result_writer.sys, "platform", "win32"
    ), patch.object(result_writer.subprocess, "run", side_effect=fake_run):
        path = Path(tmp) / "result.jsonl"
        result_writer.save_result(str(path), "secret")
        assert calls[0][0] == ["whoami", "/user", "/fo", "csv", "/nh"]
        assert calls[1][0] == [
            "icacls", str(path), "/inheritance:r", "/grant:r", "*S-1-5-21-test:(M)"
        ]

    for failure in (FileNotFoundError(), subprocess.TimeoutExpired("icacls", 5)):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            result_writer.sys, "platform", "win32"
        ), patch.object(result_writer.subprocess, "run", side_effect=failure):
            path = Path(tmp) / "result.jsonl"
            result_writer.save_result(str(path), "secret")
            assert path.read_text(encoding="utf-8").strip() == "secret"

    with tempfile.TemporaryDirectory() as tmp, patch.object(
        result_writer.sys, "platform", "win32"
    ), patch.object(
        result_writer.subprocess,
        "run",
        side_effect=[
            subprocess.CompletedProcess(["whoami"], 0, '"user","S-1-5-21-test"\n', ""),
            subprocess.CompletedProcess(["icacls"], 1, "", "denied"),
        ],
    ):
        path = Path(tmp) / "result.jsonl"
        result_writer.save_result(str(path), "secret")


def main() -> int:
    """运行权限验证；返回 0 表示 PASS，1 表示 FAIL。"""
    try:
        _assert_posix_permissions()
        _assert_existing_db_roundtrip()
        _assert_scan_state_reuses_helper()
        _assert_windows_acl_commands()
    except Exception as exc:  # pragma: no cover - script-level failure report
        print(f"FAIL: {type(exc).__name__}: {exc}")
        return 1
    print("PASS: file permission checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
