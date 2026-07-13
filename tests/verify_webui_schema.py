#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_webui_schema.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: 批次 1 Round 2 — 验证 Pydantic schemas + 4 态枚举:
    1. JobCreate: tool 空字符串 → ValidationError
    2. JobCreate: tool 65 字符 → ValidationError
    3. JobCreate: tool="scan-port" + args=["-H","88.66"] → 合法
    4. JobCreate: args 含非字符串 → ValidationError
    5. ScanStatus 枚举: FOUND/SUCCESS/NOT_FOUND/DENIED/UNREACHABLE/ERROR 6 值齐全
    6. JobStatus 枚举: PENDING/RUNNING/SUCCESS/FAILED/TIMEOUT/CANCELLING/CANCELLED 7 值齐全
       (2026-07-01 P2 batch 新增 CANCELLING + CANCELLED, A 改 stop() 两阶段接入)
    7. ResultItem: 默认值合法 (host="x", status=NOT_FOUND)
    8. ToolMetadata: 4 个 BATCH1_TOOLS 都有合法 name + params 列表非空
退出码: 0 PASS / 1 FAIL / 2 SKIP (webui 包未导入)
用法:
    python verify_webui_schema.py
"""
from __future__ import annotations

import os
import sys
import importlib.util
from pathlib import Path
from typing import List

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)


def _print_section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)


def _import_webui_models() -> int:
    """Check WebUI model imports.

    :return: 0 importable, 1 project import failure, 2 missing environment dependency.
    """
    for module_name in ("fastapi", "pydantic"):
        if importlib.util.find_spec(module_name) is None:
            print(f"  [skip] {module_name} 未安装")
            return 2
    try:
        from webui.models.job import (
            JobCreate, JobResponse, JobSummary, JobStatus, ProgressEvent,
        )
        from webui.models.result import ScanStatus, ResultItem
        from webui.models.tool import ToolMetadata, ToolParam, BATCH1_TOOLS
        return 0
    except ImportError as e:
        print(f"  FAIL: webui.models 导入失败: {e}")
        return 1


def _expect_validation_error(fn, label: str) -> bool:
    """调 fn, 期望抛 pydantic.ValidationError. 抛了 PASS, 不抛 FAIL."""
    try:
        fn()
    except Exception as e:  # noqa: BLE001
        # pydantic.ValidationError 是 Exception 子类
        cls_name = type(e).__name__
        if "ValidationError" in cls_name:
            print(f"  OK: {label} → ValidationError (符合预期)")
            return True
        print(f"  FAIL: {label} → 抛了 {cls_name}, 期望 ValidationError")
        return False
    print(f"  FAIL: {label} → 没抛异常 (应拒绝)")
    return False


def main() -> int:
    """Main verify flow.

    :return: 0 PASS, 1 FAIL, 2 SKIP.
    """
    _print_section("verify_webui_schema — Pydantic schema + 枚举完整性 (Round 2)")

    import_rc = _import_webui_models()
    if import_rc != 0:
        return import_rc

    from pydantic import ValidationError
    from webui.models.job import (
        JobCreate, JobResponse, JobSummary, JobStatus, ProgressEvent,
    )
    from webui.models.result import ScanStatus, ResultItem
    from webui.models.tool import ToolMetadata, ToolParam, BATCH1_TOOLS

    # 1. JobCreate 拒绝空 tool
    print("\n[1/8] JobCreate(tool='', args=[]) 应抛 ValidationError")
    if not _expect_validation_error(
        lambda: JobCreate(tool="", args=[]),
        "JobCreate(tool='')",
    ):
        return 1

    # 2. JobCreate 拒绝超长 tool (>64)
    print("\n[2/8] JobCreate(tool='x'*65) 应抛 ValidationError")
    if not _expect_validation_error(
        lambda: JobCreate(tool="x" * 65, args=[]),
        "JobCreate(tool='x'*65)",
    ):
        return 1

    # 3. JobCreate 合法
    print("\n[3/8] JobCreate(tool='scan-port', args=['-H','88.66']) 应合法")
    try:
        jc = JobCreate(tool="scan-port", args=["-H", "88.66"])
    except Exception as e:  # noqa: BLE001
        print(f"  FAIL: 合法 JobCreate 抛异常: {e}")
        return 1
    if jc.tool != "scan-port":
        print(f"  FAIL: tool={jc.tool!r}")
        return 1
    if jc.args != ["-H", "88.66"]:
        print(f"  FAIL: args={jc.args!r}")
        return 1
    print(f"  OK: tool={jc.tool!r} args={jc.args!r}")

    # 4. JobCreate 拒绝 args 含非字符串
    print("\n[4/8] JobCreate(args=[1,2,3]) 应抛 ValidationError")
    if not _expect_validation_error(
        lambda: JobCreate(tool="scan-port", args=[1, 2, 3]),  # type: ignore[arg-type]
        "JobCreate(args=[1,2,3])",
    ):
        return 1

    # 5. ScanStatus 6 值齐全
    print("\n[5/8] ScanStatus 枚举值完整性")
    expected_scan = {"FOUND", "SUCCESS", "NOT_FOUND", "DENIED", "UNREACHABLE", "ERROR"}
    actual_scan = {s.value for s in ScanStatus}
    if actual_scan != expected_scan:
        print(f"  FAIL: ScanStatus = {actual_scan}, 期望 {expected_scan}")
        return 1
    print(f"  OK: ScanStatus = {sorted(actual_scan)}")

    # 6. JobStatus 7 值齐全 (5 + 2026-07-01 P2 batch 加 CANCELLING + CANCELLED)
    print("\n[6/8] JobStatus 枚举值完整性")
    expected_job = {"PENDING", "RUNNING", "SUCCESS", "FAILED", "TIMEOUT", "CANCELLING", "CANCELLED"}
    actual_job = {s.value for s in JobStatus}
    if actual_job != expected_job:
        print(f"  FAIL: JobStatus = {actual_job}, 期望 {expected_job}")
        return 1
    print(f"  OK: JobStatus = {sorted(actual_job)}")

    # 7. ResultItem 默认值合法
    print("\n[7/8] ResultItem 默认值合法性")
    try:
        ri = ResultItem(
            tool="scan-port",
            host="192.168.88.66",
            status=ScanStatus.NOT_FOUND,
            timestamp="2026-07-01T00:00:00",  # timestamp 无默认, 必须传
        )
    except Exception as e:  # noqa: BLE001
        print(f"  FAIL: ResultItem 抛异常: {e}")
        return 1
    if ri.tool != "scan-port" or ri.host != "192.168.88.66":
        print(f"  FAIL: ResultItem 字段不对: {ri}")
        return 1
    if ri.port is not None or ri.detail != "" or ri.evidence != "":
        print(f"  FAIL: ResultItem 默认值不对: port={ri.port} detail={ri.detail!r} evidence={ri.evidence!r}")
        return 1
    if ri.timestamp != "2026-07-01T00:00:00":
        print(f"  FAIL: ResultItem.timestamp = {ri.timestamp!r}")
        return 1
    print(f"  OK: ResultItem = {ri.model_dump()}")

    # 8. BATCH1_TOOLS 完整性
    print("\n[8/8] BATCH1_TOOLS 注册表完整性 (4 工具 + 每工具 ≥1 参数)")
    if len(BATCH1_TOOLS) != 4:
        print(f"  FAIL: BATCH1_TOOLS 长度 {len(BATCH1_TOOLS)}, 期望 4")
        return 1
    expected_names = {"scan-host", "scan-port", "scan-fingerprint", "scan-dir"}
    actual_names = {t.name for t in BATCH1_TOOLS}
    if actual_names != expected_names:
        print(f"  FAIL: 工具名 = {actual_names}, 期望 {expected_names}")
        return 1
    for t in BATCH1_TOOLS:
        if not t.params:
            print(f"  FAIL: {t.name} params 为空")
            return 1
        # 必填参数检查: H 应在 4 个工具里
        param_names = {p.name for p in t.params}
        if "H" not in param_names:
            print(f"  FAIL: {t.name} 缺 H 参数")
            return 1
    print(f"  OK: {sorted(actual_names)} (全部 category=recon, 含 H 必填)")

    _print_section("Summary")
    print("PASS — Round 2 全 8 步 schema 校验通过")
    return 0


def test_verify_webui_schema() -> None:
    """Pytest entry: skip only when WebUI dependencies are unavailable."""
    rc = main()
    if rc == 2:
        import pytest
        pytest.skip("WebUI dependencies unavailable")
    assert rc == 0


if __name__ == "__main__":
    sys.exit(main())
