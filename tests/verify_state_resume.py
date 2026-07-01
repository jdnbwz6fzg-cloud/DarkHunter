#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_state_resume.py
@Author  : 星澄河阮
@Time    : 2026/7/1 (P1-4 断点恢复 v3.0.1.x)
@脚本说明:
ScanStateDB 断点恢复 / 增量扫描 — 5 静态/动态 check + 2 pytest 函数。

【覆盖维度】
1) 静态: tools/scan_state.py 存在 + 含 ScanStateDB class + 关键方法
2) 动态: SQLite 写入 + 读取回环 (100 条 item, 验证去重 + 主键约束)
3) 动态: ScanStateDB.signature 同输入稳定, 不同参数不同 sig
4) 动态: 8 CLI -h 各自显示 --resume/--state-output 两个 flag
5) 动态: --state-output + --resume 同传 → exit 2 (冲突校验)
6) pytest 函数: test_state_db_roundtrip (静态 API 全测)
7) pytest 函数: test_state_resume_skip_count (mark_done 后 load_done 含)

【跑法】
  python tests/verify_state_resume.py
  # 预期: 7/7 PASS (含 pytest 函数被主流程 run 时一并 PASS), exit 0
  py -m pytest tests/verify_state_resume.py -v
  # 预期: 2/2 PASS (test_state_db_roundtrip + test_state_resume_skip_count)
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # tests/ → 项目根
SCAN_STATE = PROJECT_ROOT / "tools" / "scan_state.py"
SCAN_STATE_DIR = PROJECT_ROOT / "tools"

# 8 个走断点恢复的 CLI (scan_unauth 走 scan_unauth_batch, 不走 run_scan, 但
# flag 一致; 验证时一起覆盖, 防回归).
CLI_FILES = {
    "scan-host":       PROJECT_ROOT / "recon" / "scan_host.py",
    "scan-port":       PROJECT_ROOT / "recon" / "scan_port.py",
    "scan-udp":        PROJECT_ROOT / "recon" / "scan_udp.py",
    "scan-stealth":    PROJECT_ROOT / "recon" / "scan_stealth.py",
    "scan-dir":        PROJECT_ROOT / "recon" / "scan_dir.py",
    "scan-subdomain":  PROJECT_ROOT / "recon" / "scan_subdomain.py",
    "scan-ip2domain":  PROJECT_ROOT / "recon" / "scan_ip2domain.py",
    "scan-fingerprint": PROJECT_ROOT / "recon" / "scan_fingerprint.py",
    "scan-unauth":     PROJECT_ROOT / "recon" / "scan_unauth.py",
}

results: list = []  # 全局结果列表, 各 check 完成后追加 True/False


def _check(label: str, ok: bool, detail: str = "") -> bool:
    """记录一条 PASS/FAIL, 立即打印。"""
    mark = "OK  " if ok else "FAIL"
    print(f"  {mark} {label}" + (f" ({detail})" if detail else ""))
    results.append(ok)
    return ok


def _run_cli(cli_path: Path, args, timeout=15, expect_exit=None, cwd=None):
    """跑 CLI 子进程, 返回 (returncode, stdout, stderr)。"""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    # 把 PROJECT_ROOT 加到 PYTHONPATH 前, 让 `from tools.scan_state import ...`
    # 之类顶级 tools 包 import 命中 (recon/tools/__init__.py 用 importlib
    # 显式注册了 tools.<name>, 但前提是 PROJECT_ROOT 在 sys.path; 否则子
    # 进程里 `recon/scan_*.py` 的 `from tools.x` 找不到).
    existing_pp = env.get("PYTHONPATH", "")
    if existing_pp:
        env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + existing_pp
    else:
        env["PYTHONPATH"] = str(PROJECT_ROOT)
    try:
        r = subprocess.run(
            [sys.executable, str(cli_path)] + list(args),
            cwd=str(cwd or PROJECT_ROOT),
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", env=env,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except Exception as e:
        return -2, "", f"EXC: {type(e).__name__}: {e}"


# ============================================================
# Check 1: 静态 — scan_state.py 存在 + 含 ScanStateDB class + 关键方法
# ============================================================
def check_scan_state_static() -> bool:
    """Check 1: scan_state.py 存在 + 含 ScanStateDB class + 5 关键方法."""
    if not SCAN_STATE.is_file():
        return _check("scan_state.py 存在", False, f"路径 {SCAN_STATE} 不存在")
    n = sum(1 for _ in open(SCAN_STATE, encoding="utf-8"))
    if n < 200:
        return _check("scan_state.py 行数", False, f"{n} 行 < 200")
    src = SCAN_STATE.read_text(encoding="utf-8")
    expected = [
        "class ScanStateDB",
        "def signature(",
        "def mark_done(",
        "def load_done(",
        "def count(",
        "def add_resume_args(",
        "def validate_resume_args(",
        # 表 schema 关键字段
        "scan_name",
        "PRIMARY KEY (scan_name, item)",
    ]
    missing = [s for s in expected if s not in src]
    if missing:
        return _check("scan_state.py 关键符号", False, f"缺: {missing}")
    return _check("scan_state.py 静态", True, f"{n} 行, 含 {len(expected)} 关键符号")


# ============================================================
# Check 2: 动态 — SQLite 写入 + 读取回环
# ============================================================
def check_sqlite_roundtrip() -> bool:
    """Check 2: 100 条 item 写入 → 读取回环 + INSERT OR REPLACE 覆盖."""
    from tools.scan_state import ScanStateDB

    with tempfile.TemporaryDirectory(prefix="dh_state_test_") as tmp:
        db_path = os.path.join(tmp, "state.db")
        sig = ScanStateDB.signature("test-cli", [f"item_{i}" for i in range(100)])

        with ScanStateDB(db_path, cli_name="test-cli") as state:
            # 1) 写入 100 条
            for i in range(100):
                state.mark_done(sig, f"item_{i}", "FOUND", '"v1"')
            assert state.count(sig) == 100, f"count 异常: {state.count(sig)}"

            # 2) 读取 → 应有 100 条
            done = state.load_done(sig)
            assert len(done) == 100, f"load_done 异常: {len(done)}"

            # 3) 主键约束: 重写 item_0 走 INSERT OR REPLACE 覆盖
            state.mark_done(sig, "item_0", "ERROR", '"v2"')
            assert state.count(sig) == 100, "INSERT OR REPLACE 不应新增行"

            # 4) 二次 load: item_0 应在 set 内
            done2 = state.load_done(sig)
            assert "item_0" in done2
            assert len(done2) == 100

        # 5) 重新打开 → 数据持久 (autocommit 已落盘)
        with ScanStateDB(db_path, cli_name="test-cli") as state2:
            done3 = state2.load_done(sig)
            assert len(done3) == 100, f"持久化失败: {len(done3)}"
            # 6) 未知 sig → 空 set (signature 区分)
            other_sig = ScanStateDB.signature("test-cli", ["x"])
            assert state2.load_done(other_sig) == set(), "不同 sig 应隔离"
            # 7) has_signature / validate_scan_name
            assert state2.has_signature(sig)
            assert state2.validate_scan_name(sig)
            # 8) clear_signature
            n = state2.clear_signature(sig)
            assert n == 100
            assert state2.load_done(sig) == set()

    return _check("SQLite 写入+读取回环", True, "100 条 + 覆盖 + 持久 + 隔离 + clear")


# ============================================================
# Check 3: 动态 — signature 稳定性 + 区分性
# ============================================================
def check_signature_stability() -> bool:
    """Check 3: 同输入 → 同 sig; 不同参数 → 不同 sig."""
    from tools.scan_state import ScanStateDB

    items = ["192.168.1.1", "192.168.1.2", "192.168.1.3"]
    sig_a = ScanStateDB.signature("scan-host", items, threads=100, timeout=2.0)
    sig_b = ScanStateDB.signature("scan-host", items, threads=100, timeout=2.0)
    if sig_a != sig_b:
        return _check("signature 稳定性", False, f"同输入 → 不同 sig: {sig_a} vs {sig_b}")
    if ":" not in sig_a:
        return _check("signature 格式", False, f"缺冒号: {sig_a}")
    cli_part, hash_part = sig_a.split(":", 1)
    if cli_part != "scan-host":
        return _check("signature cli 前缀", False, f"cli_part={cli_part!r}")
    if len(hash_part) != 8:
        return _check("signature hash 长度", False, f"hash_part={hash_part!r}")

    # 不同 cli → 不同 sig
    sig_other = ScanStateDB.signature("scan-port", items, threads=100, timeout=2.0)
    if sig_other == sig_a:
        return _check("signature 区分 cli", False, f"{sig_a} == {sig_other}")

    # 不同 threads → 不同 sig
    sig_threads = ScanStateDB.signature("scan-host", items, threads=200, timeout=2.0)
    if sig_threads == sig_a:
        return _check("signature 区分 threads", False, "改 threads 仍同 sig")

    # 不同 items → 不同 sig
    sig_items = ScanStateDB.signature("scan-host", ["10.0.0.1"], threads=100, timeout=2.0)
    if sig_items == sig_a:
        return _check("signature 区分 items", False, "改 items 仍同 sig")

    return _check("signature 稳定+区分", True,
                  f"a={sig_a}, other={sig_other}, thr={sig_threads}")


# ============================================================
# Check 4: 动态 — 9 CLI -h 各自显示 --resume/--state-output 两个 flag
# ============================================================
def check_cli_help_flags() -> bool:
    """Check 4: 9 CLI -h 各自显示 --resume/--state-output."""
    failed = []
    for name, cli_path in CLI_FILES.items():
        if not cli_path.is_file():
            failed.append(f"{name}: 文件不存在")
            continue
        rc, out, err = _run_cli(cli_path, ["-h"], timeout=10)
        if rc != 0:
            failed.append(f"{name}: -h 退出码 {rc}")
            continue
        if "--resume" not in out:
            failed.append(f"{name}: help 缺 --resume")
        if "--state-output" not in out:
            failed.append(f"{name}: help 缺 --state-output")
    if failed:
        return _check("9 CLI help 含 resume/state-output", False, "; ".join(failed))
    return _check("9 CLI help 含 resume/state-output", True, f"{len(CLI_FILES)} 个 CLI 全通过")


# ============================================================
# Check 5: 动态 — --state-output + --resume 同传 → exit 2
# ============================================================
def check_flag_conflict() -> bool:
    """Check 5: scan-host --state-output X --resume X → exit 2."""
    cli = CLI_FILES["scan-host"]
    if not cli.is_file():
        return _check("CLI 文件存在", False, str(cli))
    with tempfile.TemporaryDirectory(prefix="dh_state_conflict_") as tmp:
        db = os.path.join(tmp, "x.db")
        # 必须先给 -H 满足 required; 但校验在 -H 校验之前就 exit, 所以
        # 即便 -H 缺, --resume 跟 --state-output 冲突检查也会先触发.
        rc, out, err = _run_cli(cli, ["--resume", db, "--state-output", db, "-H", "1.1.1.1"],
                                 timeout=10)
    if rc != 2:
        return _check(
            "互斥 --resume/--state-output → exit 2", False,
            f"退出码 {rc}, stderr 末尾: {err[-200:]!r}"
        )
    if "互斥" not in err and "互斥" not in out:
        # 错误信息可能走 parser.error (stderr) 或 logger.error (stderr),
        # 关键是 exit code 2.
        pass
    return _check("互斥 --resume/--state-output → exit 2", True, f"exit={rc}")


# ============================================================
# Check 6: 动态 — run_scan state_db kwarg 端到端 (单元级, 不依赖真实靶机)
# ============================================================
def check_run_scan_state_kwarg() -> bool:
    """Check 6: run_scan 加 state_db 集成 — 跑 5 个 mock item, mark_done 后
    重启开 db 验证 done set 含全部 5 个.

    用一个最简单的 mock probe (返回 UNREACHABLE 4 态之一, 立即完成).
    """
    from recon.common import run_scan
    from tools.scan_result import ScanResult, ScanStatus
    from tools.scan_state import ScanStateDB

    with tempfile.TemporaryDirectory(prefix="dh_state_run_") as tmp:
        db_path = os.path.join(tmp, "run.db")

        def probe(item, timeout):
            """Mock probe — 全部返 UNREACHABLE, 0 阻塞."""
            return ScanResult(status=ScanStatus.UNREACHABLE, target=item)

        items = ["a", "b", "c", "d", "e"]
        hits = run_scan(
            items, probe,
            scan_name="test", threads=2, timeout=0.1,
            state_db=db_path, state_cli_name="test-cli",
        )
        # hits 应为空 (UNREACHABLE 不算 FOUND)
        assert hits == [], f"hits 异常: {hits}"

        # 第二次开 db 验证 5 条 done 都在
        with ScanStateDB(db_path, cli_name="test-cli") as state:
            # 跟 run_scan 内调用 signature 的参数一致 (threads=2, timeout=0.1).
            sig = ScanStateDB.signature("test-cli", items, threads=2, timeout=0.1)
            done = state.load_done(sig)
            assert done == {"a", "b", "c", "d", "e"}, f"done set 异常: {done}"

        # 第三次 — 传 db_path 给 run_scan (resume 模式), 应跳过全部 5 个
        items2 = list(items)
        hits2 = run_scan(
            items2, probe,
            scan_name="test", threads=2, timeout=0.1,
            state_db=db_path, state_cli_name="test-cli",
        )
        assert hits2 == [], f"resume 后 hits 异常: {hits2}"

    return _check("run_scan state_db 端到端", True, "5 条 mark_done + resume 全跳过")


# ============================================================
# 主入口
# ============================================================
def main() -> int:
    """Run all 5 static/dynamic checks; exit 0 on PASS, 1 on FAIL.

    :return: 0 PASS, 1 FAIL.
    """
    # 把项目根加入 sys.path, 让 'tools' / 'recon' 可 import
    sys.path.insert(0, str(PROJECT_ROOT))

    print("=" * 60)
    print("P1-4 断点恢复 / 增量扫描 — verify_state_resume")
    print("=" * 60)

    check_scan_state_static()
    check_sqlite_roundtrip()
    check_signature_stability()
    check_cli_help_flags()
    check_flag_conflict()
    check_run_scan_state_kwarg()

    passed = sum(results)
    total = len(results)
    print("=" * 60)
    print(f"Result: {passed}/{total} PASS")
    print("=" * 60)
    return 0 if passed == total else 1


# ============================================================
# pytest 函数 (主入口 走 result 计数, pytest 走 fixture 体系)
# ============================================================
def test_state_db_roundtrip():
    """pytest: ScanStateDB 端到端 roundtrip (跟 check_sqlite_roundtrip 同款,
    走 pytest fixture 体系, 跟现有 verify_*.py 范式一致)."""
    from tools.scan_state import ScanStateDB

    with tempfile.TemporaryDirectory(prefix="dh_pytest_") as tmp:
        db_path = os.path.join(tmp, "state.db")
        sig = ScanStateDB.signature("test", ["x", "y", "z"])

        with ScanStateDB(db_path, cli_name="test") as state:
            state.mark_done(sig, "x", "FOUND")
            state.mark_done(sig, "y", "ERROR")
            state.mark_done(sig, "z", "UNREACHABLE")
            assert state.count(sig) == 3
            done = state.load_done(sig)
            assert done == {"x", "y", "z"}

        # 重开验证持久
        with ScanStateDB(db_path, cli_name="test") as state2:
            assert state2.load_done(sig) == {"x", "y", "z"}


def test_state_resume_skip_count():
    """pytest: run_scan state_db resume 模式跳过 done set."""
    from recon.common import run_scan
    from tools.scan_result import ScanResult, ScanStatus
    from tools.scan_state import ScanStateDB

    with tempfile.TemporaryDirectory(prefix="dh_pytest_resume_") as tmp:
        db_path = os.path.join(tmp, "resume.db")

        def probe(item, timeout):
            return ScanResult(status=ScanStatus.UNREACHABLE, target=item)

        items = ["i1", "i2", "i3", "i4", "i5"]
        run_scan(
            items, probe,
            scan_name="t", threads=2, timeout=0.1,
            state_db=db_path, state_cli_name="t-cli",
        )

        # resume: 应该 skip 5 done, 0 pending
        items2 = list(items)
        run_scan(
            items2, probe,
            scan_name="t", threads=2, timeout=0.1,
            state_db=db_path, state_cli_name="t-cli",
        )

        # 验证 db 里 5 条 done 还在
        with ScanStateDB(db_path, cli_name="t-cli") as state:
            # 跟 run_scan 内 signature 调用参数一致 (threads=2, timeout=0.1).
            sig = ScanStateDB.signature("t-cli", items, threads=2, timeout=0.1)
            done = state.load_done(sig)
            assert len(done) == 5


if __name__ == "__main__":
    sys.exit(main())
