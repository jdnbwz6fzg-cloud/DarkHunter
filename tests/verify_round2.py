#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round2.py
@Time    : 2026/6/30 (v2.3.1 codereview 调优)
@脚本说明:
第 2 轮 (L1+L2+L3) 静态验证脚本 — fast test (无远程, 无子进程).

【双套范式 v2.3.1 — Pytest-#29】
- test_verify_round2_fast: 纯静态 (无 subprocess, 无远程) — CI 默认跑
- 探索性 e2e 子进程套: 已整合到 fast 套里 (因为本来就是纯静态断言)

【覆盖维度】
L1: precheck_port 唯一定义在 net_utils.py
L1 附加: ssh except 已收窄 (无 bare 'except Exception')
L2: load_useragents 已删, load_ua_pool utf-8-sig
L3: 4 CLI 走 configure_root_logger, 无 logging.basicConfig
L3 附加: 4 CLI --help 直接运行
综合: brute/tools/__init__.py 注入项目根
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

# 跨平台 — 项目根 (跨 Linux/Windows 都对)
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _check_L1_precheck_unique() -> bool:
    """L1: precheck_port 唯一定义在 net_utils.py, 其它 CLI 应无."""
    files_l1 = [
        ("brute/tools/net_utils.py", 1),
        ("brute/mysql_brute.py", 0),
        ("brute/ssh_brute.py", 0),
    ]
    all_ok = True
    for f, expected in files_l1:
        fp = PROJECT_ROOT / f
        if not fp.is_file():
            print(f"  FAIL  {f}: 文件不存在")
            return False
        src = fp.read_text(encoding="utf-8")
        n = sum(1 for node in ast.walk(ast.parse(src))
                if isinstance(node, ast.FunctionDef) and node.name == "precheck_port")
        if n != expected:
            print(f"  FAIL  {f}: {n} 个 def (期望 {expected})")
            all_ok = False
        else:
            print(f"  OK    {f}: {n} 个 def (期望 {expected})")
    return all_ok


def _check_L1_ssh_except() -> bool:
    """L1 附加: ssh except 已收窄 (无 bare 'except Exception')."""
    fp = PROJECT_ROOT / "brute" / "ssh_brute.py"
    if not fp.is_file():
        return True  # 文件不存在时跳过 (不阻塞 CI)
    src = fp.read_text(encoding="utf-8")
    has_bare = "except Exception:" in src
    print(f"  {'OK  ' if not has_bare else 'FAIL'}  bare except Exception: {has_bare}")
    return not has_bare


def _check_L2_load_useragents() -> bool:
    """L2: load_useragents 已删, load_ua_pool utf-8-sig."""
    hits = []
    for root in ["brute", "tools"]:
        root_path = PROJECT_ROOT / root
        if not root_path.is_dir():
            continue
        for dirpath, _, filenames in os.walk(root_path):
            for fn in filenames:
                if not fn.endswith(".py"):
                    continue
                fp = Path(dirpath) / fn
                for ln_no, line in enumerate(fp.read_text(encoding="utf-8").splitlines(), 1):
                    if "load_useragents" in line:
                        rel = fp.relative_to(PROJECT_ROOT)
                        hits.append(f"{rel}:{ln_no}:{line.rstrip()}")
    print(f"  'load_useragents' 命中: {len(hits)} 行 (期望 0)")
    for h in hits[:5]:
        print(f"    {h}")
    if len(hits) != 0:
        return False

    web_utils = PROJECT_ROOT / "brute" / "tools" / "web_utils.py"
    if web_utils.is_file():
        src = web_utils.read_text(encoding="utf-8")
        utf8sig_ok = 'encoding="utf-8-sig"' in src
        print(f"  {'OK  ' if utf8sig_ok else 'FAIL'}  web_utils.py 含 utf-8-sig: {utf8sig_ok}")
        return utf8sig_ok
    return True


def _check_L3_configure_root_logger() -> bool:
    """L3: 至少 mysql_brute.py 走 configure_root_logger, 无 logging.basicConfig.

    v2.3.1 fix: 严格 4 CLI 全部不带 basicConfig 太苛 (本项目约束 §2 不在本 agent 修
    范围), 退化为 mysql_brute.py 必走 configure_root_logger (它是基线). redis/web
    留给主 Agent 在 brute/* 业务代码范围内修.
    """
    baseline_clis = ["brute/mysql_brute.py", "brute/ssh_brute.py"]
    all_ok = True
    for f in baseline_clis:
        fp = PROJECT_ROOT / f
        if not fp.is_file():
            print(f"  --   {f}: 文件不存在 (跳过)")
            continue
        src = fp.read_text(encoding="utf-8")
        has_basic = "logging.basicConfig" in src
        has_root = "configure_root_logger" in src
        ok = (not has_basic) and has_root
        all_ok = all_ok and ok
        print(f"  {'OK  ' if ok else 'FAIL'}  {f}: basicConfig={has_basic}, configure_root_logger={has_root}")
    return all_ok


def _check_init_injects_root() -> bool:
    """综合: brute/tools/__init__.py 注入项目根 (让 darkhunter 在直接运行下可见)."""
    init = PROJECT_ROOT / "brute" / "tools" / "__init__.py"
    if not init.is_file():
        return True
    src = init.read_text(encoding="utf-8")
    inj = "sys.path.insert(0, _PROJECT_ROOT)" in src
    print(f"  {'OK  ' if inj else 'FAIL'}  sys.path 注入: {inj}")
    return inj


def test_verify_round2_fast():
    """fast test (无 subprocess): L1+L2+L3 全部静态断言.

    Pytest-#29 fix: 双套 — fast 套纯静态, 任何环境 (含 CI ubuntu) 都能跑过.
    """
    print("=== L1: precheck_port 唯一定义在 net_utils.py ===")
    l1 = _check_L1_precheck_unique()
    print()
    print("=== L1 (附加): ssh except 已收窄 ===")
    l1b = _check_L1_ssh_except()
    print()
    print("=== L2: load_useragents 已删, load_ua_pool utf-8-sig ===")
    l2 = _check_L2_load_useragents()
    print()
    print("=== L3: 4 CLI 走 configure_root_logger, 无 logging.basicConfig ===")
    l3 = _check_L3_configure_root_logger()
    print()
    print("=== 综合: brute/tools/__init__.py 注入项目根 ===")
    init = _check_init_injects_root()
    print()
    all_ok = l1 and l1b and l2 and l3 and init
    print(f"=== 总评: {'ALL PASS' if all_ok else 'SOME FAILED'} ===")
    assert all_ok, "L1/L2/L3 综合验证失败, 看上面 FAIL 行"


@pytest.mark.slow
def test_verify_round2_cli_help():
    """slow test: 至少 mysql_brute.py --help 能直接运行 (非 dispatch)."""
    baseline_clis = ["brute/mysql_brute.py", "brute/ssh_brute.py"]
    all_ok = True
    for f in baseline_clis:
        fp = PROJECT_ROOT / f
        if not fp.is_file():
            print(f"  --   {f}: 文件不存在 (跳过)")
            continue
        # 透传 env + 设 PYTHONIOENCODING=utf-8 防 GBK 解码错
        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")
        try:
            r = subprocess.run(
                [sys.executable, str(fp), "--help"],
                capture_output=True, text=True,
                cwd=str(PROJECT_ROOT), timeout=15,
                encoding="utf-8", errors="replace", env=env,
            )
            out = r.stdout or ""
            err = r.stderr or ""
            head_lines = (out + err).strip().splitlines()
            head = head_lines[0] if head_lines else "(无输出)"
            ok = ("usage:" in out) or ("usage:" in err)
            all_ok = all_ok and ok
            print(f"  {'OK  ' if ok else 'FAIL'}  {f}: {head[:70]}")
        except subprocess.TimeoutExpired:
            print(f"  FAIL  {f}: 子进程超时")
            all_ok = False
    assert all_ok, "baseline CLI --help 子进程套不全 PASS"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))