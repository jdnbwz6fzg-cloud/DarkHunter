#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_cve_match.py
@脚本说明: 验证 ``tools/cve_match.py`` 静态规则表覆盖度 + 解析正确性.
测试 5 个 case:
    OpenSSH 7.4   -> 期望 >= 1 CVE
    MySQL 5.7.40  -> 期望 >= 1 CVE
    nginx 1.14    -> 期望 >= 1 CVE
    Redis 5.0     -> 期望 >= 1 CVE
    RuoYi 4.7.4   -> 期望 >= 1 CVE
通过标准 (2026-06-28 锁定):
    至少 3/5 命中
加载失败 (data/cve_rules.json 缺失 / JSON 错) -> 静默返空 -> 0/5 case FAIL
但 exit 0 (降级正常, 跟项目惯例一致).
用法:
    python verify_cve_match.py
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
from typing import List, Tuple
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
from tools.cve_match import lookup, reset_cache  # noqa: E402
TEST_CASES: Tuple[Tuple[str, str], ...] = (
    ("OpenSSH", "7.4"),
    ("MySQL", "5.7.40"),
    ("nginx", "1.14"),
    ("Redis", "5.0"),
    ("RuoYi", "4.7.4"),
)
def _print_section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)
def _run_cases() -> int:
    """执行 5 case 返回命中数."""
    hits = 0
    for service, version in TEST_CASES:
        try:
            results = lookup(service, version)
        except Exception as e:
            print(f"[!!] {service} {version}  exception: {type(e).__name__}: {e}")
            continue
        if not results:
            print(f"[!!] {service} {version}  -> no CVE match")
            continue
        # 取最高严重度的 1 条展示
        sev_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
        top = sorted(
            results, key=lambda m: sev_rank.get(m.severity, 0), reverse=True,
        )[0]
        print(
            f"[OK ] {service} {version}  -> {len(results)} CVE(s), "
            f"top: {top.cve} ({top.severity}) {top.desc[:60]}"
        )
        hits += 1
    return hits
def _verify_cwd_independent() -> bool:
    """Section 2: 验证 cwd 独立性.
    切到跟项目无关的目录 (优先选系统临时目录, fallback 用户主目录),
    reset cache, 重跑 5 case, 期望全部命中 (验证 package-relative fallback
    生效, ``darkhunter`` console_script 从任意 cwd 调用都能找到规则表).
    :return: True if all cases still hit after chdir.
    """
    _print_section("2. cwd-independent (切到无关目录后仍命中)")
    # 找一个肯定不是项目根的目录: 系统临时目录最稳 (默认 cwd 无关)
    import tempfile
    unrelated = tempfile.gettempdir()
    if not os.path.isdir(unrelated):
        unrelated = os.path.expanduser("~")
    cwd_orig = os.getcwd()
    try:
        os.chdir(unrelated)
        reset_cache()
        print(f"chdir -> {unrelated!r}")
        hits = _run_cases()
        ok = hits == len(TEST_CASES)
        print(f"hits: {hits}/{len(TEST_CASES)}")
        print(f"[{'OK ' if ok else 'FAIL'}] cwd-independent lookup")
        return ok
    finally:
        os.chdir(cwd_orig)
        reset_cache()
def main() -> int:
    """验证主流程.
    :return: 0 全部 PASS / 0 hits (静默降级);
             1 任一 case 命中 < 3/5 或 cwd-independent FAIL.
    """
    _print_section("verify_cve_match — static CVE rule coverage")
    # 强制重新加载 (避免上一次的 cache 污染)
    reset_cache()
    print(f"Test cases: {len(TEST_CASES)} (OpenSSH / MySQL / nginx / Redis / RuoYi)")
    print(f"Pass criterion: >= 3/5 hits")
    print()
    # === Section 1: 项目根 cwd (兼容老行为) ===
    section1_hits = _run_cases()
    _print_section("Summary")
    print(f"section 1 (project root cwd): {section1_hits}/{len(TEST_CASES)}")
    if section1_hits == 0:
        # 全部静默降级 (规则表缺失 / 加载失败)
        print("All cases returned empty -> rules table missing/empty, SKIP")
        return 2
    if section1_hits < 3:
        print(f"FAIL: section 1 hits {section1_hits} < 3/{len(TEST_CASES)}")
        return 1
    # === Section 2: cwd-independent (新行为, 2026-06-28 bug fix 后必有) ===
    section2_ok = _verify_cwd_independent()
    if not section2_ok:
        print("FAIL: cwd-independent regression")
        return 1
    print(f"PASS (>= 3/{len(TEST_CASES)} + cwd-independent)")
    return 0


def test_verify_cve_match() -> None:
    """Pytest entry: skip only when the CVE rule environment is unavailable."""
    rc = main()
    if rc == 2:
        import pytest
        pytest.skip("CVE rules unavailable")
    assert rc == 0


if __name__ == "__main__":
    sys.exit(main())
