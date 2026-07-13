#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""brute-reuse (凭据横移) 4 维度验证脚本.
【范围】
1. 解析测试: parse_cred_args / load_creds_from_file
2. CLI dispatch: --help + darkhunter -h 出现 brute-reuse
3. 端到端 (e2e): 88.66 不可达降级, 不算 fail
4. 退出码: 0 成功/无命中, 2 参数错
直接 `python verify_brute_reuse.py` 跑; 不依赖 pytest.
"""
from __future__ import annotations
import os
import sys
import tempfile
import time
from pathlib import Path
# 让脚本能从 D:\Woniu\DarkHunter 直接 import
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
PASS = "[+]"
FAIL = "[-]"
SKIP = "[~]"
_E2E_SKIPPED = False  # 真实靶机不可达时标记脚本级 SKIP, 不伪装成 PASS.
def _section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)
def _ok(msg: str) -> None:
    print(f"  {PASS} {msg}")
def _ko(msg: str) -> None:
    print(f"  {FAIL} {msg}")
def _skip(msg: str) -> None:
    print(f"  {SKIP} {msg}")
# === 1. parse_cred_args 单元测试 ===
def test_parse_cred_args() -> int:
    """测 --cred 参数解析; 含正常 + 异常 + dedup."""
    _section("1. parse_cred_args 解析测试")
    failures = 0
    try:
        from brute.tools.credential_pool import parse_cred_args
        # 1) 基本格式
        cs = parse_cred_args(["root:666888", "admin:admin:test"])
        if len(cs) == 2 and cs[0].username == "root" and cs[0].password == "666888" \
                and cs[0].source == "cli" \
                and cs[1].username == "admin" and cs[1].source == "test":
            _ok(f"基本格式解析 2 条 cred (sources: {cs[0].source}, {cs[1].source})")
        else:
            _ko(f"基本格式解析错: {cs}")
            failures += 1
        # 2) 空 + None
        if parse_cred_args(None) == [] and parse_cred_args([]) == []:
            _ok("None / [] -> 空列表")
        else:
            _ko("None / [] 应该返回空列表")
            failures += 1
        # 3) 去重保序
        cs2 = parse_cred_args(["a:b", "a:b", "c:d"])
        if len(cs2) == 2 and cs2[0].username == "a" and cs2[1].username == "c":
            _ok("去重保序 (a:b x 2 + c:d -> 2 条)")
        else:
            _ko(f"去重失败: {cs2}")
            failures += 1
        # 4) 格式错抛 ValueError
        try:
            parse_cred_args(["no_colon_here"])
            _ko("缺 : 应该抛 ValueError, 但没抛")
            failures += 1
        except ValueError:
            _ok("缺 : 抛 ValueError (符合预期)")
        # 5) password 含 : (user:pass:source 形式, password 允许含 :)
        cs3 = parse_cred_args(["root:abc:xyz"])
        if len(cs3) == 1 and cs3[0].username == "root" and cs3[0].password == "abc" \
                and cs3[0].source == "xyz":
            _ok("user:pass:source 三段解析正确")
        else:
            _ko(f"三段解析错: {cs3}")
            failures += 1
        # 6) password 含 :: (split 只切 2 次, password 包含完整剩余部分)
        cs4 = parse_cred_args(["root:a:b:c"])
        if cs4 and cs4[0].password == "a" and cs4[0].source == "b:c":
            _ok("多段 source 字段被合并 (root:a:b:c -> source='b:c')")
        else:
            _ko(f"多段 source 解析错: {cs4}")
            failures += 1
    except Exception as e:
        _ko(f"parse_cred_args 抛异常: {type(e).__name__}: {e}")
        failures += 1
    return failures
# === 2. load_creds_from_file 单元测试 ===
def test_load_creds_from_file() -> int:
    """测落盘文件加载; 含 mysql/ssh/redis 多种历史格式 + 宽容匹配."""
    _section("2. load_creds_from_file 落盘文件加载测试")
    failures = 0
    try:
        from brute.tools.credential_pool import load_creds_from_file
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        ) as fh:
            fh.write(
                "# 落盘测试文件\n"
                "192.168.88.66:3306 存在弱口令! 用户名: root | 密码: 666888\n"
                "192.168.88.66:22 ssh hit user:admin password:admin\n"
                "用户名:test 密码:test123\n"
                "garbage line without credentials\n"
                "192.168.88.66 用户名: woniu 密码: woniusales\n"
            )
            tmp_path = fh.name
        try:
            creds = load_creds_from_file(tmp_path)
            cred_pairs = sorted([(c.username, c.password) for c in creds])
            print(f"  -> 解析到 {len(creds)} 条 cred: {cred_pairs}")
            # 期望至少匹配 4 条 (root/666888, admin/admin, test/test123, woniu/woniusales)
            if len(creds) >= 4:
                _ok(f">= 4 条 cred (宽容匹配多种历史格式)")
            else:
                _ko(f"仅 {len(creds)} 条 cred, 期望 >= 4 (宽容匹配失败)")
                failures += 1
            # 期望 root/666888 命中 (mysql 原始格式)
            if any(c.username == "root" and c.password == "666888" for c in creds):
                _ok("mysql 原始格式 -> root/666888 命中")
            else:
                _ko("mysql 原始格式未识别")
                failures += 1
            # 期望 admin/admin (ssh user:/password: 格式)
            if any(c.username == "admin" and c.password == "admin" for c in creds):
                _ok("ssh user:/password: 格式 -> admin/admin 命中")
            else:
                _ko("ssh 格式未识别")
                failures += 1
            # 期望 source 字段 = from-hit:<filename>
            if all(c.source.startswith("from-hit:") for c in creds):
                _ok(f"source 字段统一: {creds[0].source}")
            else:
                _ko(f"source 字段异常: {[c.source for c in creds]}")
                failures += 1
            # 期望 src_line > 0 (行号记录)
            if all(c.src_line > 0 for c in creds):
                _ok(f"src_line 全部 > 0 (e.g. {creds[0].src_line})")
            else:
                _ko(f"src_line 异常: {[c.src_line for c in creds]}")
                failures += 1
        finally:
            os.unlink(tmp_path)
        # 不存在的文件应抛 FileNotFoundError
        try:
            load_creds_from_file("Z:/does/not/exist.txt")
            _ko("不存在文件应抛 FileNotFoundError")
            failures += 1
        except FileNotFoundError:
            _ok("不存在文件抛 FileNotFoundError")
    except Exception as e:
        _ko(f"load_creds_from_file 抛异常: {type(e).__name__}: {e}")
        failures += 1
    return failures
# === 3. CLI dispatch 验证 ===
def test_cli_dispatch() -> int:
    """darkhunter -h + brute-reuse --help + 注册表."""
    _section("3. CLI dispatch 验证")
    failures = 0
    import subprocess
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    # 3.1 darkhunter.py brute -h 出现 brute-reuse (顶层 -h 只显示分类 + 工具数, 不列具体名)
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute", "-h"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=30,
        )
        out = r.stdout + r.stderr
        if "brute-reuse" in out and r.returncode == 0:
            _ok("darkhunter.py brute -h 出现 brute-reuse (注册到 SUB_TOOLS + 顶级菜单可见)")
        else:
            _ko(f"darkhunter.py brute -h 没出现 brute-reuse (exit={r.returncode})")
            failures += 1
    except Exception as e:
        _ko(f"darkhunter.py brute -h 异常: {e}")
        failures += 1
    # 3.2 brute-reuse --help
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute-reuse", "--help"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=30,
        )
        out = r.stdout + r.stderr
        if r.returncode == 0 and "--cred" in out and "--from-hit" in out \
                and "横移" in out:
            _ok(f"brute-reuse --help exit=0 (含 --cred / --from-hit / 中文描述)")
        else:
            _ko(f"brute-reuse --help 失败 exit={r.returncode} (stderr: {r.stderr[-300:]})")
            failures += 1
    except Exception as e:
        _ko(f"brute-reuse --help 异常: {e}")
        failures += 1
    # 3.3 subtool_registry 验证
    try:
        from darkhunter.subtool_registry import SUB_TOOLS
        names = [t.name for t in SUB_TOOLS]
        if "brute-reuse" in names:
            _ok(f"SUB_TOOLS 注册 brute-reuse (总数: {len(names)})")
        else:
            _ko(f"SUB_TOOLS 没找到 brute-reuse: {names}")
            failures += 1
    except Exception as e:
        _ko(f"subtool_registry 异常: {e}")
        failures += 1
    # 3.4 i18n 验证
    try:
        from darkhunter.i18n import t
        desc = t("brute_reuse_desc")
        if "横移" in desc or "lateral" in desc.lower():
            _ok(f"i18n key brute_reuse_desc 渲染: {desc[:60]}")
        else:
            _ko(f"i18n 渲染异常: {desc}")
            failures += 1
    except Exception as e:
        _ko(f"i18n 异常: {e}")
        failures += 1
    return failures
# === 4. 端到端 (88.66 不可达降级) ===
def test_e2e() -> int:
    """对 192.168.88.66 跑端到端; 不可达降级.
    期望 (按方案 §B6):
    - 88.66 可达: 22 / 3306 / 6379 至少 1/3 SUCCESS
    - 88.66 不可达: skip + exit 0 (不算 fail)
    """
    _section("4. 端到端 (88.66 不可达降级)")
    global _E2E_SKIPPED
    failures = 0
    import subprocess
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    # 4.1 先 ping 88.66 看是否可达 (用 socket 超时模拟, 不依赖 ICMP)
    import socket
    reachable = False
    for port in (22, 3306, 6379):
        try:
            with socket.create_connection(("192.168.88.66", port), timeout=2):
                reachable = True
                break
        except (socket.timeout, OSError):
            continue
    if not reachable:
        _skip("192.168.88.66 不可达 -> SKIP e2e (按方案降级, 不算 fail)")
        _E2E_SKIPPED = True
        return failures
    # 4.2 88.66 可达, 跑横移
    _ok("192.168.88.66 至少 1 端口可达, 跑 e2e")
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute-reuse",
             "--cred", "root:666888",
             "--target", "192.168.88.66",
             "--ports", "22,3306,6379",
             "--timeout", "3"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=60,
        )
        out = r.stdout + r.stderr
        success_count = out.count("存在弱口令") + out.count("hit (")
        print(f"  -> exit={r.returncode}, stdout={len(r.stdout)} 字符, "
              f"命中关键字次数={success_count}")
        if r.returncode == 0 and success_count >= 1:
            _ok(f"e2e 命中 (凭据 root/666888 横移到 88.66 的 {success_count} 个服务)")
        elif r.returncode == 0:
            _skip("e2e 跑通但无命中 (凭据或服务对不上, 不算 fail)")
        else:
            _ko(f"e2e 异常 exit={r.returncode} (stderr: {r.stderr[-300:]})")
            failures += 1
    except subprocess.TimeoutExpired:
        _ko("e2e 超时 (60s)")
        failures += 1
    except Exception as e:
        _ko(f"e2e 异常: {e}")
        failures += 1
    return failures
# === 5. 退出码 / 错误处理 ===
def test_exit_codes() -> int:
    """测退出码: 参数错 -> 2, 无凭据 -> 2."""
    _section("5. 退出码 / 错误处理")
    failures = 0
    import subprocess
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    # 5.1 缺 --target 应 exit 2
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute-reuse",
             "--cred", "root:666888"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=10,
        )
        if r.returncode == 2:
            _ok(f"缺 --target -> exit 2")
        else:
            _ko(f"缺 --target exit={r.returncode} (期望 2)")
            failures += 1
    except Exception as e:
        _ko(f"缺 --target 测试异常: {e}")
        failures += 1
    # 5.2 缺凭据 (有 --target 但无 --cred/--from-hit) 应 exit 2
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute-reuse",
             "--target", "127.0.0.1"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=10,
        )
        if r.returncode == 2:
            _ok(f"缺凭据 -> exit 2")
        else:
            _ko(f"缺凭据 exit={r.returncode} (期望 2)")
            failures += 1
    except Exception as e:
        _ko(f"缺凭据测试异常: {e}")
        failures += 1
    # 5.3 错误格式 --cred 应 exit 2
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute-reuse",
             "--cred", "no_colon_here",
             "--target", "127.0.0.1"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=10,
        )
        if r.returncode == 2:
            _ok(f"--cred 格式错 -> exit 2")
        else:
            _ko(f"--cred 格式错 exit={r.returncode} (期望 2)")
            failures += 1
    except Exception as e:
        _ko(f"--cred 格式错测试异常: {e}")
        failures += 1
    # 5.4 已知不存在的 --from-hit 文件应 exit 2
    try:
        r = subprocess.run(
            [sys.executable, "darkhunter.py", "brute-reuse",
             "--from-hit", "Z:/does/not/exist.txt",
             "--target", "127.0.0.1"],
            cwd=_PROJECT_ROOT, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=10,
        )
        if r.returncode == 2:
            _ok(f"--from-hit 不存在 -> exit 2")
        else:
            _ko(f"--from-hit 不存在 exit={r.returncode} (期望 2)")
            failures += 1
    except Exception as e:
        _ko(f"--from-hit 测试异常: {e}")
        failures += 1
    return failures
def main() -> int:
    """Run all 5 verify groups.

    :return: 0 PASS, 1 FAIL, 2 SKIP (real target unavailable).
    """
    global _E2E_SKIPPED
    _E2E_SKIPPED = False
    print("=" * 60)
    print("  brute-reuse verify suite")
    print(f"  time: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  cwd: {os.getcwd()}")
    print("=" * 60)
    f1 = test_parse_cred_args()
    f2 = test_load_creds_from_file()
    f3 = test_cli_dispatch()
    f4 = test_e2e()
    f5 = test_exit_codes()
    total = f1 + f2 + f3 + f4 + f5
    _section("总结")
    print(f"  parse_cred_args     : {f1} fail")
    print(f"  load_creds_from_file: {f2} fail")
    print(f"  cli_dispatch        : {f3} fail")
    print(f"  e2e (88.66 降级)    : {f4} fail")
    print(f"  exit_codes          : {f5} fail")
    print(f"  ----------------------------------------")
    print(f"  TOTAL               : {total} fail")
    if total == 0 and _E2E_SKIPPED:
        print()
        print(f"  {SKIP} core checks pass; e2e target unavailable")
        return 2
    if total == 0:
        print()
        print(f"  {PASS} ALL PASS")
        return 0
    print()
    print(f"  {FAIL} {total} 个 case 失败")
    return 1
def test_verify_brute_reuse() -> None:
    """Pytest entry: assert direct-run main contract."""
    rc = main()
    if rc == 2:
        import pytest
        pytest.skip("brute-reuse e2e target unavailable")
    assert rc == 0


if __name__ == "__main__":
    sys.exit(main())
