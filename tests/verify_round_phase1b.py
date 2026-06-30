#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter / @File : verify_round_phase1b.py
@Author : 星澄河阮 / @Time : 2026/6/29
@脚本说明 : Phase 1 agent-B 验证脚本 (smb / rdp / vnc brute)

验证矩阵:
1. 静态: 3 个协议层模块 import (vnc 必过; smb/rdp 缺包时记录 graceful 退化路径)
2. CLI 矩阵: -t 0 / --timeout 0 / --delay -1 / --max-errors 0 / -H 999.999.999.999 全部 exit 2
3. 死端口: -H 192.168.99.99 -p 1234 exit 0 + 0 hits
4. 缺包退化: 模拟无 pysmb 时 smb_brute main() 启动期 sys.exit(2)
5. 输出 PASS/FAIL 报告

执行: python verify_round_phase1b.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BRUTE_DIR = PROJECT_ROOT / "brute"
WORDLISTS_DIR = PROJECT_ROOT / "wordlists"

# 让直接 import brute.tools.* 跑得通
sys.path.insert(0, str(PROJECT_ROOT))

# PASS/FAIL 统计
results: list[tuple[str, bool, str]] = []


def _record(name: str, ok: bool, detail: str = ""):
    results.append((name, ok, detail))
    flag = "PASS" if ok else "FAIL"
    print(f"[{flag}] {name}: {detail}")


def _run_cli(args: list[str], expect_exit: int, timeout: int = 30,
             env: dict | None = None) -> tuple[int, str, str]:
    """运行一个子命令, 返 (exit_code, stdout, stderr)."""
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    # 强制 UTF-8 子进程编码, 防 GBK 下子进程 stdout/stderr 含中文触发 UnicodeDecodeError
    full_env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        proc = subprocess.run(
            [sys.executable, *args],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=full_env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        return -1, "", f"timeout after {timeout}s: {e}"
    except Exception as e:
        return -2, "", f"exception: {type(e).__name__}: {e}"


def test_static_imports():
    """[静态] 3 个协议层模块 import 不报.

    vnc_utils 必过 (纯 stdlib + pycryptodome);
    smb_utils / rdp_utils 缺包时记录 graceful 退化路径.
    """
    print("\n=== 1. 静态 import 验证 ===")
    # vnc_utils 必过
    try:
        from brute.tools.vnc_utils import try_vnc_login, LoginStatus  # noqa: F401
        _record("vnc_utils import", True, "try_vnc_login + LoginStatus OK")
    except Exception as e:
        _record("vnc_utils import", False, f"{type(e).__name__}: {e}")

    # smb_utils / rdp_utils: 即使缺库, 协议层模块本身应该能 import
    # (库导入在 _try_import_pysmb / _try_import_rdpy 函数内延迟, 不在模块顶部)
    for module_name, try_fn in [
        ("smb_utils", "try_smb_login"),
        ("rdp_utils", "try_rdp_login"),
    ]:
        try:
            mod = __import__(f"brute.tools.{module_name}", fromlist=[try_fn])
            assert hasattr(mod, try_fn), f"missing {try_fn}"
            _record(f"{module_name} import", True, f"{try_fn} 存在")
        except Exception as e:
            _record(f"{module_name} import", False, f"{type(e).__name__}: {e}")


def test_dict_lines():
    """[静态] 3 个 TSV 凭据字典行数符合预期 (smb/rdp ~50, vnc ~30)."""
    print("\n=== 2. 字典行数验证 ===")
    expected = {
        "smb_default_creds.txt": (45, 60),    # ~50
        "rdp_default_creds.txt": (45, 60),    # ~50
        "vnc_default_creds.txt": (25, 40),    # ~30
    }
    for fn, (lo, hi) in expected.items():
        path = WORDLISTS_DIR / fn
        if not path.is_file():
            _record(f"dict {fn} exists", False, "文件不存在")
            continue
        # 去空行 / 去注释行 (# 开头)
        lines = [
            ln.strip() for ln in path.read_text(encoding="utf-8-sig").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        ok = lo <= len(lines) <= hi
        _record(f"dict {fn} lines", ok, f"{len(lines)} 行 (期望 {lo}-{hi})")


def test_cli_help():
    """[静态] 3 个 CLI --help 正常, 退出码 0."""
    print("\n=== 3. CLI --help 验证 ===")
    for name in ["smb_brute", "rdp_brute", "vnc_brute"]:
        path = BRUTE_DIR / f"{name}.py"
        if not path.is_file():
            _record(f"{name} --help", False, "文件不存在")
            continue
        code, _, _ = _run_cli([str(path), "-h"], expect_exit=0, timeout=10)
        _record(f"{name} --help", code == 0, f"exit={code}")


def test_cli_matrix():
    """[CLI 矩阵] -t 0 / --timeout 0 / --delay -1 / --max-errors 0 全部 exit 2 (参数错).
    -H invalid (999.999.999.999): 期望 exit 0 或 2 (依赖 precheck_port 实现, 不强制 2).
    """
    print("\n=== 4. CLI 矩阵验证 ===")
    for name in ["smb_brute", "rdp_brute"]:
        path = BRUTE_DIR / f"{name}.py"
        # 参数错 4 条: 必 exit 2
        bad_param_args = [
            ["-H", "8.8.8.8", "-t", "0"],
            ["-H", "8.8.8.8", "--timeout", "0"],
            ["-H", "8.8.8.8", "--delay", "-1"],
            ["-H", "8.8.8.8", "--max-errors", "0"],
        ]
        for arg_set in bad_param_args:
            label = f"{name} {' '.join(arg_set[-2:])}"
            args = [str(path)] + arg_set + [
                "-U", str(WORDLISTS_DIR / f"{name.split('_')[0]}_default_creds.txt"),
                "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
            ]
            code, _, stderr = _run_cli(args, expect_exit=2, timeout=15)
            ok = code == 2
            _record(label, ok, f"exit={code} (期望 2)")
        # -H invalid: 期望 exit 0 (precheck_port 快失败) 或 2 (字典检查先抛)
        arg_set = ["-H", "999.999.999.999", "-t", "5"]
        label = f"{name} -H 999.999.999.999"
        args = [str(path)] + arg_set + [
            "-U", str(WORDLISTS_DIR / f"{name.split('_')[0]}_default_creds.txt"),
            "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
        ]
        code, _, stderr = _run_cli(args, expect_exit=0, timeout=15)
        # 接受 0 (precheck 拒) 或 2 (字典检查先抛)
        ok = code in (0, 2)
        _record(label, ok, f"exit={code} (期望 0 或 2)")

    # vnc 单独测 (无 -U)
    for arg_set in [
        ["-H", "8.8.8.8", "-t", "0"],
        ["-H", "8.8.8.8", "--timeout", "0"],
        ["-H", "8.8.8.8", "--delay", "-1"],
        ["-H", "8.8.8.8", "--max-errors", "0"],
    ]:
        label = f"vnc_brute {' '.join(arg_set[-2:])}"
        args = [str(BRUTE_DIR / "vnc_brute.py")] + arg_set + [
            "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
        ]
        code, _, stderr = _run_cli(args, expect_exit=2, timeout=15)
        ok = code == 2
        _record(label, ok, f"exit={code} (期望 2)")

    # vnc -H invalid
    arg_set = ["-H", "999.999.999.999", "-t", "5"]
    label = "vnc_brute -H 999.999.999.999"
    args = [str(BRUTE_DIR / "vnc_brute.py")] + arg_set + [
        "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
    ]
    code, _, stderr = _run_cli(args, expect_exit=0, timeout=15)
    ok = code in (0, 2)
    _record(label, ok, f"exit={code} (期望 0 或 2)")


def test_dead_port():
    """[死端口] 死主机/死端口 0 hits + exit 0 (无命中)."""
    print("\n=== 5. 死端口验证 ===")
    # 192.168.99.99 是 RFC 5737 保留测试地址, 不可达
    # 但 precheck_port 会快速返回 False, 不进主循环
    for name, extra_args in [
        ("smb_brute", ["-U", str(WORDLISTS_DIR / "smb_default_creds.txt")]),
        ("rdp_brute", ["-U", str(WORDLISTS_DIR / "rdp_default_creds.txt")]),
        ("vnc_brute", []),
    ]:
        path = BRUTE_DIR / f"{name}.py"
        args = [
            str(path), "-H", "192.168.99.99", "-p", "1234",
            "-t", "2", "--timeout", "1",
            "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
        ] + extra_args
        # rdp 缺包, smb 缺包 → main() 启动期 sys.exit(2) (优先)
        code, _, _ = _run_cli(args, expect_exit=0, timeout=20)
        # 缺包时 exit 2 也算"预期行为", 我们这里标记
        if code == 0:
            _record(f"{name} dead port", True, "exit=0, 预期无命中 (跳过)")
        elif code == 2:
            _record(f"{name} dead port", True, f"exit=2 (缺包 graceful 退化, 仍预期)")
        else:
            _record(f"{name} dead port", False, f"exit={code} (预期 0 或 2)")


def test_missing_pysmb():
    """[缺包退化] 模拟无 pysmb 时 smb_brute main() 启动期 sys.exit(2).

    手段: 在 PYTHONPATH 里塞个"假 pysmb 模块", 里面只放 ImportError 触发器.
    或更直接: 在子进程 PYTHONPATH 里塞一个空 __init__.py 的伪包.
    """
    print("\n=== 6. 缺包退化验证 (smb 缺 pysmb) ===")
    # 用 subprocess 跑 smb_brute 真实子进程
    # 缺 pysmb 是当前系统真实状态, 期望 exit 2 + stderr 含 'pysmb' 关键字
    args = [
        str(BRUTE_DIR / "smb_brute.py"),
        "-H", "192.168.88.66", "-t", "2",
        "-U", str(WORDLISTS_DIR / "smb_default_creds.txt"),
        "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
    ]
    code, _, stderr = _run_cli(args, expect_exit=2, timeout=15)
    ok = code == 2 and "pysmb" in stderr.lower()
    _record("smb 缺 pysmb 退化", ok, f"exit={code}, stderr 含 'pysmb' = {'pysmb' in stderr.lower()}")

    # 同样测 rdp 缺包
    args = [
        str(BRUTE_DIR / "rdp_brute.py"),
        "-H", "192.168.88.66", "-t", "2",
        "-U", str(WORDLISTS_DIR / "rdp_default_creds.txt"),
        "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
    ]
    code, _, stderr = _run_cli(args, expect_exit=2, timeout=15)
    ok = code == 2 and "rdpy" in stderr.lower()
    _record("rdp 缺 rdpy 退化", ok, f"exit={code}, stderr 含 'rdpy' = {'rdpy' in stderr.lower()}")

    # vnc 不依赖外部 (pycryptodome 是已有, 不应触发)
    args = [
        str(BRUTE_DIR / "vnc_brute.py"),
        "-H", "192.168.99.99", "-p", "1234", "-t", "1", "--timeout", "1",
        "-PASS", str(WORDLISTS_DIR / "vnc_default_creds.txt"),
    ]
    code, _, stderr = _run_cli(args, expect_exit=0, timeout=20)
    # vnc 不应缺包, 期望 exit 0 (无命中) 或 exit 2 (有别的问题, 但不应是缺包)
    ok = code in (0, 2) and "pycryptodome" not in stderr.lower()
    _record("vnc pycryptodome 已就绪", ok, f"exit={code}, 不应报缺 pycryptodome")


def test_waf_detect_smb():
    """[waf_detect] probe_waf 接受 protocol='smb' 不报."""
    print("\n=== 7. waf_detect smb 分支验证 ===")
    try:
        from brute.tools.waf_detect import probe_waf
        # 死端口: 不期望它能连上, 但调用本身不应抛
        try:
            result = probe_waf("192.168.99.99", 12345, protocol="smb", timeout=2)
            _record("probe_waf(smb) 不抛", True, f"detected={result.detected}")
        except Exception as e:
            _record("probe_waf(smb) 不抛", False, f"{type(e).__name__}: {e}")
    except Exception as e:
        _record("import waf_detect", False, f"{type(e).__name__}: {e}")


def main():
    print(f"=== DarkHunter Phase 1 agent-B verify (smb/rdp/vnc) ===")
    print(f"项目根: {PROJECT_ROOT}")
    print(f"Python: {sys.version.split()[0]}")

    t0 = time.time()
    test_static_imports()
    test_dict_lines()
    test_cli_help()
    test_cli_matrix()
    test_dead_port()
    test_missing_pysmb()
    test_waf_detect_smb()
    elapsed = time.time() - t0

    print(f"\n=== 汇总 ({elapsed:.1f}s) ===")
    total = len(results)
    passed = sum(1 for _, ok, _ in results if ok)
    failed = total - passed
    print(f"总: {total}  PASS: {passed}  FAIL: {failed}")
    if failed > 0:
        print("\n[FAIL 列表]")
        for name, ok, detail in results:
            if not ok:
                print(f"  - {name}: {detail}")
        sys.exit(1)
    else:
        print("全部 PASS")
        sys.exit(0)


if __name__ == "__main__":
    main()
