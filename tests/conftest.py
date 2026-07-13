"""@Project : DarkHunter
@File    : tests/conftest.py
@脚本说明: pytest 全局 fixtures — 跨平台项目根 + darkhunter CLI runner + 字典路径 +
编码兜底 + 可选依赖 / 路径 / 靶场存活检测。

设计目标 (v2.3.1 codereview 调优):
- 跨 Linux / Windows: 硬编码 D:\\Woniu\\DarkHunter 全部消除, 改 __file__ 推导
- PowerShell GBK 兜底: stdout/stderr reconfigure utf-8 (errors='replace')
- darkhunter_cli: 返回 list 形式 (适配 subprocess.run list API), 跟 proxy1 范式对齐
- 显式 fixture 文档 (docstring 必备)
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def pytest_configure(config):  # Pytest-#21 fix: 顶层 hook 统一 UTF-8
    """pytest 启动时立即重配 stdout/stderr 为 UTF-8 (Win GBK 兜底).

    errors='replace' 防 print 时 UnicodeEncodeError 静默崩溃.
    Python < 3.7 无 reconfigure, 走 try/except 退化.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 — 编码重配失败时静默 (CI 已有 PYTHONIOENCODING 兜底)
            pass


@pytest.fixture(scope="session")
def project_root() -> Path:
    """DarkHunter 项目根目录 — 用 __file__ 推导, 跨 Linux/Windows 都对 (P1-1 落地约束).

    :return: Path 指到含 pyproject.toml / brute/ / recon/ 的目录.
    """
    return PROJECT_ROOT


@pytest.fixture(scope="session")
def darkhunter_cli() -> list:
    """darkhunter 子工具 dispatch 入口 — 返回 list 给 subprocess.run 直接 * 解包.

    用法:
        rc, out, err = subprocess.run(darkhunter_cli + ["scan-host", "-h"], ...)

    Pytest-#1 fix: 返回 list 形式 (subprocess.run list API), 避免 verify 端 +arg 拼接.
    C-002 fix (v3.0): 实际入口是顶层 ``darkhunter.py`` (pyproject ``py-modules=["darkhunter"]``,
    console_script ``darkhunter = "darkhunter:main"``), 不是 ``python -m darkhunter`` —
    后者命中 ``darkhunter/`` 子包, 无 ``__main__.py`` 会报 ``No module named darkhunter.__main__``.
    用项目根的 ``darkhunter.py`` 路径, 跨 Linux/Windows 都对.

    :return: list 形式 ["<python>", "<project_root>/darkhunter.py"] 适配 subprocess.run list API.
    """
    return [sys.executable, str(PROJECT_ROOT / "darkhunter.py")]


@pytest.fixture(scope="session")
def wordlists_dir() -> Path:
    """wordlists/ 目录 — 凭据 / 字典 / 子域 / UA 等."""
    return PROJECT_ROOT / "wordlists"


@pytest.fixture
def tmp_results_dir(tmp_path) -> Path:
    """隔离每个 test 的 results/ 目录 — 避免互相污染 + 不污染用户真实 results/.

    :param tmp_path: pytest 内置 tmp_path fixture (per-test 隔离).
    :return: 已创建的 results 子目录 Path.
    """
    d = tmp_path / "results"
    d.mkdir()
    return d


@pytest.fixture
def gbk_safe_stdout():
    """force 立即 reconfigure stdout/stderr utf-8 (per-test 兜底).

    pytest_configure 已 session 级做一次, 此 fixture 留给极少数 test
    需要在 case 中途强刷 (e.g. capture stdout 切回前).
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass


@pytest.fixture(scope="session")
def nuclei_bin() -> str | None:
    """nuclei 二进制可用 fixture — 返回路径 或 None (供 verify_round_nuclei* 判定).

    Pytest-#1 fix: 保留 nuclei_bin fixture (Nuclei-#40 已建立) — 路径检测改跨平台,
    不再硬编码 D:\\Tools\\Attack\\nuclei.exe, 走 env var + shutil.which.
    """
    env_path = os.environ.get("DARKHUNTER_NUCLEI_BIN")
    if env_path and Path(env_path).is_file():
        return env_path
    found = shutil.which("nuclei")
    return found if found else None


@pytest.fixture
def nuclei_available(nuclei_bin) -> bool:
    """nuclei_available bool — 动态项直接 pytest.skip 当 nuclei 缺失."""
    if not nuclei_bin:
        pytest.skip("nuclei 二进制缺失 (本机/CI 跳过 nuclei 动态 verify)")
    return True


@pytest.fixture(scope="session")
def vulinbox_alive() -> bool:
    """Vulinbox 靶场是否在线 — 127.0.0.1:9909/ 返 200.

    Pytest-#31 fix: 提供 fixture 供 verify_web_vuln_vulinbox 直接 skipif.

    :return: bool — True 在线, False 不在线 (test 应 skipif).
    """
    try:
        import urllib3
        http = urllib3.PoolManager(timeout=3)
        r = http.request("GET", "http://127.0.0.1:9909/", retries=False)
        return r.status == 200
    except Exception:  # noqa: BLE001 — 网络探测一律 fallback False
        return False


@pytest.fixture
def skipif_no_scapy():
    """scapy 未装 → pytest.skip; 已装 → no-op (让 case 直接 PASS).

    用法:
        def test_x():
            skipif_no_scapy()
            ...
    """
    try:
        import scapy  # noqa: F401
    except ImportError:
        pytest.skip("scapy not installed (pip install scapy>=2.5)")


@pytest.fixture
def skipif_no_pysmb():
    """pysmb 未装 → pytest.skip (smb_brute 类测试需要).

    用法:
        def test_x():
            skipif_no_pysmb()
            ...
    """
    try:
        import pysmb  # noqa: F401
    except ImportError:
        pytest.skip("pysmb not installed (optional for smb brute)")


@pytest.fixture(scope="session")
def target_88_66_alive() -> bool:
    """192.168.88.66 真实靶机是否在线 — 3/3 端口 (ssh/mysql/redis) 通则 yield.

    v3.0.1.x Chain-#1/#2 e2e verify 用: 88.66 是项目长期基线靶机 (192.168.88.66,
    内网 88 网段 88.66 是 v1.0.0 ~ v3.0.1 期间所有 verify_round_* 反复打的目标,
    已知基线: MySQL root/root + Redis default/666888 + SSH 禁 root).

    跟 vulinbox_alive 范式一致: 不可达直接 pytest.skip, CI 不挂.

    :return: bool — True 在线, False 不在线 (test 应 skipif).
    """
    target_host = "192.168.88.66"
    target_ports = [(22, "ssh"), (3306, "mysql"), (6379, "redis")]
    try:
        import socket
        alive = 0
        for port, _name in target_ports:
            try:
                with socket.create_connection((target_host, port), timeout=2):
                    alive += 1
            except (OSError, socket.timeout):
                pass
        return alive >= 2  # 3/3 全通最理想, 2/3 算可用 (某服务可能临时挂)
    except Exception:  # noqa: BLE001 — 网络探测一律 fallback False
        return False