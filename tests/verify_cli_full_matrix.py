#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_cli_full_matrix.py
@脚本说明: CLI 全功能矩阵统一验收入口.

设计要点:
    - 复用 ``pyproject.toml`` + ``darkhunter.subtool_registry.SUB_TOOLS`` 作为
      单一真相源, 先做 L0 静态一致性, 再按 ``--level`` 跑 help/smoke/e2e.
    - 本地 smoke 优先走 stdlib mock server / ``--dry-run`` / ``--generate-only`` /
      参数错误契约, 尽量不依赖真实靶机或外部二进制.
    - 真实靶机层只在目标可达时执行; 不可达或外部依赖缺失统一返回 ``2 SKIP``.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import importlib
import importlib.util
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # 项目根目录.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from darkhunter.subtool_registry import SUB_TOOLS  # noqa: E402

PASS = "PASS"  # 单项通过.
FAIL = "FAIL"  # 单项失败.
SKIP = "SKIP"  # 环境缺失或目标不可达.

TARGET_HOST = "192.168.88.66"  # 真实靶机主机.
TARGET_MYSQL_PORT = 3306  # MySQL 默认端口.
TARGET_REDIS_PORT = 6379  # Redis 默认端口.
TARGET_SSH_PORT = 22  # SSH 默认端口.


def _print_section(title: str) -> None:
    """打印分节标题.

    :param title: 分节标题.
    :return: None.
    """
    print()
    print("=" * 72)
    print(f"  {title}")
    print("=" * 72)


def _marker(status: str) -> str:
    """状态到打印前缀的映射.

    :param status: ``PASS`` / ``FAIL`` / ``SKIP``.
    :return: 输出前缀.
    """
    if status == PASS:
        return "[+]"
    if status == FAIL:
        return "[-]"
    return "[~]"


def _record(results: List[Tuple[str, str, str, str]],
            tool: str,
            level: str,
            status: str,
            detail: str) -> None:
    """记录并打印单项结果.

    :param results: 结果列表.
    :param tool: CLI 名称.
    :param level: 验收层级.
    :param status: ``PASS`` / ``FAIL`` / ``SKIP``.
    :param detail: 明细描述.
    :return: None.
    """
    results.append((tool, level, status, detail))
    print(f"  {_marker(status)} [{level}] {tool}: {detail}")


def _base_env() -> Dict[str, str]:
    """构造统一子进程环境变量.

    :return: 带 UTF-8/NO_COLOR 的环境变量副本.
    """
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    return env


def _run_cmd(args: Sequence[str],
             timeout: float = 30.0,
             cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    """运行子进程命令并抓取输出.

    :param args: 命令参数列表.
    :param timeout: 超时时间(秒).
    :param cwd: 工作目录.
    :return: ``subprocess.CompletedProcess``.
    """
    return subprocess.run(
        list(args),
        cwd=str(cwd or PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=_base_env(),
    )


def _run_tool(tool: str,
              tool_args: Sequence[str],
              timeout: float = 30.0) -> subprocess.CompletedProcess:
    """通过顶层 ``darkhunter.py`` 调用子工具.

    :param tool: 子工具名.
    :param tool_args: 透传参数.
    :param timeout: 超时时间(秒).
    :return: 子进程结果.
    """
    return _run_cmd([sys.executable, "darkhunter.py", tool, *tool_args], timeout=timeout)


def _combined_output(result: subprocess.CompletedProcess) -> str:
    """拼接 stdout/stderr 便于断言.

    :param result: 子进程结果.
    :return: stdout + stderr.
    """
    return (result.stdout or "") + (result.stderr or "")


def _parse_project_scripts() -> Dict[str, str]:
    """从 ``pyproject.toml`` 解析 ``[project.scripts]``.

    Python 3.8 无 ``tomllib``, 这里按本仓库简单 K/V 语法做最小解析.

    :return: ``{script_name: module_path:callable}``.
    """
    text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    inside = False
    scripts: Dict[str, str] = {}
    line_re = re.compile(r'^\s*([A-Za-z0-9._-]+)\s*=\s*"([^"]+)"\s*$')
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if line.strip() == "[project.scripts]":
            inside = True
            continue
        if inside and line.startswith("["):
            break
        if not inside:
            continue
        match = line_re.match(line)
        if match:
            scripts[match.group(1)] = match.group(2)
    return scripts


def _selected_tools(group: str) -> List[object]:
    """按 group 过滤子工具.

    :param group: ``all`` / ``recon`` / ``brute``.
    :return: 过滤后的 ``SUB_TOOLS`` 列表.
    """
    if group == "all":
        return list(SUB_TOOLS)
    return [tool for tool in SUB_TOOLS if tool.category == group]


def _has_module(module_name: str) -> bool:
    """判断某 Python 模块是否可导入.

    :param module_name: 模块名.
    :return: True 表示存在.
    """
    return importlib.util.find_spec(module_name) is not None


def _is_windows_admin() -> bool:
    """判断当前 Windows 进程是否管理员.

    :return: True 表示管理员权限.
    """
    if os.name != "nt":
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid and geteuid() == 0)
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _socket_reachable(host: str, port: int, timeout: float = 1.5) -> bool:
    """TCP 可达性快速探测.

    :param host: 目标主机.
    :param port: 目标端口.
    :param timeout: 超时(秒).
    :return: True 表示连通.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _have_real_target() -> bool:
    """判断 88.66 关键端口是否至少一个可达.

    :return: True 表示可达.
    """
    for port in (TARGET_SSH_PORT, TARGET_MYSQL_PORT, TARGET_REDIS_PORT):
        if _socket_reachable(TARGET_HOST, port):
            return True
    return False


def _find_nuclei_binary() -> Optional[str]:
    """定位 nuclei 二进制.

    :return: 二进制路径; 未找到时返回 None.
    """
    candidates = [
        os.environ.get("DARKHUNTER_NUCLEI_BIN"),
        r"D:\Tools\Attack\nuclei.exe",
        shutil.which("nuclei"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


class _QuietTCPHandler(socketserver.BaseRequestHandler):
    """本地 TCP smoke server 处理器."""

    def handle(self) -> None:
        """接收 1 次连接并回一个简短 banner.

        :return: None.
        """
        try:
            self.request.sendall(b"DarkHunter smoke tcp\n")
        except OSError:
            pass


class _QuietUDPHandler(socketserver.BaseRequestHandler):
    """本地 UDP smoke server 处理器."""

    def handle(self) -> None:
        """响应 1 个 UDP 数据包.

        :return: None.
        """
        try:
            data, sock = self.request
            sock.sendto(b"DarkHunter smoke udp\n", self.client_address)
        except OSError:
            pass


class _StaticHandler(SimpleHTTPRequestHandler):
    """静态文件 HTTP smoke server 处理器."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        """静默标准访问日志.

        :param format: 原始格式字符串.
        :param args: 格式参数.
        :return: None.
        """
        return


class _LoginHandler(BaseHTTPRequestHandler):
    """Web 爆破 smoke 用的简易登录页."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        """静默标准访问日志.

        :param format: 原始格式字符串.
        :param args: 格式参数.
        :return: None.
        """
        return

    def do_GET(self) -> None:
        """返回简易登录页.

        :return: None.
        """
        body = b"<html><body>login form</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        """校验账号密码并返回固定响应.

        :return: None.
        """
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        pairs = {}
        for piece in raw.split("&"):
            if "=" not in piece:
                continue
            key, value = piece.split("=", 1)
            pairs[key] = value
        if pairs.get("username") == "admin" and pairs.get("password") == "admin":
            body = b"ok=1"
        else:
            body = b"denied=1"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def _tcp_server() -> Iterator[int]:
    """启动本地 TCP server.

    :yield: 监听端口.
    """
    server = socketserver.TCPServer(("127.0.0.1", 0), _QuietTCPHandler)
    server.allow_reuse_address = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def _udp_server() -> Iterator[int]:
    """启动本地 UDP server.

    :yield: 监听端口.
    """
    server = socketserver.UDPServer(("127.0.0.1", 0), _QuietUDPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def _static_http_server(directory: Path) -> Iterator[int]:
    """启动静态 HTTP server.

    :param directory: 站点根目录.
    :yield: 监听端口.
    """
    handler = lambda *args, **kwargs: _StaticHandler(*args, directory=str(directory), **kwargs)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def _login_http_server() -> Iterator[int]:
    """启动登录 mock HTTP server.

    :yield: 监听端口.
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


def _check_l0(results: List[Tuple[str, str, str, str]],
              selected_tools: Sequence[object],
              group: str) -> None:
    """运行 L0 静态一致性检查.

    :param results: 结果列表.
    :param selected_tools: 当前选中的子工具.
    :param group: 工具分组.
    :return: None.
    """
    scripts = _parse_project_scripts()
    expected_count = len(SUB_TOOLS) + 2
    actual_count = len(scripts)
    status = PASS if actual_count == expected_count else FAIL
    _record(
        results,
        "pyproject",
        "L0",
        status,
        f"[project.scripts] count={actual_count}, expected={expected_count}",
    )

    for tool in selected_tools:
        target = scripts.get(tool.name)
        expected = f"{tool.module}:main"
        if target != expected:
            _record(
                results,
                tool.name,
                "L0",
                FAIL,
                f"script target mismatch: {target!r} != {expected!r}",
            )
            continue
        try:
            module = importlib.import_module(tool.module)
        except Exception as e:
            _record(
                results,
                tool.name,
                "L0",
                FAIL,
                f"import failed: {type(e).__name__}: {e}",
            )
            continue
        main_func = getattr(module, "main", None)
        if not callable(main_func):
            _record(results, tool.name, "L0", FAIL, "callable main() missing")
            continue
        _record(results, tool.name, "L0", PASS, f"{expected} import OK")

    if group == "all":
        readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
        status = PASS if "28 个子工具" in readme else FAIL
        _record(results, "README", "L0", status, "README 子工具数量描述校验")


def _check_help(results: List[Tuple[str, str, str, str]],
                selected_tools: Sequence[object],
                group: str,
                require_console_scripts: bool) -> None:
    """运行 L1 help contract.

    :param results: 结果列表.
    :param selected_tools: 当前选中的子工具.
    :param group: 工具分组.
    :param require_console_scripts: 是否强制检查 console_script.
    :return: None.
    """
    top_args = ["--help"] if group == "all" else [group, "--help"]
    top = _run_cmd([sys.executable, "darkhunter.py", *top_args], timeout=20)
    top_name = "darkhunter" if group == "all" else f"darkhunter:{group}"
    top_status = PASS if top.returncode == 0 else FAIL
    _record(results, top_name, "L1", top_status, f"dispatcher help rc={top.returncode}")

    for tool in selected_tools:
        via_dispatch = _run_tool(tool.name, ["--help"], timeout=20)
        if via_dispatch.returncode == 0:
            _record(results, tool.name, "L1", PASS, "darkhunter.py <tool> --help rc=0")
        else:
            _record(
                results,
                tool.name,
                "L1",
                FAIL,
                f"dispatch help rc={via_dispatch.returncode}: {_combined_output(via_dispatch)[:160]}",
            )
            continue

        via_module = _run_cmd([sys.executable, "-m", tool.module, "--help"], timeout=20)
        if via_module.returncode == 0:
            _record(results, tool.name, "L1", PASS, f"python -m {tool.module} --help rc=0")
        else:
            _record(
                results,
                tool.name,
                "L1",
                FAIL,
                f"module help rc={via_module.returncode}: {_combined_output(via_module)[:160]}",
            )

        if require_console_scripts:
            script_path = shutil.which(tool.name)
            if not script_path:
                _record(results, tool.name, "L1", FAIL, "console_script missing on PATH")
                continue
            via_script = _run_cmd([tool.name, "--help"], timeout=20)
            status = PASS if via_script.returncode == 0 else FAIL
            _record(
                results,
                tool.name,
                "L1",
                status,
                f"console_script rc={via_script.returncode} path={script_path}",
            )


def _smoke_invalid_flag(tool: str) -> Tuple[str, str]:
    """通用 smoke: 非法 flag 契约必须 exit 2.

    :param tool: 子工具名.
    :return: ``(status, detail)``.
    """
    result = _run_tool(tool, ["--definitely-invalid-flag"], timeout=15)
    output = _combined_output(result).lower()
    if result.returncode == 2 and ("usage:" in output or "error" in output):
        return PASS, "unknown-flag contract rc=2"
    return FAIL, f"expected rc=2 on invalid flag, got {result.returncode}"


def _smoke_scan_host() -> Tuple[str, str]:
    """scan-host 本地 TCP 探测 smoke."""
    with _tcp_server() as port:
        result = _run_tool(
            "scan-host",
            ["-H", "127.0.0.1", "--probe", "tcp", "--tcp-ports", str(port), "-t", "1", "--timeout", "1"],
            timeout=20,
        )
    if result.returncode == 0:
        return PASS, "localhost tcp probe rc=0"
    return FAIL, f"localhost tcp probe rc={result.returncode}"


def _smoke_scan_port() -> Tuple[str, str]:
    """scan-port 本地端口 smoke."""
    with _tcp_server() as port:
        result = _run_tool(
            "scan-port",
            ["-H", "127.0.0.1", "-p", str(port), "--timeout", "1"],
            timeout=20,
        )
    if result.returncode == 0:
        return PASS, f"localhost port {port} rc=0"
    return FAIL, f"localhost port rc={result.returncode}"


def _smoke_scan_dir() -> Tuple[str, str]:
    """scan-dir 本地 HTTP 目录扫描 smoke."""
    with tempfile.TemporaryDirectory(prefix="dh_scan_dir_") as tmpdir:
        root = Path(tmpdir)
        (root / "index.html").write_text("DarkHunter scan-dir smoke", encoding="utf-8")
        wordlist = root / "wordlist.txt"
        wordlist.write_text("/\n/missing\n", encoding="utf-8")
        with _static_http_server(root) as port:
            result = _run_tool(
                "scan-dir",
                ["-H", "127.0.0.1", "-p", str(port), "--wordlist", str(wordlist), "-t", "1", "--timeout", "1", "--max-runtime", "5"],
                timeout=25,
            )
    output = _combined_output(result)
    if result.returncode == 0 and f"127.0.0.1:{port}" in output:
        return PASS, "mock HTTP directory scan rc=0"
    if result.returncode == 0:
        return PASS, "mock HTTP directory scan rc=0 (no textual hit asserted)"
    return FAIL, f"mock HTTP directory scan rc={result.returncode}"


def _smoke_scan_ip2domain() -> Tuple[str, str]:
    """scan-ip2domain 127.0.0.1 PTR smoke."""
    result = _run_tool(
        "scan-ip2domain",
        ["-H", "127.0.0.1", "--source", "ptr", "-t", "1", "--timeout", "1"],
        timeout=20,
    )
    if result.returncode == 0:
        return PASS, "127.0.0.1 ptr lookup rc=0"
    return FAIL, f"127.0.0.1 ptr lookup rc={result.returncode}"


def _smoke_scan_fingerprint() -> Tuple[str, str]:
    """scan-fingerprint 本地 HTTP smoke."""
    with tempfile.TemporaryDirectory(prefix="dh_fingerprint_") as tmpdir:
        root = Path(tmpdir)
        (root / "index.html").write_text("<html><title>Smoke</title><body>fingerprint smoke</body></html>", encoding="utf-8")
        with _static_http_server(root) as port:
            result = _run_tool(
                "scan-fingerprint",
                ["-H", "127.0.0.1", "--port", str(port), "--timeout", "2"],
                timeout=20,
            )
    if result.returncode == 0:
        return PASS, "localhost fingerprint rc=0"
    return FAIL, f"localhost fingerprint rc={result.returncode}"


def _smoke_scan_udp() -> Tuple[str, str]:
    """scan-udp 本地 smoke; 无 scapy/admin 时 SKIP."""
    if not _has_module("scapy"):
        return SKIP, "scapy not installed"
    if not _is_windows_admin():
        return SKIP, "raw UDP probe requires admin on this host"
    with _udp_server() as port:
        result = _run_tool(
            "scan-udp",
            ["-H", "127.0.0.1", "-p", str(port), "-t", "1", "--timeout", "1"],
            timeout=25,
        )
    if result.returncode == 0:
        return PASS, f"localhost udp port {port} rc=0"
    return FAIL, f"localhost udp probe rc={result.returncode}"


def _smoke_scan_stealth() -> Tuple[str, str]:
    """scan-stealth 本地 smoke; 无 scapy/admin 时 SKIP."""
    if not _has_module("scapy"):
        return SKIP, "scapy not installed"
    if not _is_windows_admin():
        return SKIP, "SYN scan requires admin on this host"
    with _tcp_server() as port:
        result = _run_tool(
            "scan-stealth",
            ["-H", "127.0.0.1", "-p", str(port), "-t", "1", "--timeout", "1"],
            timeout=25,
        )
    if result.returncode == 0:
        return PASS, f"localhost syn scan port {port} rc=0"
    return FAIL, f"localhost syn scan rc={result.returncode}"


def _smoke_scan_unauth() -> Tuple[str, str]:
    """scan-unauth localhost 单服务 smoke."""
    result = _run_tool(
        "scan-unauth",
        ["-H", "127.0.0.1", "--services", "redis", "-t", "1", "--threads", "1"],
        timeout=20,
    )
    if result.returncode == 0:
        return PASS, "localhost redis unauth probe rc=0"
    return FAIL, f"localhost unauth probe rc={result.returncode}"


def _smoke_report() -> Tuple[str, str]:
    """report 报告生成 smoke."""
    with tempfile.TemporaryDirectory(prefix="dh_report_") as tmpdir:
        root = Path(tmpdir)
        results_dir = root / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        (results_dir / "scan_port_smoke.txt").write_text("127.0.0.1:8080 open\n", encoding="utf-8")
        output_path = root / "report.json"
        result = _run_tool(
            "report",
            ["--results-dir", str(results_dir), "--format", "json", "--output", str(output_path), "--target-range", "127.0.0.1"],
            timeout=20,
        )
        if result.returncode != 0:
            return FAIL, f"report generate rc={result.returncode}"
        if not output_path.is_file():
            return FAIL, "report output file missing"
        content = output_path.read_text(encoding="utf-8")
        if '"results"' in content and '"127.0.0.1"' in content:
            return PASS, "report json generated"
        return FAIL, "report output missing expected JSON keys"


def _smoke_web_brute() -> Tuple[str, str]:
    """web-brute 本地 mock 登录 smoke."""
    with tempfile.TemporaryDirectory(prefix="dh_web_brute_") as tmpdir:
        root = Path(tmpdir)
        users = root / "users.txt"
        passwords = root / "passwords.txt"
        output_file = root / "hits.txt"
        users.write_text("admin\n", encoding="utf-8")
        passwords.write_text("admin\nbadpass\n", encoding="utf-8")
        with _login_http_server() as port:
            result = _run_tool(
                "web-brute",
                [
                    "-H", "127.0.0.1",
                    "--port", str(port),
                    "--path", "/login",
                    "--method", "POST",
                    "--user-field", "username",
                    "--pass-field", "password",
                    "--body-format", "form",
                    "--success-string", "ok=1",
                    "--success-status", "200",
                    "-U", str(users),
                    "-PASS", str(passwords),
                    "-t", "1",
                    "--timeout", "2",
                    "--output", str(output_file),
                    "--quiet",
                ],
                timeout=30,
            )
        if result.returncode != 0:
            return FAIL, f"web login smoke rc={result.returncode}"
        if output_file.is_file() and output_file.read_text(encoding="utf-8").strip():
            return PASS, "mock login hit persisted"
        return FAIL, "mock login produced no persisted hit"


def _smoke_nuclei_brute() -> Tuple[str, str]:
    """nuclei-brute smoke; 缺二进制时 SKIP."""
    nuclei_path = _find_nuclei_binary()
    if not nuclei_path:
        return SKIP, "nuclei binary missing"
    result = _run_tool(
        "nuclei-brute",
        ["-u", "http://127.0.0.1", "--nuclei-path", nuclei_path, "--no-update-templates", "--threads", "1", "--timeout", "10"],
        timeout=25,
    )
    if result.returncode == 0:
        return PASS, "nuclei invocation rc=0"
    return FAIL, f"nuclei invocation rc={result.returncode}"


def _smoke_web_vuln_scan() -> Tuple[str, str]:
    """web-vuln-scan dry-run smoke."""
    result = _run_tool(
        "web-vuln-scan",
        ["-T", "http://127.0.0.1:1", "--vuln-type", "sql", "--dry-run"],
        timeout=20,
    )
    if result.returncode == 0:
        return PASS, "dry-run rc=0"
    return FAIL, f"dry-run rc={result.returncode}"


def _smoke_web_waf_bypass() -> Tuple[str, str]:
    """web-waf-bypass generate-only smoke."""
    result = _run_tool(
        "web-waf-bypass",
        ["-T", "http://127.0.0.1:1", "-P", "/admin", "--mode", "basic", "--generate-only"],
        timeout=20,
    )
    if result.returncode == 0:
        return PASS, "generate-only rc=0"
    return FAIL, f"generate-only rc={result.returncode}"


SMOKE_CASES = {
    "scan-host": _smoke_scan_host,
    "scan-port": _smoke_scan_port,
    "scan-dir": _smoke_scan_dir,
    "scan-ip2domain": _smoke_scan_ip2domain,
    "scan-fingerprint": _smoke_scan_fingerprint,
    "scan-udp": _smoke_scan_udp,
    "scan-stealth": _smoke_scan_stealth,
    "scan-unauth": _smoke_scan_unauth,
    "report": _smoke_report,
    "web-brute": _smoke_web_brute,
    "nuclei-brute": _smoke_nuclei_brute,
    "web-vuln-scan": _smoke_web_vuln_scan,
    "web-waf-bypass": _smoke_web_waf_bypass,
}


def _check_smoke(results: List[Tuple[str, str, str, str]],
                 selected_tools: Sequence[object]) -> None:
    """运行 L2 本地 smoke.

    :param results: 结果列表.
    :param selected_tools: 当前选中的子工具.
    :return: None.
    """
    for tool in selected_tools:
        case = SMOKE_CASES.get(tool.name)
        if case is None:
            status, detail = _smoke_invalid_flag(tool.name)
        else:
            try:
                status, detail = case()
            except subprocess.TimeoutExpired:
                status, detail = FAIL, "smoke timeout"
            except Exception as e:
                status, detail = FAIL, f"smoke exception: {type(e).__name__}: {e}"
        _record(results, tool.name, "L2", status, detail)


def _verify_script(script_name: str) -> Tuple[str, str]:
    """运行已有 verify 脚本并映射到 PASS/FAIL/SKIP.

    :param script_name: ``tests/`` 下脚本文件名.
    :return: ``(status, detail)``.
    """
    result = _run_cmd([sys.executable, str(PROJECT_ROOT / "tests" / script_name)], timeout=120)
    if result.returncode == 0:
        return PASS, f"{script_name} rc=0"
    if result.returncode == 2:
        return SKIP, f"{script_name} rc=2"
    return FAIL, f"{script_name} rc={result.returncode}"


def _e2e_scan_host() -> Tuple[str, str]:
    """scan-host 真实靶机 e2e."""
    if not _have_real_target():
        return SKIP, "192.168.88.66 unreachable"
    with tempfile.TemporaryDirectory(prefix="dh_e2e_host_") as tmpdir:
        output_file = Path(tmpdir) / "scan_host_hits.txt"
        result = _run_tool(
            "scan-host",
            [
                "-H", TARGET_HOST,
                "--probe", "tcp",
                "--tcp-ports", "22,3306,6379",
                "-t", "1",
                "--timeout", "2",
                "--output", str(output_file),
            ],
            timeout=40,
        )
        if result.returncode != 0:
            return FAIL, f"scan-host rc={result.returncode}"
        if output_file.is_file() and TARGET_HOST in output_file.read_text(encoding="utf-8", errors="replace"):
            return PASS, "target alive hit persisted"
        return FAIL, "target reachable but no alive hit persisted"


def _e2e_scan_port() -> Tuple[str, str]:
    """scan-port 真实靶机 e2e."""
    if not _have_real_target():
        return SKIP, "192.168.88.66 unreachable"
    with tempfile.TemporaryDirectory(prefix="dh_e2e_port_") as tmpdir:
        output_file = Path(tmpdir) / "scan_port_hits.txt"
        result = _run_tool(
            "scan-port",
            ["-H", TARGET_HOST, "-p", "22,3306,6379", "--timeout", "2", "--output", str(output_file)],
            timeout=40,
        )
        if result.returncode != 0:
            return FAIL, f"scan-port rc={result.returncode}"
        if output_file.is_file():
            content = output_file.read_text(encoding="utf-8", errors="replace")
            if any(port in content for port in ("22", "3306", "6379")):
                return PASS, "open target port persisted"
        return FAIL, "target reachable but no open port persisted"


def _e2e_mysql_brute() -> Tuple[str, str]:
    """mysql-brute 真实靶机 e2e."""
    if not _socket_reachable(TARGET_HOST, TARGET_MYSQL_PORT):
        return SKIP, "mysql target unreachable"
    with tempfile.TemporaryDirectory(prefix="dh_e2e_mysql_") as tmpdir:
        root = Path(tmpdir)
        users = root / "users.txt"
        passwords = root / "passwords.txt"
        output_file = root / "hits.txt"
        users.write_text("root\nadmin\n", encoding="utf-8")
        passwords.write_text("666888\nadmin\n", encoding="utf-8")
        result = _run_tool(
            "mysql-brute",
            ["-H", TARGET_HOST, "-P", str(TARGET_MYSQL_PORT), "-U", str(users), "-PASS", str(passwords), "-t", "1", "--timeout", "3", "--output", str(output_file), "--quiet"],
            timeout=60,
        )
        if result.returncode != 0:
            return FAIL, f"mysql-brute rc={result.returncode}"
        if output_file.is_file() and output_file.read_text(encoding="utf-8", errors="replace").strip():
            return PASS, "mysql weak credential hit persisted"
        return FAIL, "mysql target reachable but no hit persisted"


def _e2e_redis_brute() -> Tuple[str, str]:
    """redis-brute 真实靶机 e2e."""
    if not _socket_reachable(TARGET_HOST, TARGET_REDIS_PORT):
        return SKIP, "redis target unreachable"
    with tempfile.TemporaryDirectory(prefix="dh_e2e_redis_") as tmpdir:
        root = Path(tmpdir)
        passwords = root / "passwords.txt"
        output_file = root / "hits.txt"
        passwords.write_text("666888\n123456\nredis\nadmin\n", encoding="utf-8")
        result = _run_tool(
            "redis-brute",
            ["-H", TARGET_HOST, "-p", str(TARGET_REDIS_PORT), "-PASS", str(passwords), "-t", "1", "--timeout", "3", "--output", str(output_file), "--quiet", "--requirepass-only"],
            timeout=60,
        )
        if result.returncode != 0:
            return FAIL, f"redis-brute rc={result.returncode}"
        if output_file.is_file() and output_file.read_text(encoding="utf-8", errors="replace").strip():
            return PASS, "redis weak credential hit persisted"
        return FAIL, "redis target reachable but no hit persisted"


def _e2e_ssh_brute() -> Tuple[str, str]:
    """ssh-brute 真实靶机 e2e."""
    if not _socket_reachable(TARGET_HOST, TARGET_SSH_PORT):
        return SKIP, "ssh target unreachable"
    with tempfile.TemporaryDirectory(prefix="dh_e2e_ssh_") as tmpdir:
        root = Path(tmpdir)
        users = root / "users.txt"
        passwords = root / "passwords.txt"
        output_file = root / "hits.txt"
        users.write_text("root\nadmin\n", encoding="utf-8")
        passwords.write_text("666888\nadmin\n", encoding="utf-8")
        result = _run_tool(
            "ssh-brute",
            ["-H", TARGET_HOST, "-p", str(TARGET_SSH_PORT), "-U", str(users), "-PASS", str(passwords), "-t", "1", "--timeout", "5", "--output", str(output_file), "--quiet", "--no-shell"],
            timeout=80,
        )
        if result.returncode != 0:
            return FAIL, f"ssh-brute rc={result.returncode}"
        if output_file.is_file() and output_file.read_text(encoding="utf-8", errors="replace").strip():
            return PASS, "ssh weak credential hit persisted"
        return FAIL, "ssh target reachable but no hit persisted"


E2E_CASES = {
    "scan-host": _e2e_scan_host,
    "scan-port": _e2e_scan_port,
    "scan-fingerprint": lambda: _verify_script("verify_fingerprint.py"),
    "mysql-brute": _e2e_mysql_brute,
    "redis-brute": _e2e_redis_brute,
    "ssh-brute": _e2e_ssh_brute,
    "brute-reuse": lambda: _verify_script("verify_brute_reuse.py"),
}


def _check_e2e(results: List[Tuple[str, str, str, str]],
               selected_tools: Sequence[object]) -> None:
    """运行 L3 真实靶机 e2e.

    :param results: 结果列表.
    :param selected_tools: 当前选中的子工具.
    :return: None.
    """
    for tool in selected_tools:
        case = E2E_CASES.get(tool.name)
        if case is None:
            _record(results, tool.name, "L3", SKIP, "no stable e2e case wired yet")
            continue
        try:
            status, detail = case()
        except subprocess.TimeoutExpired:
            status, detail = FAIL, "e2e timeout"
        except Exception as e:
            status, detail = FAIL, f"e2e exception: {type(e).__name__}: {e}"
        _record(results, tool.name, "L3", status, detail)


def _summarize(results: Sequence[Tuple[str, str, str, str]]) -> int:
    """打印摘要并给出脚本退出码.

    :param results: 全量结果.
    :return: 0 PASS / 1 FAIL / 2 SKIP.
    """
    pass_count = sum(1 for _, _, status, _ in results if status == PASS)
    fail_count = sum(1 for _, _, status, _ in results if status == FAIL)
    skip_count = sum(1 for _, _, status, _ in results if status == SKIP)

    _print_section("Summary")
    print(f"PASS: {pass_count}")
    print(f"FAIL: {fail_count}")
    print(f"SKIP: {skip_count}")

    if fail_count:
        print()
        print("Failures:")
        for tool, level, status, detail in results:
            if status == FAIL:
                print(f"  - {level} {tool}: {detail}")
        return 1
    if pass_count == 0:
        return 2
    return 0


def main() -> int:
    """CLI 全功能矩阵主入口.

    :return: 0 PASS / 1 FAIL / 2 SKIP.
    """
    parser = argparse.ArgumentParser(
        prog="verify_cli_full_matrix",
        description="DarkHunter CLI 全功能矩阵验收入口",
    )
    parser.add_argument(
        "--level",
        choices=["help", "smoke", "e2e"],
        required=True,
        help="验收层级: help / smoke / e2e",
    )
    parser.add_argument(
        "--group",
        choices=["all", "recon", "brute"],
        default="all",
        help="只跑指定分组 (默认 all)",
    )
    parser.add_argument(
        "--include-slow",
        action="store_true",
        help="保留兼容 flag; 当前矩阵默认按定义执行",
    )
    parser.add_argument(
        "--require-console-scripts",
        action="store_true",
        help="强制检查 console_script 是否已注册并可 --help",
    )
    args = parser.parse_args()

    selected_tools = _selected_tools(args.group)
    results: List[Tuple[str, str, str, str]] = []

    _print_section(f"verify_cli_full_matrix level={args.level} group={args.group}")
    print(f"cwd: {os.getcwd()}")
    print(f"project_root: {PROJECT_ROOT}")
    print(f"selected_tools: {len(selected_tools)}")

    _print_section("L0 static")
    _check_l0(results, selected_tools, args.group)

    _print_section("L1 help")
    _check_help(results, selected_tools, args.group, args.require_console_scripts)

    if args.level == "smoke":
        _print_section("L2 smoke")
        _check_smoke(results, selected_tools)
    elif args.level == "e2e":
        _print_section("L3 e2e")
        _check_e2e(results, selected_tools)

    return _summarize(results)


def test_verify_cli_full_matrix_help() -> None:
    """pytest 入口: help matrix.

    :return: None.
    """
    result = _run_cmd(
        [sys.executable, str(PROJECT_ROOT / "tests" / "verify_cli_full_matrix.py"), "--level", "help"],
        timeout=240,
    )
    if result.returncode == 2:
        import pytest
        pytest.skip("CLI matrix help produced only SKIP")
    assert result.returncode == 0, _combined_output(result)


if __name__ == "__main__":
    sys.exit(main())
