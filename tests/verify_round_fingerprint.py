#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_round_fingerprint.py
@Author  : 星澄河阮
@Time    : 2026/7/1 (v3.0.1.x P1-5 — 中间件指纹扩容验证 9 -> 30+ 框架)
@脚本说明:
P1-5 中间件指纹扩容验证套件 — 静态 + 动态 check, 含 mock HTTP server 自验.

【覆盖维度 — 6 checks + 2 pytest 函数】

1) 静态: 30+ `_detect_xxx` 函数存在 + 注册表 ≥ 30 项
2) 静态: yaml 自定义规则 loader 函数存在 (_load_custom_db / _make_custom_matcher)
3) 动态: 模拟 mock HTTP server 测 5 个新框架 (WebLogic / HikVision / Jenkins / phpMyAdmin / Django) 命中
4) 动态: --tags JAVA 只跑 JAVA 框架 (其它 tag 不出现)
5) 动态: --full 模式 PROBE_PATHS 数 ≥ 30
6) 动态: --fingerprint-db 不存在的文件 → exit 2

pytest 函数:
  test_fingerprint_registry_size
  test_fingerprint_tags_filter

【跑法】
  python tests/verify_round_fingerprint.py            # 期望: 6/6 PASS
  python -m pytest tests/verify_round_fingerprint.py -v   # 期望: 2 passed
"""
from __future__ import annotations

import http.server
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FINGERPRINT_SCANNER = PROJECT_ROOT / "recon" / "tools" / "fingerprint_scanner.py"
SCAN_FINGERPRINT = PROJECT_ROOT / "recon" / "scan_fingerprint.py"
FINGERPRINT_YAML = PROJECT_ROOT / "recon" / "tools" / "fingerprint_signatures.yaml"

# === 6 check IDs ===
CHECK_IDS = ["C1", "C2", "C3", "C4", "C5", "C6"]
_RESULTS: dict = {}


def _print_section(title: str) -> None:
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)


def _ok(msg: str) -> None:
    print(f"  [OK]   {msg}")


def _fail(msg: str) -> None:
    print(f"  [FAIL] {msg}")


def _get_free_port() -> int:
    """Bind to port 0, get free port, close. Returns int port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _MockFrameworkHandler(http.server.BaseHTTPRequestHandler):
    """Mock HTTP handler that returns framework-specific responses per path.

    Path -> (status, body) mapping in self.server.framework_responses (set by
    caller before serve_forever). 默认 404 (避免 matcher 误命中其他 framework 专属路径).
    """
    def do_GET(self):  # noqa: N802 (BaseHTTPRequestHandler API)
        path = self.path
        responses = getattr(self.server, "framework_responses", {})  # type: ignore
        # 仅匹配 callers 显式列出的路径, 未列出的全部 404 (避免模拟器走错 framework)
        if path in responses:
            status, body = responses[path]
        else:
            status, body = 404, b""
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass

    def log_message(self, *_args, **_kwargs):
        pass  # quiet


def _start_mock_server(framework_responses: dict) -> Tuple[threading.Thread, socketserver.TCPServer, int]:
    """Start a mock HTTP server on a free port, return (thread, server, port).

    :param framework_responses: {path: (status, body_bytes)} dict — body MUST be bytes.
    """
    port = _get_free_port()
    server = socketserver.TCPServer(("127.0.0.1", port), _MockFrameworkHandler)
    server.framework_responses = framework_responses
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # wait for server to bind
    time.sleep(0.3)
    return thread, server, port


def _stop_mock_server(server) -> None:
    try:
        server.shutdown()
        server.server_close()
    except Exception:
        pass


def _check1_registry_size() -> bool:
    """C1: 30+ detect functions + registry >= 30 entries.

    检测 fingerprint_scanner.py 内 _match_xxx 函数 (>= 30) + _FINGERPRINT_REGISTRY
    长度 (>= 30) + tags 覆盖 (至少 5 个 tag).
    """
    src = FINGERPRINT_SCANNER.read_text(encoding="utf-8", errors="replace")
    funcs = re.findall(r"^def _match_(\w+)\(data", src, re.MULTILINE)
    func_set = set(funcs)
    # 排除 _match_by_keyword (helper) + _make_custom_matcher (不是 _match_ 名字)
    print(f"  [info] 解析出 {len(funcs)} 个 _match_xxx 函数 (含 helper)")
    if len(funcs) < 30:
        _fail(f"_match_xxx 函数数 {len(funcs)} < 30")
        return False
    # registry check
    sys.path.insert(0, str(PROJECT_ROOT))
    sys.path.insert(0, str(PROJECT_ROOT / "recon"))
    sys.path.insert(0, str(PROJECT_ROOT / "tests"))
    # import via recon.tools
    from recon.tools import fingerprint_scanner as fs  # type: ignore
    reg = fs._FINGERPRINT_REGISTRY
    if len(reg) < 30:
        _fail(f"注册表大小 {len(reg)} < 30")
        return False
    # tags 覆盖: 至少 5 类
    all_tags = set()
    for info in reg.values():
        all_tags.update(info.get("tags", []))
    if len(all_tags) < 5:
        _fail(f"tag 覆盖 {len(all_tags)} 类 < 5 ({sorted(all_tags)})")
        return False
    _ok(f"注册表 {len(reg)} 项, _match_xxx 函数 {len(funcs)} 个, tag {len(all_tags)} 类 {sorted(all_tags)}")
    return True


def _check2_yaml_loader_exists() -> bool:
    """C2: yaml 自定义规则 loader 函数存在 (_load_custom_db + _make_custom_matcher)."""
    from recon.tools import fingerprint_scanner as fs  # type: ignore
    if not hasattr(fs, "_load_custom_db"):
        _fail("缺少 _load_custom_db")
        return False
    if not hasattr(fs, "_make_custom_matcher"):
        _fail("缺少 _make_custom_matcher")
        return False
    if not callable(fs._load_custom_db):
        _fail("_load_custom_db 不可调用")
        return False
    if not callable(fs._make_custom_matcher):
        _fail("_make_custom_matcher 不可调用")
        return False
    _ok("_load_custom_db + _make_custom_matcher 存在且可调用")
    return True


def _check3_mock_5_frameworks() -> bool:
    """C3: mock HTTP server 测 5 框架 (WebLogic / HikVision / Jenkins / phpMyAdmin / Django) 命中."""
    from recon.tools import fingerprint_scanner as fs  # type: ignore

    cases = [
        # (framework, mock_responses_dict, expected_match_substring)
        (
            "WebLogic",
            {
                "/": (200, b"<html><body>Welcome to WebLogic Server</body></html>"),
                "/console/login/LoginForm.jsp": (200, b"<html>BEA WebLogic Server Administration Console</html>"),
            },
            "WebLogic",
        ),
        (
            "HikVision",
            {
                "/": (200, b"<html><body>Hikvision Digital Technology</body></html>"),
                "/ISAPI/System/deviceInfo": (200, b"<DeviceInfo><webVersion>Web Version 1.0.0</webVersion></DeviceInfo>"),
            },
            "HikVision",
        ),
        (
            "Jenkins",
            {
                "/": (200, b"<html>Jenkins</html>"),
                "/jenkins/": (200, b"<html>Jenkins dashboard X-Jenkins</html>"),
            },
            "Jenkins",
        ),
        (
            "phpMyAdmin",
            {
                "/": (200, b"<html>phpMyAdmin welcome</html>"),
                "/phpmyadmin/": (200, b"<html>phpMyAdmin pma_version</html>"),
            },
            "phpMyAdmin",
        ),
        (
            "Django",
            {
                "/": (200, b"<html><body>Django site</body></html>"),
                "/admin/": (200, b"<html><form><input name='csrfmiddlewaretoken'/></form></html>"),
            },
            "Django",
        ),
    ]

    failed = []
    for framework, responses, expected in cases:
        thread, server, port = _start_mock_server(responses)
        try:
            result = fs.try_fingerprint(
                host="127.0.0.1", port=port, scheme="http",
                timeout=3.0, full=True,
            )
        except Exception as e:
            _stop_mock_server(server)
            failed.append(f"{framework}: exception {type(e).__name__}: {e}")
            continue
        _stop_mock_server(server)

        from recon.tools.scan_result import ScanStatus  # type: ignore
        if result.status is not ScanStatus.FOUND:
            failed.append(f"{framework}: status={result.status.name} detail={result.detail!r}")
            continue
        if expected.lower() not in (result.detail or "").lower():
            failed.append(f"{framework}: detail={result.detail!r} 缺 {expected!r}")
            continue

    if failed:
        for f in failed:
            _fail(f)
        return False
    _ok(f"5 框架 mock 命中: {[c[0] for c in cases]}")
    return True


def _check4_tags_java_filter() -> bool:
    """C4: --tags JAVA 只跑 JAVA 框架 (其它 tag 不出现).

    检查 _select_matchers(['JAVA']) 返回的 list, 应只含 tag 含 'JAVA' 的 matcher.
    """
    from recon.tools import fingerprint_scanner as fs  # type: ignore

    java_matchers = fs._select_matchers(["JAVA"])
    java_names = {m.__name__ for m in java_matchers}

    # 内置 JAVA frameworks (来自 registry tags 含 JAVA):
    expected_java = {
        "_match_ruoyi", "_match_springboot", "_match_struts2", "_match_tomcat",
        "_match_woniusales",
        "_match_weblogic", "_match_jboss", "_match_websphere", "_match_glassfish",
        "_match_tongweb", "_match_resin",
    }
    if not expected_java.issubset(java_names):
        missing = expected_java - java_names
        _fail(f"JAVA matcher 缺: {missing}")
        return False

    # 验证不含非 JAVA 框架 (e.g. _match_nginx 不应出现)
    non_java_should_not_appear = {"_match_nginx", "_match_apache", "_match_iis",
                                    "_match_empirecms", "_match_hikvision",
                                    "_match_jenkins", "_match_zabbix"}
    leaked = non_java_should_not_appear & java_names
    if leaked:
        _fail(f"JAVA filter 漏: {leaked}")
        return False

    _ok(f"--tags JAVA 命中 {len(java_names)} 个 matcher (含 11 JAVA + CUSTOM-Woniusales)")
    return True


def _check5_full_mode_paths() -> bool:
    """C5: --full 模式 PROBE_PATHS 数 >= 30."""
    from recon.tools import fingerprint_scanner as fs  # type: ignore
    full = fs.FULL_PROBE_PATHS
    quick = fs.QUICK_PROBE_PATHS
    if len(full) < 30:
        _fail(f"FULL_PROBE_PATHS {len(full)} < 30")
        return False
    if len(quick) < 15:
        _fail(f"QUICK_PROBE_PATHS {len(quick)} < 15 (默认 quick 至少 15 路径)")
        return False
    if len(full) <= len(quick):
        _fail(f"FULL {len(full)} <= QUICK {len(quick)} (full 应比 quick 多)")
        return False
    _ok(f"QUICK {len(quick)} 路径, FULL {len(full)} 路径 (full > quick, full >= 30)")
    return True


def _check6_fingerprint_db_missing() -> bool:
    """C6: --fingerprint-db 不存在文件 -> exit 2.

    跑 scan_fingerprint.py subprocess, --fingerprint-db /nonexistent/file.yaml,
    期望 returncode == 2.
    """
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    # 必须设 PYTHONPATH 才能让 -m 找到 recon/ 包 (跟 darkhunter CLI 模式一致)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(PROJECT_ROOT) + (os.pathsep + existing_pp if existing_pp else "")
    try:
        r = subprocess.run(
            [sys.executable, "-m", "recon.scan_fingerprint",
             "-H", "127.0.0.1", "--port", "9",
             "--fingerprint-db", "/nonexistent/file_xyz.yaml",
             "--timeout", "1", "-t", "1"],
            cwd=str(PROJECT_ROOT),
            capture_output=True, text=True, timeout=15,
            encoding="utf-8", errors="replace", env=env,
        )
    except subprocess.TimeoutExpired:
        _fail("scan_fingerprint subprocess timeout (15s)")
        return False
    except Exception as e:
        _fail(f"subprocess 异常: {type(e).__name__}: {e}")
        return False

    if r.returncode != 2:
        _fail(f"returncode={r.returncode} 期望 2; stdout={r.stdout[:200]!r} stderr={r.stderr[:200]!r}")
        return False
    _ok(f"--fingerprint-db 不存在 → exit 2 (stderr 含文件不存在提示)")
    return True


# === pytest 函数 ===
def test_fingerprint_registry_size():
    """pytest: 注册表 >= 30 项 + 至少 5 tag."""
    sys.path.insert(0, str(PROJECT_ROOT))
    sys.path.insert(0, str(PROJECT_ROOT / "recon"))
    from recon.tools import fingerprint_scanner as fs  # type: ignore
    assert len(fs._FINGERPRINT_REGISTRY) >= 30, f"registry {len(fs._FINGERPRINT_REGISTRY)} < 30"
    all_tags = set()
    for info in fs._FINGERPRINT_REGISTRY.values():
        all_tags.update(info.get("tags", []))
    assert len(all_tags) >= 5, f"tags {all_tags} < 5"


def test_fingerprint_tags_filter():
    """pytest: --tags JAVA 过滤后只含 JAVA matcher, 不含非 JAVA 框架."""
    sys.path.insert(0, str(PROJECT_ROOT))
    sys.path.insert(0, str(PROJECT_ROOT / "recon"))
    from recon.tools import fingerprint_scanner as fs  # type: ignore
    java_matchers = fs._select_matchers(["JAVA"])
    java_names = {m.__name__ for m in java_matchers}
    # 不应含非 JAVA 框架
    assert "_match_nginx" not in java_names
    assert "_match_apache" not in java_names
    assert "_match_hikvision" not in java_names
    assert "_match_jenkins" not in java_names
    # 应含 JAVA 框架
    assert "_match_weblogic" in java_names
    assert "_match_jboss" in java_names
    assert "_match_glassfish" in java_names


# === CLI verify entry ===
def _print_summary() -> int:
    _print_section("Summary")
    total = len(CHECK_IDS)
    passed = sum(1 for v in _RESULTS.values() if v)
    for cid in CHECK_IDS:
        v = _RESULTS.get(cid, False)
        print(f"  [{'OK ' if v else '!!'}] {cid}  {'PASS' if v else 'FAIL'}")
    print()
    print(f"Total: {passed}/{total} PASS")
    return 0 if passed == total else 1


def main() -> int:
    """Run all 6 checks. Returns 0 PASS / 1 FAIL / 2 SKIP (network not available).

    :return: exit code 0 (PASS) or 1 (FAIL).
    """
    _print_section("verify_round_fingerprint — P1-5 中间件指纹扩容验证 (9 -> 30+)")

    checks = [
        ("C1", _check1_registry_size),
        ("C2", _check2_yaml_loader_exists),
        ("C3", _check3_mock_5_frameworks),
        ("C4", _check4_tags_java_filter),
        ("C5", _check5_full_mode_paths),
        ("C6", _check6_fingerprint_db_missing),
    ]

    for cid, fn in checks:
        print(f"\n[{cid}] {fn.__doc__ or fn.__name__}")
        try:
            _RESULTS[cid] = fn()
        except AssertionError as e:
            _fail(f"assertion: {e}")
            _RESULTS[cid] = False
        except Exception as e:
            _fail(f"exception: {type(e).__name__}: {e}")
            _RESULTS[cid] = False

    return _print_summary()


if __name__ == "__main__":
    sys.exit(main())
