#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tests/verify_project_sweep_fix.py
@脚本说明: 验证 2026-07-02 项目梳理后修复方案落地.

设计要点:
    - 不依赖 pytest 专有 API, 可 ``python tests/verify_project_sweep_fix.py`` 直跑.
    - 覆盖 brute-reuse Web 横移显式配置、WebUI/字典/规则资源打包和 README 关键描述.
    - 不访问真实靶机, 只做本轮变更的快速回归检查.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Callable, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # 项目根目录.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

PASS = "[+]"  # 单项检查通过标记.
FAIL = "[-]"  # 单项检查失败标记.
SKIP = "[~]"  # 环境依赖缺失时的跳过标记.


def _read_text(rel_path: str) -> str:
    """读取项目内文本文件.

    :param rel_path: 相对项目根的文件路径.
    :return: UTF-8 文本内容.
    :raises FileNotFoundError: 文件不存在.
    """
    return (PROJECT_ROOT / rel_path).read_text(encoding="utf-8")


def _record(failures: List[str], condition: bool, message: str) -> None:
    """记录单项检查结果.

    :param failures: 失败消息收集列表.
    :param condition: True 表示通过.
    :param message: 检查项说明.
    :return: None.
    """
    if condition:
        print(f"  {PASS} {message}")
        return
    print(f"  {FAIL} {message}")
    failures.append(message)


def _active_requirement_lines(text: str) -> List[str]:
    """提取 requirements.txt 中非注释的安装项.

    :param text: requirements.txt 原文.
    :return: 去空白后的有效依赖行.
    """
    out: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def _check_brute_web_config(failures: List[str]) -> None:
    """验证 brute-reuse Web 横移配置由 caller 显式传入 helper.

    :param failures: 失败消息收集列表.
    :return: None.
    """
    from brute.brute_reuse import _call_try_login
    from brute.tools.credential_pool import Credential
    from brute.tools.login_result import LoginResult, LoginStatus

    calls: List[dict] = []

    def fake_web_login(host: str, port: int, **kwargs: object) -> LoginResult:
        """记录 Web 登录调用参数并返回 SUCCESS.

        :param host: 目标主机.
        :param port: 目标端口.
        :param kwargs: brute-reuse 透传给 try_web_login 的配置.
        :return: 固定 SUCCESS 的 LoginResult.
        """
        calls.append({"host": host, "port": port, "kwargs": kwargs})
        return LoginResult(status=LoginStatus.SUCCESS, password=str(kwargs.get("password")))

    cred = Credential(username="admin", password="secret", source="verify", src_line=0)
    denied = _call_try_login({"web": fake_web_login}, "web", "127.0.0.1", 80, cred, 1)
    _record(
        failures,
        denied.status is LoginStatus.DENIED and not calls,
        "Web 横移未传 --web-success-string 时直接 DENIED 且不调用协议层",
    )

    success = _call_try_login(
        {"web": fake_web_login},
        "web",
        "127.0.0.1",
        80,
        cred,
        1,
        web_success_string="Dashboard",
        web_path="/login",
    )
    kwargs = calls[-1]["kwargs"] if calls else {}
    _record(
        failures,
        success.status is LoginStatus.SUCCESS
        and kwargs.get("success_string") == "Dashboard"
        and kwargs.get("path") == "/login",
        "Web 横移显式透传 success_string 与 web_path",
    )


def _check_pyproject_resources(failures: List[str]) -> None:
    """验证 pyproject 打包配置覆盖 WebUI、wordlists、data 运行资源.

    :param failures: 失败消息收集列表.
    :return: None.
    """
    text = _read_text("pyproject.toml")
    required_snippets = [
        "[tool.setuptools.package-data]",
        '    "wordlists",',
        '    "data",',
        "webui = [",
        "wordlists = [",
        "data = [",
        '"templates/*.html"',
        '"templates/*/*.html"',
        '"static/*.ico"',
        '"static/css/*.css"',
        '"static/img/*.svg"',
        '"static/js/*.js"',
        '"*.dict"',
        '"*.txt"',
        '"cve_rules.json"',
    ]
    missing = [snippet for snippet in required_snippets if snippet not in text]
    _record(failures, not missing, "pyproject package-data 覆盖 WebUI / wordlists / data")
    if missing:
        print(f"      missing: {missing}")
    _record(
        failures,
        (PROJECT_ROOT / "wordlists" / "__init__.py").is_file()
        and (PROJECT_ROOT / "data" / "__init__.py").is_file(),
        "wordlists 与 data 是实际 Python package, package-data 可安装",
    )


def _check_requirements(failures: List[str]) -> None:
    """验证 requirements 主动安装项与 pyproject 运行依赖保持一致.

    :param failures: 失败消息收集列表.
    :return: None.
    """
    lines = _active_requirement_lines(_read_text("requirements.txt"))
    required = [
        "paramiko>=3.0",
        "urllib3>=1.21",
        "fastapi>=0.110,<1.0",
        "uvicorn[standard]>=0.27,<1.0",
        "jinja2>=3.1",
        "pydantic>=2.5,<3.0",
    ]
    _record(
        failures,
        lines[: len(required)] == required,
        "requirements 主动安装项与 pyproject [project.dependencies] 一致",
    )
    optional_prefixes = ("scapy", "pysmb", "rdpy", "pycryptodome", "PySocks")
    active_optional = [line for line in lines if line.startswith(optional_prefixes)]
    _record(failures, not active_optional, "可选依赖保留为注释说明, 未混入主动安装项")


def _check_readme(failures: List[str]) -> None:
    """验证 README 关键版本、子工具数量和 WebUI 入口描述.

    :param failures: 失败消息收集列表.
    :return: None.
    """
    text = _read_text("README.md")
    _record(failures, "CLI v3.0.1" in text, "README 标明 CLI v3.0.1")
    _record(failures, "28 个子工具" in text, "README 标明 28 个子工具")
    _record(
        failures,
        "darkhunter-webui --host 127.0.0.1 --port 8765" in text
        and "http://127.0.0.1:8765/" in text,
        "README 包含 WebUI 最小启动方式",
    )
    _record(failures, "12 个子工具" not in text, "README 不再残留 12 个子工具描述")


def _check_webui_factory(failures: List[str]) -> None:
    """验证 WebUI app factory 可导入并返回预期元信息.

    :param failures: 失败消息收集列表.
    :return: None.
    :raises ImportError: WebUI 必需依赖未安装.
    """
    from webui.app import create_app
    from webui.config import WebUIConfig

    app = create_app(WebUIConfig())
    _record(
        failures,
        app.title == "DarkHunter WebUI" and app.version == "3.1.0",
        "webui.create_app 返回 DarkHunter WebUI 3.1.0",
    )


def _run_all() -> List[str]:
    """运行全部检查并返回失败列表.

    :return: 失败消息列表; 空列表表示 PASS.
    """
    failures: List[str] = []
    checks: List[Callable[[List[str]], None]] = [
        _check_brute_web_config,
        _check_pyproject_resources,
        _check_requirements,
        _check_readme,
        _check_webui_factory,
    ]
    print("verify_project_sweep_fix")
    print(f"cwd: {os.getcwd()}")
    print(f"root: {PROJECT_ROOT}")
    for check in checks:
        print()
        print(check.__name__)
        try:
            check(failures)
        except ImportError as e:
            if check is _check_webui_factory:
                print(f"  {SKIP} WebUI 依赖未安装, 跳过 create_app 检查: {e}")
                continue
            message = f"{check.__name__} 导入失败: {e}"
            print(f"  {FAIL} {message}")
            failures.append(message)
        except Exception as e:
            message = f"{check.__name__} 异常: {type(e).__name__}: {e}"
            print(f"  {FAIL} {message}")
            failures.append(message)
    return failures


def test_verify_project_sweep_fix() -> None:
    """pytest 入口: 任一检查失败则断言失败.

    :return: None.
    """
    failures = _run_all()
    assert not failures, "; ".join(failures)


def main() -> int:
    """直跑入口.

    :return: 0 PASS, 1 FAIL, 2 SKIP (当前检查无全局 SKIP 分支).
    """
    failures = _run_all()
    if failures:
        print()
        print(f"{FAIL} FAIL: {len(failures)} issue(s)")
        return 1
    print()
    print(f"{PASS} ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

