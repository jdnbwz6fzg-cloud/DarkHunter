#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tools/chain_runner.py
@Author  : 主 Agent (P0-2 chain 闭环收尾)
@Time    : 2026-07-01
@脚本说明: P0-2 自动 chain 闭环派发器 (v2.1.0 留 TODO 收尾).

背景:
    v2.1.0 release notes 承诺 P0-2 自动 chain 闭环: scan-fingerprint
    --auto-pivot / scan-port --brute-then / brute-reuse --from-* 三处.
    6 个 release 期间, 2 个 chain hook (scan_fingerprint.py:538 /
    scan_port.py:658) 只完成 audit 落盘, 留 # TODO: 实际调... 注释,
    chain 实际是空操作 (用户 TTY 输 yes 后只打日志, 没真打 brute).

职责:
    提供单一公开入口 ``dispatch_brute()`` 给 2 个 chain hook 调用, 负责:
      1. 拼 argv (走 ``darkhunter.py <name>`` dispatcher 形式, 跟
         tests/conftest.py:darkhunter_cli fixture 一致)
      2. 写临时凭据文件 (mysql/ssh/smb/redis: 1 行 users.txt + 1 行
         passwd.txt; mssql/postgres/mongodb: 1 行 TSV user\\tpass;
         web: 1 行 users + 1 行 pass + 强制 --path / --success-string)
      3. 子进程化调 (subprocess.run + timeout=30s + capture_output)
      4. 4 态 outcome 映射 (rc 0/1/2/130/timeout → success/not_found/
         failed/bad_args/sigint)
      5. 落 audit_log (走 tools.audit_log.log_chain_event, 不重复)
      6. 临时文件清理 (try/finally + Path.unlink(missing_ok=True))

设计要点 (跟项目 §1-9 约束对齐):
    - 单一公开函数 + 3 内部 helper (跟 tools/result_writer / tools/audit_log
      单点公开 API 范式一致)
    - 中文 docstring + @Project/@File/@Author/@Time 头 (项目 §1.1)
    - 不引新依赖 (纯 stdlib: subprocess / tempfile / pathlib / dataclass)
    - 异常全 catch 落 outcome='failed' 不抛 (项目 §7 不空 catch)
    - 子进程 stdout/stderr 不窜父 (走 capture_output=True, 不传 tty)
    - 凭据走 mask_credential (audit_log 内部已包, 间接遮蔽)
    - Python 3.8 兼容 (from __future__ import annotations + Optional[X, Y])
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)


# === 路径常量 ===
# 临时凭据文件 / 子进程输出落盘目录 — 走用户 tmp, 不污染项目 results/.
TEMP_DIR_PREFIX = "darkhunter_chain_"

# 子进程单次 timeout (秒). chain 单凭据对默认 creds[:1] → 60s 足够;
# SSH banner/握手 ~10s + 1 次 auth ~5s 留余量; 字典爆破走 brute_reuse 不走 chain.
DEFAULT_TIMEOUT = 60

# 支持 --waf-mode flag 的 brute CLIs (mysql/redis/mssql/postgres/mongodb/smb/rdp)
# 其它 brute (ssh/ftp/snmp/telnet/vnc/web/nuclei) 不支持, 传了会 argparse 报错.
# chain 场景下 WAF 探测 prompt 阻塞非 TTY, 强制 off 跳过探测.
WAF_CAPABLE_BRUTE_MODULES = frozenset({
    "mysql_brute", "redis_brute", "mssql_brute", "postgres_brute",
    "mongodb_brute", "smb_brute", "rdp_brute",
})

# 子进程并发数 (单凭据对, 降并发). 跟 brute 子工具默认 5-50 相比
# 限到 5 减少目标机压力.
DEFAULT_THREADS = 5

# === Web CMS success-string 查表 ===
# 来源: pivot_table.PIVOT_RULES 里 6 个 Web CMS (RuoYi/WordPress/ThinkPHP/
# Laravel/Drupal/Joomla) + 3 个 Web 服务 (Tomcat/Jenkins/RabbitMQ), 共 9 个.
# 各 brute 子工具的 --success-string / --success-status 必须在 dispatch_brute
# 传 extra_flags 才能正确判命中, pivot_table 没存, 这里硬编码兜底.
#
# 选 success-string 原则:
#   1. 优先 302 redirect 到 dashboard / admin (WordPress wp-admin, Laravel Dashboard)
#   2. 命中后页面含用户名/退出字样 (RuoYi "注销", ThinkPHP 后台首页含 "index")
#   3. 协议层确认 (Tomcat HTTP Basic 200 = auth ok, Jenkins 首页 header X-Jenkins)
_WEB_SUCCESS_STRINGS: Dict[str, Dict[str, str]] = {
    "RuoYi":     {"path": "/login",    "success_string": "注销",   "success_status": "200"},
    "WordPress": {"path": "/wp-login.php", "success_string": "wp-admin", "success_status": "302"},
    "ThinkPHP":  {"path": "/admin/login", "success_string": "index", "success_status": "200"},
    "Laravel":   {"path": "/login",    "success_string": "Dashboard", "success_status": "302"},
    "Drupal":    {"path": "/user/login", "success_string": "toolbar",  "success_status": "302"},
    "Joomla":    {"path": "/administrator/index.php", "success_string": "mod-menu", "success_status": "200"},
    "Tomcat":    {"path": "/manager/html", "success_string": "Apache Tomcat", "success_status": "200"},
    "Jenkins":   {"path": "/login",    "success_string": "Jenkins",   "success_status": "200"},
    "RabbitMQ":  {"path": "/api/overview", "success_string": "rabbitmq", "success_status": "200"},
}


# === 子进程结果数据类 ===
@dataclass
class ChainResult:
    """chain 派发结果 — 给 caller (scan_fingerprint / scan_port) 反馈 + 落 audit.

    字段:
        outcome: 'success' / 'not_found' / 'failed'
        rc:      子进程退出码 (-1 = timeout / no_such_command)
        reason:  失败原因 (timeout / no_module / no_creds / no_success_string
                 / bad_args / sigint / exit_<n>)
        stdout_excerpt: 子进程 stdout 前 500 字节 (调试用, 不写 audit)
        extra:   透传给 audit_log 的 extra 字段 (rc / reason / argv_head 等)
    """
    outcome: str
    rc: int
    reason: str = ""
    stdout_excerpt: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_audit_extra(self) -> Dict[str, Any]:
        """构造 audit_log extra dict (含 rc / reason + 用户 extra)."""
        e = {"rc": self.rc, "reason": self.reason or self.outcome}
        if self.extra:
            e.update(self.extra)
        return e


# === 内部 helper: 写临时凭据文件 ===
def _write_creds_files(creds: Sequence[Tuple[str, str]], brute_module: str) -> Tuple[Optional[Path], Optional[Path]]:
    """根据 brute_module 写临时凭据文件.

    输出约定 (跟各 brute CLI 的 -U/-PASS/-C 期望对齐):
      - mysql/ssh/smb: (user.txt, passwd.txt) — 1 行 user + 1 行 pass
      - redis: (None, passwd.txt) — Redis 6+ ACL user 走 --username 单独传
      - mssql/postgres/mongodb: (None, tsv.txt) — 1 行 user\\tpass TSV, 走 -C
      - web: (user.txt, passwd.txt) — 跟 mysql/ssh 同, 但额外走 --path/--success-string

    :param creds: [(user, pass), ...] 凭据对
    :param brute_module: 跟 subtool_registry 的 'module' 字段对齐 (e.g. 'mysql_brute')
    :return: (user_file, pass_file) Path 对, 不需要时返 (None, path) 或 (None, None)
    :raises OSError: 写文件失败 (caller catch)
    """
    if not creds:
        return (None, None)
    # 取第一对 (chain 单凭据对, creds 由 caller 截到 1)
    user, password = creds[0]

    if brute_module in ("mysql_brute", "ssh_brute", "smb_brute"):
        # 1 行 user + 1 行 pass
        u = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", delete=False,
            prefix=f"{TEMP_DIR_PREFIX}{brute_module}_u_", suffix=".txt",
        )
        u.write(f"{user}\n")
        u.close()
        p = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", delete=False,
            prefix=f"{TEMP_DIR_PREFIX}{brute_module}_p_", suffix=".txt",
        )
        p.write(f"{password}\n")
        p.close()
        return (Path(u.name), Path(p.name))

    if brute_module == "redis_brute":
        # Redis 6+ ACL user 走 --username inline (无 -U file), password 走 -PASS file
        p = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", delete=False,
            prefix=f"{TEMP_DIR_PREFIX}{brute_module}_p_", suffix=".txt",
        )
        p.write(f"{password}\n")
        p.close()
        # user 非空时通过 extra_flags 透传; user 空 (空密码占位) 走 unauth 主路径,
        # 实际上 dispatch_brute 在 creds 为空时已 return, 不会到这.
        return (None, Path(p.name))

    if brute_module in ("mssql_brute", "postgres_brute", "mongodb_brute"):
        # TSV: user<TAB>pass
        t = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", delete=False,
            prefix=f"{TEMP_DIR_PREFIX}{brute_module}_c_", suffix=".tsv",
        )
        t.write(f"{user}\t{password}\n")
        t.close()
        return (None, Path(t.name))

    if brute_module == "web_brute":
        # 1 行 user + 1 行 pass (跟 mysql 同范式)
        u = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", delete=False,
            prefix=f"{TEMP_DIR_PREFIX}{brute_module}_u_", suffix=".txt",
        )
        u.write(f"{user}\n")
        u.close()
        p = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", delete=False,
            prefix=f"{TEMP_DIR_PREFIX}{brute_module}_p_", suffix=".txt",
        )
        p.write(f"{password}\n")
        p.close()
        return (Path(u.name), Path(p.name))

    # 其它 brute_module (rdp/vnc/snmp/ftp/telnet) 不走 chain, 返 None
    logger.debug(f"_write_creds_files 未知 brute_module={brute_module!r}, 返 None")
    return (None, None)


def _cleanup_creds_files(*files: Optional[Path]) -> None:
    """清临时凭据文件 — best-effort, missing_ok 防并发删."""
    for f in files:
        if f is None:
            continue
        try:
            f.unlink(missing_ok=True)
        except OSError as e:
            logger.debug(f"清临时凭据文件失败 (不阻断): {f} → {e}")


# === 内部 helper: 拼 argv ===
def _resolve_brute_argv(
    cli_name: str,
    target: str,
    creds: Sequence[Tuple[str, str]],
    user_file: Optional[Path],
    pass_file: Optional[Path],
    extra_flags: Optional[Dict[str, Any]] = None,
    brute_module: str = "",
) -> List[str]:
    """拼子进程 argv (走 ``darkhunter.py <cli_name> ...`` 形式).

    :param cli_name: console_script entry name (e.g. 'mysql-brute'), 跟
        pyproject.toml:[project.scripts] + darkhunter.subtool_registry
        对齐. 走 dispatcher 形式保留 28 子工具统一入口, 跟
        tests/conftest.py:darkhunter_cli fixture 范式一致.
    :param target: 'host:port' 格式 (e.g. '88.66:3306')
    :param creds: 凭据对 (用于 --username inline 透传, e.g. Redis)
    :param user_file: -U / -C / --user-file 临时文件
    :param pass_file: -PASS / --pass-file 临时文件
    :param extra_flags: 调用方注入 (cms_name / pivot_path / --path / --success-string 等)
    :return: 完整 argv list, 第一个是 python 解释器
    """
    # 项目根 (跟 darkhunter_cli fixture 推导一致: __file__ 找 darkhunter.py)
    project_root = Path(__file__).resolve().parent.parent
    argv: List[str] = [sys.executable, str(project_root / "darkhunter.py"), cli_name]

    # 通用 flag: 避免子进程染色 + 进度噪音窜到父 stdout
    argv.extend(["--no-color", "--quiet"])

    # 拆 target → host + port (走 'host:port' 或 'host' 兜底)
    if ":" in target:
        host, _, port_s = target.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            # target 形如 'http://88.66:8080/path' → 整段当 host, port 走 default
            host, port = target, 0
    else:
        host, port = target, 0

    # 协议层 target 拼装 (各 CLI 的 -H/--host 形参一致)
    argv.extend(["-H", host])
    if port > 0:
        argv.extend(["-P", str(port)])
    else:
        # 协议 default port 由各 brute CLI 自己填, 这里不强制
        pass

    # 凭据文件挂载 (按协议层约定)
    if user_file is not None and pass_file is not None:
        # mysql / ssh / smb / web: -U + -PASS
        argv.extend(["-U", str(user_file), "-PASS", str(pass_file)])
    elif pass_file is not None and user_file is None:
        # redis / mssql / postgres / mongodb: -PASS / -C 单文件
        if cli_name == "redis-brute":
            argv.extend(["-PASS", str(pass_file)])
        else:  # mssql/postgres/mongodb: -C TSV
            argv.extend(["-C", str(pass_file)])

    # Redis ACL --username inline (user 非空时, e.g. default/666888)
    if cli_name == "redis-brute" and creds:
        user = creds[0][0]
        if user:
            argv.extend(["--username", user])

    # WAF 强制 off (chain 场景非 TTY, --waf-mode auto 触发 input() 阻塞)
    if brute_module in WAF_CAPABLE_BRUTE_MODULES:
        argv.extend(["--waf-mode", "off"])

    # 限并发 (单凭据对, 5 足够, 减轻目标机)
    argv.extend(["--threads", str(DEFAULT_THREADS)])

    # 落盘到临时 jsonl (走 tmp 目录, 父进程读)
    out_jsonl = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", delete=False,
        prefix=f"{TEMP_DIR_PREFIX}{cli_name}_out_", suffix=".jsonl",
    )
    out_jsonl.close()
    # 注: 只有 nuclei-brute 有 -o 别名, 其它 14 个 brute CLI 走 --output 长选项
    argv.extend(["--output", out_jsonl.name])

    # extra_flags 透传 (cms_name→web path/success-string, pivot_path, etc.)
    if extra_flags:
        cms_name = extra_flags.get("cms_name")
        pivot_path = extra_flags.get("pivot_path", "")
        if cli_name == "web-brute":
            # 强制 --path / --success-string / --success-status (硬编码查表)
            cfg = _WEB_SUCCESS_STRINGS.get(cms_name or "")
            if not cfg:
                # 兜底: 用 pivot_table 的 brute_path, success_string 留 None
                # (web-brute 仍要求 caller 传 success-string, 缺则 fall through)
                if pivot_path:
                    argv.extend(["--path", pivot_path])
            else:
                argv.extend(["--path", cfg.get("path", pivot_path)])
                ss = cfg.get("success_string", "")
                sst = cfg.get("success_status", "200")
                if ss:
                    argv.extend(["--success-string", ss])
                argv.extend(["--success-status", sst])

    return argv


# === 内部 helper: 跑子进程 ===
def _run_subprocess(argv: List[str], timeout: int) -> Tuple[int, str, str]:
    """subprocess.run 包装, swallow 异常, 返 (rc, stdout, stderr).

    :param argv: 完整 argv (含 python 解释器)
    :param timeout: 单次超时秒数
    :return: (rc, stdout, stderr) — rc=-1 表 timeout/no_such_command

    注: Windows GBK 兜底 — Python 3.8 默认 subprocess text=True 用系统编码 (GBK),
    跟子进程 UTF-8 输出冲突, 全套 pytest 跑会触发 UnicodeDecodeError + IndexError
    (stderr reader thread 空 list 越界). 强制 encoding="utf-8" + errors="replace" 兜底.
    """
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",      # 显式 UTF-8, 防 Windows GBK 跨进程编码错
            errors="replace",      # 不可解码字节走 U+FFFD, 不抛
            timeout=timeout,
            cwd=str(Path(__file__).resolve().parent.parent),
            # Windows 防 cmd.exe 弹窗 (CREATE_NO_WINDOW = 0x08000000)
            creationflags=0x08000000 if sys.platform == "win32" else 0,
        )
        return (proc.returncode, proc.stdout or "", proc.stderr or "")
    except subprocess.TimeoutExpired as e:
        logger.debug(f"[chain] 子进程 timeout ({timeout}s): {argv[:3]}")
        return (-1, "", f"timeout_after_{timeout}s")
    except FileNotFoundError as e:
        logger.debug(f"[chain] 解释器或脚本缺失: {e}")
        return (-1, "", f"no_such_command: {e}")
    except OSError as e:
        logger.debug(f"[chain] 子进程 OSError: {e}")
        return (-1, "", f"os_error: {e}")


# === 内部 helper: rc → 4 态 outcome ===
def _classify_outcome(rc: int, stdout: str, stderr: str) -> Tuple[str, str]:
    """子进程退出码 → (outcome, reason) 映射.

    :param rc: 子进程退出码 (-1 = timeout/no_such_command/os_error)
    :param stdout: 子进程 stdout (没用到, 留接口)
    :param stderr: 子进程 stderr (rc=-1 时含 timeout/no_such_command reason)
    :return: (outcome, reason) — outcome ∈ {success, not_found, failed}
    """
    if rc == 0:
        # 退出 0: brute 子工具的"无命中"语义 (跟项目 §2.5 4 态 NOT_FOUND 对齐)
        return ("not_found", "exit_0_no_hit")
    if rc == 1:
        # 退出 1: 有命中 (跟 mysql/redis/ssh 协议层 FOUND / SUCCESS 语义对齐)
        return ("success", "exit_1_hit")
    if rc == 2:
        # 退出 2: 参数错 (跟项目 §2.5 ERROR 语义对齐)
        return ("failed", "bad_args")
    if rc == 130:
        # 退出 130: SIGINT / Ctrl+C
        return ("failed", "sigint")
    if rc == -1:
        # -1: 我们 _run_subprocess 内部 swallow 后返的 sentinel
        return ("failed", stderr or "subprocess_error")
    return ("failed", f"exit_{rc}")


# === 内部 helper: 找 console_script entry name ===
def _lookup_cli_name(brute_module: str) -> Optional[str]:
    """brute_module ('mysql_brute') → console_script entry ('mysql-brute').

    :param brute_module: Python module path 末段 (e.g. 'mysql_brute')
    :return: 匹配的 SubToolDef.name, 没找到返 None
    """
    try:
        from darkhunter.subtool_registry import SUB_TOOLS  # 延迟 import 避免硬耦合
    except Exception as e:
        logger.debug(f"[chain] 导入 subtool_registry 失败: {e}")
        return None
    for tool in SUB_TOOLS:
        # tool.module 形如 'brute.mysql_brute' → 末段 == 'mysql_brute'
        if tool.module.split(".")[-1] == brute_module:
            return tool.name
    return None


# === 公开 API ===
def dispatch_brute(
    *,
    trigger_flag: str,
    target: str,
    brute_module: str,
    creds: Sequence[Tuple[str, str]],
    extra_flags: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> ChainResult:
    """派发 brute CLI 子进程, 落 audit, 返回结果.

    公开单点入口, 2 个 chain hook 都调这里:
      - scan_fingerprint.py:538 --auto-pivot confirm 分支
      - scan_port.py:658 --brute-then 分支

    行为:
      1. 校验 creds / brute_module / (web 时) cms_name, 缺则返 failed
      2. 写临时凭据文件 (try/finally 兜底清)
      3. 拼 argv (走 darkhunter.py dispatcher 形式)
      4. subprocess.run + capture_output + timeout
      5. rc → 4 态 outcome 映射
      6. log_chain_event 落 audit (creds 走 mask_credential 遮蔽)
      7. 清理临时文件 (--output jsonl 暂时不删, 留调试; 凭据文件必清)

    :param trigger_flag: '--auto-pivot' / '--brute-then' (落 audit 用)
    :param target: 'host:port' 格式 (e.g. '88.66:3306')
    :param brute_module: pivot_table 的 brute_module 字段 ('mysql_brute' / 'web_brute' / ...)
    :param creds: [(user, pass), ...] — chain 单凭据对, 通常 caller 截到 1
    :param extra_flags: 透传给 argv (cms_name / pivot_path 等)
    :param timeout: 单次子进程超时秒数 (默认 30)
    :return: ChainResult (outcome / rc / reason / stdout_excerpt / extra)
    """
    # === 1. 前置校验 ===
    if not creds:
        return ChainResult(
            outcome="failed", rc=-1, reason="no_creds",
            extra={"trigger_flag": trigger_flag, "target": target},
        )

    cli_name = _lookup_cli_name(brute_module)
    if cli_name is None:
        return ChainResult(
            outcome="failed", rc=-1, reason="no_module",
            extra={"trigger_flag": trigger_flag, "target": target, "brute_module": brute_module},
        )

    # Web 协议强制 cms_name 在 _WEB_SUCCESS_STRINGS 查表 (否则 --success-string
    # 拿不到, web-brute 没法判命中, 走默认 200 假阳风险)
    if brute_module == "web_brute":
        cms_name = (extra_flags or {}).get("cms_name", "")
        if not cms_name or cms_name not in _WEB_SUCCESS_STRINGS:
            return ChainResult(
                outcome="failed", rc=-1, reason="no_success_string",
                extra={
                    "trigger_flag": trigger_flag, "target": target,
                    "brute_module": brute_module, "cms_name": cms_name,
                },
            )

    # === 2. 写临时凭据文件 (try/finally 清) ===
    user_file: Optional[Path] = None
    pass_file: Optional[Path] = None
    try:
        try:
            user_file, pass_file = _write_creds_files(creds, brute_module)
        except OSError as e:
            logger.debug(f"[chain] 写临时凭据文件失败 (不阻断): {e}")
            return ChainResult(
                outcome="failed", rc=-1, reason="tmpfile",
                extra={"trigger_flag": trigger_flag, "target": target, "err": str(e)},
            )

        if pass_file is None and user_file is None:
            return ChainResult(
                outcome="failed", rc=-1, reason="no_creds_file",
                extra={"trigger_flag": trigger_flag, "target": target, "brute_module": brute_module},
            )

        # === 3. 拼 argv ===
        try:
            argv = _resolve_brute_argv(
                cli_name, target, creds, user_file, pass_file, extra_flags,
                brute_module=brute_module,
            )
        except Exception as e:
            logger.debug(f"[chain] 拼 argv 失败 (不阻断): {e}")
            return ChainResult(
                outcome="failed", rc=-1, reason="argv_build",
                extra={"trigger_flag": trigger_flag, "target": target, "err": str(e)},
            )

        # === 4. 跑子进程 ===
        rc, stdout, stderr = _run_subprocess(argv, timeout=timeout)

        # === 5. 4 态 outcome 映射 ===
        outcome, reason = _classify_outcome(rc, stdout, stderr)

        # === 6. 落 audit ===
        try:
            from tools.audit_log import log_chain_event  # 延迟 import 防耦合
            cms_or_service = (
                (extra_flags or {}).get("cms_name", brute_module) if brute_module == "web_brute"
                else f"{brute_module} {((extra_flags or {}).get('version', '') or '')}".strip()
            )
            log_chain_event(
                trigger_flag=trigger_flag,
                target=target,
                cms_or_service=cms_or_service,
                creds_attempted=creds,
                outcome=outcome,
                extra={
                    "rc": rc,
                    "reason": reason,
                    "brute_module": brute_module,
                    "cli_name": cli_name,
                },
            )
        except Exception as e:
            logger.debug(f"[chain] log_chain_event 失败 (不阻断): {e}")

        return ChainResult(
            outcome=outcome, rc=rc, reason=reason,
            stdout_excerpt=(stdout or "")[:500],
            extra={"brute_module": brute_module, "cli_name": cli_name},
        )

    finally:
        # === 7. 必清临时凭据文件 (--output jsonl 留调试, 不清) ===
        _cleanup_creds_files(user_file, pass_file)


# === CLI 自检 ===
def _self_check() -> bool:
    """模块自检: 静态检查 + 不真发包.

    :return: True 全 PASS, False 有 FAIL
    """
    print("[self-check] tools/chain_runner.py 启动自检")
    fails = []

    # 1. dispatch_brute 函数存在
    if not callable(dispatch_brute):
        fails.append("dispatch_brute 不可调用")

    # 2. _WEB_SUCCESS_STRINGS 覆盖 9 个 (6 Web CMS + 3 Web 服务)
    expected_cms = {"RuoYi", "WordPress", "ThinkPHP", "Laravel", "Drupal", "Joomla",
                    "Tomcat", "Jenkins", "RabbitMQ"}
    missing = expected_cms - set(_WEB_SUCCESS_STRINGS.keys())
    if missing:
        fails.append(f"_WEB_SUCCESS_STRINGS 缺: {missing}")

    # 3. _lookup_cli_name 对常见 brute_module 返对
    test_cases = {
        "mysql_brute": "mysql-brute",
        "redis_brute": "redis-brute",
        "ssh_brute": "ssh-brute",
        "web_brute": "web-brute",
        "mssql_brute": "mssql-brute",
        "postgres_brute": "postgres-brute",
        "mongodb_brute": "mongodb-brute",
        "smb_brute": "smb-brute",
    }
    for mod, expected_cli in test_cases.items():
        got = _lookup_cli_name(mod)
        if got != expected_cli:
            fails.append(f"_lookup_cli_name({mod!r}) 返 {got!r}, 期望 {expected_cli!r}")

    # 4. _write_creds_files 写 + 读回 (mock 写)
    try:
        u, p = _write_creds_files([("root", "root")], "mysql_brute")
        if u is None or p is None:
            fails.append("_write_creds_files mysql_brute 没返文件")
        else:
            if not u.read_text(encoding="utf-8").strip() == "root":
                fails.append(f"user 文件内容错: {u.read_text(encoding='utf-8')!r}")
            if not p.read_text(encoding="utf-8").strip() == "root":
                fails.append(f"pass 文件内容错: {p.read_text(encoding='utf-8')!r}")
            _cleanup_creds_files(u, p)
    except Exception as e:
        fails.append(f"_write_creds_files 抛: {e}")

    # 5. _classify_outcome rc 映射
    cls_cases = {
        (0, "", ""): ("not_found", "exit_0_no_hit"),
        (1, "", ""): ("success", "exit_1_hit"),
        (2, "", ""): ("failed", "bad_args"),
        (130, "", ""): ("failed", "sigint"),
        (-1, "", "timeout_after_30s"): ("failed", "timeout_after_30s"),
        (99, "", ""): ("failed", "exit_99"),
    }
    for (rc, so, se), (exp_o, exp_r) in cls_cases.items():
        got_o, got_r = _classify_outcome(rc, so, se)
        if (got_o, got_r) != (exp_o, exp_r):
            fails.append(f"_classify_outcome({rc}) 返 ({got_o!r},{got_r!r}), 期望 ({exp_o!r},{exp_r!r})")

    # 6. dispatch_brute 前置校验 (不真子进程)
    r1 = dispatch_brute(trigger_flag="--test", target="x:1", brute_module="mysql_brute", creds=[])
    if r1.outcome != "failed" or r1.reason != "no_creds":
        fails.append(f"空 creds 校验错: {r1}")
    r2 = dispatch_brute(trigger_flag="--test", target="x:1", brute_module="no_such_brute", creds=[("a","b")])
    if r2.outcome != "failed" or r2.reason != "no_module":
        fails.append(f"无 module 校验错: {r2}")
    r3 = dispatch_brute(trigger_flag="--test", target="x:1", brute_module="web_brute", creds=[("a","b")])
    if r3.outcome != "failed" or r3.reason != "no_success_string":
        fails.append(f"web 无 cms_name 校验错: {r3}")

    if fails:
        for f in fails:
            print(f"[FAIL] {f}")
        return False
    print(f"[OK] chain_runner 自检 PASS: 5 项检查全过, _WEB_SUCCESS_STRINGS 9 条, "
          f"_lookup_cli_name 8 条, _classify_outcome 6 case, dispatch_brute 3 前置校验")
    return True


if __name__ == "__main__":
    _self_check()
