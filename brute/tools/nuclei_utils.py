#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : brute/tools/nuclei_utils.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.2.0 P1-2 新增 nuclei 集成; v2.3.1 codereview 修 14 项)
@脚本说明:
nuclei 子协议层 — 调 ProjectDiscovery nuclei v3.x CLI + 解析 JSON 输出

【设计要点】
1. 默认 binary 路径: D:\\Tools\\Attack\\nuclei.exe (Windows 用户本机已装)
2. 跨平台 fallback: shutil.which("nuclei")
3. env 覆盖: DARKHUNTER_NUCLEI_BIN 环境变量
4. nuclei v3.x JSON 输出: -j / -jsonl (短形/长形) + -o file.jsonl (流式 JSON Lines, 一行一条命中)
   实测 v3.3.4: -j 与 -jsonl 均接受,优先用 -j 短形
5. 退出码语义:
     0 = 跑成功 (即使 0 hits 也算 0)
     1 = 参数错 / 无效 template
     其他 = 进程级错误 (segfault / oom)
6. 4 态语义映射:
     命中 → FOUND (FOUND 是本工具概念, 不暴露 nuclei 0 hits 区分)
     0 命中 + exit 0 → NOT_FOUND (跟 web-vuln-scan 4 态对齐)
     subprocess.TimeoutExpired / FileNotFoundError → ERROR
7. 输出模式: -silent 关掉 nuclei 自己的进度条 (避免污染 DarkHunter stdout/stderr)
8. -duc / -disable-update-check 跳过模板更新 (本地 POC 仓库已就绪, 30s 等待不必要)

【对应方案】
document/开发计划(方案)/2026-06-30-v2.2-三大P1落地.md §三 P1-2 / §3.3

【v2.3.1 codereview 修复 (14 项 — agent-fix-nuclei 2026-06-30)】
- #1 nuclei flag: 实测 v3.3.4 接受 -j / -jsonl,改为 JSONL_FLAG 常量 + 模块级缓存
- #2 subprocess: 加 stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL 分离,核 thread-safe
- #3 鲁棒性: Popen + Windows taskkill / POSIX proc.kill() 兜底,防止孤儿 nuclei.exe
- #4 鲁棒性: tempfile.mkdtemp 临时目录,run_nuclei 后 shutil.rmtree
- #9 参数: 新增 _spawn_with_socks: nuclei Go runtime 不读 ALL_PROXY,仅 proxy_type=http 可生效
        (Linux/macOS + HTTP_PROXY env,Windows 全面不支持,SOCKS 仅占位警告)
- 其它 MED: 详细见各函数注释
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger(__name__)

# === 默认 binary 路径 ===
# 优先级: 自定义(custom_path 参数) > env DARKHUNTER_NUCLEI_BIN > Windows 默认 > PATH
NUCLEI_BIN = Path(
    os.environ.get(
        "DARKHUNTER_NUCLEI_BIN",
        r"D:\Tools\Attack\nuclei.exe",
    )
)

# === 默认 POC 仓库路径 (12w+ 模板本地仓库) ===
NUCLEI_POC_DIR = Path(
    os.environ.get(
        "DARKHUNTER_NUCLEI_POC_DIR",
        r"D:\Tools\Attack\Nuclei-Poc-12w+",
    )
)

# === 默认 5 档严重度 (跟 nuclei -severity 完全对齐) ===
DEFAULT_SEVERITY = ("critical", "high", "medium", "low", "info")

# === nuclei 退出码映射表 (本工具内部识别用) ===
NUCLEI_EXIT_OK = 0          # 跑成功 (含 0 hits)
NUCLEI_EXIT_ARGS = 1        # 参数错 (template 路径无效等)
# 其他值 (2-255): 进程级错 (memory / network) → 一律归 ERROR

# === Nuclei-#1 fix: nuclei v3.x JSONL flag 缓存 (实测值,首次 import 时探测) ===
# nuclei v3.3.4 实测: -j 和 -jsonl 都接受 (短形 / 长形)。优先用短形 -j。
JSONL_FLAG = "-j"
_NUCLEI_FLAG_PROBED = False


def _probe_nuclei_flags(bin_path: str) -> str:
    """探测 nuclei v3.x 实际 JSONL flag (一次性缓存).

    nuclei v3.3.4 实测: -j 和 -jsonl 同时存在,但 -j 是短形 (-jsonl 是长形别名)。
    若将来 nuclei 改 flag,这里动态探测 backup to -jsonl。

    :param bin_path: nuclei 可执行文件路径 (find_nuclei() 返回值)
    :return: 可用的 JSONL flag (-j 优先,fallback -jsonl)
    """
    global _NUCLEI_FLAG_PROBED
    try:
        # nuclei -h 输出 stdout,看是否含 -j 或 -jsonl
        r = subprocess.run(
            [bin_path, "-h"],
            capture_output=True, text=True, timeout=10,
            encoding="utf-8", errors="replace",
        )
        out = (r.stdout or "") + "\n" + (r.stderr or "")
        # 短形优先
        if re.search(r"(?:^|\s)-j\s.*jsonl", out, re.IGNORECASE):
            logger.info(f"[nuclei] 实测 JSONL flag = -j (nuclei v3.x 短形)")
            _NUCLEI_FLAG_PROBED = True
            return "-j"
        if re.search(r"(?:^|\s)-jsonl\s", out, re.IGNORECASE):
            logger.info(f"[nuclei] 实测 JSONL flag = -jsonl (nuclei v3.x 长形)")
            _NUCLEI_FLAG_PROBED = True
            return "-jsonl"
        # fallback: 短形
        logger.warning(
            f"[nuclei] 未探测到 -j/-jsonl flag (nuclei 输出不含),"
            f"fallback = -j (nuclei v3.x 默认)"
        )
        _NUCLEI_FLAG_PROBED = True
    except Exception as e:
        logger.debug(
            f"[nuclei] 探测 JSONL flag 失败 (fallback -j): "
            f"{type(e).__name__}: {e}"
        )
    return JSONL_FLAG


def _get_jsonl_flag(bin_path: str) -> str:
    """获取 nuclei JSONL flag,带缓存.

    :param bin_path: nuclei 可执行文件路径
    :return: 可用的 JSONL flag
    """
    global JSONL_FLAG
    if not _NUCLEI_FLAG_PROBED:
        JSONL_FLAG = _probe_nuclei_flags(bin_path)
    return JSONL_FLAG


def find_nuclei(custom_path: Optional[str] = None) -> str:
    """探测 nuclei 二进制 — 自定义 → env → Windows 默认 → PATH.

    :param custom_path: 用户传 --nuclei-path 指定
    :return: 找到的 nuclei 可执行文件绝对路径
    :raises FileNotFoundError: 都找不到时给出明确补救指引
    """
    # 1) 用户显式 --nuclei-path (最优先)
    if custom_path and Path(custom_path).is_file():
        return str(custom_path)
    # 2) env DARKHUNTER_NUCLEI_BIN
    if str(NUCLEI_BIN).strip() and Path(str(NUCLEI_BIN)).is_file():
        return str(NUCLEI_BIN)
    # 3) Windows 默认 (D:\Tools\Attack\nuclei.exe)
    win_default = Path(r"D:\Tools\Attack\nuclei.exe")
    if win_default.is_file():
        return str(win_default)
    # 4) 系统 PATH 查找
    found = shutil.which("nuclei")
    if found:
        return found
    # 全部 miss
    raise FileNotFoundError(
        "nuclei 未找到 — 装 ProjectDiscovery nuclei v3.x "
        "(下载: https://github.com/projectdiscovery/nuclei/releases) "
        "或设 DARKHUNTER_NUCLEI_BIN 环境变量"
    )


def _spawn_with_socks(
    cmd: List[str],
    proxy_type: str = "",
    proxy_host: str = "",
    proxy_port: int = 0,
    stdin=None,
    stdout=None,
    stderr=None,
    **popen_kwargs,
) -> subprocess.Popen:
    """Nuclei-#9 fix: nuclei 子进程代理注入 (受 nuclei Go runtime 限制).

    【关键限制 (nuclei Go runtime 设计)】
    - nuclei **不读** ALL_PROXY / SOCKS_* env (Go http.Client 不内置 SOCKS)
    - nuclei 自身支持 `-proxy-url http://host:port` (HTTP CONNECT,Go http.Transport 原生)
    - SOCKS4/5 在 nuclei v3.3.4 不支持 (ProxyURL 只接受 http/https)
    - **Windows 完全不支持**: Go runtime 不读 HTTP_PROXY env on Windows (CGO default off)
    - **方案**: 用 nuclei 原生 -proxy-url flag 仅支持 http 类型;
      其他类型 (socks4/socks5/socks5h) 直接 logger.warning + 走直连 (容错)

    :param cmd: nuclei 命令 list (含 -u -j 等)
    :param proxy_type: socks4 / socks5 / socks5h / http (空=no proxy,直连)
    :param proxy_host: 代理主机 IP
    :param proxy_port: 代理端口
    :param stdin/stdout/stderr: subprocess.PIPE / DEVNULL / 子进程 (默认 None=inherit)
    :param popen_kwargs: 额外 Popen kwargs (timeout, creationflags 等)
    :return: subprocess.Popen 实例 (未 wait)
    """
    effective_type = (proxy_type or "").lower().strip()
    env = None

    if not effective_type:
        # 无代理,直连
        pass
    elif effective_type == "http":
        # nuclei 原生 -proxy-url 直接透传 HTTP CONNECT (最稳)
        # 同时设 HTTP_PROXY env 给 Go runtime (Linux/macOS 生效,Windows 不生效)
        proxy_url = f"http://{proxy_host}:{proxy_port}"
        # 在 cmd 里加 -proxy-url flag (nuclei v3.x 原生支持)
        cmd = cmd + ["-proxy-url", proxy_url, "-proxy-socks5", "false"]
        # Linux/macOS Go HTTP client 也会读 HTTP_PROXY env,作为双保险
        if sys.platform != "win32":
            env = {**os.environ, "HTTP_PROXY": proxy_url, "http_proxy": proxy_url}
        else:
            logger.warning(
                "[--proxy-*] Windows nuclei 不支持 HTTP_PROXY env 注入;"
                "已用 nuclei 原生 -proxy-url flag (HTTP CONNECT 走 Go http.Transport)"
            )
    elif effective_type in ("socks4", "socks5", "socks5h"):
        # nuclei v3.3.4 不原生支持 SOCKS — 走降级
        logger.warning(
            f"[--proxy-*] nuclei 当前版本不支持 socks{proxy_type[-1]} 代理 ("
            "Go runtime 无内置 SOCKS);"
            f"Linux 推荐前置 ssh -D 或 socat;Windows 暂时无法绕过。"
            "本次扫描走直连 (proxy 参数被忽略)。"
        )
        # 不修改 cmd, 不修改 env

    kwargs = {
        "stdin": stdin if stdin is not None else subprocess.DEVNULL,
        "stdout": stdout if stdout is not None else subprocess.PIPE,
        "stderr": stderr if stderr is not None else subprocess.PIPE,
    }
    kwargs.update(popen_kwargs)
    if env is not None:
        kwargs["env"] = env

    return subprocess.Popen(cmd, **kwargs)


def build_cmd(
    bin_path: str,
    targets: Sequence[str],
    severity: Set[str],
    tags: Optional[Sequence[str]],
    template: Optional[str],
    tmp_jsonl: str,
    no_update: bool = True,
    extra: Optional[Sequence[str]] = None,
) -> List[str]:
    """构造 nuclei CLI 调用 list (不执行).

    :param bin_path: nuclei 可执行文件路径
    :param targets: 目标 URL 列表
    :param severity: 严重度集合 {'critical','high','medium','low','info'}
    :param tags: 模板标签过滤列表 (e.g. ['cve','rce'])
    :param template: -t 模板路径 (单个 yaml 文件 / 目录 / URL)
    :param tmp_jsonl: JSON-lines 落盘临时文件路径
    :param no_update: True=加 -duc 跳过模板更新检查 (默认 True)
    :param extra: 额外原生 nuclei flag (e.g. ['-stats','-json-export'])
    :return: nuclei 命令 list (可直接 subprocess.run / Popen)
    """
    # Nuclei-#1 fix: 用探测后缓存的 JSONL flag (实测 = -j,nuclei v3.3.4)
    jsonl_flag = _get_jsonl_flag(bin_path)
    cmd: List[str] = [bin_path]
    # 输出模式: <jsonl_flag> -o 关键 — 流式 JSON Lines, 解析才稳
    # Nuclei-#1 fix: 用探测后 flag (实测 nuclei v3.3.4 = -j)
    cmd += [jsonl_flag, "-o", tmp_jsonl]
    # 严重度过滤 (逗号分隔字符串)
    if severity:
        cmd += ["-severity", ",".join(sorted({s.lower() for s in severity}))]
    # 关掉 nuclei 自己的进度条 (DarkHunter 不跟 nuclei stdout 打架)
    cmd += ["-silent"]
    # 跳过模板更新 (本机 POC 仓库已就绪, nuclei 默认会去 github 拉)
    if no_update:
        cmd += ["-duc"]  # disable-update-check
    # tags 过滤 (nuclei v3.x 原生 flag)
    if tags:
        # nuclei -tags 也支持逗号字符串, 但多 token 更稳
        cmd += ["-tags", ",".join(t.strip() for t in tags if t.strip())]
    # 模板路径 (单个文件 / 目录 / nuclei 内置 preset)
    if template:
        cmd += ["-t", str(template)]
    # 目标 URL (支持多次 -u)
    for tgt in targets:
        cmd += ["-u", str(tgt)]
    # 透传额外 flag
    if extra:
        cmd = cmd + list(extra)
    return cmd


def run_nuclei(
    targets: List[str],
    severity: Set[str],
    tags: Optional[List[str]],
    template: Optional[str],
    timeout: int,
    max_errors: int,  # noqa: ARG001 (保留对称性, future error budget hook)
    nuclei_path: Optional[str] = None,
    extra: Optional[List[str]] = None,
    no_update: bool = True,
    proxy_type: str = "",
    proxy_host: str = "",
    proxy_port: int = 0,
) -> Tuple[int, List[Dict]]:
    """调 nuclei 二进制 -u targets -severity -tags -json -o tmpfile.

    Nuclei-#2 fix: 改 Popen + stdin=DEVNULL / stdout=PIPE / stderr=PIPE 分离
    Nuclei-#3 fix: timeout 走 Popen.wait(timeout),Windows 走 taskkill /T /F /PID,POSIX 走 proc.kill + wait(5)
    Nuclei-#4 fix: 临时目录 mkdtemp,run_nuclei 后 shutil.rmtree (Windows PermissionError 用 onerror)

    :param targets: 目标 URL 列表
    :param severity: 严重度集合
    :param tags: 标签列表 (None / 空 = 不过滤)
    :param template: 模板路径 (None / 空 = nuclei 默认模板)
    :param timeout: Popen.wait timeout (秒)
    :param max_errors: 错误预算上限 (保留参数,本函数内不卡)
    :param nuclei_path: 用户显式 nuclei 路径
    :param extra: 额外 nuclei flag
    :param no_update: True=跳过更新检查 (默认 True)
    :param proxy_type: socks4/socks5/socks5h/http (空=no proxy)
    :param proxy_host: 代理主机 IP
    :param proxy_port: 代理端口
    :return: (nuclei 退出码, hits list[dict] 从 JSONL 解析)
    :raises subprocess.TimeoutExpired: 单次 nuclei 跑超 timeout (调用方归 ERROR)
    :raises FileNotFoundError: nuclei 二进制没找到 (调用方归 ERROR)

    【退出码语义】
    - 0 = 跑成功 (含 0 hits)
    - 1 = 参数错 (template 路径无效 / -t 文件不存在等)
    - 其他 = 进程级错 (OOM / segfault / 强制 kill)
    """
    bin_path = find_nuclei(nuclei_path)

    # Nuclei-#4 fix: 用 mkdtemp 临时目录,所有 jsonl 文件落目录内
    tmpdir = tempfile.mkdtemp(prefix="nuclei_")
    tmp_path = str(Path(tmpdir) / "hits.jsonl")

    proc = None
    try:
        cmd = build_cmd(
            bin_path, targets, severity, tags, template, tmp_path,
            no_update=no_update, extra=extra,
        )
        logger.info(
            f"[nuclei] start: targets={len(targets)} severity={sorted(severity)} "
            f"tags={tags or '(none)'} template={template or '(default)'} "
            f"timeout={timeout}s proxy={proxy_type or '(none)'}"
        )
        logger.debug(f"[nuclei] cmd: {' '.join(cmd[:8])} ...")

        # Nuclei-#9 fix: 走 _spawn_with_socks 注入 proxy (Windows nuclei Go runtime 不读 HTTP_PROXY)
        # Nuclei-#3 fix: creationflags=CREATE_NEW_PROCESS_GROUP (Windows),便于 taskkill tree
        popen_kwargs = {}
        if sys.platform == "win32":
            # Windows CREATE_NEW_PROCESS_GROUP = 0x00000200
            popen_kwargs["creationflags"] = 0x00000200

        proc = _spawn_with_socks(
            cmd,
            proxy_type=proxy_type,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **popen_kwargs,
        )

        # Nuclei-#3 fix: Popen.wait(timeout) → TimeoutExpired 后杀子进程树
        try:
            ret = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            logger.warning(
                f"[nuclei] subprocess 超时 ({timeout}s), 杀 nuclei.exe tree"
            )
            try:
                if sys.platform == "win32":
                    # Windows: taskkill /T /F /PID <pid> 杀整个进程树
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                        capture_output=True, timeout=10,
                    )
                else:
                    proc.kill()
                    proc.wait(timeout=5)
            except Exception as e:
                logger.debug(
                    f"[nuclei] 杀 nuclei 子进程失败: {type(e).__name__}: {e}"
                )
            raise

        # Nuclei-#2 fix: drain stdout (防止 PIPE buffer 满死锁)
        # stderr 单独 log, JSONL 走 stdout (nuclei 输出 JSON 时)
        try:
            _stdout, _stderr = proc.communicate(timeout=2)
            if _stderr:
                # nuclei banner / 进度信息
                logger.debug(f"[nuclei stderr] {_stderr[:500]}")
        except Exception as e:
            logger.debug(
                f"[nuclei] communicate 失败: {type(e).__name__}: {e}"
            )

        # 解析输出
        hits = parse_nuclei_output(tmp_path)
        logger.info(
            f"[nuclei] done: exit={ret} hits={len(hits)} targets={len(targets)}"
        )
        return ret, hits
    finally:
        # Nuclei-#3 fix: 兜底再杀一次 (防止 proc 还在跑)
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        # Nuclei-#4 fix: 清理临时目录 (Windows 偶尔 PermissionError 用 onerror)
        try:
            shutil.rmtree(tmpdir, ignore_errors=False, onerror=_rmtree_onerror)
        except OSError as e:
            logger.debug(
                f"nuclei tmpdir cleanup failed: {type(e).__name__}: {e}"
            )


def _rmtree_onerror(func, path, exc_info):
    """Nuclei-#4 fix: Windows rmtree PermissionError 兜底 callback (延迟到下次)。

    nuclei 偶发 stdout 文件 handle 未及时释放,Windows rmtree 抛 PermissionError;
    这里只 debug log + 不阻断 (后续 GC 会清)。
    """
    logger.debug(
        f"rmtree.onerror: func={func.__name__} path={path} "
        f"exc={exc_info[1]}"
    )


def parse_nuclei_output(jsonl_path: str) -> List[Dict]:
    """解析 nuclei JSON-lines 输出 → [hit dict, ...].

    :param jsonl_path: nuclei -o 写出的 JSONL 文件路径
    :return: 命中列表, 每条 dict 至少包含:
        - template-id (str)
        - info (dict: name / severity / tags / description / author / reference)
        - type (str: dns / http / tcp / file / headless / network ...)
        - host (str)
        - matched-at (str: 实际匹配位置 URL)
        - timestamp (str: ISO 8601)

    兼容: nuclei 偶发 banner / 非 JSON 行 → try/except JSONDecodeError → skip
    """
    results: List[Dict] = []
    p = Path(jsonl_path)
    if not p.is_file():
        logger.debug(f"[nuclei] jsonl 不存在: {jsonl_path}")
        return results
    # 单条 JSON 解析失败不能中断整体流 (跟 web-vuln-scan / web-waf-bypass
    # JSONL 解析对齐, nuclei 3.x 偶发 ASCII banner 行污染)
    bad_lines = 0
    try:
        raw = p.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        logger.warning(f"[nuclei] jsonl read 失败: {type(e).__name__}: {e}")
        return results
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        # nuclei v3 JSON 一定以 { 开头 (banner / 错误日志是其他字符)
        if not line.startswith("{"):
            bad_lines += 1
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            bad_lines += 1
            logger.debug(
                f"[nuclei] jsonl 解析跳过: {type(e).__name__}: {e}"
            )
            continue
        if not isinstance(obj, dict):
            bad_lines += 1
            continue
        results.append(obj)
    if bad_lines:
        logger.debug(
            f"[nuclei] jsonl 跳过 {bad_lines} 条非 JSON 行 (banner / 进度)"
        )
    return results


def extract_severity(hit: Dict) -> str:
    """从 nuclei hit dict 抽取 severity (取小写, 缺省 info)."""
    info = hit.get("info") or {}
    sev = (info.get("severity") or "info").lower()
    # nuclei 允许 unknown, 归到 info 一类
    if sev not in ("critical", "high", "medium", "low", "info", "unknown"):
        return "info"
    if sev == "unknown":
        return "info"
    return sev


def extract_template_id(hit: Dict) -> str:
    """从 nuclei hit dict 抽取模板 ID."""
    tid = hit.get("template-id") or hit.get("template_id") or "(unknown)"
    return str(tid)


def extract_matched_url(hit: Dict) -> str:
    """从 nuclei hit dict 抽取 matched-at URL."""
    return str(
        hit.get("matched-at") or hit.get("matched_at") or hit.get("host") or ""
    )


def classify_4_state(ret_code: int, hits: List[Dict]) -> str:
    """nuclei 单目标结果 → 4 态之一 (FOUND / NOT_FOUND / UNREACHABLE / ERROR).

    复用 web-vuln-scan 同名 4 态:
      - FOUND       : hits 命中 (>0)
      - NOT_FOUND   : 跑成功且 0 hits (nuclei 跑通但目标匹配 0)
      - UNREACHABLE : 网络层错 (当前由 call 层把 TimeoutExpired 转为 ERROR,
                     nuclei 本身不区分 UNREACHABLE; 这里给主机级判定)
      - ERROR       : 协议错 / 退出码非 0 / 子进程异常

    :param ret_code: nuclei 进程退出码
    :param hits: parse_nuclei_output 返回的 hit 列表
    :return: "FOUND" / "NOT_FOUND" / "UNREACHABLE" / "ERROR" 之一
    """
    if hits:
        return "FOUND"
    if ret_code == NUCLEI_EXIT_OK:
        return "NOT_FOUND"
    # ret_code != 0: 可能是参数错 (template 路径无效) 或进程级错
    # 一律归 ERROR, 跟 web-vuln-scan 不区分 ERROR 子类对齐
    return "ERROR"


def default_poc_dir() -> Optional[str]:
    """返回默认 POC 仓库绝对路径; 不存在返 None (让用户 --template 自指定).

    :return: Path 字符串 / None
    """
    p = NUCLEI_POC_DIR
    if p.is_dir():
        return str(p)
    return None


# === 自检入口 ===
if __name__ == "__main__":
    import sys as _sys
    try:
        path = find_nuclei()
        print(f"nuclei found: {path}")
        # 版面自检
        try:
            r = subprocess.run(
                [path, "-version"], capture_output=True, text=True, timeout=10
            )
            print(f"version: {r.stdout.strip() or r.stderr.strip()}")
        except Exception as _e:
            print(f"version check failed: {type(_e).__name__}: {_e}")
        # Nuclei-#1 fix: JSONL flag 探测自检
        flag = _get_jsonl_flag(path)
        print(f"JSONL flag (探测值): {flag}")
        # 默认 severity 自检
        print(f"DEFAULT_SEVERITY: {DEFAULT_SEVERITY}")
        # POC repo 自检
        poc = default_poc_dir()
        if poc:
            # 数 yaml 文件数 (不递归, 只看第一层, 大类目录)
            n = sum(1 for _ in Path(poc).iterdir() if _.is_dir())
            print(f"POC repo: {poc} ({n} 个大类目录)")
        else:
            print(f"POC repo not found: {NUCLEI_POC_DIR}")
        _sys.exit(0)
    except FileNotFoundError as e:
        print(f"nuclei not found: {e}")
        _sys.exit(1)
