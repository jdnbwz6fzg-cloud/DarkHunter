#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/__init__.py
@Author  : 星澄河阮
@Time    : 2026/6/27
@脚本说明 :
brute subpackage tools loader — 双注册 + 直接运行兼容。

【职责】
1. Double-register every brute/tools/*.py under both
   brute.tools.<name> and tools.<name> so sub-tool scripts can
   write `from tools.mysql_utils import ...`.
2. Re-export the 3 parent-shared tools/ modules
   (result_writer / dict_loader / redis_brute_io).

【实现步骤】
1. Register self (and parent package if missing) in sys.modules --
   so directly running `brute/<sub>.py` works (Python
   sets sys.path[0] to `brute/`, which makes it find
   `brute/tools/` as `tools` package).
   + L3 配合:注入项目根到 sys.path,让 CLI 内 `from darkhunter.X` 可解析。
2. exec SHARED modules first (leaf deps -- no internal deps).
3. Parse local imports via ast, topo-sort by internal deps.
4. exec local modules in topo order (each double-registered to
   `brute.tools.<name>` AND `tools.<name>`)。

【修复的 bug】
- dispatch 模式(brute 包已加载):与上游一致。
- direct `python brute/<sub>.py` 模式:brute 包不会被自动加载,
  `brute.tools.<name>` 缺失 → 本 __init__ 手动注册 sys.modules。
- M3 拓扑排序失败:不再 raise,降级 warning + 按 _LOCAL 兜底补齐。
"""
from __future__ import annotations
import ast
import importlib.util
import sys
from pathlib import Path

# === 直接运行兼容(L3 配合):
# `python brute/<sub>.py` 时 Python 只把 brute/ 加入 sys.path,
# 项目根不会自动加入。本 __init__ 加载时 (子模块 `from tools.X` 触发) 主动注入
# 项目根,这样 CLI 内的 `from darkhunter.logging_setup import ...` 等顶层包导入
# 在直接运行模式下也能解析(与 dispatch 模式行为一致)。
_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])  # brute/tools/__init__.py → 上 2 级 = 项目根
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# === 兜底: 直接 python brute/<sub>.py 时, brute 包不会被自动加载
# 此时 sys.modules["brute"] 不存在, 但我们 (brute/tools) 正在被以
# "tools" 名字加载. 子模块内的 `from .X` 相对导入需要父包 "brute.tools",
# 但我们没在 sys.modules 里. 这里主动注册.
if "brute" not in sys.modules:
    import types as _types
    _pkg = _types.ModuleType("brute")
    _pkg.__path__ = [str(Path(__file__).resolve().parent.parent)]
    sys.modules["brute"] = _pkg
    del _types, _pkg  # cleanup locals (only when created)
if "brute.tools" not in sys.modules:
    sys.modules["brute.tools"] = sys.modules[__name__]

_THIS_DIR = Path(__file__).resolve().parent
_PARENT_TOOLS = _THIS_DIR.parents[1] / "tools"

_LOCAL = (
    "brute_runner",
    "login_result",
    "mysql_raw_client",
    "mysql_utils",
    "net_utils",          # 端口预检等网络工具
    "proxy_89ip",
    "proxy_chain",        # v2.2.0 P1-3: 协议级代理 (SOCKS5/4/HTTP CONNECT) — 自检 server + 3 入口
    "redis_raw_client",
    "redis_utils",
    "socket_split",
    "ssh_tools",
    "vcode_solver",
    "waf_detect",          # WAF Round: 探测 + 主动指纹 (mysql + redis + mssql + postgres + mongodb + smb)
    "web_autodetect",
    "web_client",
    "web_utils",
    # === Phase 1 (2026-06-29) 内网爆破协议层 (9 个, 3 组 × 3 个) ===
    # 数据库类 (agent-A)
    "mssql_utils",         # TDS 7.x (PRELOGIN + LOGIN7)
    "postgres_utils",      # PG 3.0 (StartupMessage + MD5 auth)
    "mongodb_utils",       # OP_MSG + SCRAM-SHA-1
    # Windows 远程类 (agent-B)
    "smb_utils",           # pysmb wrapper
    "rdp_utils",           # rdpy wrapper
    "vnc_utils",           # RFB 3.8 自写 (server version + VNC Auth DES)
    # 旧协议类 (agent-C)
    "snmp_utils",          # SNMPv2c 自写 (BER 编码 + UDP GET)
    "ftp_utils",           # stdlib ftplib
    "telnet_utils",        # 自写 socket (telnetlib 3.11 已删)
    # === v1.2.0 (2026-06-29) web 应用漏洞扫描协议层 (12 个 utils) ===
    # 注入类 (agent-recon)
    "sqli_utils",          # SQL 注入 (boolean/time/error/UNION)
    "xss_utils",           # XSS (reflected/DOM/属性/Cookie)
    "ssrf_utils",          # SSRF + 开放重定向
    "cmdi_utils",          # 命令注入 (Bash/Shlex)
    # 服务端 (agent-vuln)
    "ssti_utils",          # SSTI / 表达式注入
    "deser_utils",         # Fastjson / Jackson 反序列化
    "shiro_utils",         # Shiro 反序列化 (CBC/GCM 默认 KEY)
    "jwt_utils",           # JWT 算法绕过 (alg=none / 弱密钥)
    # 业务类 (agent-misc)
    "upload_utils",        # 文件上传 (NullByte/MIME/文件头/CVE-2017-15715)
    "auth_bypass_utils",   # 认证绕过 / 越权
    "crypto_utils",        # 前端加密表单绕过 (CryptoJS.AES/RSA/HMAC)
    "sensitive_utils",     # 敏感信息泄漏 (OpenAPI/Swagger/Git Repository)
    # 通用类型 (v1.2.0)
    "vuln_result",         # VulnResult 4 态枚举 + dataclass (12 utils 共用)
    # === v1.3.0 (2026-06-29) WAF 绕过 payload 变形器 ===
    "bypass_mutator",      # 6 维度变形: HeaderPool/MethodSwapper/ContentTypeNegotiator/PathMutator/URLEncoder/BypassEngine
    # === v2.2.0 (2026-06-30) P1-2 nuclei 集成子协议层 ===
    "nuclei_utils",        # nuclei v3.x CLI 调用 + JSONL 解析 + 4 态分类
)
_SHARED = ("result_writer", "dict_loader", "redis_brute_io")
_PREFIX = "brute.tools"

def _parse_internal_deps(filepath, all_names):
    """Return names of same-package modules imported by *filepath*.

    Handles:
    - from tools.X import ...   (X is a local module)
    - from .X import ...        (X is a local module, relative)
    """
    try:
        tree = ast.parse(filepath.read_text(encoding="utf-8"))
    except SyntaxError:
        return set()
    deps = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        module = node.module or ""
        if node.level and node.level > 0:
            for alias in node.names:
                if alias.name in all_names:
                    deps.add(alias.name)
            continue
        if module == "tools":
            for alias in node.names:
                if alias.name in all_names:
                    deps.add(alias.name)
        elif module.startswith("tools."):
            name = module.split(".", 1)[1]
            if name in all_names:
                deps.add(name)
    return deps

def _topo_sort(names, dep_of):
    """Kahn algorithm: returns names ordered by dependency count ascending."""
    in_deg = {n: 0 for n in names}
    edges = {n: [] for n in names}
    for n, deps in dep_of.items():
        for d in deps:
            if d in in_deg:
                edges[d].append(n)
                in_deg[n] += 1
    queue = sorted([n for n, d in in_deg.items() if d == 0])
    order = []
    while queue:
        n = queue.pop(0)
        order.append(n)
        for m in edges[n]:
            in_deg[m] -= 1
            if in_deg[m] == 0:
                queue.append(m)
                queue.sort()
    if len(order) != len(names):
        # M3:循环依赖降级为 warning + 兜底按 _LOCAL 原序补齐 — 避免整模块崩溃
        missing = set(names) - set(order)
        print(f"warning: topological sort failed (circular deps?): {missing}")
        # 兜底:剩余模块按 _LOCAL 原序追加(已排序的放前面)
        for n in names:
            if n not in order:
                order.append(n)
    return order

# 1) Register + exec the 3 parent-shared tools/ modules FIRST (leaf deps)
for _name in _SHARED:
    _spec = importlib.util.spec_from_file_location(
        "tools." + _name, _PARENT_TOOLS / (_name + ".py")
    )
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["tools." + _name] = _mod
    _spec.loader.exec_module(_mod)
    globals()[_name] = _mod

# 2) Build dependency graph among local modules
_all = set(_LOCAL)
_dep_of = {}
for _name in _LOCAL:
    _dep_of[_name] = _parse_internal_deps(_THIS_DIR / (_name + ".py"), _all)
_local_order = _topo_sort(list(_LOCAL), _dep_of)

# 3) Register + exec all local modules in topo order (double-registered)
for _name in _local_order:
    _spec = importlib.util.spec_from_file_location(
        _PREFIX + "." + _name, _THIS_DIR / (_name + ".py")
    )
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules[_PREFIX + "." + _name] = _mod
    sys.modules["tools." + _name] = _mod  # key: make `from tools.X` resolve
    _spec.loader.exec_module(_mod)
    globals()[_name] = _mod
