#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
recon subpackage tools loader.

Responsibilities:
1. Double-register every recon/tools/*.py under both
   recon.tools.<name> and tools.<name> so sub-tool scripts can
   write `from tools.address_tool import ...`.
2. Re-export the 3 parent-shared tools/ modules
   (result_writer / dict_loader / redis_brute_io).

Implementation:
1. Register self (and parent package if missing) in sys.modules --
   so directly running `recon/<sub>.py` works (Python
   sets sys.path[0] to `recon/`, which makes it find
   `recon/tools/` as `tools` package).
2. exec SHARED modules first (leaf deps -- no internal deps).
3. Parse local imports via ast, topo-sort by internal deps.
4. exec local modules in topo order (each double-registered to
   `recon.tools.<name>` AND `tools.<name>`).

This fixes two bugs in the source project:
  - dispatch mode (brute package loaded): same as upstream.
  - direct `python recon/<sub>.py` mode: brute package
    NOT auto-loaded, so `recon.tools.<name>` would be missing.
    We register it manually here.
"""
from __future__ import annotations
import ast
import importlib.util
import sys
from pathlib import Path

# === 兜底: 直接 python recon/<sub>.py 时, recon 包不会被自动加载
# 此时 sys.modules["recon"] 不存在, 但我们 (recon/tools) 正在被以
# "tools" 名字加载. 子模块内的 `from .X` 相对导入需要父包 "recon.tools",
# 但我们没在 sys.modules 里. 这里主动注册.
if "recon" not in sys.modules:
    import types as _types
    _pkg = _types.ModuleType("recon")
    _pkg.__path__ = [str(Path(__file__).resolve().parent.parent)]
    sys.modules["recon"] = _pkg
    del _types, _pkg  # cleanup locals (only when created)
if "recon.tools" not in sys.modules:
    sys.modules["recon.tools"] = sys.modules[__name__]

_THIS_DIR = Path(__file__).resolve().parent
_PARENT_TOOLS = _THIS_DIR.parents[1] / "tools"

_LOCAL = (
    "address_tool",
    "behavior_rules",     # NEW v1.5.0
    "content_rules",      # NEW v1.5.0
    "dir_scanner",
    "encode_rules",       # NEW v1.5.0
    "host_scanner",
    "ip2domain_scanner",
    "port_rules",         # NEW v1.5.0
    "port_scanner",
    "scan_result",
    "scapy_compat",
    "snmp_probe",
    "subdomain_scanner",
    "syn_scanner",
    "udp_scanner",
    "unauth_probe",       # NEW v2.1.0 (2026-06-30 P0-1) 11 个未授权探测协议层
)
_SHARED = (
    "result_writer", "dict_loader", "redis_brute_io",
    "scan_state",        # P1-4 v3.0.1.x: 断点恢复
    "cve_match",         # scan_port / scan_fingerprint 调, 原本走 dispatcher
                        # sys.path 注入; 补到 _SHARED 让直接 -m 也能跑.
)
_PREFIX = "recon.tools"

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
        missing = set(names) - set(order)
        raise RuntimeError("topological sort failed (circular deps?): " + str(missing))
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
