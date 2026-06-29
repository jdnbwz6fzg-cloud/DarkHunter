#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tools/cve_match.py
@脚本说明: 静态规则表查 CVE (版本号 -> CVE 列表).

设计要点:
    - 自写 ``parse_version()`` (无第三方依赖 ``packaging`` 等), 支持 SSH 风格的
      "p1" / "p2" 后缀 (映射为 (0, 1) / (0, 2) 加在主版本后).
    - 规则表 JSON 默认 ``data/cve_rules.json``, 加载顺序:
        1. cwd-relative (向后兼容 ``python recon/scan_fingerprint.py`` 从项目根跑)
        2. package-relative (``<pkg_root>/data/cve_rules.json``, 锚定 ``__file__``,
           这样 ``darkhunter`` console_script 从任意 cwd 调用都能找到)
      自定义路径时只试该路径本身 (尊重显式覆盖, 不 fallback).
    - 加载失败 -> 返回空 dict / 空 list, **不抛异常** (降级正常, 跟 brute 模块惯例一致).
    - 支持 service 大小写不敏感 (lookup 内部 lower).
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# 默认规则表路径 (相对 cwd). 可被 load_rules(path=...) 覆盖.
DEFAULT_RULES_PATH = "data/cve_rules.json"

# 模块级缓存: load_rules() 第二次走 _cached_rules, 避免每个 lookup 都读盘.
_cached_rules: Optional[Dict[str, List[dict]]] = None
_cached_rules_path: Optional[str] = None


@dataclass
class CVEMatch:
    """Single CVE match.

    :param cve: CVE 编号 (e.g. "CVE-2023-38408").
    :param severity: 严重等级 ("HIGH" / "MEDIUM" / "LOW"), 本项目无 "CRITICAL".
    :param desc: 一行描述 (中文 / 英文都 OK, 显示给用户).
    :param max_version: 命中条件阈值 (e.g. "9.3p1"), 服务版本 <= 此值时命中.
    """
    cve: str
    severity: str
    desc: str
    max_version: str


# === 版本解析 ===

# 匹配数字段 / "p1" "p2" 后缀 / 字母短后缀. 例: "8.9p1" -> ("8","9","p1")
_VERSION_TOKEN_RE = re.compile(r"[A-Za-z]+|\d+")


def _tokenize_version(version: str) -> List[str]:
    """Split version string into alternating digit/letter tokens.

    例: "8.9p1" -> ["8", "9", "p1"]; "5.7.40-log" -> ["5", "7", "40", "log"]
    """
    if not version:
        return []
    return _VERSION_TOKEN_RE.findall(version.strip())


def parse_version(version: str) -> Tuple:
    """Parse version string into comparable tuple.

    规则:
        - 数字 token -> int
        - "p" / "patch" 开头的字母 token -> (0, int_value): e.g. "p1" -> (0, 1)
        - 其它字母 token -> (1, lower_str): 排在所有数字后, 字典序比对
        - 短于 max_len 的尾部 -> 补 (0, 0) (例如 "5.7" 视作 "5.7.0")

    例:
        "8.9p1"    -> (8, 9, 0, 1)
        "8.9p2"    -> (8, 9, 0, 2)
        "9.3p1"    -> (9, 3, 0, 1)
        "5.7.40"   -> (5, 7, 40)
        "5.7.40-log" -> (5, 7, 40, (1, "log"))
        "1.21.3"   -> (1, 21, 3)

    :param version: 版本字符串.
    :return: tuple, 可直接与 ``<`` ``>`` ``==`` 比较.
    """
    tokens = _tokenize_version(version)
    if not tokens:
        return ()
    parts: list = []
    for tok in tokens:
        if tok.isdigit():
            parts.append(int(tok))
        else:
            # "p1" / "p2" -> (0, 1) / (0, 2); 其它字母 -> (1, lower)
            if tok.lower().startswith("p") and len(tok) > 1 and tok[1:].isdigit():
                parts.append(0)
                parts.append(int(tok[1:]))
            elif tok.startswith("v") and len(tok) > 1 and tok[1:].isdigit():
                parts.append(int(tok[1:]))
            else:
                parts.append((1, tok.lower()))
    return tuple(parts)


def _version_le(version: str, max_version: str) -> bool:
    """True if ``version`` <= ``max_version`` (per ``parse_version`` tuple order)."""
    try:
        return parse_version(version) <= parse_version(max_version)
    except Exception as e:
        logger.debug(f"version compare fail: {version!r} vs {max_version!r}: {e}")
        return False


# === 规则加载 ===

def _resolve_rules_path(path: str) -> Tuple[Optional[Path], List[Path]]:
    """Resolve cve_rules.json location. Returns (resolved_path, candidates).

    Search order:
        1. ``path`` is absolute -> use as-is (respects explicit override).
        2. ``path`` equals default sentinel ``DEFAULT_RULES_PATH`` -> try
           cwd-relative first (back-compat with ``python script.py`` from project
           root), then package-relative (anchored on ``__file__``, so
           ``darkhunter`` console_script from any cwd finds the file).
        3. ``path`` is a custom relative path -> cwd-relative only
           (respects explicit override, no fallback to package).

    :return: ``(resolved_path_or_None, candidates_tried)``.
             ``resolved_path`` is None if no candidate exists on disk.
    """
    candidates: List[Path] = []
    p = Path(path)
    if p.is_absolute():
        candidates.append(p)
    elif path == DEFAULT_RULES_PATH:
        # 默认路径: cwd-relative 优先 (兼容 ``python recon/scan_fingerprint.py``
        # 从项目根跑), fallback package-relative (darkhunter console_script 任意 cwd).
        candidates.append(Path(os.getcwd()) / path)
        candidates.append(Path(__file__).resolve().parent.parent / path)
    else:
        # 自定义相对路径: 只走 cwd-relative, 不 fallback (尊重显式覆盖).
        candidates.append(Path(os.getcwd()) / path)

    for c in candidates:
        if c.is_file():
            return c, candidates
    return None, candidates


def load_rules(path: str = DEFAULT_RULES_PATH) -> Dict[str, List[dict]]:
    """Load CVE rules from JSON file. Returns dict; missing/empty -> {}.

    :param path: JSON 文件路径. 传默认 ``data/cve_rules.json`` 时, 会先试 cwd-relative
                 再 fallback 到 package-relative (项目根 = ``DarkHunter/data/cve_rules.json``);
                 自定义路径时只试该路径本身 (尊重显式覆盖, 不 fallback).
    :return: dict 形如 ``{"OpenSSH": [{"cve": ..., "max_version": ..., ...}, ...], ...}``.
             加载失败 (FileNotFoundError / json.JSONDecodeError / OSError) 返空 dict, 不抛.
    """
    global _cached_rules, _cached_rules_path
    # 缓存命中: 同 path 第二次走缓存, 避免每次 lookup 都 read+json.loads
    if _cached_rules is not None and _cached_rules_path == path:
        return _cached_rules

    resolved, candidates = _resolve_rules_path(path)
    if resolved is None:
        tried = ", ".join(str(c) for c in candidates)
        logger.warning(
            f"CVE 规则表不存在 (尝试 {len(candidates)} 处候选路径均失败): {tried} "
            f"(lookup 将返回空)"
        )
        _cached_rules = {}
        _cached_rules_path = path
        return _cached_rules

    try:
        raw = resolved.read_text(encoding="utf-8-sig", errors="replace")
        data = json.loads(raw)
        if not isinstance(data, dict):
            logger.warning(f"CVE 规则表格式错 (顶层不是 dict): {resolved}")
            data = {}
    except (FileNotFoundError, json.JSONDecodeError, OSError, ValueError) as e:
        logger.warning(f"CVE 规则表加载失败: {type(e).__name__}: {e}")
        data = {}
    except Exception as e:
        logger.warning(f"CVE 规则表异常: {type(e).__name__}: {e}")
        data = {}

    _cached_rules = data
    _cached_rules_path = path
    return _cached_rules


def reset_cache() -> None:
    """Reset module-level cache (for testing / hot reload)."""
    global _cached_rules, _cached_rules_path
    _cached_rules = None
    _cached_rules_path = None


# === 查表 ===

def lookup(service: str, version: str) -> List[CVEMatch]:
    """Static-rule CVE lookup. Returns matches sorted by max_version ascending.

    :param service: 服务名 (e.g. "OpenSSH" / "MySQL" / "RuoYi"). 大小写不敏感.
    :param version: 版本字符串 (e.g. "8.9p1" / "5.7.40" / "4.7.4"). 空字符串 -> 返空.
    :return: 命中的 CVEMatch list, 按 ``max_version`` 升序. 无命中返空 list.
    """
    if not service or not version:
        return []
    rules = load_rules()
    if not rules:
        return []

    # service 大小写不敏感 (先 lower 再查; 原始 dict 的 key 保留首字母大写)
    skey = service.lower()
    matched_rules: Optional[List[dict]] = None
    for k, v in rules.items():
        if isinstance(k, str) and k.lower() == skey:
            matched_rules = v
            break
    if not matched_rules:
        return []

    hits: List[CVEMatch] = []
    for entry in matched_rules:
        if not isinstance(entry, dict):
            continue
        max_version = str(entry.get("max_version", "")).strip()
        if not max_version:
            continue
        if _version_le(version, max_version):
            hits.append(CVEMatch(
                cve=str(entry.get("cve", "")).strip(),
                severity=str(entry.get("severity", "")).strip().upper() or "LOW",
                desc=str(entry.get("desc", "")).strip(),
                max_version=max_version,
            ))

    # 按 max_version 升序 (low → high 风险递进)
    hits.sort(key=lambda m: parse_version(m.max_version))
    return hits