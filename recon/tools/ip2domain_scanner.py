#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""IP -> domain reverse lookup (multi-source, no API key required).

For authorized testing only — unauthorized scanning is illegal.

Features (2026-06-27 补强, 5 数据源):
  - ptr             socket.gethostbyaddr() via system resolver
                    (PTR primary hostname + aliases, cross-platform, < 1ms)
  - shodan          Shodan InternetDB 公开 API (无 key)
                    返该 IP 的 hostnames + 端口 + CPE + CVE
                    https://internetdb.shodan.io/<ip>
  - crt             crt.sh cert-transparency log 公开 API (无 key, 需外网)
                    返该 IP 在 cert log 出现过的域名
                    https://crt.sh/?q=<ip>&output=json
  - hackertarget-neighbor  HackerTarget reverseiplookup 公开 API (无 key)
                    ⚠️ 语义: 同 /24 邻居 IP 的域名反查, 不是该 IP 自己的 PTR.
                    数据脏, 必须带 source 标签区分.
                    https://api.hackertarget.com/reverseiplookup/?q=<ip>

Judgment:
  - 任一 source 返回 domain → FOUND (detail = "domain1,domain2 [src1,src2]")
  - 所有 source 均无 hit   → 按错误类型分 NOT_FOUND / UNREACHABLE / ERROR
  - 优先级: ptr > shodan > crt > hackertarget-neighbor (信任度)
    (注: 优先级仅决定 source 标签顺序, 不决定域名顺序; 域名顺序是各源内部原始顺序)

Shares ScanResult / ScanStatus semantics with scan_subdomain / scan_host.
UNREACHABLE (网络层错) 不计入 error_count, 只有 ERROR 计入.
"""
from __future__ import annotations

import json
import logging
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Set, Tuple

from tools.scan_result import ScanResult, ScanStatus

logger = logging.getLogger(__name__)

# crt.sh query endpoint (public API, no key, rate limit ~5 qps)
_CRT_URL = "https://crt.sh/?q={ip}&output=json"
_CRT_UA = "Mozilla/5.0 (compatible; python_tool-scan_ip2domain/1.1)"
# Response body cap 4MB (a single IP can have hundreds of cert records on crt.sh)
_CRT_MAX_BODY = 4 * 1024 * 1024

# Shodan InternetDB (public, no key, returns IP hostnames + ports + cpes + vulns)
_SHODAN_URL = "https://internetdb.shodan.io/{ip}"
_SHODAN_TIMEOUT = 10.0

# HackerTarget reverse IP lookup (public, no key, returns SAME /24 NEIGHBOR
# IP reverse domains — semantically different from PTR, MUST be labeled)
_HACKERTARGET_URL = "https://api.hackertarget.com/reverseiplookup/?q={ip}"
_HACKERTARGET_TIMEOUT = 15.0

# Valid source names exposed to caller
VALID_SOURCES = ("ptr", "shodan", "crt", "hackertarget-neighbor")


def _try_ptr(ip: str) -> Tuple[List[str], Optional[str]]:
    """Basic PTR query, returns (domain_list, error_msg)

    socket.gethostbyaddr returns (hostname, aliaslist, ipaddrlist):
    - hostname:    PTR primary hostname
    - aliaslist:   aliases of the hostname (PTR CNAME)
    - ipaddrlist:  IPs the hostname resolves to (usually same as input)
    """
    try:
        primary, aliases, _resolved = socket.gethostbyaddr(ip)
    except socket.herror as e:
        # NXDOMAIN / no PTR record
        return [], f"herror: {e}"[:200]
    except socket.gaierror as e:
        # DNS server error (resolution failed)
        return [], f"gaierror: {e}"[:200]
    except OSError as e:
        # Network-layer error (ENETUNREACH / res_init failure)
        return [], f"{type(e).__name__}: {e}"[:200]
    except Exception as e:
        return [], f"{type(e).__name__}: {e}"[:200]

    # Dedup + keep primary hostname first
    seen: Set[str] = set()
    domains: List[str] = []
    for name in [primary, *aliases]:
        n = (name or "").strip().rstrip(".").lower()
        if n and n not in seen:
            seen.add(n)
            domains.append(n)
    return domains, None


def _try_crt(ip: str, timeout: float) -> Tuple[List[str], Optional[str]]:
    """crt.sh cert-transparency log query, returns (domain_list, error_msg)"""
    url = _CRT_URL.format(ip=urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": _CRT_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(_CRT_MAX_BODY).decode("utf-8", errors="replace")
    except urllib.error.URLError as e:
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        return [], f"URLError: {reason}"[:200]
    except OSError as e:
        # In Python 3 TimeoutError IS-A OSError, so this also catches it.
        return [], f"{type(e).__name__}: {e}"[:200]
    except Exception as e:
        return [], f"{type(e).__name__}: {e}"[:200]

    try:
        records = json.loads(body)
    except json.JSONDecodeError as e:
        return [], f"json: {e}"[:200]

    if not isinstance(records, list):
        return [], "unexpected: not a list"

    # Extract common_name + name_value (name_value is alt names, separated by
    # \n or ; in crt.sh JSON).
    seen: Set[str] = set()
    domains: List[str] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        candidates: List[str] = []
        cn = r.get("common_name")
        if isinstance(cn, str):
            candidates.append(cn)
        nv = r.get("name_value")
        if isinstance(nv, str):
            for piece in nv.replace("\n", " ").replace(";", " ").split():
                candidates.append(piece)
        for c in candidates:
            d = c.strip().rstrip(".").lower()
            # Filter: empty / wildcard
            if not d or "*" in d:
                continue
            if d not in seen:
                seen.add(d)
                domains.append(d)
    return domains, None


def _try_shodan(ip: str, timeout: float) -> Tuple[List[str], Optional[str]]:
    """Shodan InternetDB 查询 (无 key), 返 IP 的 hostnames.

    2026-06-27 补: 原 scan_ip2domain 仅 PTR + crt, 国内 IP 命中率极低.
    Shodan InternetDB 是救命源 (curl 实测 https://internetdb.shodan.io/39.106.36.206
    返 hostnames: ["www.xzgl.shuoyuansoft.com", "xzgl.shuoyuansoft.com"]).

    API:
        GET https://internetdb.shodan.io/{ip}
        200 → {ip, ports, cpes, hostnames, tags, vulns}
        404 → {"detail": "No information available"}  (视为 NOT_FOUND)
    """
    url = _SHODAN_URL.format(ip=urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": _CRT_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            # Shodan 未索引该 IP - 视为 NOT_FOUND (无错误)
            return [], None
        return [], f"HTTPError: {e.code}"[:200]
    except urllib.error.URLError as e:
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        return [], f"URLError: {reason}"[:200]
    except OSError as e:
        return [], f"{type(e).__name__}: {e}"[:200]
    except Exception as e:
        return [], f"{type(e).__name__}: {e}"[:200]

    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        return [], f"json: {e}"[:200]

    if not isinstance(data, dict):
        return [], "unexpected: not a dict"

    hostnames = data.get("hostnames", [])
    if not isinstance(hostnames, list):
        return [], "hostnames: not a list"

    domains: List[str] = []
    seen: Set[str] = set()
    for h in hostnames:
        if not isinstance(h, str):
            continue
        d = h.strip().rstrip(".").lower()
        if d and d not in seen:
            seen.add(d)
            domains.append(d)
    return domains, None


def _try_hackertarget(ip: str, timeout: float) -> Tuple[List[str], Optional[str]]:
    """HackerTarget reverseiplookup (无 key), 返同 /24 邻居 IP 的反查域名.

    ⚠️ 重要语义警告: 这不是该 IP 自己的 PTR. 该 API 把 IP 当 BIND zone 起点,
    返同 /24 内**所有**有反查的域名 (邻居 IP 的 PTR). 共享主机 / 弹性云网段下
    会返大量无关域名. 调用方必须独立 source label (hackertarget-neighbor) 让
    用户能区分, 不能跟 PTR / Shodan 混在一起.

    API:
        GET https://api.hackertarget.com/reverseiplookup/?q={ip}
        200 → text/plain, 每行一个域名
              空时返 "No DNS A records found" (视为 NOT_FOUND)
        5xx / Timeout / OSError → UNREACHABLE
    """
    url = _HACKERTARGET_URL.format(ip=urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": _CRT_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip()
    except urllib.error.URLError as e:
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        return [], f"URLError: {reason}"[:200]
    except OSError as e:
        return [], f"{type(e).__name__}: {e}"[:200]
    except Exception as e:
        return [], f"{type(e).__name__}: {e}"[:200]

    # 空 / 显式无记录 → NOT_FOUND (无错误)
    if not body or body.lower() in ("no dns a records found", "error"):
        return [], None

    domains: List[str] = []
    seen: Set[str] = set()
    for line in body.splitlines():
        d = line.strip().rstrip(".").lower()
        # 过滤 ip6.arpa / in-addr.arpa 反向域 (不是用户想要的域名)
        if not d or d.endswith(".ip6.arpa") or d.endswith(".in-addr.arpa"):
            continue
        if d not in seen:
            seen.add(d)
            domains.append(d)
    return domains, None


def try_ip2domain(
    ip: str,
    timeout: float = 10.0,
    sources: tuple = ("ptr",),  # Tuple[str, ...] kept as tuple for hashability.
    use_crt: bool = False,      # 兼容旧 API: use_crt=True 等价于 sources += ("crt",)
) -> ScanResult:
    """IP -> domain reverse lookup (multi-source), returns ScanResult.

    :param ip: target IP (IPv4 / IPv6)
    :param timeout: per-source HTTP timeout seconds (仅对 shodan / crt /
                    hackertarget 生效; PTR 走系统 resolver 无超时)
    :param sources: 数据源元组, 候选: "ptr" / "shodan" / "crt" /
                    "hackertarget-neighbor". 默认 ("ptr",) 跟老行为一致.
                    未知 source 会被 logger.warning 跳过.
    :param use_crt: 兼容旧 flag, True 时自动注入 "crt" 到 sources.
                    新代码应直接用 sources=("ptr", "crt").
    :return: ScanResult
             FOUND   → detail = "domain1,domain2 [src1,src2]"
             NOT_FOUND / UNREACHABLE / ERROR → 4 态语义不变
    """
    # 兼容旧 use_crt flag
    src_list = list(sources)
    if use_crt and "crt" not in src_list:
        src_list.append("crt")

    # Validate sources; 跳过未知 source 避免误传
    normalized: List[str] = []
    for s in src_list:
        s = (s or "").strip()
        if not s:
            continue
        if s in VALID_SOURCES:
            normalized.append(s)
        else:
            logger.warning(
                f"未知 source {s!r} (合法: {VALID_SOURCES}), 跳过"
            )

    # 调用各 source (按调用顺序, 后续用于 detail 标签顺序)
    results: Dict[str, Tuple[List[str], Optional[str]]] = {}
    for src in normalized:
        if src == "ptr":
            results["ptr"] = _try_ptr(ip)
        elif src == "crt":
            results["crt"] = _try_crt(ip, timeout)
        elif src == "shodan":
            results["shodan"] = _try_shodan(ip, timeout)
        elif src == "hackertarget-neighbor":
            results["hackertarget-neighbor"] = _try_hackertarget(ip, timeout)

    # Merge dedup, 按调用顺序保留首次出现 (ptr > shodan > crt > hackertarget-neighbor)
    merged: List[str] = []
    seen: Set[str] = set()
    sources_with_hits: List[str] = []
    for src in normalized:
        domains, _err = results.get(src, ([], None))
        if not domains:
            continue
        sources_with_hits.append(src)
        for d in domains:
            if d not in seen:
                seen.add(d)
                merged.append(d)

    if merged:
        src_tag = ",".join(sources_with_hits)
        return ScanResult(
            status=ScanStatus.FOUND,
            target=ip,
            detail=f"{','.join(merged)} [{src_tag}]",
        )

    # Nothing found -> classify by error type
    # Priority: 网络层 (URLError / TimeoutError / OSError / HTTPError) → UNREACHABLE
    #           名字解析 (herror / gaierror) / 显式 NOT_FOUND → NOT_FOUND
    #           其他 → ERROR
    #
    # errs 存 raw 错误 (不带 source 前缀), _starts_with_any 才能命中前缀.
    # detail 错误信息另外加 source 标签便于排查.
    errs: List[str] = []
    errs_tagged: List[str] = []
    for src in normalized:
        _, err = results.get(src, ([], None))
        if err:
            errs.append(err)
            errs_tagged.append(f"{src}:{err}")
    all_msg = "; ".join(errs_tagged)[:300] if errs_tagged else "no hits from any source"

    def _starts_with_any(prefixes: tuple) -> bool:
        return any(e.startswith(p) for p in prefixes for e in errs)

    if _starts_with_any(("URLError", "TimeoutError", "OSError", "HTTPError")):
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=ip,
            error_msg=all_msg,
        )

    if _starts_with_any(("herror", "gaierror")) or not errs:
        return ScanResult(
            status=ScanStatus.NOT_FOUND,
            target=ip,
            error_msg=all_msg,
        )

    return ScanResult(
        status=ScanStatus.ERROR,
        target=ip,
        error_msg=all_msg,
    )
