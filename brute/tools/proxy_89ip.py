#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : proxy_89ip.py
@Author : auto-generated
@Time : 2026/6/26
@脚本说明 :
89ip.cn 免费代理池的拉取 + 轮询池管理 (供 web_brute 使用)
完全去掉 requests 依赖 — 走 urllib3, Python 3.8 / 3.10+ 通用。

API URL : http://api.89ip.cn/tqdl.html?api=1&num=N&port=&address=&isp=
响应    : HTML 片段, 头部含广告 div, 中间 <br> 分隔 ip:port 行, 尾部广告语
示例条目: 143.110.185.121:3128、36.6.145.117:8089
解析策略: 正则 (raw 形式) ^d{1,3}(.d{1,3}){3}:d{1,5} 严格匹配(去掉  转义), 广告/噪声天然过滤
"""

from __future__ import annotations

import logging
import re
import threading
import urllib3
from typing import Optional
from urllib3.exceptions import HTTPError
import ipaddress

logger = logging.getLogger(__name__)

# 89ip API
API_89IP_URL = "http://api.89ip.cn/tqdl.html"

# 严格 ip:port 匹配 (广告 div/尾部噪声/HTML 标签全部过滤)
IP_PORT_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$")

# 同一代理连续失败 N 次 → 标 dead (防抖动)
DEAD_THRESHOLD = 3

# urllib3 拉取超时 (89ip 服务端慢/挂时快速失败)
FETCH_TIMEOUT = 10

# H2:代理存活校验 — 入池前 HEAD httpbin.org/ip,200 才入池
ALIVE_CHECK_URL = "http://httpbin.org/ip"
ALIVE_CHECK_TIMEOUT = 3


def _check_proxy_alive(proxy_url: str, timeout: int = ALIVE_CHECK_TIMEOUT) -> bool:
    """对单个代理做 HEAD 存活校验(H2)

    89ip 公开代理半数以上不可用;前 3 个 worker 必踩坏代理,等于 30 条 ~90 次无效请求。
    入池前 HEAD 一次,200 才入池。失败 → 跳过(不进池,也不计入 fetch 数量)。
    """
    try:
        http = urllib3.ProxyManager(
            proxy_url=proxy_url,
            timeout=urllib3.Timeout(connect=timeout, read=timeout),
            retries=urllib3.Retry(total=0, redirect=0),
        )
        try:
            # v2.3.0 codereview B-011: 变量名/常量名 + docstring 都承诺 HEAD,
            # 实际代码走 GET,浪费 30 bytes/proxy × N。改 HEAD,部分代理可能过滤 HEAD
            # (返 405/501),捕获 HTTPError 自动降级到 GET 一次再判。
            try:
                resp = http.request("HEAD", ALIVE_CHECK_URL, timeout=timeout)
            except HTTPError:
                resp = http.request("GET", ALIVE_CHECK_URL, timeout=timeout)
            return 200 <= resp.status < 400
        except HTTPError:
            return False
        finally:
            try:
                http.clear()
            except Exception as e:
                logger.debug(f"urllib3 ProxyManager.clear() failed (pool likely released): {type(e).__name__}: {e}")
    except Exception as e:
        logger.debug(f"proxy alive check failed: {type(e).__name__}: {e}")
        return False


def fetch_proxies(num: int = 10, *, address: str = "", port: str = "",
                  isp: str = "", timeout: int = FETCH_TIMEOUT,
                  validate_alive: bool = True) -> list[str]:
    """从 89ip API 拉一批代理, 返回 ["http://ip:port", ...]

    失败 (网络/解析) 时返回空列表 + logger.warning, 不抛异常 — 扫描端会
    退化为直连而非整体崩溃。

    H2:validate_alive=True (默认) 时入池前 HEAD 校验,过掉死代理。
    89ip 拉取 N 条但存活 < N 时,仅返存活的部分(不补足,避免后续踩死)。
    """
    if num <= 0:
        return []
    fields = {"api": "1", "num": str(num), "port": port, "address": address, "isp": isp}
    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=3, read=timeout),
        retries=urllib3.Retry(total=0, redirect=0),  # 89ip 直返 HTML, 不需要重试/重定向
    )
    try:
        try:
            resp = http.request("GET", API_89IP_URL, fields=fields)
        except HTTPError as e:
            logger.warning(f"89ip 拉取失败: {e}")
            return []
        if resp.status != 200:
            logger.warning(f"89ip 非 200: HTTP {resp.status}")
            return []
    finally:
        try:
            http.clear()
        except Exception as e:
            logger.debug(f"urllib3 PoolManager.clear() failed (pool likely released): {type(e).__name__}: {e}")

    # 89ip 返回 HTML 片段: 头部广告 div + 中间 ip:port 行 (用 <br> 或换行分隔) + 尾部广告语
    # 实测 2026/6: 整段是单行, 条目间用 <br> 分隔; 偶尔换行符变 <br />
    # 用 regex 同时按 <br> 和换行切
    text = resp.data.decode("utf-8", errors="replace")
    tokens = re.split(r"[\n\r]+|<br\s*/?>", text, flags=re.IGNORECASE)
    raw: list[str] = []
    for tok in tokens:
        s = tok.strip()
        if not IP_PORT_RE.match(s):
            continue
        # L17:regex 不做 IP 段 / 端口范围语义校验,补 ipaddress 校验
        ip_part, _, port_part = s.partition(":")
        try:
            ip_obj = ipaddress.ip_address(ip_part)
            port_int = int(port_part)
        except (ValueError, ipaddress.AddressValueError):
            continue  # 静默跳过非法条目 (89ip 偶发返回脏数据)
        if not (1 <= port_int <= 65535):
            continue
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            continue  # 0.0.0.0 / 224.x.x.x / 239.x.x.x 不能当代理
        raw.append(f"http://{s}")
    logger.info(f"89ip 拉取成功: {len(raw)}/{num}")
    if not validate_alive:
        return raw

    # H2:入池前 HEAD 校验 — 89ip 公开代理半数以上不可用
    # 注意:HEAD 校验有副作用(每个代理 + 一次外部请求),极端慢代理可能拖慢扫描启动
    alive: list[str] = []
    for p in raw:
        if _check_proxy_alive(p):
            alive.append(p)
    dropped = len(raw) - len(alive)
    if dropped:
        logger.info(f"89ip 存活校验: 存活 {len(alive)}/{len(raw)} (剔除 {dropped} 条死代理)")
    return alive


class ProxyPool:
    """线程安全的代理轮询池 (轮询 + 失败计数剔除)"""

    def __init__(self, proxies: list[str]):
        # 保留原始顺序, 允许重复 (89ip 偶发返回重复 IP)
        self._proxies = list(proxies)
        self._idx = 0
        self._lock = threading.Lock()
        # proxy → 连续失败计数 (达到 DEAD_THRESHOLD 移入 _dead)
        self._fail_counts: dict[str, int] = {p: 0 for p in self._proxies}
        self._dead: set[str] = set()

    def acquire(self) -> Optional[str]:
        """轮询取下一个存活代理, 全 dead 返回 None"""
        with self._lock:
            if not self._proxies or len(self._dead) >= len(self._proxies):
                return None
            # 从 _idx 起扫一圈找第一个非 dead
            n = len(self._proxies)
            for _ in range(n):
                p = self._proxies[self._idx]
                self._idx = (self._idx + 1) % n
                if p not in self._dead:
                    return p
            return None

    def mark_fail(self, proxy: str) -> None:
        """记录一次失败, 达到阈值标 dead"""
        if not proxy:
            return
        with self._lock:
            if proxy in self._dead:
                return
            self._fail_counts[proxy] = self._fail_counts.get(proxy, 0) + 1
            if self._fail_counts[proxy] >= DEAD_THRESHOLD:
                self._dead.add(proxy)
                logger.warning(f"代理连续失败 {DEAD_THRESHOLD} 次, 剔除: {proxy}")

    def mark_success(self, proxy: str) -> None:
        """成功响应清零失败计数 (防误杀 — 网络抖动后复活)"""
        if not proxy:
            return
        with self._lock:
            self._fail_counts[proxy] = 0

    @property
    def alive_count(self) -> int:
        with self._lock:
            return len(self._proxies) - len(self._dead)

    @property
    def dead_count(self) -> int:
        """M2:已剔除的死代理数(对外公开,供 progress_extra_log 拼日志)"""
        with self._lock:
            return len(self._dead)

    def __len__(self) -> int:
        return len(self._proxies)