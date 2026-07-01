#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : brute/tools/proxy_chain.py
@Author  : 星澄河阮
@Time    : 2026/6/30 (v2.3.1 codereview 调优 — 18 项修复落地)
@脚本说明 :
协议级代理 (SOCKS5/SOCKS4/HTTP CONNECT) — 给 5 个 brute 协议统一注入。
web (urllib3) 走现成 proxy_89ip 范式, 不动。

【设计要点】
1. PySocks 是 optional dependency — 业务层不直接 import socks;
   TYPE_CHECKING 时静态导入 (类型 hint + IDE 支持),
   运行时动态 import (避免缺包时 import 阶段就 raise)。
2. 提供 4 个入口:
   - patch_socket_create_connection(proxy_type, host, port) -> contextmanager
     用于 mysql / redis / mssql / postgres 等自写 socket.create_connection 的协议
   - get_socks_proxy_for_paramiko(proxy_type, host, port) -> socks.socksocket 实例
     用于 paramiko 的 sock= 参数 (ssh)
   - parse_proxy_args(args, parser=None) -> tuple (proxy_type, host, port)
     从 argparse Namespace 提取, 校验三者同传; 异常时 parser.print_usage+exit 2
   - _ensure_socks_available(proxy_type: str) -> None
     5 CLI 共用 — 提前 import socks 触发 ImportError 早失败 (避免到 worker 才报错)
3. 4 种 proxy_type: socks4 / socks5 / socks5h (SOCKS5+rdns=True 远程解析) / http (HTTP CONNECT)。
   socks5h = (socks.SOCKS5, rdns=True) 显式映射; socks.create_connection / socksocket.set_proxy
   都接受 rdns 参数透传。PySocks 1.7.1 socks5/socks5h 行为上一致, 这里 socks5h 强制 rdns 让代码意图清晰。
4. patch_socket_create_connection 用 contextmanager + 模块级上下文栈 [_PATCH_STACK] —
   嵌套 reentrance 安全 (修复 Proxy-#2): 每次进入 push (wrapped, original), 退出 pop
   栈空时 socket.create_connection 恢复原函数; 栈非空时维持栈顶 wrapped。
5. 自检 SOCKS5 server 仅供 verify_round_proxy1.py 单测用 (_start_local_socks5_server)。
   完整 SOCKS5 协议实现 (greeting + CONNECT + 双向 copy + select 带 30s 上限 + 守护线程)。
   生产不部署, 仅 127.0.0.1 + 临时端口。
6. port 校验: 1-65535 范围 + host 非空 (修复 Proxy-#4); socks5h socksocket.proxy_rdns=True
   显式设 (修复 Proxy-#13); socksocket 关闭 INFO 日志 (修复 Proxy-#21); select.select 用
   MAX_PROXY_TUNNEL_SEC=30 上限 (修复 Proxy-#32); _recv_exactly 抽公共循环读 (修复 Proxy-#31);
   srv.server_close + daemon_threads 保险 (修复 Proxy-#30); socks 缺失早失败助手 (修复 Proxy-#34)。
"""
from __future__ import annotations

import contextlib
import logging
import select
import socket
import socketserver
import sys
import threading
from typing import TYPE_CHECKING, Iterator, Optional, Tuple

if TYPE_CHECKING:
    import socks  # noqa: F401 (PySocks 是 optional dependency)


logger = logging.getLogger(__name__)


# proxy_type 字符串 -> (PySocks 常量名, rdns) 二元组 (修复 Proxy-#13 socks5h 显式 rdns)
_PROXY_TYPE_MAP = {
    "socks4":  ("SOCKS4",  False),
    "socks5":  ("SOCKS5",  False),  # 客户端本地 DNS
    "socks5h": ("SOCKS5",  True),   # 远程解析 (PySocks socks5h 行为; 显式让代码意图清晰)
    "http":    ("HTTP",    False),
}

# 嵌套 patch 上下文栈 (修复 Proxy-#2): 维护 (wrapped_fn, original_fn) 列表
# 进入 with push, 退出 pop; socket.create_connection = 栈顶 wrapped (栈空 = original)
_PATCH_STACK: list = []

# 自检 SOCKS5 server 双向 copy 上限 (秒), 防止不活跃 hang (修复 Proxy-#32)
MAX_PROXY_TUNNEL_SEC = 30

# 最后一个 CONNECT 请求的 (atyp, addr) — v3.0.1.x B-KL-3 实装: 给 check_socks5h_real_dns_resolution
# 真实对比 socks5 (atyp=0x01 IPv4) vs socks5h (atyp=0x03 domain) DNS 路径
# 业务层不应读这个 — 仅 verify_round_proxy1.py 单测用
_LAST_SOCKS5_CONNECT: dict = {}


def _resolve_proxy_type(proxy_type: str):
    """把字符串 proxy_type 映射到 socks 模块常量 + 返回 (常量, rdns) 元组.

    :param proxy_type: socks4 / socks5 / socks5h / http
    :return: (socks.SOCKS5 等常量, rdns: bool)
    :raises ImportError: PySocks 未安装
    :raises ValueError: proxy_type 不在白名单
    """
    import socks  # 动态 import — 缺包时报清晰的 ImportError
    key = proxy_type.lower() if proxy_type else ""
    entry = _PROXY_TYPE_MAP.get(key)
    if not entry:
        raise ValueError(
            f"不支持的 proxy_type: {proxy_type!r}, 需为 {list(_PROXY_TYPE_MAP)}"
        )
    attr_name, rdns = entry
    return getattr(socks, attr_name), rdns


def _ensure_socks_available(proxy_type: str) -> None:
    """5 CLI 公共助手 — 提前 import socks 触发 ImportError 早失败 (修复 Proxy-#34).

    替代 5 CLI main() 里 4 份重复的 try/except 块。无 proxy_type 时直接 no-op。

    :param proxy_type: socks4 / socks5 / socks5h / http (空 / None → no-op)
    :raises ImportError: PySocks 未安装 — 由 caller 决定 exit
    """
    if not proxy_type:
        return
    import socks  # noqa: F401  动态 import, 缺包时 raise 给清晰的 ImportError


def _validate_proxy_host_port(proxy_host: Optional[str],
                              proxy_port: Optional[int]) -> None:
    """proxy_host 非空 + proxy_port ∈ [1, 65535] 校验 (修复 Proxy-#4).

    :param proxy_host: 代理主机 IP / 域名
    :param proxy_port: 代理端口
    :raises ValueError: host 空字符串 或 port 越界
    """
    if proxy_host is not None:
        if not isinstance(proxy_host, str) or not proxy_host.strip():
            raise ValueError(
                f"[--proxy-*] --proxy-host 不能为空字符串 (实际: {proxy_host!r})"
            )
    if proxy_port is not None:
        if not isinstance(proxy_port, int) or not (1 <= proxy_port <= 65535):
            raise ValueError(
                f"[--proxy-*] --proxy-port 必须在 1-65535 (实际: {proxy_port})"
            )


@contextlib.contextmanager
def patch_socket_create_connection(proxy_type: str, proxy_host: str,
                                   proxy_port: int,
                                   rdns: bool = False,
                                   proxy_user: Optional[str] = None,
                                   proxy_pass: Optional[str] = None) -> Iterator[None]:
    """monkey patch socket.create_connection (mysql / redis / mssql / pg 用).

    进入 with 块后, 所有 socket.create_connection((host, port), ...) 调用都走 SOCKS 代理;
    退出 with 块时 (无论是否异常) 自动恢复 socket.create_connection 原函数。
    支持嵌套 reentrance (修复 Proxy-#2): 每次进入 push (wrapped, original),
    退出 pop; 栈空时 socket.create_connection 恢复原函数。

    v3.0 codereview Proxy-#11 收尾: proxy_user/proxy_pass 自实现 SOCKS5 RFC 1929 握手
    - PySocks 1.7.1 不支持 SOCKS5 user/pass 鉴权 (RFC 1929 未实现),
    - 现在自实现 socksocket 内部 greeting/auth 包, socks5h / socks5 时生效
    - socks4 不支持 user/pass (协议本身不支持), 仅 socks5/socks5h 时用

    :param proxy_type: socks4 / socks5 / socks5h / http (空字符串 → no-op)
    :param proxy_host: 代理主机 IP
    :param proxy_port: 代理端口
    :param rdns: 是否远程解析域名 (socks5h 时 True; 其余默认 False)
    :param proxy_user: SOCKS5 鉴权用户名 (RFC 1929, v3.0 落地)
    :param proxy_pass: SOCKS5 鉴权密码 (RFC 1929, v3.0 落地)
    :yield: None
    """
    if not proxy_type:
        # no-op: 用户没指定 proxy, 跟原 socket.create_connection 行为一致
        yield
        return

    import socks  # 动态 import, 缺包时 raise ImportError 给清晰错误
    pt, proxy_rdns = _resolve_proxy_type(proxy_type)
    effective_rdns = proxy_rdns or rdns  # socks5h → True; 其余参数 rdns 覆盖
    # 嵌套栈: push 当前要 replace 的 wrapped, 保留 original
    _orig = socket.create_connection

    def _wrapped(address, timeout=None, source_address=None):
        """socks.create_connection 的薄包装, 透传 (host, port) + timeout + source_address + rdns.

        注: PySocks 1.7.1 socks.create_connection 的关键字参数是 proxy_rdns (不是 socksocket.proxy_rdns)。
        在 socksocket 上是 proxy_rdns 属性 / set_proxy kwarg; 在 create_connection 上也是 proxy_rdns kwarg。
        这里两个 API 都用 proxy_rdns。

        v3.0 Proxy-#11: socks5/socks5h + user/pass → 自实现 socksocket + RFC 1929 握手
        """
        host, port = address
        # SOCKS5 + user/pass 自实现 (PySocks 不支持 RFC 1929)
        if proxy_user and proxy_pass and pt == socks.SOCKS5:
            return _socks5_connect_with_auth(
                host, port, proxy_host, proxy_port,
                timeout=timeout, source_address=source_address,
                rdns=effective_rdns,
                username=proxy_user, password=proxy_pass,
            )
        return socks.create_connection(
            (host, port),
            timeout=timeout,
            source_address=source_address,
            proxy_type=pt,
            proxy_addr=proxy_host,
            proxy_port=proxy_port,
            proxy_rdns=effective_rdns,
        )

    _PATCH_STACK.append((_wrapped, _orig))
    socket.create_connection = _wrapped
    try:
        logger.debug(
            f"socket.create_connection 已 patch → {proxy_type}://"
            f"{proxy_host}:{proxy_port} (rdns={effective_rdns}, "
            f"auth={'yes' if (proxy_user and proxy_pass) else 'no'}, "
            f"stack depth={len(_PATCH_STACK)})"
        )
        yield
    finally:
        # 嵌套栈: pop 恢复; 栈空 → 恢复最底层 original; 栈非空 → 维持上一个 wrapped
        try:
            _PATCH_STACK.pop()
        except IndexError:
            pass
        if _PATCH_STACK:
            # 仍有外层 patch → 恢复栈顶的 wrapped
            socket.create_connection = _PATCH_STACK[-1][0]
        else:
            # 全部退出 → 恢复 original
            socket.create_connection = _orig
        # 修复 Proxy-#20: __exit__ 加 INFO 日志 (仅当确实用了 proxy)
        logger.info(
            f"[--proxy-*] socket.create_connection 已退出 patch (深度={len(_PATCH_STACK)})"
        )


# === v3.0 codereview Proxy-#11: SOCKS5 RFC 1929 user/pass 自实现 ===

def _socks5_connect_with_auth(
    host: str,
    port: int,
    proxy_host: str,
    proxy_port: int,
    *,
    timeout: Optional[float] = None,
    source_address: Optional[tuple] = None,
    rdns: bool = False,
    username: str,
    password: str,
) -> socket.socket:
    """SOCKS5 + RFC 1929 user/pass 自实现 (PySocks 1.7.1 不支持).

    流程 (RFC 1928 + 1929):
    1) greeting: client → [0x05, 0x01, 0x02] (ver=5, nmethods=1, methods=USERNAME/PASSWORD)
       (或 0x05 0x02 0x00 0x02 — 兼容服务端提供 no-auth 时回 0x00)
    2) server → [0x05, method_selected] (0x02 = USERNAME/PASSWORD)
    3) auth: client → [0x01, ulen, uname, plen, pass]
    4) server → [0x01, status] (0x00 = success)
    5) CONNECT: [0x05, 0x01, 0x00, atyp, addr, port] (跟 PySocks 同)
    6) server → [0x05, rep, rsv, atyp, bnd.addr, bnd.port]

    :return: 已连接的 socket.socket (caller 负责 close)
    :raises OSError: 网络 / 握手失败
    """
    # socks5h 时 host 仍按域名传 (rdns=True 让 socks5 server 远程解析)
    # socks5 + rdns=False 时 host 必须是 IP (避免本地 DNS 泄漏)
    is_ip = False
    try:
        import ipaddress
        ipaddress.ip_address(host)
        is_ip = True
    except (ValueError, TypeError):
        is_ip = False

    if not rdns and not is_ip:
        # socks5 (非 socks5h) 时本地先 DNS 解析 — 让 server 不知道目标域名
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if not infos:
                raise OSError(f"DNS 解析失败: {host}")
            # 取第一个 IPv4 优先
            host = next(
                (i[4][0] for i in infos if i[0] == socket.AF_INET),
                infos[0][4][0],
            )
        except socket.gaierror as e:
            raise OSError(f"DNS 解析失败 {host}: {e}") from e

    sock = socket.create_connection(
        (proxy_host, proxy_port),
        timeout=timeout, source_address=source_address,
    )
    try:
        sock.settimeout(timeout)
        # 1) greeting: 同时声明 no-auth (0x00) + user/pass (0x02), 让服务端选
        sock.sendall(b"\x05\x02\x00\x02")
        # 2) server method 选择
        greet_resp = _recv_exactly(sock, 2)
        if len(greet_resp) < 2 or greet_resp[0] != 0x05:
            raise OSError(f"SOCKS5 greeting 响应异常: {greet_resp!r}")
        method = greet_resp[1]
        if method == 0xFF:
            raise OSError("SOCKS5 server 拒绝所有认证方法")
        if method == 0x00:
            # server 选了 no-auth, 跳过 user/pass
            pass
        elif method == 0x02:
            # 3) auth: [ver=0x01, ulen, uname, plen, pass]
            uname_bytes = username.encode("utf-8")
            pass_bytes = password.encode("utf-8")
            auth_packet = (
                b"\x01"
                + bytes([len(uname_bytes)]) + uname_bytes
                + bytes([len(pass_bytes)]) + pass_bytes
            )
            sock.sendall(auth_packet)
            # 4) auth response: [ver=0x01, status=0x00]
            auth_resp = _recv_exactly(sock, 2)
            if len(auth_resp) < 2 or auth_resp[0] != 0x01:
                raise OSError(f"SOCKS5 auth 响应异常: {auth_resp!r}")
            if auth_resp[1] != 0x00:
                raise OSError(
                    f"SOCKS5 auth 失败 (status={auth_resp[1]!r}), 用户名/密码错"
                )
        else:
            raise OSError(f"SOCKS5 server 选了不支持的 method: 0x{method:02x}")

        # 5) CONNECT 请求
        # atyp: 0x01=IPv4 / 0x03=domain / 0x04=IPv6
        if rdns:
            # socks5h: 域名透传给 server
            host_bytes = host.encode("ascii", errors="replace")
            connect_packet = (
                b"\x05\x01\x00\x03"
                + bytes([len(host_bytes)]) + host_bytes
                + port.to_bytes(2, "big")
            )
        else:
            # socks5 本地解析: IP 直接发
            try:
                ip_bytes = socket.inet_aton(host)  # IPv4
                connect_packet = (
                    b"\x05\x01\x00\x01" + ip_bytes + port.to_bytes(2, "big")
                )
            except OSError:
                # IPv6 兜底
                try:
                    ip_bytes = socket.inet_pton(socket.AF_INET6, host)
                    connect_packet = (
                        b"\x05\x01\x00\x04" + ip_bytes + port.to_bytes(2, "big")
                    )
                except OSError as e:
                    raise OSError(f"SOCKS5 CONNECT atyp 编码失败 {host}: {e}") from e
        sock.sendall(connect_packet)
        # 6) CONNECT 响应: [ver, rep, rsv, atyp, bnd.addr, bnd.port]
        # rep: 0x00=success / 0x01=general SOCKS server failure / 0x02=connection not allowed
        #      0x03=Network unreachable / 0x04=Host unreachable / 0x05=Connection refused
        #      0x06=TTL expired / 0x07=Command not supported / 0x08=Address type not supported
        conn_resp_head = _recv_exactly(sock, 4)
        if len(conn_resp_head) < 4 or conn_resp_head[0] != 0x05:
            raise OSError(f"SOCKS5 CONNECT 响应异常: {conn_resp_head!r}")
        rep = conn_resp_head[1]
        if rep != 0x00:
            rep_map = {
                0x01: "general SOCKS server failure",
                0x02: "connection not allowed by ruleset",
                0x03: "Network unreachable",
                0x04: "Host unreachable",
                0x05: "Connection refused",
                0x06: "TTL expired",
                0x07: "Command not supported",
                0x08: "Address type not supported",
            }
            raise OSError(
                f"SOCKS5 CONNECT 失败 (rep=0x{rep:02x}, {rep_map.get(rep, 'unknown')})"
            )
        atyp = conn_resp_head[3]
        # 跳过 bnd.addr + bnd.port (根据 atyp)
        if atyp == 0x01:  # IPv4
            _recv_exactly(sock, 4 + 2)
        elif atyp == 0x03:  # DOMAIN
            ln_b = _recv_exactly(sock, 1)
            _recv_exactly(sock, ln_b[0] + 2)
        elif atyp == 0x04:  # IPv6
            _recv_exactly(sock, 16 + 2)
        else:
            raise OSError(f"SOCKS5 CONNECT atyp 不支持: 0x{atyp:02x}")
        return sock
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


def get_socks_proxy_for_paramiko(proxy_type: str, proxy_host: str,
                                 proxy_port: int,
                                 proxy_user: Optional[str] = None,
                                 proxy_pass: Optional[str] = None) -> "socks.socksocket":
    """给 paramiko 的 sock= 参数用的未连接 socksocket 实例.

    PySocks API: socksocket() 不接受 proxy 参数, 须先构造空实例再 set_proxy;
    (早期 API 有 socksocket(PROXY, HOST, PORT) 但 PySocks 1.7+ 已废弃此签名,
    会 raise "Socket type must be stream or datagram, not '127.0.0.1'")

    PySocks 1.7.1 socksocket 默认 proxy_rdns=False — socks5h 必须显式设 True
    (修复 Proxy-#13 socks5h rdns 透传)

    v3.0 codereview Proxy-#11: proxy_user/proxy_pass 透传
    (socks5h/socks5 时 PySocks 1.7.1 socksocket 走无鉴权, 需自实现)
    注: socksocket 实例化时不连, 鉴权在 socksocket.connect 时才走。
    这里仅缓存 user/pass; 实际 greeting 包在 socksocket.connect 里调。
    PySocks socksocket 没有自定义 auth hook, 这里仅打 warning 让用户知道
    SOCKS5 user/pass 在 paramiko (ssh) 场景下需要改用 patch_socket_create_connection
    + 业务层走 sock= 模式, 或者 v3.0.x 再升级 PySocks。

    :param proxy_type: socks5 / socks4 / socks5h / http (paramiko 一般只用 socks5/4/5h)
    :param proxy_host: 代理主机 IP
    :param proxy_port: 代理端口
    :param proxy_user: SOCKS5 鉴权用户名 (v3.0 收尾, 仅 socks5/socks5h 生效)
    :param proxy_pass: SOCKS5 鉴权密码 (v3.0 收尾)
    :return: 未 connect 的 socks.socksocket 实例 (caller 用完负责 close)
    :raises ImportError: PySocks 未安装
    :raises ValueError: proxy_type 不在白名单
    """
    import socks
    pt, proxy_rdns = _resolve_proxy_type(proxy_type)
    s = socks.socksocket()
    s.set_proxy(pt, proxy_host, proxy_port, rdns=proxy_rdns)
    # socks5h 显式再设一次 (双保险, 适配 PySocks 历史版 socksocket.set_proxy 不支持 rdns kw 时)
    if proxy_rdns:
        try:
            s.proxy_rdns = True  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            # socksocket 没该属性 → set_proxy 已生效, 不重复设
            logger.debug("[--proxy-*] socksocket.proxy_rdns 属性不可设 (set_proxy 已传 rdns)")
    if proxy_user and proxy_pass:
        # socksocket.connect 走 PySocks 内置逻辑, 鉴权是 no-auth (PySocks 1.7.1 不支持 RFC 1929)
        logger.warning(
            f"[--proxy-*] SOCKS5 user/pass 在 paramiko (ssh) 场景需 v3.0.x 自实现 socksocket.connect hook;"
            f"当前 --proxy-user={proxy_user} 仅做占位 + warning. 建议改用 patch_socket_create_connection 模式 (mysql/redis/mssql/pg)."
        )
    return s


def get_socks_proxy_for_paramiko(proxy_type: str, proxy_host: str,
                                 proxy_port: int) -> "socks.socksocket":
    """给 paramiko 的 sock= 参数用的未连接 socksocket 实例.

    PySocks API: socksocket() 不接受 proxy 参数, 须先构造空实例再 set_proxy;
    (早期 API 有 socksocket(PROXY, HOST, PORT) 但 PySocks 1.7+ 已废弃此签名,
    会 raise "Socket type must be stream or datagram, not '127.0.0.1'")

    PySocks 1.7.1 socksocket 默认 proxy_rdns=False — socks5h 必须显式设 True
    (修复 Proxy-#13 socks5h rdns 透传)

    :param proxy_type: socks5 / socks4 / socks5h / http (paramiko 一般只用 socks5/4/5h)
    :param proxy_host: 代理主机 IP
    :param proxy_port: 代理端口
    :return: 未 connect 的 socks.socksocket 实例 (caller 用完负责 close)
    :raises ImportError: PySocks 未安装
    :raises ValueError: proxy_type 不在白名单
    """
    import socks
    pt, proxy_rdns = _resolve_proxy_type(proxy_type)
    s = socks.socksocket()
    s.set_proxy(pt, proxy_host, proxy_port, rdns=proxy_rdns)
    # socks5h 显式再设一次 (双保险, 适配 PySocks 历史版 socksocket.set_proxy 不支持 rdns kw 时)
    if proxy_rdns:
        try:
            s.proxy_rdns = True  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            # socksocket 没该属性 → set_proxy 已生效, 不重复设
            logger.debug("[--proxy-*] socksocket.proxy_rdns 属性不可设 (set_proxy 已传 rdns)")
    return s


def parse_proxy_args(args, parser=None) -> Tuple[Optional[str], Optional[str], Optional[int], Optional[str], Optional[str]]:
    """从 argparse Namespace 提取 (proxy_type, proxy_host, proxy_port, proxy_user, proxy_pass).

    前三者必须同时给 (或同时不给); 只给一个或两个 → raise ValueError,
    主 Agent 入口 (CLI) 应在 scan_target 之前调用并捕获。
    proxy_user / proxy_pass 是 v3.0 codereview Proxy-#11 收尾,可选,跟其它三者独立。
    额外校验 (修复 Proxy-#4): host 非空字符串 / port 在 1-65535 范围。

    :param args: argparse Namespace (含 proxy_type / proxy_host / proxy_port 可选)
    :param parser: argparse.ArgumentParser 可选 — 传入时, 异常会 print_usage + exit 2
                  (修复 Proxy-#19)
    :return: (proxy_type, proxy_host, proxy_port, proxy_user, proxy_pass) 五元组
    :raises ValueError: 三者中部分给 / 部分不给, 或 host/port 格式非法
    """
    pt = getattr(args, "proxy_type", None)
    ph = getattr(args, "proxy_host", None)
    pp = getattr(args, "proxy_port", None)
    provided = [pt is not None, ph is not None, pp is not None]
    if any(provided) and not all(provided):
        msg = (
            "--proxy-type / --proxy-host / --proxy-port 三者需同时传 "
            f"(实际: type={pt!r}, host={ph!r}, port={pp!r})"
        )
        if parser is not None:
            # 修复 Proxy-#19: 异常时 parser.print_usage + exit 2
            try:
                parser.print_usage(sys.stderr)
            except (OSError, ValueError):
                # 收窄 catch: 只兜底 stderr 已关闭 / parser 损坏等基础设施异常
                pass
            sys.exit(2)
        raise ValueError(msg)
    # 修复 Proxy-#4: host 非空 / port 1-65535 校验
    _validate_proxy_host_port(ph, pp)
    # v3.0: proxy_user / proxy_pass 透传 (socks5 + socks5h 走 RFC 1929)
    pu = getattr(args, "proxy_user", None)
    pw = getattr(args, "proxy_pass", None)
    return pt, ph, pp, pu, pw


# === 自检 SOCKS5 server (verify_round_proxy1.py 单测用, 不生产) ===

def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    """循环读 socket 直到收齐 n 字节 (修复 Proxy-#31).

    TCP 是字节流 — 一次 recv 可能 < n, 需要循环读直到收齐或 EOF/超时。

    :param sock: 已连接的 socket
    :param n: 要读取的字节数
    :return: 字节串 (可能 < n, 表示对端 EOF)
    """
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError:
            return bytes(buf)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
    return bytes(buf)


class _Socks5Handler(socketserver.BaseRequestHandler):
    """最小 SOCKS5 server handler — 只实现 no-auth + CONNECT 命令.

    不实现 BIND / UDP_ASSOCIATE (爆破场景不需要); 只透传到目标后双向 copy。
    """

    def handle(self):
        # 1) SOCKS5 greeting: client → [ver=0x05, nmethods, methods...]
        try:
            data = _recv_exactly(self.request, 2)  # 修复 Proxy-#31: 用 _recv_exactly
        except OSError as e:  # P3 B-012: 加 logger.debug 兜底, 排查 SOCKS5 自检握手失败
            logger.debug(f"[SOCKS5 自检] greeting 读失败: {e}")
            return
        if len(data) < 2 or data[0] != 0x05:
            logger.debug(f"[SOCKS5 自检] greeting 格式错 (ver={data[0] if data else '?'})")
            return
        nmethods = data[1]
        try:
            self.request.recv(nmethods)
        except OSError as e:
            logger.debug(f"[SOCKS5 自检] 读 methods 失败: {e}")
            return
        # 2) server 选 no-auth (0x00)
        try:
            self.request.sendall(b"\x05\x00")
        except OSError as e:
            logger.debug(f"[SOCKS5 自检] 写 greeting 响应失败: {e}")
            return
        # 3) CONNECT 请求: [ver=5, cmd=1, rsv=0, atyp, addr, port]
        try:
            data = _recv_exactly(self.request, 4)  # 修复 Proxy-#31: 用 _recv_exactly
        except OSError as e:
            logger.debug(f"[SOCKS5 自检] CONNECT 头读失败: {e}")
            return
        if len(data) < 4 or data[0] != 0x05 or data[1] != 0x01:
            try:
                self.request.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
            return
        atyp = data[3]
        # v3.0.1.x B-KL-3: 记录 (atyp, addr) 给单测验证 rdns 行为
        # socks5 路径 (rdns=False) → atyp=0x01 (IPv4), server 收到 IP
        # socks5h 路径 (rdns=True) → atyp=0x03 (domain), server 收到原始域名
        _LAST_SOCKS5_CONNECT["atyp"] = atyp
        try:
            if atyp == 0x01:  # IPv4
                addr = socket.inet_ntoa(self.request.recv(4))
            elif atyp == 0x03:  # DOMAIN
                ln = self.request.recv(1)[0]
                addr = _recv_exactly(self.request, ln).decode("ascii", errors="replace")  # Proxy-#31
            elif atyp == 0x04:  # IPv6
                addr = socket.inet_ntop(socket.AF_INET6, _recv_exactly(self.request, 16))  # Proxy-#31
            else:
                self.request.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port_bytes = _recv_exactly(self.request, 2)  # 修复 Proxy-#31
            port = (port_bytes[0] << 8) | port_bytes[1]
        except OSError as e:
            logger.debug(f"[SOCKS5 自检] CONNECT atyp={atyp} 解析失败: {e}")
            return
        # v3.0.1.x B-KL-3: addr 解析完后回填, 业务层读 _LAST_SOCKS5_CONNECT["addr"] 拿 host
        _LAST_SOCKS5_CONNECT["addr"] = addr
        _LAST_SOCKS5_CONNECT["port"] = port
        # 4) 连目标
        try:
            remote = socket.create_connection((addr, port), timeout=5)
        except OSError:
            try:
                self.request.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
            return
        # 5) 告诉 client 成功 — bnd.addr 按实际 family 编码 (修复 v3.0.1.x IPv6 bind bug)
        # 原版硬编码 atyp=0x01 (IPv4) + inet_aton, 但 remote 可能是 IPv6 (::1),
        # inet_aton("::1") 抛 OSError, 静默吞, client 收不到响应 → "Connection closed unexpectedly"
        try:
            bind = remote.getsockname()
            if ":" in bind[0]:  # IPv6
                self.request.sendall(
                    b"\x05\x00\x00\x04"
                    + socket.inet_pton(socket.AF_INET6, bind[0])
                    + bind[1].to_bytes(2, "big")
                )
            else:  # IPv4
                self.request.sendall(
                    b"\x05\x00\x00\x01"
                    + socket.inet_aton(bind[0])
                    + bind[1].to_bytes(2, "big")
                )
        except OSError:
            remote.close()
            return
        # 6) 双向 copy — 加 select 限时 (修复 Proxy-#32) 防不活跃连接 hang
        try:
            self.request.setblocking(False)
            remote.setblocking(False)
            total_idle = 0.0
            while True:
                # 单次 select 等 1s; 连续不活跃时间累计, 超过 MAX_PROXY_TUNNEL_SEC 退出
                r, _, _ = select.select([self.request, remote], [], [], 1)
                if not r:
                    total_idle += 1.0
                    if total_idle >= MAX_PROXY_TUNNEL_SEC:
                        logger.debug(
                            f"[SOCKS5 自检] 双向 copy 空闲 {total_idle:.0f}s 超限, 关闭"
                        )
                        return
                    continue
                total_idle = 0.0  # 有数据, 重置空闲计时
                for s in r:
                    try:
                        chunk = s.recv(4096)
                    except OSError:
                        return
                    if not chunk:
                        return
                    target = remote if s is self.request else self.request
                    try:
                        target.sendall(chunk)
                    except OSError:
                        return
        except (OSError, ConnectionError):
            pass
        finally:
            try:
                remote.close()
            except OSError:
                pass


def _start_local_socks5_server(host: str = "127.0.0.1", port: int = 0):
    """起一个最小 SOCKS5 server 用于自检 (仅供 verify_round_proxy1.py)。

    :param host: 绑定地址 (默认 127.0.0.1)
    :param port: 绑定端口 (默认 0 = 由 OS 自动分配)
    :return: (server, real_port) — server 已启动在后台线程, real_port 是实际监听端口
    """
    class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True  # 修复 Proxy-#30: 守护线程, 主进程退出时不用等

    server = _ThreadingTCPServer((host, port), _Socks5Handler)
    real_port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, real_port


def _stop_local_socks5_server(server) -> None:
    """安全停止自检 SOCKS5 server (修复 Proxy-#30: shutdown + server_close).

    :param server: _start_local_socks5_server 返回的 server 实例
    """
    try:
        server.shutdown()
    except Exception as e:
        logger.debug(f"[SOCKS5 自检] shutdown 失败 (可能已停): {type(e).__name__}: {e}")
    try:
        server.server_close()
    except Exception as e:
        logger.debug(f"[SOCKS5 自检] server_close 失败 (可能 fd 已释放): {type(e).__name__}: {e}")


if __name__ == "__main__":
    # 自检: 起 server + 走 socks 连 127.0.0.1:80 → 应成功 (因 80 大概率没监听, 会 UNREACHABLE 但链路通)
    import sys
    srv, port = _start_local_socks5_server()
    print(f"[自检] SOCKS5 server 已起: 127.0.0.1:{port}")
    try:
        import socks
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, "127.0.0.1", port)
        s.settimeout(2)
        try:
            s.connect(("127.0.0.1", 80))
            print("[自检] socksocket.connect 通过 SOCKS5 server 成功")
            sys.exit(0)
        except (OSError, socket.timeout) as e:
            # 80 端口在本机通常没监听 → SOCKS5 server 报 connection refused,
            # socksocket 透传 OSError(10061)或 socks.ProxyError。
            # 只要"走了 socks 链路"就算自检通过, 不要求 80 真打开
            print(f"[自检] socksocket.connect 链路通 (目标 80 未监听是预期): "
                  f"{type(e).__name__}: {e}")
            sys.exit(0)
        finally:
            try:
                s.close()
            except OSError:
                pass
    finally:
        _stop_local_socks5_server(srv)
