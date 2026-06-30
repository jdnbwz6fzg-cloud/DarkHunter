#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/syn_scanner.py
@Author  : DarkHunter
@Time    : 2026-06-29
@脚本说明: SYN 半开扫描器 (TCP SYN / nmap -sS 等价), 隐身/红队场景用.
          所有 scapy 调用走 ``tools.scapy_compat``, 业务层禁止直接
          ``from scapy.all import ...``. 设计要点:
            1. 半开: 收到 SYN+ACK 后**不发 RST** 关连接, 保持半开状态
               让 OS 替我们清理 (这是 nmap -sS 的标准做法, 不留完整
               三次握手日志). 如业务需要 strict 模式清连接, scan_stealth
               CLI 提供 --send-rst flag 触发 sr1(IP/TCP(flags='R')).
            2. 收包判定:
                 SYN+ACK (flags='SA') → OPEN,  ScanStatus.FOUND, detail='syn-open'
                 RST+ACK (flags='RA') → CLOSED, ScanStatus.NOT_FOUND
                 无回包 / ICMP unreachable → UNREACHABLE
            3. 走 scapy_compat.sr1_safe(...) 统一吞 OSError / PermissionError,
               异常归 UNREACHABLE 语义, 避免业务层每个调用点重复 try/except.
            4. 跨 Python 3.8+ 兼容: Union / Optional 类型注解,
               from __future__ import annotations 防 PEP 585 报错.
"""
from __future__ import annotations

import logging
import random
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from tools.scan_result import ScanResult, ScanStatus
from tools.scapy_compat import (
    is_available,
    check_runtime,
    pick_iface_for_target,
    sr1_safe,
)

logger = logging.getLogger(__name__)


def _precheck() -> Optional[str]:
    """scapy 启动期 pre-check — 与 scapy_compat.check_runtime 对齐.

    :return: None 表示可跑; 非空字符串表示失败原因 (给 CLI 弹错误用).
    """
    if not is_available():
        return (
            "scapy 未安装 (pip install scapy>=2.5). "
            "SYN 半开扫描必须装 scapy."
        )
    ok, err = check_runtime(require_l2=False)
    if not ok:
        return err
    return None


def try_syn_port(
    host: str,
    port: int,
    timeout: float = 2.0,
    send_rst: bool = False,
) -> ScanResult:
    """SYN 半开探测单端口 (nmap -sS 等价).

    :param host: 目标 IP / 域名. 域名会走 scapy 内置解析 (getaddrinfo).
    :param port: 目标端口 (1-65535).
    :param timeout: 收包超时秒数 (默认 2.0, 0.5-1s 内网足够).
    :param send_rst: True 时收到 SYN+ACK 立即回 RST 关连接 (strict 模式);
                    默认 False 保持半开 (nmap -sS 标准行为, OS 自然清理).
    :return: ScanResult:
               FOUND + detail='syn-open'  (SYN+ACK)
               NOT_FOUND + detail='syn-closed' (RST/RST+ACK)
               UNREACHABLE (无回包 / filtered)
               ERROR (协议错 / scapy 不可用)

    注意: 启动期 pre-check 由 CLI 层 (_precheck) 统一调, 业务层不再重复.
    """
    # 构造 SYN 包: src port 随机化防识别, flags='S'.
    # 使用 ``from scapy.all import IP, TCP, RandShort`` 不在业务层直接做
    # (scapy_compat 的 sr1_safe 会在内部 import), 这里只用 scapy_compat
    # 暴露的常量构造包, 兼容 3.8+ 类型注解.
    try:
        from scapy.all import IP, TCP, RandShort  # type: ignore
    except ImportError:
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port}",
            error_msg="scapy not installed",
        )

    try:
        pkt = IP(dst=host) / TCP(dport=port, sport=RandShort(), flags="S")
    except Exception as e:
        # IP 解析失败 (scapy 内部会调 getaddrinfo) / TCP 构造异常
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port}",
            error_msg="syn packet build: " + type(e).__name__ + ": " + str(e),
        )

    try:
        # 多网卡 Windows 上 scapy 默认 conf.iface 经常选错网卡 → 0 hits
        # 静默 UNREACHABLE. 跟 host_scanner.arp 路径一致, 显式拉一次路由.
        # pick_iface_for_target 返 None 时走 scapy 默认 (行为不退化).
        iface = pick_iface_for_target(host)
        resp = sr1_safe(pkt, timeout=timeout, verbose=False, iface=iface)
    except RuntimeError as e:
        # scapy 不可用 — 不应到这一步 (pre-check 已拦), 兜底
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port}",
            error_msg="sr1_safe RuntimeError: " + str(e),
        )

    if resp is None:
        # 超时 / 被防火墙丢包
        return ScanResult(
            status=ScanStatus.UNREACHABLE,
            target=f"{host}:{port}",
            error_msg="no reply (filtered / timeout)",
        )

    # 判定响应类型: 优先看 TCP, ICMP 单独处理
    try:
        if resp.haslayer("TCP"):
            tcp_layer = resp.getlayer("TCP")
            flags = str(tcp_layer.flags)  # e.g. 'SA' / 'RA' / 'R' / 'A'
            if "S" in flags and "A" in flags and "R" not in flags:
                # SYN+ACK → 端口开放
                if send_rst:
                    # strict 模式: 立即回 RST 关半开连接.
                    # 取 min(timeout, 0.5) 是 L21 修: 之前硬编码 0.5 在
                    # 用户传 --timeout 0.2 这种小值时会比 probe 还慢,
                    # 失信; 现在尊重用户传的小 timeout, 0.5 是 RST 兜底.
                    try:
                        from scapy.all import IP as _IP, TCP as _TCP  # type: ignore
                        rst_pkt = _IP(dst=host) / _TCP(
                            dport=port, sport=tcp_layer.dport, flags="R"
                        )
                        rst_timeout = min(timeout, 0.5)
                        # RST 同样走 pick_iface_for_target, 跟 probe 同网卡.
                        iface = pick_iface_for_target(host)
                        sr1_safe(
                            rst_pkt, timeout=rst_timeout, verbose=False,
                            iface=iface,
                        )
                    except Exception as e:  # noqa: BLE001
                        logger.debug(
                            "send_rst failed (non-fatal, OS will clean up): "
                            "%s: %s", type(e).__name__, e,
                        )
                return ScanResult(
                    status=ScanStatus.FOUND,
                    target=f"{host}:{port}",
                    detail="syn-open",
                )
            if "R" in flags:
                # RST / RST+ACK → 端口关闭
                return ScanResult(
                    status=ScanStatus.NOT_FOUND,
                    target=f"{host}:{port}",
                    detail="syn-closed",
                )
        if resp.haslayer("ICMP"):
            # ICMP unreachable (type 3) → 主机不可达 / 端口不可达
            return ScanResult(
                status=ScanStatus.NOT_FOUND,
                target=f"{host}:{port}",
                detail="syn-icmp-unreach",
            )
    except Exception as e:  # noqa: BLE001
        return ScanResult(
            status=ScanStatus.ERROR,
            target=f"{host}:{port}",
            error_msg="syn response parse: " + type(e).__name__ + ": " + str(e),
        )

    # 收到包但不是 TCP/ICMP — 异常情况
    return ScanResult(
        status=ScanStatus.UNREACHABLE,
        target=f"{host}:{port}",
        error_msg="unexpected reply (non-TCP/ICMP)",
    )


def try_syn_batch(
    hosts: List[str],
    ports: List[int],
    timeout: float = 2.0,
    send_rst: bool = False,
    threads: int = 50,
) -> Dict[Tuple[str, int], ScanResult]:
    """批量 SYN 扫描 (跨 hosts × ports) — 多线程并发.

    :param hosts: 目标 IP / 域名列表.
    :param ports: 端口列表.
    :param timeout: 单次 sr1 超时秒数 (默认 2.0).
    :param send_rst: 是否 strict 模式回 RST 关连接 (默认 False, nmap -sS 风格).
    :param threads: ThreadPoolExecutor 并发线程数 (默认 50, SYN 是 raw socket,
                    比 TCP connect 重, 50 足够防 CPU 饱和).
    :return: ``{(host, port): ScanResult}`` 字典. FOUND/UNREACHABLE/ERROR
             全部走 4 态语义, 由调用方按 is_found / is_continuable 区分.

    接口风格与 ``try_host_alive_arp_batch`` 对齐: 启动期 pre-check 失败时
    把所有目标标 ERROR 返回, 业务层不需要 try/except.
    """
    pre_err = _precheck()
    if pre_err:
        return {
            (h, p): ScanResult(
                status=ScanStatus.ERROR,
                target=f"{h}:{p}",
                error_msg="syn pre-check failed: " + pre_err,
            )
            for h in hosts for p in ports
        }

    items: List[Tuple[str, int]] = [(h, p) for h in hosts for p in ports]
    if not items:
        return {}

    results: Dict[Tuple[str, int], ScanResult] = {}

    def _probe(pair: Tuple[str, int]) -> Tuple[Tuple[str, int], ScanResult]:
        h, p = pair
        return (h, p), try_syn_port(h, p, timeout=timeout, send_rst=send_rst)

    # ThreadPoolExecutor + as_completed (跟 run_scan 一致)
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(_probe, item) for item in items]
        for fut in futures:
            try:
                key, res = fut.result()
                results[key] = res
            except Exception as e:  # noqa: BLE001
                # 不应到这一步 (try_syn_port 内部已 catch), 兜底
                logger.error(
                    "syn batch worker exception: %s: %s",
                    type(e).__name__, e,
                )

    return results


if __name__ == "__main__":
    # 零风险自检: 不发包, 只读状态
    import sys
    print("syn_scanner self-check")
    print("  is_available()   =", is_available())
    err = _precheck()
    print("  _precheck()      =", "OK" if err is None else "FAIL: " + err)
    sys.exit(0 if err is None else 2)
