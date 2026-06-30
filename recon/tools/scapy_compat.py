#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : recon/tools/scapy_compat.py
@脚本说明: scapy 统一导入守护 + 跨平台能力检测 + sr1/srp 安全包装.
          所有 scapy 调用必须走本模块, 禁止业务层直接 ``from scapy.all
          import ...``. 设计要点:
            1. 单一 import 入口: ``scapy_compat.is_available()`` 检查包,
               ``scapy_compat.check_runtime()`` 跨平台能力 (Npcap/root) 检测.
               业务层在 CLI main() 启动期 pre-check, 失败 sys.exit(2) 给
               清晰错误, 跟 scan_host._validate_probe_mode 行为一致.
            2. sr1_safe / srp_batch 把 scapy 的 OSError / PermissionError
               转成 ScanResult UNREACHABLE (走 4 态语义), 避免业务层
               每个调用点重复 try/except.
            3. 跨 Python 3.8+ 兼容: ``Union`` / ``Optional`` 类型注解,
               ``from __future__ import annotations`` 防 PEP 585 报错.
            4. 跨平台: Windows 走 Npcap (wpcap.dll) + 管理员, Linux/macOS
               走 root + raw socket. 探测失败给出 actionable 错误信息.
"""
from __future__ import annotations

import logging
import os
import sys
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

# scapy 最低版本 (2.5 起 scapy.layers.snmp 稳定, 2.7 加了新 L7)
SCAPY_MIN_VERSION = "2.5.0"

# 内部缓存: scapy import 一次性, 业务层高频调用不重复 import
_scapy_ok: Optional[bool] = None
_scapy_version: Optional[str] = None
_capability_ok: Optional[bool] = None
_capability_err: Optional[str] = None


def _try_import():
    """惰性 import scapy, 缓存结果. 返回 (ok, version) 二元组.

    :return: (是否可用, scapy 版本字符串). 失败时 version=None.
    """
    global _scapy_ok, _scapy_version
    if _scapy_ok is not None:
        return _scapy_ok, _scapy_version
    try:
        import scapy  # noqa: F401
        from scapy import __version__ as ver  # type: ignore
        _scapy_ok = True
        _scapy_version = str(ver)
    except ImportError as e:
        _scapy_ok = False
        _scapy_version = None
        logger.debug("scapy import failed: %s", e)
    return _scapy_ok, _scapy_version


def is_available() -> bool:
    """scapy 是否 import 成功 (不检测 Npcap / 管理员权限).

    :return: True 表示 scapy 包已装且能 import.
    """
    ok, _ver = _try_import()
    return ok


def get_version() -> Optional[str]:
    """返回已装的 scapy 版本字符串, 失败返回 None.

    :return: ``"2.7.0"`` 形式字符串, 或 None (未装).
    """
    _ok, ver = _try_import()
    return ver


def _is_admin() -> bool:
    """Windows 管理员权限检查 (Linux/macOS 走 os.geteuid).

    注意: ``IsUserAnAdmin`` 只查 Administrators 组成员身份, **不查 token 是否
    真的 elevated**. 默认 Windows 用户的 token 在 UAC 拆分后是 Medium
    integrity (filtered token), ``IsUserAnAdmin`` 仍返 True, 但调
    Npcap 驱动 / raw socket 会被拒绝 (kernel 层面查 TokenIsElevated).
    本函数用 ``GetTokenInformation(TokenElevation)`` 真正查 token elevation.

    实现要点:
      1. 优先用 ``GetCurrentProcessToken`` (Win 8+, 拿 pseudo-handle 直接查),
         避免 OpenProcessToken 跨 ctypes 类型对齐 / 句柄所有权坑.
      2. 显式设 ``argtypes`` + ``restype``, 防止 ctypes 默認 ``c_int`` 跟
         Windows API 真实签名不匹配 (TokenElevation 结构 4 字节 DWORD 对齐
         错就会读到 0).
      3. 兜底: Win 7 没有 GetCurrentProcessToken, 退到 OpenProcessToken 路径.
      4. 失败原因写到 ``_is_admin._last_err`` 给 check_runtime 拼 actionable 错.

    :return: True 表示当前进程有 High integrity token (真正管理员).
    """
    _is_admin._last_err = ""  # type: ignore[attr-defined]
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.windll.kernel32
            advapi32 = ctypes.windll.advapi32

            # 显式类型签名 — 不设 argtypes/restype 是 ctypes 头号坑
            LPVOID = ctypes.c_void_p
            PDWORD = ctypes.POINTER(wintypes.DWORD)
            PHANDLE = ctypes.POINTER(wintypes.HANDLE)
            advapi32.GetTokenInformation.argtypes = [
                wintypes.HANDLE, ctypes.c_int, LPVOID, ctypes.c_uint32, PDWORD,
            ]
            advapi32.GetTokenInformation.restype = wintypes.BOOL
            advapi32.OpenProcessToken.argtypes = [
                wintypes.HANDLE, ctypes.c_uint32, PHANDLE,
            ]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
            kernel32.GetCurrentProcess.argtypes = []
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            try:
                kernel32.GetCurrentProcessToken.argtypes = []
                kernel32.GetCurrentProcessToken.restype = wintypes.HANDLE
                has_get_token = True
            except AttributeError:
                # Win 7 / Server 2008 R2 没有 GetCurrentProcessToken
                has_get_token = False

            TOKEN_QUERY = 0x0008
            TokenElevation = 20

            # 拿 token handle
            if has_get_token:
                token = kernel32.GetCurrentProcessToken()
                # GetCurrentProcessToken 返 pseudo-handle, 不需要 CloseHandle
                close_after = False
            else:
                # 老 Windows: OpenProcessToken
                token = wintypes.HANDLE()
                if not advapi32.OpenProcessToken(
                    kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
                ):
                    err = ctypes.GetLastError()
                    _is_admin._last_err = (  # type: ignore[attr-defined]
                        "OpenProcessToken 失败 (gle=%d)" % err
                    )
                    return False
                close_after = True

            try:
                elev = wintypes.DWORD()
                ret_len = wintypes.DWORD()
                ok = advapi32.GetTokenInformation(
                    token, TokenElevation,
                    ctypes.byref(elev), ctypes.sizeof(elev),
                    ctypes.byref(ret_len),
                )
                if not ok:
                    err = ctypes.GetLastError()
                    _is_admin._last_err = (  # type: ignore[attr-defined]
                        "GetTokenInformation 失败 (gle=%d, ret_len=%d)" % (err, ret_len.value)
                    )
                    return False
                return bool(elev.value)
            finally:
                if close_after:
                    kernel32.CloseHandle(token)
        # Linux / macOS
        return os.geteuid() == 0
    except Exception as e:  # noqa: BLE001
        _is_admin._last_err = "%s: %s" % (type(e).__name__, e)  # type: ignore[attr-defined]
        logger.debug("admin check failed: %s", e)
        return False


def _is_admin_last_err() -> str:
    """取最近一次 _is_admin 失败的具体原因. 供 check_runtime 拼 actionable 错."""
    return getattr(_is_admin, "_last_err", "")


def _get_local_ip_for_target(target_ip: str) -> Optional[str]:
    """UDP connect trick: 让 OS 选到 target 的本地接口 IP, 不真发包.

    比 scapy 的 ``conf.route.route()`` 准: scapy 在 Windows 上有时返 Loopback
    (跟 OS 实际路由不一致, 是 scapy 内部 bug, 用户 2026-06-29 实测
    ``conf.route.route('192.168.88.1')`` 返 ``'\\\\Device\\\\NPF_Loopback'``
    但 OS 路由表实际走 VMnet8). UDP connect 直接走 OS routing stack,
    ``getsockname()`` 返 OS 选的本地 IP, 跟 scapy 内部状态无关.

    :param target_ip: 目标 IP 字符串 (e.g. "192.168.88.66").
    :return: OS 选出的本地接口 IP, e.g. "192.168.88.1". 失败返 None.
    """
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_ip, 80))  # UDP 80 不真发包, 只让 OS 选 routing
        return s.getsockname()[0]
    except Exception as e:  # noqa: BLE001
        logger.debug("_get_local_ip_for_target(%s) failed: %s: %s", target_ip, type(e).__name__, e)
        return None
    finally:
        s.close()


def pick_iface_for_target(target_ip: str) -> Optional[str]:
    """按目标 IP 自动选 NPF GUID (Windows) / interface name (Linux/macOS).

    背景: scapy 默认 ``conf.iface`` 不一定能 reach 目标. 例如 Windows 多网卡机器
    (Wi-Fi DISCONNECTED + VMware VMnet8 host-only) 上, scapy 选 Wi-Fi 但 88.1
    在 VMnet8, ARP 永远收不到回包. 早一版用 ``conf.route.route(ip)`` 选, 但
    scapy 在 Windows 上跟 OS 路由表不一致 (返 Loopback), 改用 OS UDP connect
    trick 走真实 routing.

    :param target_ip: 目标 IP 字符串 (e.g. "192.168.88.66").
    :return: Windows 返 ``"\\Device\\NPF_{GUID}"`` 形式; Linux/macOS 返
             interface 名 (e.g. "eth0"). 查不到时返 None (调用方 fallback
             默认 conf.iface, 行为不退化).
    """
    # Windows: scapy 路由表不准, 用 OS UDP connect 拿真本地 IP 再反查 NPF
    if os.name == "nt":
        local_ip = _get_local_ip_for_target(target_ip)
        if not local_ip:
            return None
        try:
            from scapy.arch.windows import get_windows_if_list
            for iface in get_windows_if_list():
                if local_ip in (iface.get("ips") or []):
                    # scapy 2.7+ 的 guid 字段有时已经带 {}, strip 一下避免双花括号
                    guid = (iface.get("guid") or "").strip("{}")
                    if guid:
                        return r"\Device\NPF_{%s}" % guid
        except Exception as e:  # noqa: BLE001
            logger.debug("pick_iface_for_target Windows NPF lookup failed: %s", e)
        return None
    # Linux/macOS: scapy 路由表在这俩平台跟 OS 一致, 直接信
    try:
        from scapy.all import conf as scapy_conf
        route_result = scapy_conf.route.route(target_ip)
        if route_result:
            return str(
                route_result[0] if isinstance(route_result, (tuple, list)) else route_result
            )
    except Exception as e:  # noqa: BLE001
        logger.debug("pick_iface_for_target(*nix) failed: %s", e)
    return None


def list_ifaces() -> List[Tuple[str, str, List[str]]]:
    """列出所有 scapy 可见的接口 (供 --iface flag 帮助 / 排查用).

    :return: ``[(npf_path, description, [ip, ...]), ...]`` 列表. Windows 上
             npf_path 是 ``\\Device\\NPF_{GUID}``; Linux/macOS 是 interface 名.
    """
    try:
        from scapy.all import get_if_list, get_if_hwaddr
    except ImportError:
        return []
    out: List[Tuple[str, str, List[str]]] = []
    try:
        for name in get_if_list():
            try:
                desc = get_if_hwaddr(name) or "?"
            except Exception:
                desc = "?"
            out.append((name, str(desc), []))
    except Exception as e:  # noqa: BLE001
        logger.debug("list_ifaces failed: %s", e)
    return out


def _has_npcap() -> bool:
    """Windows 上 Npcap (或遗留 WinPcap) 是否可用.

    探测策略: 试 import scapy 的 pcap 绑定. scapy 2.5+ 在 Windows 默认
    走 Npcap (2026-06 Npcap v1.78 主流), 老 WinPcap 也兼容. 没装 Npcap
    时 scapy.sendrecv 会用 raw socket (仅支持 L3 收, 不能收 L2 ARP/广播).

    跨 scapy 版本兼容:
      - scapy 2.7+ ``pcap_service_status()`` 直接返 ``bool`` (True=OK)
      - scapy 2.5~2.6 返 ``("OK", msg)`` tuple
      - 旧版 scapy 没这个 API, ``callable`` 检查会 False, 退化放过

    :return: True 表示 Npcap 装载成功; L2 ARP 扫描器需要 True 才能用.
    """
    if os.name != "nt":
        return True  # 非 Windows 平台默认 True (Linux/macOS 走 raw socket)
    try:
        from scapy.arch.windows import pcap_service_status  # type: ignore
        if not callable(pcap_service_status):
            return True  # 旧版 scapy 没有这个 API, 默认放过
        result = pcap_service_status()
        # scapy 2.7+ 直接返 bool, 旧版返 ("OK", msg) tuple — 都要兼容
        if isinstance(result, bool):
            return result
        if isinstance(result, tuple) and len(result) >= 1:
            return result[0] == "OK"
        return bool(result)
    except ImportError:
        # 旧版 scapy 没 windows 子模块, 退化为 raw socket, ARP 不可用
        return False
    except Exception as e:  # noqa: BLE001
        # 暴露具体异常给上层 (check_runtime 会拼进 actionable 错)
        logger.debug("Npcap check failed: %s: %s", type(e).__name__, e)
        _has_npcap._last_err = "%s: %s" % (type(e).__name__, e)
        return False


def _has_npcap_last_err() -> str:
    """取最近一次 _has_npcap 失败的具体异常. 供 check_runtime 拼 actionable 错."""
    return getattr(_has_npcap, "_last_err", "")


def check_runtime(require_l2: bool = False) -> Tuple[bool, str]:
    """跨平台运行时能力检测 — 给 CLI 启动期 pre-check 用.

    :param require_l2: True 表示需要 L2 ARP (Windows 上必须有 Npcap);
                       False 表示仅 L3 IP/TCP/UDP (raw socket 够用).
    :return: ``(ok, err_msg)`` 二元组. ok=False 时 err_msg 含 actionable
             修复建议 (装包 / Npcap / 管理员), CLI 直接 sys.exit(2).
    """
    global _capability_ok, _capability_err
    if _capability_ok is not None and _capability_ok is True:
        return True, ""
    if _capability_err is not None and _capability_ok is False:
        return False, _capability_err

    ok, ver = _try_import()
    if not ok:
        _capability_ok = False
        _capability_err = (
            "scapy 未安装 (pip install scapy>=%s). "
            "要使用 ARP / UDP / SYN 半开扫描功能, 必须先装 scapy." % SCAPY_MIN_VERSION
        )
        return False, _capability_err

    # 版本下限检查 (2.5 起 snmp / ntp / dhcp L7 模块稳定)
    try:
        from packaging.version import Version  # type: ignore
        if Version(ver) < Version(SCAPY_MIN_VERSION):  # type: ignore
            _capability_ok = False
            _capability_err = (
                "scapy 版本过低: %s (要求 >= %s). 请升级: pip install -U scapy" % (ver, SCAPY_MIN_VERSION)
            )
            return False, _capability_err
    except ImportError:
        # 没 packaging 时跳过版本检查 (scapy 自带 packaging, 极少缺失)
        logger.debug("packaging not installed, skip scapy version check")

    if not _is_admin():
        plat = "Windows" if os.name == "nt" else "Unix"
        hint = "以管理员身份运行 PowerShell/CMD" if plat == "Windows" else "sudo python darkhunter.py ..."
        detail = _is_admin_last_err()
        suffix = ("  详细: " + detail) if detail else ""
        _capability_ok = False
        _capability_err = (
            "scapy 需要 %s 权限 (raw socket), 当前进程无管理员权限. "
            "请 %s" % (plat, hint)
        ) + suffix
        return False, _capability_err

    if require_l2 and not _has_npcap():
        _capability_ok = False
        detail = _has_npcap_last_err()
        suffix = ("  详细: " + detail) if detail else ""
        _capability_err = (
            "ARP 扫描需要 Npcap (https://npcap.com/) 才能收 L2 广播包. "
            "下载安装 Npcap 后重启终端即可. 仅 L3 扫描 (IP/TCP/UDP) 不需要 Npcap."
            + suffix
        )
        return False, _capability_err

    _capability_ok = True
    _capability_err = ""
    return True, ""


def sr1_safe(
    pkt,
    timeout: float = 2.0,
    verbose: bool = False,
    iface: Optional[str] = None,
):
    """scapy ``sr1`` 安全包装 — 统一吞 OSError / PermissionError.

    :param pkt: scapy 包 (IP/TCP/UDP/ICMP 等任意 L3+).
    :param timeout: 收包超时秒数.
    :param verbose: 是否开 scapy 详细日志 (默认 False, 避免污染输出).
    :param iface: 可选网卡接口. 多网卡 Windows 上默认 ``conf.iface`` 经常
                  选错 (WLAN DISCONNECTED 类), 让业务层调
                  ``pick_iface_for_target`` 后传进来. ``None`` (默认) 时
                  走 scapy 默认行为 — **不**显式传 iface=None 给 sr1,
                  避免依赖 scapy 版本对 iface=None 的语义差异.
    :return: scapy 响应包对象, 或 None (超时/被过滤).
    :raises RuntimeError: scapy 不可用时; 业务层应 catch 后转 UNREACHABLE.
    """
    if not is_available():
        raise RuntimeError("scapy not installed (use is_available() first)")
    from scapy.all import conf, sr1
    try:
        old_verb = conf.verb
        conf.verb = 1 if verbose else 0
        try:
            # 仅当 caller 显式给 iface 才转发 — 否则让 scapy 走 conf.iface 默认.
            if iface is None:
                return sr1(pkt, timeout=timeout, verbose=verbose)
            return sr1(pkt, timeout=timeout, verbose=verbose, iface=iface)
        finally:
            conf.verb = old_verb
    except OSError as e:
        # PermissionError / NetworkUnreachable / 等都归 UNREACHABLE 语义
        logger.debug("sr1_safe OSError (iface=%r, %s): %s", iface, pkt.summary(), e)
        return None
    except Exception as e:  # noqa: BLE001
        logger.debug("sr1_safe exception (iface=%r, %s): %s: %s",
                     iface, pkt.summary(), type(e).__name__, e)
        return None


def srp_batch(pkt, timeout: float = 3.0, retry: int = 1) -> Tuple[List, List]:
    """scapy ``srp`` 批量包装 — 给 /24 一次性 ARP 扫描用.

    :param pkt: Ether/ARP 广播包.
    :param timeout: 收包超时秒数.
    :param retry: 失败重试次数 (默认 1, 防止单次丢包).
    :return: ``(answered, unanswered)`` 二元组, 与 scapy 原生 srp 一致.
             answered 是 ``(sent_pkt, recv_pkt)`` 列表.
    :raises RuntimeError: scapy 不可用时.
    """
    if not is_available():
        raise RuntimeError("scapy not installed (use is_available() first)")
    from scapy.all import conf, srp
    answered: List = []
    unanswered: List = []
    for attempt in range(retry + 1):
        try:
            old_verb = conf.verb
            conf.verb = 0
            try:
                ans, unans = srp(pkt, timeout=timeout, verbose=False)
            finally:
                conf.verb = old_verb
            answered.extend(ans)
            unanswered.extend(unans)
            if ans:
                return answered, unanswered  # 早退, 拿到回包就返回
        except OSError as e:
            logger.debug("srp_batch OSError (attempt %d): %s", attempt, e)
        except Exception as e:  # noqa: BLE001
            logger.debug("srp_batch exception (attempt %d): %s: %s",
                         attempt, type(e).__name__, e)
    return answered, unanswered


def sniff_safe(
    iface: Optional[str] = None,
    bpf: Optional[str] = None,
    timeout: Optional[float] = None,
    prn: Optional["callable"] = None,
    store: bool = False,
) -> List:
    """scapy ``sniff`` 安全包装 — 给应急响应 sniff_alert 实时抓包用.

    跟 sr1_safe / srp_batch 对齐, 统一吞 OSError / 权限错, 避免业务层
    每个调用点重复 try/except. 设计要点:
      1. 默认 store=False (流式不占内存); 仅当 prn 不可用时业务层需要
         包列表, 才传 store=True.
      2. conf.verb 临时归 0 避免 scapy 自身 INFO 噪音污染业务输出,
         跟 sr1_safe / srp_batch 行为一致.
      3. 失败返 ``[]`` (不抛 RuntimeError). 业务层 sniff_alert 走自己的
         sniff 循环, prn 回调里报 OSError 会终止 sniff, sniff_safe 把
         这种"抓不到"语义归到空列表, 配合 pre-check 失败 sys.exit(2)
         给清晰错误.

    :param iface: 网卡接口. 例 ``"eth0"`` (Linux/macOS) 或
                  ``r"\\Device\\NPF_{...}"`` (Windows Npcap). None = 全部接口.
    :param bpf: BPF 过滤字符串. 例 ``"tcp port 80"``. None = 不过滤.
    :param timeout: 收包超时秒数. None = 阻塞直到 prn 主动 stop 或 Ctrl+C.
    :param prn: 每包回调函数 (signature: ``prn(pkt)``), 同 scapy 原生 sniff.
    :param store: 是否在内存保存包 (默认 False, 流式不占内存).
    :return: 抓到的包列表. ``store=False`` 时始终返 ``[]`` (流式); 失败
             (网卡权限错 / Npcap 未装 / iface 不存在) 也返 ``[]``.
    :raises RuntimeError: scapy 不可用时 (业务层应 catch 后 sys.exit(2)).
    """
    if not is_available():
        raise RuntimeError("scapy not installed (use is_available() first)")
    from scapy.all import conf, sniff
    try:
        old_verb = conf.verb
        conf.verb = 0
        try:
            pkts = sniff(
                iface=iface,
                filter=bpf,
                timeout=timeout,
                prn=prn,
                store=store,
            )
        finally:
            conf.verb = old_verb
        return pkts if pkts else []
    except OSError as e:
        # PermissionError / NetworkUnreachable / 网卡不存在都归 OSError.
        # sniff_alert 已经在 pre-check 拦过 admin / Npcap, 这里返空让
        # 主循环优雅退出, 避免 OSError traceback 污染告警 JSON.
        logger.debug(
            "sniff_safe OSError (iface=%r bpf=%r): %s", iface, bpf, e
        )
        return []
    except Exception as e:  # noqa: BLE001
        logger.debug(
            "sniff_safe exception (iface=%r bpf=%r): %s: %s",
            iface, bpf, type(e).__name__, e,
        )
        return []


def reset_cache() -> None:
    """清空内部缓存 (测试用). 正常 CLI 流程不调用."""
    global _scapy_ok, _scapy_version, _capability_ok, _capability_err
    _scapy_ok = None
    _scapy_version = None
    _capability_ok = None
    _capability_err = None


if __name__ == "__main__":
    # 零风险自检: 不发包, 只读状态
    print("scapy_compat self-check")
    print("  is_available()  =", is_available())
    print("  get_version()   =", get_version())
    ok, err = check_runtime()
    print("  check_runtime() =", ok)
    if not ok:
        print("  err             =", err)
    sys.exit(0 if ok or not is_available() else 2)
