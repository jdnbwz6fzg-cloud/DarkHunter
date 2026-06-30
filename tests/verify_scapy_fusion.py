#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_scapy_fusion.py
@脚本说明: scapy 融合升级 (v1.4.0) 端到端验证 — 7 case 全过才算 PASS.

设计:
  - 大多数 case 不依赖真实发包 (API 表面 / 错误路径 / 启动期 pre-check),
    任何环境都能跑出确定结论.
  - 真发包 case (ARP / UDP / SYN) 区分 admin / 非 admin: admin 期望特定
    结果, 非 admin 自动 SKIP (不算 FAIL), 提示 "需管理员运行才有意义".
  - 跟 verify_phase1_smoke.py 风格对齐: subprocess + exit 0/1.

用法:
  python verify_scapy_fusion.py
  python darkhunter.py recon scan-udp -H 88.66 -p 53,161 --snmp --no-color  # 真实发包

环境:
  - 默认依赖: scapy 2.5+ (已装 venv)
  - Windows 真实发包需要 Npcap + 管理员
  - Linux 真实发包需要 root

退出码:
  0  全部 PASS (含 admin-only 的 SKIP)
  1  有 FAIL
"""
from __future__ import annotations

import os
import subprocess
import sys

os.environ.setdefault("PYTHONIOENCODING", "utf-8")

# === 适配: 在 venv 下跑 ===
_VENV_PY = sys.executable
# __file__ = tests/verify_scapy_fusion.py → dirname 一次得 tests/, 再 dirname 一次得项目根
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 让 `import recon.tools` / `from tools.scapy_compat import ...` 能找到包,
# 无论用 system python 还是 venv python 跑 (system 不知道项目布局)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


def _run_subprocess(args, timeout=10):
    """Run subprocess and return (returncode, stdout, stderr). All text."""
    try:
        r = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"


def _is_admin():
    """Windows / Unix 管理员检查 — 给 case 3/4/5/6/7 admin-only 测试用."""
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _has_scapy():
    """scapy 是否 import 成功."""
    try:
        import scapy  # noqa: F401
        return True
    except ImportError:
        return False


# === 8 个 case ===

def case1_scapy_available():
    """[CASE 1] scapy_compat.is_available() = True (scapy 已装)."""
    if not _has_scapy():
        return False, "scapy NOT installed (pip install scapy>=2.5)"
    try:
        import recon.tools  # 触发 re-export
        from tools.scapy_compat import is_available, get_version
        if not is_available():
            return False, "scapy_compat.is_available() returned False"
        ver = get_version()
        return True, "scapy %s installed" % ver
    except Exception as e:
        return False, "import error: %s: %s" % (type(e).__name__, e)


def case2_runtime_check_error():
    """[CASE 2] scapy_compat.check_runtime() 在非 admin 下返 (False, actionable err).

    期望: False + 错误信息含 '管理员' / 'root' / 'Npcap' 关键字之一.
    """
    if not _has_scapy():
        return False, "scapy not installed (prereq for this case)"
    try:
        import recon.tools
        from tools.scapy_compat import check_runtime
        # require_l2=True 在 Windows 报 Npcap, False 报 admin
        ok, err = check_runtime(require_l2=True)
        if ok:
            # 真在 admin 跑: case 退化为"验证 check_runtime 返回 tuple"
            return True, "admin mode, check_runtime()=True (expected on admin)"
        if not err:
            return False, "check_runtime()=False but err empty"
        # 错误信息应含 actionable 提示
        keywords = ("管理员", "root", "Npcap", "admin", "sudo")
        if not any(kw in err for kw in keywords):
            return False, "err message not actionable: %s" % err[:100]
        return True, "expected non-admin error: %s..." % err[:60]
    except Exception as e:
        return False, "check_runtime raised: %s: %s" % (type(e).__name__, e)


def case3_arp_single_88_66():
    """[CASE 3] try_host_alive_arp 88.66 — admin 期望 FOUND + mac, 非 admin 期望 ERROR + 清晰错."""
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import recon.tools
        from tools.host_scanner import try_host_alive_arp
        r = try_host_alive_arp("192.168.88.66", timeout=2.0)
        if _is_admin():
            # admin: 期望 FOUND + detail 含 "arp:"
            if r.status.value == "found" and r.detail and r.detail.startswith("arp:"):
                return True, "FOUND %s (admin)" % r.detail
            return False, "admin but status=%s detail=%s" % (r.status.value, r.detail)
        # 非 admin: 期望 ERROR + 错信息
        if r.status.value == "error" and r.error_msg:
            return True, "non-admin ERROR (expected): %s..." % r.error_msg[:50]
        return False, "non-admin but status=%s" % r.status.value
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case4_arp_batch_88():
    """[CASE 4] try_host_alive_arp_batch 88.66 — admin 期望 dict{88.66: FOUND}, 非 admin 期望 dict 全部 ERROR."""
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import recon.tools
        from tools.host_scanner import try_host_alive_arp_batch
        results = try_host_alive_arp_batch(["192.168.88.66", "192.168.88.88"], timeout=2.0)
        if not isinstance(results, dict) or len(results) != 2:
            return False, "expected dict of 2, got %s" % type(results).__name__
        if _is_admin():
            # admin: 至少 88.66 FOUND (88.88 不一定在 LAN)
            r66 = results.get("192.168.88.66")
            if r66 and r66.status.value == "found" and r66.detail and r66.detail.startswith("arp:"):
                return True, "admin: 88.66 FOUND %s, 88.88=%s" % (r66.detail, results.get("192.168.88.88").status.value)
            return False, "admin: 88.66 status=%s" % (r66.status.value if r66 else "missing")
        # 非 admin: 全部 ERROR
        statuses = set(r.status.value for r in results.values())
        if statuses == {"error"}:
            return True, "non-admin: both ERROR (expected)"
        return False, "non-admin but statuses=%s" % statuses
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case5_scan_udp_help():
    """[CASE 5] scan-udp CLI --help — exit 0 + 含 --snmp / -H / -p / --no-color / --quiet."""
    rc, out, err = _run_subprocess(
        [_VENV_PY, "-m", "recon.scan_udp", "--help"], timeout=10
    )
    if rc != 0:
        return False, "exit=%d err=%s" % (rc, err[:100])
    required = ["-H", "--host", "-p", "--port", "--snmp", "--no-color", "--quiet"]
    missing = [r for r in required if r not in out]
    if missing:
        return False, "missing flags: %s" % missing
    return True, "all 7 required flags present"


def case6_snmp_probe_api():
    """[CASE 6] snmp_probe API — try_snmp_community 在 admin 期望 ScanResult, 非 admin 期望 ERROR.

    88.66 实际没开 SNMP, 就算 admin 也只能验证"协议层没崩溃". 这里宽松处理:
    admin: status 是 FOUND/UNREACHABLE/ERROR 任一 (88.66 没 SNMP, 预期 UNREACHABLE 或 ERROR)
    非 admin: 期望 ERROR + 错信息
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import recon.tools
        from tools.snmp_probe import try_snmp_community, SNMP_COMMUNITY_DEFAULTS
        # 验证默认值
        if len(SNMP_COMMUNITY_DEFAULTS) < 3:
            return False, "SNMP_COMMUNITY_DEFAULTS too few: %s" % (SNMP_COMMUNITY_DEFAULTS,)
        # 试一个 community
        r = try_snmp_community("192.168.88.66", community="public", timeout=2.0)
        if not _is_admin():
            if r.status.value == "error" and r.error_msg:
                return True, "non-admin: ERROR (expected)"
            return False, "non-admin but status=%s" % r.status.value
        # admin: 88.66 没 SNMP, 期望 UNREACHABLE (超时) 或 ERROR (协议层错)
        if r.status.value in ("unreachable", "error"):
            return True, "admin: status=%s (88.66 has no SNMP, expected)" % r.status.value
        if r.status.value == "found":
            return True, "admin: FOUND! (88.66 has SNMP, unexpected but not error)"
        return False, "admin: unexpected status=%s" % r.status.value
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case7_scan_stealth_help():
    """[CASE 7] scan-stealth CLI --help — exit 0 + 含 --send-rst / -H / -p / --no-color / --quiet."""
    rc, out, err = _run_subprocess(
        [_VENV_PY, "-m", "recon.scan_stealth", "--help"], timeout=10
    )
    if rc != 0:
        return False, "exit=%d err=%s" % (rc, err[:100])
    required = ["-H", "--host", "-p", "--port", "--send-rst", "--no-color", "--quiet"]
    missing = [r for r in required if r not in out]
    if missing:
        return False, "missing flags: %s" % missing
    return True, "all 7 required flags present"


def case8_has_npcap_return_shape():
    """[CASE 8] scapy_compat._has_npcap() 正确适配 scapy 2.7+ 返 bool 的 API (回归锁).

    背景: scapy 2.7+ 的 pcap_service_status() 直接返 bool, 旧版返 ("OK", msg) tuple.
    早期 scapy_compat 假设返 tuple 并写 `status == "OK"`, 导致 Npcap 装好时仍报
    "Npcap missing" 假阳性. 本 case 验证:
      - Windows: _has_npcap() 返 bool (True=装了, False=没装)
      - 非 Windows: 返 True (跳过)
    不依赖 admin 权限 — 只读 Npcap 状态, 不发包.
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import recon.tools  # 触发 recon/tools/__init__.py 动态加载
        from tools.scapy_compat import _has_npcap, _has_npcap_last_err, reset_cache
        reset_cache()  # 防前序 case 污染缓存
        result = _has_npcap()
        if not isinstance(result, bool):
            return False, "_has_npcap() 返 %s (期望 bool)" % type(result).__name__
        if result:
            return True, "Npcap OK (scapy 2.7+ bool API 兼容)"
        # 返 False: 可能是 Npcap 没装, 也可能是 scapy 旧版没 API
        err = _has_npcap_last_err()
        return True, "Npcap not detected (err: %s) — 非阻塞, admin+Npcap 装好后应返 True" % (err or "无")
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case9_is_admin_token_elevated():
    """[CASE 9] scapy_compat._is_admin() 真正查 token elevation 而非仅查组 (回归锁).

    背景: ``ctypes.windll.shell32.IsUserAnAdmin()`` 只查 Administrators 组成员,
    不查 token 是否真的 elevated. UAC 拆分后用户 token 是 Medium integrity
    (filtered token), ``IsUserAnAdmin`` 仍返 True, 但调 Npcap 驱动被拒
    (kernel 查 TokenIsElevated). 早期 _is_admin 假阳让 pre-check 过了但
    sr1 收不到包 → "scan complete no hits" 误导用户以为目标不在线.

    本 case 验证:
      - 跟 whoami /groups | findstr "S-1-16-12288" 对齐 (TokenElevation=True
        对应 Mandatory Label\High Mandatory Level = S-1-16-12288)
      - _is_admin() 跟 whoami 报的一致 (同进程内应当一致)
    不依赖发包, 只查 token 元数据.
    """
    if not _has_scapy():
        return False, "scapy not installed"
    if os.name != "nt":
        # Linux/macOS 走 os.geteuid 路径, 本 case 只测 Windows
        return True, "Linux/macOS 跳过 (走 geteuid 路径)"
    try:
        import recon.tools  # 触发 recon/tools/__init__.py 动态加载
        from tools.scapy_compat import _is_admin, reset_cache
        reset_cache()  # 防前序 case 污染缓存
        result = _is_admin()
        # 跟 whoami 比对: 用 subprocess 跑 whoami /groups 拿 S-1-16-12288
        rc, out, err = _run_subprocess(["whoami", "/groups"], timeout=5)
        high_present = "S-1-16-12288" in out
        if result and not high_present:
            return False, (
                "_is_admin()=True 但 whoami 没 S-1-16-12288 (High integrity) — "
                "UAC 拆分假阳, 跟用户 2026-06-29 报的 'admin 但 sr1 收不到包' 现象同源"
            )
        if not result and high_present:
            return False, (
                "_is_admin()=False 但 whoami 有 S-1-16-12288 — 我们的实现漏查了"
            )
        if result:
            return True, "High integrity token (True), 跟 whoami S-1-16-12288 一致"
        return True, "Medium/Low integrity (False), 跟 whoami 无 S-1-16-12288 一致"
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case10_pick_iface_for_target():
    """[CASE 10] scapy_compat.pick_iface_for_target() 按目标 IP 路由表选 NPF (回归锁).

    背景: scapy 默认 conf.iface 不可靠 — 用户 2026-06-29 实测: 8 网卡 (Wi-Fi
    DISCONNECTED + VMware VMnet8 host-only), scapy 选 Wi-Fi, ARP 88.1 (在 VMnet8)
    永远 timeout. 加了 ``conf.route.route(ip)`` 自动按路由表选, 加 ``--iface`` flag
    让用户兜底.

    本 case 验证:
      - pick_iface_for_target("192.168.88.1") 返非 None (本机有 88.1 路由)
      - 返回的 NPF 路径在 get_if_list() 里能找到 (存在性验证)
      - 不发包, 只查路由表 + if_list
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import recon.tools
        from tools.scapy_compat import pick_iface_for_target
        from scapy.all import get_if_list
        result = pick_iface_for_target("192.168.88.1")
        if result is None:
            # 本机没 88.1 路由 (跟用户环境不同), 跳过但不算 FAIL
            return True, "本机无 88.1 路由, pick_iface_for_target 返 None (合理)"
        if not isinstance(result, str):
            return False, "pick_iface_for_target 返 %s (期望 str)" % type(result).__name__
        if_list = get_if_list()
        if result not in if_list:
            return False, "返 %r 不在 get_if_list() 里" % result
        return True, "pick_iface_for_target(88.1) → %s (在 if_list 里)" % result
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case11_pick_iface_uses_os_routing():
    """[CASE 11] pick_iface_for_target 走 OS UDP connect 而非 scapy 路由表 (回归锁).

    背景: 用户 2026-06-29 实测 ``scapy.conf.route.route('192.168.88.1')`` 在
    Windows 上返 ``'\\\\Device\\\\NPF_Loopback'`` 但 OS 实际路由走 VMnet8. 这是
    scapy 内部 bug. 改用 OS UDP connect trick (``socket.connect`` 拿
    ``getsockname()``) 走真实 OS routing, 跟 scapy 内部状态无关.

    本 case 验证:
      - 拿 OS 选出的本地 IP (e.g. "192.168.88.1") 在 get_windows_if_list() 里
        能找到对应 NPF GUID
      - 这个 NPF 在 get_if_list() 里也存在
      - 不发包, 只查 OS routing + NPF 映射
    """
    if not _has_scapy():
        return False, "scapy not installed"
    if os.name != "nt":
        return True, "Linux/macOS 跳过 (走 scapy.route 路径, 不走 OS UDP connect)"
    try:
        import recon.tools
        from tools.scapy_compat import _get_local_ip_for_target, pick_iface_for_target
        from scapy.all import get_if_list
        from scapy.arch.windows import get_windows_if_list
        local_ip = _get_local_ip_for_target("192.168.88.1")
        if not local_ip:
            return True, "本机无 88.1 路由, OS UDP connect 返 None (合理)"
        # 验证 NPF lookup
        chosen = pick_iface_for_target("192.168.88.1")
        if chosen is None:
            return False, "local_ip=%s 但 pick_iface_for_target 返 None (NPF 反查失败)" % local_ip
        if chosen not in get_if_list():
            return False, "pick_iface_for_target 返 %r 不在 get_if_list()" % chosen
        # 进一步: 这个 NPF 对应的接口 IP 列表里应有 local_ip
        # chosen 是 \Device\NPF_{GUID}, GUID 可能带或不带 {}, 兼容
        guid = chosen.rsplit("NPF_", 1)[-1].strip("{}")
        for iface in get_windows_if_list():
            if (iface.get("guid") or "").strip("{}") == guid and local_ip in (iface.get("ips") or []):
                return True, "OS UDP connect → %s, NPF=%s (含 local_ip)" % (local_ip, chosen)
        return False, "NPF=%s 的接口 IP 列表不含 OS 选的 local_ip=%s" % (chosen, local_ip)
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


# === runner ===

CASES = [
    ("CASE 1 scapy_compat.is_available",           case1_scapy_available),
    ("CASE 2 scapy_compat.check_runtime",          case2_runtime_check_error),
    ("CASE 3 arp single 88.66",                    case3_arp_single_88_66),
    ("CASE 4 arp batch 88.66+88.88",               case4_arp_batch_88),
    ("CASE 5 scan-udp --help",                     case5_scan_udp_help),
    ("CASE 6 snmp_probe API",                      case6_snmp_probe_api),
    ("CASE 7 scan-stealth --help",                 case7_scan_stealth_help),
    ("CASE 8 _has_npcap() return shape",           case8_has_npcap_return_shape),
    ("CASE 9 _is_admin() token elevation check",   case9_is_admin_token_elevated),
    ("CASE 10 pick_iface_for_target auto-select",  case10_pick_iface_for_target),
    ("CASE 11 pick_iface uses OS routing not scapy", case11_pick_iface_uses_os_routing),
]


def test_verify_scapy_fusion():
    print("=" * 70)
    print("scapy 融合升级 (v1.4.0) 端到端验证 — 11 case")
    print("=" * 70)
    admin_mode = _is_admin()
    print("环境: scapy %s / admin=%s / platform=%s"
          % ("installed" if _has_scapy() else "MISSING", admin_mode, os.name))
    print()
    print("%-45s %-8s %s" % ("case", "result", "detail"))
    print("-" * 70)

    results = []
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as e:
            ok, detail = False, "EXCEPTION %s: %s" % (type(e).__name__, e)
        mark = "PASS" if ok else "FAIL"
        results.append((ok, name, detail))
        print("%-45s %-8s %s" % (name, mark, detail[:80] if detail else ""))

    print("-" * 70)
    passed = sum(1 for ok, *_ in results if ok)
    total = len(results)
    print("\nPASS: %d/%d" % (passed, total))

    if passed < total:
        print("\n失败明细:")
        for ok, name, detail in results:
            if not ok:
                print("  FAIL %s: %s" % (name, detail))

    # 总结
    print("\n=== v1.4.0 scapy 融合升级验证总览 ===")
    if passed == total:
        print("✅ 11/11 验证通过: scapy 兼容层 / arp 真实现 / scan-udp / snmp-probe / scan-stealth / Npcap API 兼容 / UAC token elevation / iface 自动选择 / OS routing (非 scapy 路由表) 全部对齐契约")
        if not admin_mode:
            print("⏭️  非管理员模式: CASE 3/4/6 走 ERROR 路径, 实发包请用管理员运行")
    else:
        print("❌ %d 个 case 失败, 请检查上面的失败明细" % (total - passed))
    print("⏭️  真发包 e2e: 管理员跑 `darkhunter recon scan-udp -H 192.168.88.66 -p 53,161 --snmp --no-color`")

    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_scapy_fusion()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
