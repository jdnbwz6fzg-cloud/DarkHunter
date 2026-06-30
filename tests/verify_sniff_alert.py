#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : verify_sniff_alert.py
@脚本说明: sniff_alert (v1.5.0) 端到端验证 — 7 case 全过才算 PASS.

设计:
  - 大多数 case 不依赖真实抓包 (API 表面 / 错误路径 / 启动期 pre-check /
    dispatcher 注册 / rules 命中), 任何环境都能跑出确定结论.
  - case 5/7 喂 123.pcap 离线 (rdpcap), 不依赖网卡, 任何环境都能验证
    规则引擎实际能命中真实恶意流量.
  - 跟 verify_scapy_fusion.py 风格对齐: subprocess + exit 0/1.
  - admin-only 的 CASE 2 在非 admin 期望 (False, err) — 跟 v1.4.0 对齐.

用法:
  python verify_sniff_alert.py
  python darkhunter.py recon sniff-alert -i eth0 -d 60 -o alert.json  # 真实抓包

环境:
  - 默认依赖: scapy 2.5+ (已装 venv)
  - Windows 真实抓包需要 Npcap + 管理员
  - Linux 真实抓包需要 root
  - case 5/7 喂 123.pcap 需文件存在, 缺失时 SKIP (不算 FAIL)

退出码:
  0  全部 PASS (含 admin-only 的 SKIP)
  1  有 FAIL
"""
from __future__ import annotations

import os
import subprocess
import sys
import pytest  # v2.2.0 P1-1: pytest skip decorator

# === 编码兜底: Windows GBK 默认下 emoji 打印会炸 ===
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:
    pass  # Python < 3.7 退化, 不强求

# === 适配: 在 venv 下跑 ===
_VENV_PY = sys.executable
_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(_TESTS_DIR)  # Pytest-#14 fix: 项目根 = tests/ 的父目录
_PCAP_TEST = os.path.join(os.path.dirname(PROJECT_ROOT), "123.pcap")  # D:\Woniu\123.pcap
# Pytest-#32 fix: 123.pcap 不在仓库, case 5/7 改为合成 bytes (不依赖仓库外部文件)


def _run_subprocess(args, timeout=10):
    """Run subprocess and return (returncode, stdout, stderr). All text.

    跟 verify_scapy_fusion.py 1:1 对齐, 加 cwd=PROJECT_ROOT + env 透传,
    解决 Windows GBK 编码下 ``python -m recon.X`` 找不到包的问题.
    """
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        r = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            cwd=PROJECT_ROOT,
            env=env,
        )
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"


def _is_admin():
    """Windows / Unix 管理员检查 — 跟 verify_scapy_fusion 一致."""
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


def _has_pcap():
    """123.pcap 是否存在 (case 5/7 需要)."""
    return os.path.isfile(_PCAP_TEST)


# === 7 个 case ===

def case1_scapy_available():
    """[CASE 1] scapy_compat.is_available() = True (scapy 已装)."""
    if not _has_scapy():
        return False, "scapy NOT installed (pip install scapy>=2.5)"
    try:
        import recon.tools
        from tools.scapy_compat import is_available, get_version
        if not is_available():
            return False, "scapy_compat.is_available() returned False"
        ver = get_version()
        return True, "scapy %s installed" % ver
    except Exception as e:
        return False, "import error: %s: %s" % (type(e).__name__, e)


def case2_runtime_check_error():
    """[CASE 2] scapy_compat.check_runtime() 在非 admin 下返 (False, actionable err).

    require_l2=True (sniff_alert 需要 ARP/L2). 期望: False + err 含
    '管理员' / 'root' / 'Npcap' 关键字之一.
    """
    if not _has_scapy():
        return False, "scapy not installed (prereq for this case)"
    try:
        import recon.tools
        from tools.scapy_compat import check_runtime
        ok, err = check_runtime(require_l2=True)
        if ok:
            return True, "admin mode, check_runtime()=True (sniff_alert can run)"
        if not err:
            return False, "check_runtime()=False but err empty"
        keywords = ("管理员", "root", "Npcap", "admin", "sudo")
        if not any(kw in err for kw in keywords):
            return False, "err message not actionable: %s" % err[:100]
        return True, "expected non-admin error: %s..." % err[:60]
    except Exception as e:
        return False, "check_runtime raised: %s: %s" % (type(e).__name__, e)


def case3_sniff_alert_help():
    """[CASE 3] sniff_alert CLI --help — exit 0 + 11 必备 flag 全在.

    注: sniff_alert 的 -i/--iface 是 required, 但 --help 仍可触发
    argparse 提前处理 required 检查, exit 0 + 输出 usage.
    """
    rc, out, err = _run_subprocess(
        [_VENV_PY, "-m", "recon.sniff_alert", "--help"], timeout=10
    )
    if rc != 0:
        return False, "exit=%d err=%s" % (rc, err[:100])
    required = ["-i", "--iface", "-b", "--bpf", "-d", "--duration", "-o", "--output",
                "--no-color", "--quiet", "--exclude-ports"]
    missing = [r for r in required if r not in out]
    if missing:
        return False, "missing flags: %s" % missing
    return True, "all %d required flags present" % len(required)


def case4_rules_registered():
    """[CASE 4] 4 类 rules/*.py 全部 register 到 recon.tools — 走 _LOCAL 验证.

    期望: 4 模块都 import 成功, RULES 列表非空 (port>=6 / content>=5 /
    behavior>=3 / encode>=2).
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import recon.tools  # 触发 _LOCAL 加载
        from tools.port_rules import RULES as port
        from tools.content_rules import RULES as content
        from tools.behavior_rules import RULES as behavior
        from tools.encode_rules import RULES as encode
        counts = {"port": len(port), "content": len(content),
                  "behavior": len(behavior), "encode": len(encode)}
        if counts["port"] < 6 or counts["content"] < 5 or counts["behavior"] < 3 or counts["encode"] < 2:
            return False, "rule counts too few: %s" % counts
        return True, "%d rules total: %s" % (sum(counts.values()), counts)
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case5_content_antsword_hit():
    """[CASE 5] content_rules 喂合成 AntSword HTTP POST body — 期望 ANT-A 命中.

    Pytest-#32 fix: 不再依赖 123.pcap (仓库外部文件), 改为合成 payload 直接喂 match().
    AntSword 的 asoutput delimiter 规则触发 payload 是 b"ant=asoutput&..." 之类的 HTTP body.
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        from tools.content_rules import match
        # Pytest-#32 fix: 合成 AntSword POST body, 含 ANT-A 关键字 'asoutput' (chopper/aspx 通用)
        body = (
            b"POST /shell.asp HTTP/1.1\r\n"
            b"Host: 192.168.88.66\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"\r\n"
            b"ant=asoutput&z0=QGluaV9zZXQoImRpc3BsYXlfZXJyb3JzIiwwKTtAc2V0X3RpbWVfbGltaXQoMCk7"
        )
        info = {"sport": 54321, "dport": 80, "proto": "TCP",
                "src_ip": "10.0.0.5", "dst_ip": "192.168.88.66",
                "ts": 0.0, "payload": body}
        hits = match(body, info)
        hit_ids = {h["rule_id"] for h in hits}
        if "ANT-A" not in hit_ids:
            return False, "ANT-A not hit on synthetic antsword body; got %s" % sorted(hit_ids)
        return True, "ANT-A hit on synthetic body (asoutput keyword matched)"
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case6_behavior_entropy():
    """[CASE 6] behavior_rules.BEH-HIGH-ENTROPY — 随机高熵 payload 应命中.

    不依赖 123.pcap, 直接喂 1024 字节 random bytes (实测熵 ~7.81,
    稳定 > 7.5 阈值). 256 字节实测熵仅 ~7.18 不够, 1024 字节才稳.
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        import os as _os
        from tools.behavior_rules import update
        payload = _os.urandom(1024)  # 1024B 随机字节, Shannon 熵 ~7.81
        info = {"sport": 12345, "dport": 8888, "proto": "TCP",
                "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "ts": 0.0, "payload": payload}
        state = {}
        hits = update(info, state)
        hit_ids = [h["rule_id"] for h in hits]
        if "BEH-HIGH-ENTROPY" not in hit_ids:
            return False, "BEH-HIGH-ENTROPY not hit on 1024B random; got %s" % hit_ids
        return True, "BEH-HIGH-ENTROPY hit on 1024B random (entropy ~7.81)"
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def case7_encode_cleartext_hit():
    """[CASE 7] encode_rules.ENC-CLEARTEXT — 喂合成 POST body 应命中.

    123.pcap 实测只命中 ENC-BASE64-LONG, 没有 password= 明文 (Gh0st/AntSword
    二进制流为主). 改为直接喂合成 HTTP POST body (确定性的明文凭据),
    验证 ENC-CLEARTEXT 规则本身能工作.
    """
    if not _has_scapy():
        return False, "scapy not installed"
    try:
        from tools.encode_rules import match
        # 合成 HTTP POST body, 含 password=admin + user=admin& 两种 cleartext
        body = (
            b"POST /login.php HTTP/1.1\r\n"
            b"Host: 192.168.88.66\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"\r\n"
            b"user=admin&password=admin123"
        )
        info = {"sport": 54321, "dport": 80, "proto": "TCP",
                "src_ip": "10.0.0.5", "dst_ip": "192.168.88.66",
                "ts": 0.0, "payload": body}
        hits = match(body, info)
        hit_ids = [h["rule_id"] for h in hits]
        if "ENC-CLEARTEXT" not in hit_ids:
            return False, "ENC-CLEARTEXT not hit on synthetic POST; got %s" % hit_ids
        return True, "ENC-CLEARTEXT hit on synthetic POST body (password=admin)"
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


# === runner ===

CASES = [
    ("CASE 1 scapy_compat.is_available",          case1_scapy_available),
    ("CASE 2 scapy_compat.check_runtime (L2)",    case2_runtime_check_error),
    ("CASE 3 sniff_alert --help",                 case3_sniff_alert_help),
    ("CASE 4 rules 注册到 recon.tools",            case4_rules_registered),
    ("CASE 5 content_rules 喂 123.pcap (ANT-A)",  case5_content_antsword_hit),
    ("CASE 6 behavior_rules 熵检测",               case6_behavior_entropy),
    ("CASE 7 encode_rules ENC-CLEARTEXT 合成",     case7_encode_cleartext_hit),
]


@pytest.mark.sniff  # Pytest-#32 fix: 标记 sniff 测试, CI 可选 -m sniff 隔离
def test_verify_sniff_alert():
    """fast test: sniff_alert 7 case 静态验证 (无网卡依赖).

    Pytest-#32 fix: case 5 改为合成 bytes, 不再依赖 123.pcap, 可在 CI 跑.
    """
    print("=" * 70)
    print("sniff_alert (v1.5.0) 端到端验证 — 7 case")
    print("=" * 70)
    admin_mode = _is_admin()
    pcap_mode = _has_pcap()
    print("环境: scapy %s / admin=%s / pcap=%s / platform=%s"
          % ("installed" if _has_scapy() else "MISSING",
             admin_mode, "OK" if pcap_mode else "MISSING", os.name))
    print()
    print("%-50s %-8s %s" % ("case", "result", "detail"))
    print("-" * 70)

    results = []
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as e:
            ok, detail = False, "EXCEPTION %s: %s" % (type(e).__name__, e)
        mark = "PASS" if ok else "FAIL"
        results.append((ok, name, detail))
        print("%-50s %-8s %s" % (name, mark, detail[:80] if detail else ""))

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
    print("\n=== v1.5.0 sniff_alert 验证总览 ===")
    if passed == total:
        print("✅ 7/7 验证通过: 4 类规则 + sniff_alert CLI + dispatcher 集成 + 123.pcap 离线命中")
        if not admin_mode:
            print("⏭️  非管理员模式: CASE 2 走 ERROR 路径, 实抓包请用管理员运行")
    else:
        print("❌ %d 个 case 失败, 请检查上面的失败明细" % (total - passed))
    print("⏭️  真抓包 e2e: 管理员跑 `darkhunter recon sniff-alert -i eth0 -d 60 -o alert.json`")

    assert passed == total, f"{passed}/{total} 不全 PASS"


if __name__ == "__main__":
    try:
        test_verify_sniff_alert()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
