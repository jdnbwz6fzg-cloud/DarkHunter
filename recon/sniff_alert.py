#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""sniff_alert — 应急响应实时抓包 + 恶意流量检测 (v1.5.0 草案).

For authorized testing only — 抓包走 raw socket / Npcap, 需管理员权限,
无授权时抓包可能违反当地法律 (网络安全法 / CFAA 等).

典型使用:
  # 全网卡 5 分钟, 落盘到 alert.json
  python sniff_alert.py -i eth0 -d 300 -o alert.json

  # 只看 RAT 端口 (BPF 缩范围)
  python sniff_alert.py -i eth0 -b "tcp port 12485 or tcp port 4444" -d 600 -o rat.json

  # 排除业务端口, 限规则集
  python sniff_alert.py -i eth0 -d 300 -o alert.json --exclude-ports 80,443 -r port,content

走 setting/color 统一颜色开关; --no-color 与 NO_COLOR 环境变量生效.

5 步实时流程 (跟离线 123.pcap 兄弟方案对齐):
  Step 1 启动期 pre-check  scapy_compat.check_runtime(require_l2=True)
  Step 2 sniff_safe() 60s 分桶  scapy.compat.sniff_safe
  Step 3 协议解码  Raw.load 提取 + 端口/方向/Proto
  Step 4 4 类规则匹配  port/content/behavior/encode (来自 recon/rules)
  Step 5 告警聚合 + 落盘  tools.result_writer.save_result

输出策略 (跟 scan-stalth / scan-udp 对齐 5 件套):
  默认       只输出 [ALERT] 命中行 + WARNING/ERROR, INFO 进度日志静音.
  -v/--verbose  显示 INFO 进度日志.
  --quiet     完全静音所有 logger, 连 ERROR 都不打.
  ERROR/WARNING 永远可见 (除非 --quiet).

退出码契约 (跟 IR 场景对齐, 跟 nmap / snort 习惯):
  0  成功, 跑完 duration 没命中任何规则
  1  有命中告警 OR 落盘失败 (IR 场景下"有命中"= 1, 跟传统 CLI "1 = 错误" 区分)
  2  参数错 / 能力错 (argparse / _validate / scapy 缺 / 非 admin / Npcap 未装)
  130 由 Ctrl+C (sniff 阻塞时), sniff_alert 收尾 flush 后正常退出

设计要点 (跟 v1.4.0 兄弟工具对齐):
  - 启动期 scapy pre-check 走 scapy_compat.check_runtime, 失败 sys.exit(2)
    给清晰错误, 不浪费一次完整抓包才发现环境不行.
  - 4 类规则模块 (recon.rules.port/content/behavior/encode) 走 graceful
    降级: 模块缺失 / 函数异常 → warning + 跳过该类, 其它类继续跑.
    跟 agent-1 写规则时序解耦, 任何时候跑 sniff_alert 都不会因规则未
    写好而崩.
  - 跨 Python 3.8+ 兼容: from __future__ import annotations + Optional /
    List, 不用 PEP 604 / match-case.
  - 跨平台: Windows 走 Npcap (wpcap.dll) + 管理员; Linux/macOS 走 raw
    socket + root. pre-check 失败给 actionable 错误信息.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from typing import Dict, List, Optional, Set

from recon._banner import print_banner
from setting import color
from tools.result_writer import save_result
from tools.scapy_compat import (
    check_runtime,
    is_available,
    sniff_safe,
)

logger = logging.getLogger(__name__)

# === 默认参数 (跟兄弟工具对齐, 5 件套的一部分) ===
DURATION_DEFAULT = 300      # 5 分钟默认
WINDOW_DEFAULT = 60         # 60s 分桶
DURATION_MAX = 86400        # 24h 上限, 防止误传 99999999 跑死
RULE_GROUPS = ("port", "content", "behavior", "encode")


# === 5 件套 ===

def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.sniff_alert``.

    跟 scan_stealth._ensure_stderr_handler 一致: dispatcher
    ``darkhunter.py`` 走 ``darkhunter/logging_setup.py`` 装 StreamHandler;
    直接 ``python recon/sniff_alert.py`` 入口 dispatcher 不会执行, root
    logger 没 handler, ``logger.info(...)`` 被 silently dropped. 这里幂等
    地补一份 basicConfig, 让两种入口行为一致.
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int accepts
    negatives and zero) but that produce silent nonsense at runtime:
      -d 0 / -d -5  -> sniff timeout 0 立即返空, 一次完整 duration 抓不到.
      --window 0 / -1 -> 60s 桶退化为 0s 桶, 每包都 flush, I/O 爆炸.
      --exclude-ports 越界 / 格式错 -> 解析期崩溃.

    :param args: argparse Namespace (含 duration/window/exclude_ports)
    :raises SystemExit: exit(2) with a clean error message on bad input
    """
    if args.duration < 1:
        logger.error(
            "--duration 必须 >= 1 秒 (传入: %d, "
            "0/负数会让 sniff 立即超时, 一次完整抓包跑不完)" % args.duration
        )
        sys.exit(2)
    if args.duration > DURATION_MAX:
        logger.error(
            "--duration 上限 %d 秒 (传入: %d, "
            "24h 抓包会撑爆内存 / 落盘, 拒绝执行)" % (DURATION_MAX, args.duration)
        )
        sys.exit(2)
    if args.window < 1:
        logger.error(
            "--window 必须 >= 1 秒 (传入: %d, "
            "0/负数会让每包都 flush, I/O 爆炸)" % args.window
        )
        sys.exit(2)
    if args.window > args.duration:
        # 警告但不退出: window > duration 不会崩, 只是桶不会自己 flush
        # (留到 sniff 收尾统一 flush). 给个 logger.warning 提示.
        logger.warning(
            "--window (%d) > --duration (%d), "
            "桶不会自动 flush, 走收尾统一 flush"
            % (args.window, args.duration)
        )
    # --exclude-ports 端口号合法性 (1-65535, 逗号分隔, 允许空)
    for token in (args.exclude_ports or "").split(","):
        token = token.strip()
        if not token:
            continue
        try:
            p = int(token)
        except ValueError:
            logger.error(
                "--exclude-ports 含非法端口号: %r (期望逗号分隔的整数, 例 '80,443')"
                % token
            )
            sys.exit(2)
        if not (1 <= p <= 65535):
            logger.error(
                "--exclude-ports 端口号越界: %d (期望 1-65535)" % p
            )
            sys.exit(2)


def _validate_output_path(path: str) -> None:
    """Pre-flight check for --output path; fails fast before scan runs.

    save_result() (in tools/result_writer.py) swallows FileNotFoundError /
    PermissionError and just logs an ERROR — without re-raising — so a bad
    --output produces a misleading "results saved" INFO line and exit 0.
    Check parent dir existence here so user gets a clean error before doing
    any scan work.

    :param path: --output value (user-supplied file path)
    :raises SystemExit: exit(2) with a clean error if parent dir missing
                        or not writable
    """
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        logger.error("--output 父目录不存在: %s (传入: %r)" % (parent, path))
        sys.exit(2)
    if parent and not os.access(parent, os.W_OK):
        logger.error("--output 父目录不可写: %s (传入: %r)" % (parent, path))
        sys.exit(2)


def _apply_no_color() -> None:
    """统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭.

    跟 scan_stealth / scan_udp 行为完全对齐. 实际是 ``color.set_enabled(False)``,
    任务文档里写 ``apply_no_color`` 是错引用, 实际接口就是 set_enabled.
    """
    if color.env_disables_color():
        color.set_enabled(False)


# === Step 1: 启动期 pre-check ===

def precheck(iface: str, bpf: str) -> None:
    """Step 1: 启动期 pre-check — 跟 scan_stealth._precheck 行为对齐.

    检查 scapy 装没装 + admin / Npcap 能力, 失败 sys.exit(2) 给清晰
    错误, 不让用户跑到一半才发现环境不行.

    iface / bpf 合法性在这里也顺手查 (bpf 空串 → 抓全流量, 一般不期望).

    :param iface: 网卡接口 (例 "eth0" / r"\\Device\\NPF_{...}")
    :param bpf: BPF 过滤字符串
    :raises SystemExit: exit(2) if scapy 缺 / 非 admin / Npcap 未装
    """
    if not is_available():
        print(
            "[!] scapy 未安装, 请 pip install scapy>=2.5",
            file=sys.stderr,
        )
        sys.exit(2)
    # 应急响应要收 L2 ARP (旁路网关发现 / 二层嗅探), 强制 L2 能力
    ok, err = check_runtime(require_l2=True)
    if not ok:
        print("[!] " + err, file=sys.stderr)
        sys.exit(2)
    if not iface or not iface.strip():
        logger.error("--iface 不能为空 (例 -i eth0)")
        sys.exit(2)
    if not bpf or not bpf.strip():
        logger.error("--bpf 不能为空 (例 -b 'tcp or udp and not port 22')")
        sys.exit(2)


def _iface_exists(iface: str) -> bool:
    """检查 iface 是否在本机网卡列表里.

    scapy 内部 sniff() 在 iface 不存在时也会返 [], 但会先打一堆 scapy
    ERROR log, 体验差. 这里前置检查 — 失败只是 logger.warning, 不阻止
    继续 (sniff 失败会被 sniff_safe 吞掉返 [], 用户能看到自己 flag
    打错).

    :param iface: 网卡名
    :return: True = iface 在 scapy.get_if_list() 里
    """
    if not is_available():
        return True  # scapy 不可用就让 sniff 走自己
    try:
        from scapy.all import get_if_list  # type: ignore
        return iface in (get_if_list() or [])
    except Exception as e:  # noqa: BLE001
        logger.debug("get_if_list() failed: %s: %s", type(e).__name__, e)
        return True  # 探测失败不要拦, 让 sniff 自己跑


# === Step 2-3: sniff 循环 + 协议解码 ===

def decode(pkt) -> Optional[Dict]:
    """Step 3: 从 scapy pkt 提取 info dict. 没 Raw 层返回 None.

    info 字段契约 (跟 agent-1 规则模块对齐):
      ts        float, 包时间戳 (scapy pkt.time 或当前时间)
      src_ip    str, 源 IP (无 IP 层时 "")
      dst_ip    str, 目的 IP (无 IP 层时 "")
      sport     int, 源端口
      dport     int, 目的端口
      proto     str, "TCP" / "UDP" / "?"
      payload   bytes, Raw.load

    :param pkt: scapy 包对象
    :return: info dict, 或 None (没 Raw 层 = 没 payload, 不送规则)
    """
    if not pkt.haslayer("Raw"):
        return None
    # pkt.time 是 scapy 内部打的时间戳 (float epoch). 某些链路层
    # 包没时间戳 (e.g. ARP), fallback time.time().
    try:
        ts = float(pkt.time)
    except (AttributeError, TypeError, ValueError):
        ts = time.time()
    if pkt.haslayer("IP"):
        src_ip = str(pkt["IP"].src)
        dst_ip = str(pkt["IP"].dst)
    elif pkt.haslayer("IPv6"):
        src_ip = str(pkt["IPv6"].src)
        dst_ip = str(pkt["IPv6"].dst)
    else:
        src_ip = ""
        dst_ip = ""
    if pkt.haslayer("TCP"):
        sport = int(pkt["TCP"].sport)
        dport = int(pkt["TCP"].dport)
        proto = "TCP"
    elif pkt.haslayer("UDP"):
        sport = int(pkt["UDP"].sport)
        dport = int(pkt["UDP"].dport)
        proto = "UDP"
    else:
        sport = 0
        dport = 0
        proto = "?"
    try:
        payload = bytes(pkt["Raw"].load)
    except Exception as e:  # noqa: BLE001
        logger.debug("Raw.load extract failed: %s: %s", type(e).__name__, e)
        return None
    return {
        "ts": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "sport": sport,
        "dport": dport,
        "proto": proto,
        "payload": payload,
    }


# === Step 4: 规则路由 (graceful 降级, 4 类规则模块可能部分缺失) ===

def _try_load_rule_group(group: str):
    """尝试加载单个规则组; 失败返 None + logger.warning (不抛).

    跟 agent-1 写规则模块时序解耦: agent-1 还没写完 / 部分文件缺失 /
    模块有 bug 都不会让 sniff_alert 崩. 缺哪类 → 那类规则全部跳过,
    其它类继续.

    4 个规则组的接口契约 (跟 agent-1 对齐):
      port_rules / content_rules / encode_rules (stateless):
        def match(payload: bytes, info: dict) -> list[dict]:
        返回命中的 rule dict 列表, 每个含 rule_id / severity / summary.
      behavior_rules (stateful):
        def update(info: dict, state: dict) -> list[dict]:
        state 跨包持久, 命中时返回 rule dict 列表.

    :param group: 规则组名 (port / content / behavior / encode)
    :return: (match_fn, is_stateful) 或 (None, False) — 加载失败返 None
    """
    try:
        if group == "port":
            from tools.port_rules import match  # type: ignore
            return (match, False)
        if group == "content":
            from tools.content_rules import match  # type: ignore
            return (match, False)
        if group == "behavior":
            from tools.behavior_rules import update  # type: ignore
            return (update, True)
        if group == "encode":
            from tools.encode_rules import match  # type: ignore
            return (match, False)
    except ImportError as e:
        logger.warning(
            "[rules] %s_rules 模块缺失, 该类规则全部跳过 (ImportError: %s)",
            group, e,
        )
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "[rules] %s_rules 加载异常, 该类规则全部跳过 (%s: %s)",
            group, type(e).__name__, e,
        )
    return (None, False)


def _resolve_rule_groups(spec: str) -> List[str]:
    """解析 --rules 参数, 返启用的规则组列表.

    支持格式:
      "all"        → 4 组全开 (port/content/behavior/encode)
      "port"       → 仅 port
      "port,encode" → 逗号分隔多组
      "PORT,Content" → 大小写不敏感

    :param spec: --rules 字符串
    :return: 去重保序的规则组名列表
    :raises ValueError: 含未知名规则组
    """
    spec = (spec or "all").strip().lower()
    if not spec or spec == "all":
        return list(RULE_GROUPS)
    groups = [g.strip() for g in spec.split(",") if g.strip()]
    bad = [g for g in groups if g not in RULE_GROUPS]
    if bad:
        raise ValueError(
            "未知规则组: %s (有效: all / %s)" % (bad, "/".join(RULE_GROUPS))
        )
    # 去重保序
    seen: Set[str] = set()
    out: List[str] = []
    for g in groups:
        if g not in seen:
            seen.add(g)
            out.append(g)
    return out


def route(info: Dict, state: Dict, rule_loaders: Dict[str, tuple]) -> List[Dict]:
    """Step 4: 调 4 个 match/update 函数, 合并 hit.

    rule_loaders 形如 ``{"port": (match_fn, False), "behavior": (upd_fn, True)}``,
    缺哪类 key 就是该类跳过 (不在 dict 里). state 跨包持久, 跟
    behavior_rules 的滑动窗口 / 流表需要.

    :param info: decode() 返的 dict
    :param state: 行为规则跨包状态 (in-place 会被 behavior.update 修改)
    :param rule_loaders: 启用的规则组 → (fn, is_stateful) 映射
    :return: 命中的 rule dict 列表 (rule_id / severity / summary)
    """
    payload = info.get("payload", b"")
    hits: List[Dict] = []
    for group, (fn, is_stateful) in rule_loaders.items():
        if fn is None:
            continue
        try:
            if is_stateful:
                hits.extend(fn(info, state) or [])
            else:
                hits.extend(fn(payload, info) or [])
        except Exception as e:  # noqa: BLE001
            # 单条规则抛异常不要拖垮整轮 — 跟 decode / sniff_safe 一样
            # graceful. logger.debug 不污染 stdout.
            logger.debug(
                "[rules] %s rule raised: %s: %s",
                group, type(e).__name__, e,
            )
    return hits


# === Step 5: 告警聚合 + 落盘 ===

class FlowBucket:
    """60s 桶 — 把窗口内命中累积, 窗口到 / 收尾时 flush.

    替代方案: 每命中一条直接写一行 (I/O 爆炸). 桶化既能减少 I/O 也
    给后续可能的"窗口聚合"(同源同目标同 rule_id 合并)留接口.
    当前 v1.5.0 草案只做时间窗口, 不做内容聚合 (一桶一坨 JSON 数组).

    线程模型: sniff_alert 走单线程 sniff prn 回调, 不需要锁.
    """

    def __init__(self, window: int = 60) -> None:
        self.window = int(window)
        self.start_ts = time.time()
        self.alerts: List[Dict] = []

    def add(self, hit: Dict, info: Dict) -> None:
        """记录一条命中, 带上 info 上下文."""
        self.alerts.append({
            "rule_id": hit.get("rule_id", "?"),
            "severity": hit.get("severity", "?"),
            "summary": hit.get("summary", ""),
            "ts": float(info.get("ts") or time.time()),
            "src_ip": info.get("src_ip", ""),
            "dst_ip": info.get("dst_ip", ""),
            "sport": int(info.get("sport") or 0),
            "dport": int(info.get("dport") or 0),
            "proto": info.get("proto", "?"),
        })

    def flush_due(self, now: Optional[float] = None) -> bool:
        """桶是否到点 — 超过 window 秒."""
        now = float(now) if now is not None else time.time()
        return (now - self.start_ts) >= self.window

    def flush(self) -> List[Dict]:
        """弹出现有 alerts 并重置窗口 (弹完不删, 留调用方写盘)."""
        out = list(self.alerts)
        self.alerts = []
        self.start_ts = time.time()
        return out


def emit(alerts: List[Dict], output: str, args, duration: int, n_pkts: int) -> bool:
    """Step 5: 告警聚合 → 落盘 + stdout 实时打印 (--quiet 关闭).

    落盘格式: JSON 数组, 每条含 rule_id / severity / summary / ts / 5 元组.
    save_result() 内部按行 append, 这里把每条序列化成 JSON 字符串.

    :param alerts: 所有命中 (来自 bucket.flush() + on_pkt 内即时追加)
    :param output: --output 落盘路径
    :param args: argparse Namespace (含 quiet)
    :param duration: 实际 sniff 时长 (秒, 落盘时作为元数据)
    :param n_pkts: 总抓包数 (落盘时作为元数据)
    :return: True = 有命中, False = 空
    :raises SystemExit: exit(1) on save_result OSError
    """
    meta = {
        "tool": "sniff_alert",
        "version": "1.5.0",
        "ts": time.time(),
        "iface": getattr(args, "iface", ""),
        "bpf": getattr(args, "bpf", ""),
        "duration_sec": int(duration),
        "n_packets": int(n_pkts),
        "n_alerts": len(alerts),
    }
    if not alerts:
        # 没命中也写一个 metadata 行, 方便用户判断"跑过但没东西".
        # save_result swallow OSError, 外层 try 兜住 → exit(1).
        try:
            save_result(output, json.dumps({"meta": meta, "alerts": []}, ensure_ascii=False))
        except OSError as e:
            logger.error("--output 落盘失败: %s" % e)
            sys.exit(1)
        return False
    # 命中: 先写一个 metadata + 全量数组 (一次性, 避免 save_result 反复打开)
    payload = {"meta": meta, "alerts": alerts}
    line = json.dumps(payload, ensure_ascii=False)
    try:
        save_result(output, line)
    except OSError as e:
        logger.error("--output 落盘失败: %s" % e)
        sys.exit(1)
    if not args.quiet:
        for a in alerts:
            sev = a.get("severity", "?")
            rid = a.get("rule_id", "?")
            sm = a.get("summary", "")
            src = "%s:%d" % (a.get("src_ip", ""), int(a.get("sport") or 0))
            dst = "%s:%d" % (a.get("dst_ip", ""), int(a.get("dport") or 0))
            # 严重度染色 (HIGH=红, MID=黄, LOW=默认)
            if color.enabled:
                if sev == "HIGH":
                    line = f"[ALERT] {Colors.BRIGHT_RED}{sev}{Colors.RESET} {rid} {src} -> {dst} | {sm}"
                elif sev == "MID":
                    line = f"[ALERT] {Colors.BRIGHT_YELLOW}{sev}{Colors.RESET} {rid} {src} -> {dst} | {sm}"
                else:
                    line = f"[ALERT] {sev} {rid} {src} -> {dst} | {sm}"
            else:
                line = f"[ALERT] {sev} {rid} {src} -> {dst} | {sm}"
            print(line, flush=True)
    return True


# === 5 步流程编排 ===

def sniff_loop(
    iface: str,
    bpf: str,
    duration: int,
    on_pkt,
) -> int:
    """Step 2: sniff 60s 桶循环, 每包走 on_pkt(pkt).

    走 sniff_safe 包装, 跟 sr1_safe / srp_batch 对齐: OSError / 权限错
    返 [] 而不抛, 让主循环优雅退出. 真正抓到的包通过 prn=on_pkt 流式
    处理, 不占内存.

    桶 flush 在 on_pkt 内做: 每包 check bucket.flush_due() 触发 flush,
    避免阻塞主线程. flush 出来的 alerts 走 on_pkt 的闭包追加到主列表.

    :param iface: 网卡接口
    :param bpf: BPF 过滤字符串
    :param duration: 总持续秒数
    :param on_pkt: 每包回调 (pkt) -> None
    :return: 总抓包数 (0 表示 sniff 完全没抓到, 通常非 admin / Npcap 缺)
    """
    # 计数器写在 list 里, 闭包修改第一个元素
    counter = [0]

    def _wrapped(pkt):
        counter[0] += 1
        try:
            on_pkt(pkt)
        except Exception as e:  # noqa: BLE001
            # 单包解析错不要让 sniff 中断, 跟 decode/route 一样 graceful.
            logger.debug("on_pkt raised: %s: %s", type(e).__name__, e)

    sniff_safe(
        iface=iface,
        bpf=bpf,
        timeout=float(duration),
        prn=_wrapped,
        store=False,
    )
    return counter[0]


# === CLI 入口 ===

def build_parser() -> argparse.ArgumentParser:
    """Build argparse for sniff-alert CLI."""
    from setting.color import Colors  # 局部 import 避免循环

    p = argparse.ArgumentParser(
        prog="sniff_alert",
        description=(
            "应急响应实时抓包 + 恶意流量检测 (v1.5.0 草案)\n"
            "走 scapy 实时 sniff, 4 类规则 (port/content/behavior/encode) 自动匹配.\n"
            "BPF 缩小噪音, 60s 桶分批落盘, 退出码 1 = 有命中."
        ),
        epilog=(
            "示例:\n"
            "  python sniff_alert.py -i eth0 -d 300 -o alert.json\n"
            "  python sniff_alert.py -i eth0 -b 'tcp port 12485 or tcp port 4444' -d 600 -o rat.json\n"
            "  python sniff_alert.py -i eth0 -d 300 -o alert.json --exclude-ports 80,443 -r port,content"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "-i", "--iface", required=True,
        help="网卡接口 (例 eth0 / \\\\Device\\\\NPF_{...} / 用 ipconfig / "
             "ifconfig 看本机网卡名)",
    )
    p.add_argument(
        "-b", "--bpf", default="tcp or udp and not port 22",
        help="BPF 过滤字符串 (默认 'tcp or udp and not port 22', "
             "排除 SSH 噪音; 例 -b 'tcp port 80')",
    )
    p.add_argument(
        "-d", "--duration", type=int, default=DURATION_DEFAULT,
        help="持续秒数 (默认 %d = 5min, 上限 %d)"
             % (DURATION_DEFAULT, DURATION_MAX),
    )
    p.add_argument(
        "-w", "--window", type=int, default=WINDOW_DEFAULT,
        help="分桶窗口秒数 (默认 %d, 桶满 flush 到落盘)" % WINDOW_DEFAULT,
    )
    p.add_argument(
        "-o", "--output", required=True,
        help="告警 JSON 落盘路径 (每跑一次写一行 JSON: meta + alerts 数组)",
    )
    p.add_argument(
        "-r", "--rules", default="all",
        help="启用的规则集: all / port / content / behavior / encode / "
             "逗号分隔多选 (默认 all)",
    )
    p.add_argument(
        "--exclude-ports", default="",
        help="排除端口列表 (逗号分隔, 例 80,443; 业务端口避免误报)",
    )
    p.add_argument(
        "--no-color", action="store_true",
        help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量)",
    )
    p.add_argument(
        "--report", choices=['html', 'json', 'md'], default=None,
        help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)',
    )
    p.add_argument(
        "--quiet", action="store_true",
        help="完全关闭 stdout 实时告警 (stderr 也静默; 落盘照常)",
    )
    p.add_argument(
        "-v", "--verbose", action="store_true",
        help="显示 INFO 进度日志 (sniff start / packets / complete). "
             "默认隐藏, 只输出 [ALERT] 命中行 + ERROR/WARNING",
    )
    # Colors 注入用, 避免函数顶部 import 循环
    p._colors = Colors  # type: ignore[attr-defined]
    return p


def main() -> None:
    """sniff-alert CLI 入口.

    流程: argparse 解析 → 5 件套 (ensure handler / no-color / numeric
    validate / output path precheck / quiet) → Step 1 precheck → Step 2-4
    sniff loop + decode + route → Step 5 emit → exit 0/1/2/130.

    :return: 0 无命中 / 1 有命中或落盘失败 / 2 参数错 / 130 Ctrl+C.
    """
    parser = build_parser()
    args = parser.parse_args()
    Colors = getattr(parser, "_colors")  # 注入到 main scope

    # 5 件套
    _ensure_stderr_handler()
    if args.no_color:
        os.environ["NO_COLOR"] = "1"  # 给下游子模块 (e.g. setting.color._detect) 看
    _apply_no_color()
    _validate_runtime_args(args)
    _validate_output_path(args.output)

    # Step 1: 启动期 pre-check
    precheck(args.iface, args.bpf)
    if not _iface_exists(args.iface):
        logger.warning(
            "网卡 %r 不在 scapy.get_if_list() 里, sniff 可能抓到 0 包 "
            "(用 ipconfig / ifconfig 看本机网卡名)" % args.iface
        )

    # 解析规则组 + 加载 (graceful 降级)
    try:
        groups = _resolve_rule_groups(args.rules)
    except ValueError as e:
        logger.error("--rules 参数错误: %s" % e)
        sys.exit(2)
    rule_loaders: Dict[str, tuple] = {}
    for g in groups:
        fn, is_stateful = _try_load_rule_group(g)
        if fn is not None:
            rule_loaders[g] = (fn, is_stateful)
    if not rule_loaders:
        logger.warning(
            "无可用规则 (请求=%s), sniff_alert 跑完会返 0 命中 "
            "(等 agent-1 写完 recon/rules/*.py 后才有命中)" % args.rules
        )

    # 排除端口集合
    exclude_set: Set[str] = set()
    for tok in (args.exclude_ports or "").split(","):
        tok = tok.strip()
        if tok:
            exclude_set.add(tok)

    # 默认隐藏 INFO 进度, --verbose 打开, --quiet 完全静音.
    if args.verbose:
        logging.getLogger().setLevel(logging.INFO)
    elif not args.quiet:
        logging.getLogger().setLevel(logging.WARNING)
    if args.quiet:
        logging.disable(logging.CRITICAL)

    # 启动 banner (跟兄弟工具对齐, 子工具启动打一次).
    print_banner()
    logger.info(
        "[sniff_alert] iface=%r bpf=%r duration=%ds window=%ds rules=%s output=%s",
        args.iface, args.bpf, args.duration, args.window, args.rules, args.output,
    )
    if not args.quiet:
        # 子工具副标题: 帮用户认路
        print("[sniff_alert] 应急响应实时抓包 + 4 类规则匹配 (v1.5.0 草案)")

    # Step 2-4: sniff + decode + route (5 步流程在 on_pkt 闭包里)
    bucket = FlowBucket(window=args.window)
    all_alerts: List[Dict] = []
    state: Dict = {}  # 跨包状态, 给 behavior_rules.update 用
    sniff_start = time.time()
    sniff_start_str = time.strftime('%Y-%m-%d %H:%M:%S')  # v2.3.0 codereview R-001: 报告元数据 start 时戳

    def on_pkt(pkt) -> None:
        info = decode(pkt)
        if not info:
            return
        # 排除端口 (业务端口避免误报)
        if str(info.get("sport", 0)) in exclude_set:
            return
        if str(info.get("dport", 0)) in exclude_set:
            return
        hits = route(info, state, rule_loaders)
        for h in hits:
            bucket.add(h, info)
            all_alerts.append({
                "rule_id": h.get("rule_id", "?"),
                "severity": h.get("severity", "?"),
                "summary": h.get("summary", ""),
                "ts": float(info.get("ts") or time.time()),
                "src_ip": info.get("src_ip", ""),
                "dst_ip": info.get("dst_ip", ""),
                "sport": int(info.get("sport") or 0),
                "dport": int(info.get("dport") or 0),
                "proto": info.get("proto", "?"),
            })
        # 60s 桶到点自动 flush
        if bucket.flush_due():
            flushed = bucket.flush()
            if flushed and not args.quiet:
                logger.info(
                    "[bucket] flushed %d alerts (window=%ds)",
                    len(flushed), args.window,
                )

    n_pkts = 0
    try:
        n_pkts = sniff_loop(args.iface, args.bpf, args.duration, on_pkt)
    except KeyboardInterrupt:
        logger.warning("Ctrl+C, 收尾 flush...")
    except RuntimeError as e:
        # scapy 不可用 (precheck 应该已经拦了, 兜底)
        logger.error("sniff_loop RuntimeError: %s" % e)
        sys.exit(2)
    sniff_elapsed = time.time() - sniff_start
    # 收尾: 残余桶强制 flush
    final_bucket = bucket.flush()
    if final_bucket and not args.quiet:
        logger.info("[bucket] final flush %d alerts", len(final_bucket))
    all_alerts.extend(final_bucket)

    # Step 5: 落盘
    has_alerts = emit(all_alerts, args.output, args, int(sniff_elapsed), n_pkts)
    logger.info(
        "[sniff_alert] complete: %d packets / %d alerts / %.1fs"
        % (n_pkts, len(all_alerts), sniff_elapsed)
    )

    # === --report opt-in: 落盘后生成报告 (P0-3) ===
    if getattr(args, 'report', None):
        try:
            from tools.report_generator import generate_report
            from pathlib import Path
            _end_time = time.strftime('%Y-%m-%d %H:%M:%S')
            _target = (
                getattr(args, 'iface', None) or
                getattr(args, 'bpf', None) or
                str(args)
            )
            _metadata = {
                'tool': 'sniff-alert',
                'target_range': str(_target),
                'operator': os.environ.get('USERNAME') or os.environ.get('USER') or 'unknown',
                'scan_start_time': getattr(args, '_start_time', sniff_start_str),
                'scan_end_time': _end_time,
            }
            _output_path = Path(args.output).with_suffix(f'.{args.report}')
            generate_report(
                results_dir=Path(args.output).parent,
                output_path=_output_path,
                fmt=args.report,
                metadata=_metadata,
            )
            print(f"[+] 报告已生成: {_output_path}")
        except Exception as e:
            logger.warning(f"[--report] 报告生成失败 (不阻断主流程): {e}")

    # 退出码: 1 = 有命中 (IR 场景), 0 = 无命中, 2 = 已经在 precheck/落盘里 exit 过了
    sys.exit(1 if has_alerts else 0)


if __name__ == "__main__":
    main()
