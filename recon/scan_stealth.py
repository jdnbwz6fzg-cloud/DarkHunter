#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""SYN half-open port scanner (nmap -sS equivalent, stealth / red team).

For authorized testing only — unauthorized scanning is illegal. SYN half-open
scans may trigger IDS/IPS and leave a trail in target logs.

典型使用:
  # 常见 TOP 100 端口
  python scan_stealth.py -H 192.168.88.66 --top 100 -t 50

  # 单端口快扫
  python scan_stealth.py -H 192.168.88.66 -p 80 -t 50

  # 自定义端口范围
  python scan_stealth.py -H 192.168.88.66 -p 1-1024 -t 100 --output open.txt

  # 端口列表 + strict 模式 (收到 SYN+ACK 立即回 RST)
  python scan_stealth.py -H 192.168.88.66 -p 22,80,443 --send-rst

走 setting/color 统一颜色开关; --no-color 与 NO_COLOR 环境变量生效.

输出策略 (跟 scan-port 对齐, 2026-06-27 改):
  默认       只输出 [+] 命中行 + banner + WARNING/ERROR, INFO 进度日志
             (scan start / progress / scan complete) 静音.
  -v/--verbose  显示 INFO 进度日志 (大端口数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打.
  ERROR/WARNING 永远可见 (除非 --quiet).

退出码契约:
  0  成功 (含 precheck 失败视为正常结束)
  1  落盘失败 (--output 写盘时 OSError)
  2  参数错 (argparse / _validate_runtime_args / scapy 缺包 / 非 admin /
            Npcap 未装 / 端口参数非法)
"""
from __future__ import annotations
import argparse
import logging
import os
import sys

from recon.common import run_scan
from recon._banner import print_banner
from recon.tools.syn_scanner import try_syn_port, _precheck
from setting import color
from tools.dict_loader import PATH_PORTS_NMAP_TOP1000, load_ports
from tools.result_writer import save_result


def _ensure_stderr_handler() -> None:
    """Idempotent root logger handler attach for ``python -m recon.scan_stealth``.

    Dispatcher (``darkhunter.py``) 走 ``darkhunter/logging_setup.py`` 装
    StreamHandler; 直接 ``py -3.12 -m recon.scan_stealth`` 走子工具入口时
    dispatcher 不会被执行, root logger 没 handler, ``logger.info(...)``
    被 silently dropped. 这里幂等地补一份 basicConfig, 让两种入口行为
    一致.
    """
    if logging.getLogger().handlers:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 50  # SYN 走 raw socket, 比 connect 重, 50 足够防 CPU 饱和
TIMEOUT_DEFAULT = 2.0  # SYN sr1 默认 2s, 内网可降到 0.5-1


# Chain-built TOP port lists (复用 scan_port.py 的常量定义, 跟其他 scan_*
# 工具保持端口字典一致). 内部 dict.fromkeys 一次性去重.
_TOP10 = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445]
_TOP50_EXTRA = [
    26, 37, 43, 81, 88, 111, 113, 119, 135, 143, 179, 199, 389, 444,
    465, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993,
    995, 1080, 1099, 1352, 1433, 1434, 1521, 2049, 2082, 2083, 2086,
    2087, 2095, 2096, 2181, 3268, 3306, 3389, 4848, 5000, 5432, 5500,
    5632, 5900, 5984, 6379, 7001, 7474, 8000, 8008, 8080, 8081, 8443,
    8500, 8888, 9000, 9042, 9092, 9200, 9300, 9418, 11211, 15672,
    27017, 27018, 27019, 50070,
]
_TOP100_EXTRA = [
    161, 162, 389, 636, 691, 902, 989, 999, 1000, 1024, 1025, 1026,
    1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037,
    1038, 1039, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047,
    1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057,
    1058, 1059, 1060, 1061, 1062, 1063, 1064, 1065, 1066, 1067,
    1068, 1069, 1070, 1071, 1072, 1073, 1074, 1075, 1076, 1077,
    1078, 1079, 1081, 1100, 1110, 1234, 1433, 1500, 1503, 1720,
    1723, 1741, 1755, 1812, 1900, 1911, 1984, 2000, 2001, 2049,
    2082, 2083, 2086, 2087, 2095, 2096, 2222, 2375, 2376, 3000,
    3001, 3128, 3306, 3389, 4000, 4045, 4111, 4118, 4242, 4369,
    4444, 4500, 4567, 4711, 4712, 4713, 4714, 4724, 4732, 4733,
    4738, 4742, 4753, 4774, 4842, 5000, 5001, 5009, 5010, 5050,
    5060, 5061, 5093, 5222, 5223, 5225, 5226, 5269, 5280, 5298,
    5353, 5432, 5500, 5510, 5520, 5530, 5540, 5550, 5631, 5632,
    5666, 5672, 5678, 5679, 5683, 5800, 5801, 5802, 5803, 5900,
    5901, 5902, 5903, 5984, 5985, 5986, 5987, 5999, 6000, 6001,
    6004, 6005, 6006, 6007, 6008, 6009, 6010, 6011, 6012, 6600,
    6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6679,
    6697, 6699, 6788, 6881, 6891, 6901, 6969, 7000, 7001, 7002,
    7004, 7005, 7007, 7019, 7025, 7070, 7100, 7200, 7443, 7474,
    7547, 7548, 7654, 7676, 7680, 7777, 7778, 7780, 7787, 7788,
    7799, 7900, 7901, 7902, 7903, 7904, 7905, 7906, 7920, 7921,
    7937, 7938, 7999, 8000, 8001, 8002, 8003, 8004, 8005, 8006,
    8007, 8008, 8009, 8010, 8011, 8021, 8022, 8025, 8031, 8042,
    8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089,
    8090, 8091, 8101, 8118, 8123, 8161, 8181, 8200, 8222, 8243,
    8280, 8281, 8333, 8380, 8442, 8443, 8500, 8530, 8531, 8649,
    8765, 8786, 8800, 8843, 8873, 8880, 8883, 8888, 8899, 8900,
    8901, 8909, 8910, 8911, 8983, 8990, 8991, 9000, 9001, 9002,
    9003, 9009, 9010, 9011, 9020, 9025, 9030, 9040, 9042, 9080,
    9090, 9091, 9100, 9101, 9102, 9152, 9160, 9191, 9200, 9300,
    9389, 9400, 9418, 9443, 9495, 9500, 9535, 9595, 9618, 9626,
    9651, 9669, 9876, 9898, 9900, 9911, 9942, 9943, 9944, 9968,
    9978, 9988, 9999, 10000, 10001, 10009, 10010, 10024, 10025,
    10050, 10051, 10110, 10180, 10215, 10243, 10566, 10616, 10617,
    10621, 10626, 10628, 10629, 11000, 11110, 11111, 11211, 11371,
    11967, 12000, 12174, 12345, 12546, 12865, 13456, 13720, 13782,
    13783, 14000, 14441, 14442, 15000, 15002, 15003, 15004, 15660,
    16000, 16001, 16016, 16080, 16113, 16992, 16993, 17877, 17988,
    18040, 18101, 18988, 19101, 19283, 19315, 19350, 19780, 19801,
    19842, 20000, 20005, 20031, 20221, 20828, 21571, 22939, 23502,
    24444, 24800, 25734, 25735, 26214, 27000, 27352, 27353, 27355,
    27356, 27715, 28017, 28201,
    30000, 30718, 30951, 31038, 31337, 32400, 32768, 32769, 32770,
    32771, 32772, 32773, 32774, 32775, 32776, 32777, 32778, 32779,
    32780, 32781, 32782, 32783, 32784, 32785, 32786, 32787, 32788,
    32789, 32790, 32791, 32792, 32793, 32794, 32795, 32796, 32797,
    32798, 32799, 33354, 33899, 34571, 34572, 34573, 35500, 38292,
    40193, 40911, 41511, 42510, 44176, 44442, 44443, 44501, 45100,
    48080, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159,
    49160, 49161, 49163, 49165, 49167, 49175, 49400, 49999, 50000,
    50001, 50002, 50003, 50006, 50300, 50389, 50500, 50636, 50800,
    51103, 51493, 52673, 52822, 52848, 52869, 54045, 54328, 55055,
    55056, 55555, 55600, 56737, 56738, 57294, 57797, 58080, 60020,
    60443, 61532, 61900, 62078, 63331, 64623, 64680, 65000, 65129,
    65389,
]


def _chain_top(top_n: int) -> list:
    """链式构建 TOP 端口列表, dict.fromkeys 去重保序.

    跟 scan_port.py 的同名函数逻辑一致, 方便不同扫描工具用同一份字典.
    """
    if top_n == 10:
        return list(dict.fromkeys(_TOP10))
    if top_n == 50:
        return list(dict.fromkeys(_TOP10 + _TOP50_EXTRA))
    if top_n == 100:
        return list(dict.fromkeys(_TOP10 + _TOP50_EXTRA + _TOP100_EXTRA))
    raise ValueError(f"--top 仅支持 10/50/100, 收到 {top_n}")


TOP_PORTS: dict = {
    10: _chain_top(10),
    50: _chain_top(50),
    100: _chain_top(100),
}


def _parse_port_spec(spec: str) -> list:
    """解析 --port 参数为端口列表 (去重保序, 只保留 1-65535).

    支持 4 种格式: 单端口 / 范围 / 列表 / 全部 (all = 1-65535).

    :param spec: 用户传入的 --port 字符串
    :return: 去重保序的合法端口列表
    :raises ValueError: 端口格式非法 / 端口号越界 / 范围起始 > 结束
    """
    spec = spec.strip()
    if spec.lower() == "all":
        return list(range(1, 65536))
    if "-" in spec and "," not in spec:
        a, b = spec.split("-", 1)
        start, end = int(a), int(b)
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            raise ValueError(f"端口范围非法: {spec}")
        return list(range(start, end + 1))
    if "," in spec:
        ports = [int(p) for p in spec.split(",") if p.strip()]
    else:
        ports = [int(spec)]
    if not all(1 <= p <= 65535 for p in ports):
        raise ValueError(f"端口必须在 1-65535: {spec}")
    return list(dict.fromkeys(ports))


def _resolve_ports(args) -> list:
    """CLI 端口参数 → list; 优先级: --wordlist > --port > --top > 默认字典.

    跟 scan_port.py 同源逻辑, 复用项目内 wordlists/ports_nmap_top1000.txt.
    """
    if args.wordlist:
        return load_ports(args.wordlist)
    if args.top is not None:
        if args.top not in TOP_PORTS:
            raise ValueError(f"--top 仅支持 {list(TOP_PORTS.keys())}")
        return list(TOP_PORTS[args.top])
    if args.port is not None:
        return _parse_port_spec(args.port)
    try:
        ports = load_ports(PATH_PORTS_NMAP_TOP1000)
        logger.info(
            f"使用 wordlist 默认字典: {PATH_PORTS_NMAP_TOP1000.name} "
            f"({len(ports)} 端口)"
        )
        return ports
    except FileNotFoundError:
        logger.warning("默认字典未找到, 回退到手写 TOP_PORTS[100]")
        return list(TOP_PORTS[100])


def _format_hit(port: int, result, host: str) -> str:
    """Format a FOUND port line.

    :param port: 开放端口号
    :param result: try_syn_port 返回的 ScanResult (detail 标记 'syn-open')
    :param host: 目标主机
    :return: 命中行 (FOUND 时统一 ``[+] host:port open``)
    """
    return f"[+] {host}:{port} open"


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int/float accepts
    negatives and zero) but that produce silent nonsense at runtime:
      - -t 0 / -t -5  -> ThreadPoolExecutor(max_workers<=0) crashes.
      - --timeout 0 / -1 -> sr1 瞬间超时, 所有探测都 UNREACHABLE.
      - --delay -1 -> 静默忽略 (if delay > 0 守卫).
      - --max-errors 0 / -1 -> 首次 ERROR 立即停止扫描.

    :param args: argparse Namespace (含 threads/timeout/delay/max_errors)
    :raises SystemExit: exit(2) with a clean error message on bad input
    """
    if args.threads < 1:
        logger.error(
            f"--threads 必须 >= 1 (传入: {args.threads}, "
            f"ThreadPoolExecutor 不允许 0/负线程)"
        )
        sys.exit(2)
    if args.timeout <= 0:
        logger.error(
            f"--timeout 必须 > 0 秒 (传入: {args.timeout}, "
            f"0/负数会让所有探测瞬间超时, 没意义)"
        )
        sys.exit(2)
    if args.delay < 0:
        logger.error(
            f"--delay 必须 >= 0 (传入: {args.delay}, "
            f"负数会被 if delay > 0 守卫静默忽略)"
        )
        sys.exit(2)
    if args.max_errors < 1:
        logger.error(
            f"--max-errors 必须 >= 1 (传入: {args.max_errors}, "
            f"0/负数会让首次 ERROR 立即停止扫描)"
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
        logger.error(
            f"--output 父目录不存在: {parent} (传入: {path!r})"
        )
        sys.exit(2)
    if parent and not os.access(parent, os.W_OK):
        logger.error(
            f"--output 父目录不可写: {parent} (传入: {path!r})"
        )
        sys.exit(2)


def build_parser() -> argparse.ArgumentParser:
    """Build argparse for scan-stealth CLI."""
    p = argparse.ArgumentParser(
        description="SYN 半开端口扫描 (nmap -sS 等价, 隐身扫描, 仅限授权测试)",
        epilog="示例: python scan_stealth.py -H 192.168.88.66 -p 1-1024 -t 50",
    )
    p.add_argument("-H", "--host", required=True, help="目标 IP")
    p.add_argument("-p", "--port", default=None,
                   help="端口规格: 单端口 80 | 范围 1-1024 | 列表 22,80,443 | 全部 all")
    p.add_argument("--top", type=int, choices=sorted(TOP_PORTS.keys()), default=None,
                   help=f"扫 TOP-N 常见端口 (支持 {sorted(TOP_PORTS.keys())})")
    p.add_argument("--wordlist", default=None,
                   help="端口字典文件 (优先级最高, 每行/逗号/range 都支持)")
    p.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                   help=f"并发线程数 (默认 {THREADS_DEFAULT}, "
                        f"SYN 走 raw socket, 比 connect 重, 不要调太高)")
    p.add_argument("--timeout", type=float, default=TIMEOUT_DEFAULT,
                   help=f"单次 SYN 超时秒数 (默认 {TIMEOUT_DEFAULT})")
    p.add_argument("--delay", type=float, default=0,
                   help="每次尝试间隔秒数 (per-worker jitter, "
                        "默认 0, 推荐 0.05 进一步降低触发 IDS 概率)")
    p.add_argument("--send-rst", action="store_true",
                   help="strict 模式: 收到 SYN+ACK 立即回 RST 关半开连接. "
                        "默认 OFF (nmap -sS 风格, 不发 RST, OS 自然清理)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT}, "
                        f"跟 run_scan 共用同一计数器)")
    p.add_argument("--no-color", action="store_true",
                   help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量)")
    p.add_argument("--report", choices=['html', 'json', 'md'], default=None,
                   help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)')
    p.add_argument("--quiet", action="store_true",
                   help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
                        "适合 stdout 重定向到文件时使用")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="显示 INFO 进度日志 (scan start / progress / scan complete). "
                        "默认隐藏, 只输出 [+] 命中行 + ERROR/WARNING")
    p.add_argument("--output", help="保存开放端口到文件 (权限 0600/icacls)")
    # 断点恢复 (P1-4 v3.0.1.x): --resume / --state-output 走 helper.
    from tools.scan_state import add_resume_args
    add_resume_args(p)
    return p


def main():
    """scan-stealth CLI 入口.

    流程: argparse 解析 → 颜色开关 → scapy startup pre-check → numeric
    validate → --output 父目录 pre-check → --quiet / 默认 INFO 隐藏 →
    端口解析 → scapy 额外 WARNING banner → run_scan → 落盘 (若指定).

    :return: 0 成功 / 1 落盘失败 / 2 参数错 / 130 Ctrl+C.
    """
    args = build_parser().parse_args()

    # Logger handler 挂载: 走 `python -m recon.scan_stealth` 直接路径时 root
    # logger 无 handler, INFO 调用被静默丢弃. 走 `darkhunter recon scan-stealth`
    # 调度路径时 darkhunter.logging_setup 已挂, 这里再 basicConfig 是 no-op.
    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
    validate_resume_args(args)

    if args.verbose:
        log_level = logging.INFO
    elif args.quiet:
        log_level = logging.CRITICAL
    else:
        log_level = logging.WARNING
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=log_level,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
            datefmt="%H:%M:%S",
            stream=sys.stderr,
        )
    else:
        # darkhunter 调度路径已挂 handler, 仅同步 level
        logging.getLogger().setLevel(log_level)

    # 统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭
    if args.no_color or color.env_disables_color():
        color.set_enabled(False)

    # scapy 启动期 pre-check — 与 scan_host._validate_probe_mode 同位:
    # 启动期统一拦, 失败 sys.exit(2) 给清晰错误, 不让用户跑到一半才发现
    # scapy 没装 / 没权限 / Npcap 缺.
    pre_err = _precheck()
    if pre_err:
        print("[!] " + pre_err, file=sys.stderr)
        sys.exit(2)

    # 数值参数 startup validate
    _validate_runtime_args(args)

    # --output 父目录 pre-check
    if args.output:
        _validate_output_path(args.output)

    # --quiet: 静音所有 logger (包括第三方)
    if args.quiet:
        logging.disable(logging.CRITICAL)

    # 端口解析
    try:
        ports = _resolve_ports(args)
    except FileNotFoundError as e:
        logger.error(
            f"--wordlist 文件不存在: {e} (传入: {args.wordlist!r})"
        )
        sys.exit(2)
    except ValueError as e:
        logger.error(f"端口参数错误: {e}")
        sys.exit(2)

    if not ports:
        logger.error(
            "端口列表为空 (--wordlist 内容空 / 默认字典缺失 / --port 解析后无有效端口)"
        )
        sys.exit(2)

    # banner + 额外 WARNING: 提醒用户这是隐身扫描, 可能触发 IDS/IPS
    print_banner()
    logger.warning(
        "scan-stealth: SYN half-open scan, may trigger IDS/IPS. "
        "Authorized testing only."
    )

    def probe(port, timeout):
        """Worker probe for run_scan: delegate to try_syn_port.

        :param port: candidate TCP port number
        :param timeout: per-probe timeout in seconds
        :return: ScanResult (FOUND=syn-open / NOT_FOUND=syn-closed / UNREACHABLE / ERROR)
        """
        return try_syn_port(
            args.host, port, timeout=timeout, send_rst=args.send_rst,
        )

    # 自适应 progress 频率 — 跟 scan_port.py 同阈值:
    # ≤100 不打, 100-1000 每 100, 1k-10k 每 500, ≥10k (含 65535 all) 每 2000.
    n_ports = len(ports)
    if args.quiet:
        progress_every = 0
    elif n_ports <= 100:
        progress_every = 0
    elif n_ports <= 1000:
        progress_every = 100
    elif n_ports <= 10000:
        progress_every = 500
    else:
        progress_every = 2000

    hits = run_scan(
        ports,
        probe,
        scan_name=f"{args.host}",
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        max_errors=args.max_errors,
        format_hit=lambda p, r: _format_hit(p, r, args.host),
        color_hits=not args.no_color,
        progress_every=progress_every,
        # 断点恢复 (P1-4): SYN 隐蔽扫描慢, resume 价值高.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-stealth",
        state_extra=(("send_rst", bool(args.send_rst)),),
    )

    # 落盘: 写 host:port 每行一条 (与 scan-port 对齐).
    # save_result 内部 swallow OSError / PermissionError 仅打 logger.error,
    # 不抛异常 — 外层 try/except 兜住 → 退出码 1, 让 shell 脚本能感知落盘失败.
    if hits and args.output:
        try:
            for port, _line in hits:
                save_result(args.output, f"{args.host}:{port}")
        except OSError as e:
            logger.error(f"--output 落盘失败: {e}")
            sys.exit(1)
        logger.info(f"results saved to {args.output} ({len(hits)} entries)")

    # === --report opt-in: 落盘后生成报告 (P0-3) ===
    if getattr(args, 'report', None):
        try:
            from tools.report_generator import generate_report
            from pathlib import Path
            import time as _time
            _end_time = _time.strftime('%Y-%m-%d %H:%M:%S')
            _target = (
                getattr(args, 'host', None) or
                getattr(args, 'H', None) or
                getattr(args, 'hosts', None) or
                str(args)
            )
            _metadata = {
                'tool': 'scan-stealth',
                'target_range': str(_target),
                'operator': os.environ.get('USERNAME') or os.environ.get('USER') or 'unknown',
                'scan_start_time': getattr(args, '_start_time', _end_time),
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


if __name__ == "__main__":
    main()
