#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""TCP port scanner (single target, multi-threaded).

For authorized testing only — unauthorized scanning is illegal.

典型使用:
  # 常见 TOP 100 端口
  python scan_port.py -H 192.168.88.66 --top 100 -t 100

  # 单端口快扫
  python scan_port.py -H 192.168.88.66 -p 80 -t 50

  # 自定义端口范围
  python scan_port.py -H 192.168.88.66 -p 1-1024 -t 200 --output open.txt

  # 端口列表
  python scan_port.py -H 192.168.88.66 -p 22,80,443,3306,6379

走 setting/color 统一颜色开关; --no-color 与 NO_COLOR 环境变量生效.

输出策略 (2026-06-27 改, 跟 scan-host / scan-subdomain 对齐):
  默认       只输出 [+] 命中行 + banner + WARNING/ERROR, INFO 进度日志
             (scan start / progress / scan complete) 静音. 适合
             "我只想看哪些端口开放" 的标准用法.
  -v/--verbose  显示 INFO 进度日志 (大端口数排查时打开).
  --quiet     完全静音所有 logger, 连 ERROR 都不打 (适合重定向到文件).
  ERROR/WARNING 永远可见 (除非 --quiet).

退出码契约:
  0  成功 (含 precheck 失败视为正常结束)
  1  落盘失败 (--output 写盘时 OSError)
  2  参数错 (argparse / _validate_runtime_args / _validate_output_path /
            _resolve_ports 端口参数非法 / _resolve_ports 返空)
"""
from __future__ import annotations
import argparse
import logging
import os
import sys

from recon.common import run_scan
from recon.tools.service_detect import ServiceInfo, detect_service
from setting import color
from tools.cve_match import lookup as cve_lookup
from tools.dict_loader import PATH_PORTS_NMAP_TOP1000, load_ports
from tools.port_scanner import try_port_open
from tools.result_writer import save_result


def _precheck_port(host: str, port: int, timeout: float = 2.0) -> bool:
    """Best-effort TCP connect precheck (历史: tools.redis_brute_io.precheck_port).

    Inline copy (R-010 二次确认, 2026-06-30 v3.0 codereview):
        原 ``precheck_port`` 在 ``tools.redis_brute_io`` 里, 后被多个 brute 模块
        重构下沉到 ``tools/net_utils`` (brute 侧 L1 重构). 但 ``tools/net_utils``
        跨子项目 (recon 跟 brute) 的归属仍待主 Agent 整合 — recon 跟 brute 都
        需要, 放父 ``tools/`` 还是 ``brute/tools/`` 二选一. 当前 recon 这边
        内联一个最小版 (``socket.create_connection`` + timeout / refused),
        保持单端口快扫时的 unreachable 早退行为, 不依赖 ``brute/tools/net_utils``
        (那是 subagent B 范围). 等统一方案落地后这里替换为 ``from tools.net_utils
        import precheck_port``.
    """
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False

logger = logging.getLogger(__name__)

MAX_ERRORS_DEFAULT = 100
THREADS_DEFAULT = 200  # 2026-06-27 调优: 内网 LAN 100→200, 100 偶发 CPU 空闲
TIMEOUT_DEFAULT = 0.5  # 2026-06-27 调优: 内网 0.3-0.5 足够, 1.0 偏保守


# Chain-built TOP port lists (increment dedup preserve-order):
#   TOP10  -> TOP10 + _50_EXTRA -> TOP10/50/100
# Raw sources are kept verbatim for readability; _chain_top applies
# dict.fromkeys once at construction time to drop intra-list duplicates.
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
# _TOP100_EXTRA cleaned: removed internal duplicates (27017/27018/27019 and
# 27355/27356 were listed twice). Runtime dedup via dict.fromkeys would also
# handle this; cleaning here keeps the data source honest.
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


def _chain_top(top_n: int) -> list[int]:
    """链式构建 TOP 端口列表, dict.fromkeys 去重保序

    之前代码 _TOP50_EXTRA / _TOP100_EXTRA 互相含重复(3306/3389/5432 等),
    此处只在最终 dict.fromkeys 时一次性去重, 数据源维持原样。
    """
    if top_n == 10:
        return list(dict.fromkeys(_TOP10))
    if top_n == 50:
        return list(dict.fromkeys(_TOP10 + _TOP50_EXTRA))
    if top_n == 100:
        return list(dict.fromkeys(_TOP10 + _TOP50_EXTRA + _TOP100_EXTRA))
    raise ValueError(f"--top 仅支持 10/50/100, 收到 {top_n}")


TOP_PORTS: dict[int, list[int]] = {
    10: _chain_top(10),
    50: _chain_top(50),
    100: _chain_top(100),
}


def _parse_port_spec(spec: str) -> list[int]:
    """解析 --port 参数为端口列表 (去重保序, 只保留 1-65535).

    支持 4 种格式:
        - 单端口: ``80``
        - 范围: ``1-1024``
        - 列表: ``22,80,443``
        - 全部: ``all`` (= ``1-65535``)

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


def _resolve_ports(args) -> list[int]:
    """CLI 端口参数 → list[int]; 优先级: --wordlist > --top > --port > 默认字典.

    优先级链 (实际代码顺序):
        1. ``--wordlist`` 指定的字典文件 (load_ports)
        2. ``--top`` (内置 TOP_PORTS 字典, 支持 10/50/100)
        3. ``-p/--port`` (单端口 / 范围 / 列表 / all)
        4. ``wordlists/ports_nmap_top1000.txt`` (项目自带, 加载失败回退到 TOP_PORTS[100])

    :param args: argparse 解析后的 Namespace (含 wordlist/port/top)
    :return: 去重保序的端口列表
    :raises FileNotFoundError: --wordlist 指定的文件不存在 (由 load_ports 抛)
    :raises ValueError: --port 格式非法 / --top 取值不在 TOP_PORTS keys 中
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

    默认:        ``[+] {host}:{port} open``
    --service:   ``[+] {host}:{port}  hit (service: <svc> [version: <ver>])``
                  (ver 为空时不出现 ``version:`` 段, 见 _probe_service_and_cve)
    --cve:       上面基础上追加 ``[!] CVE: <id> (<sev>) <desc>``
                  (取最高严重度前 3 条, host:port 不再重复, WARNING 色由 caller 控制)

    :param port: the open port number
    :param result: ScanResult from try_port_open (used to attach probe extras).
                   这里用 ``result.detail`` 当 (service, version) 透传通道.
    :param host: target host
    :return: formatted hit line; appended CVE lines 串在末尾 (换行分隔)
    """
    base = f"[+] {host}:{port} open"
    # result.detail 在 --service / --cve 路径下被填充为 "service=X version=Y cve_lines=...||..."
    extras = (result.detail or "").strip()
    if not extras:
        return base
    # 拆 service / version / cve 段 (用 || 分隔)
    parts = extras.split("||")
    service_part = ""
    cve_lines: list = []
    for p in parts:
        p = p.strip()
        if p.startswith("service="):
            # 把整段 "service=X version=Y" 当 service_part, 不再二次拆 version
            # (避免在 stdout 出现 "version=" 但 ver 为空时残留的展示 bug)
            service_part = " " + p[len("service="):]
        elif p.startswith("cve="):
            cve_lines.append("[!] " + p[len("cve="):])
    if service_part:
        base = f"[+] {host}:{port}  hit (service:{service_part})"
    if cve_lines:
        return base + "\n" + "\n".join(cve_lines)
    return base


def _probe_service_and_cve(host: str, port: int, timeout: float,
                           with_cve: bool) -> str:
    """调 service_detect + 可选 cve_lookup, 返回格式化的 extras 字符串.

    :return: extras 字符串 (空字符串表示无 service / 探测失败), 见 ``_format_hit`` doc.
    """
    try:
        info: ServiceInfo = detect_service(host, port, timeout=timeout)
    except Exception:
        return ""
    if not info.probed:
        return ""
    extras_parts: list = []
    svc = info.service or "unknown"
    ver = info.version or ""
    extras_parts.append(
        " ".join(
            [f"service={svc}"] + ([f"version={ver}"] if ver else [])
        )
    )
    if with_cve and ver:
        try:
            hits = cve_lookup(svc, ver)
        except Exception:
            hits = []
        if hits:
            sev_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
            hits_sorted = sorted(
                hits, key=lambda m: sev_rank.get(m.severity, 0), reverse=True,
            )
            for h in hits_sorted[:3]:
                extras_parts.append(
                    f"cve=CVE: {h.cve} ({h.severity}) {h.desc}"
                )
    return " || ".join(extras_parts)


def _validate_runtime_args(args) -> None:
    """Startup-time validation for runtime numeric args.

    Catches values that argparse won't reject (because type=int/float accepts
    negatives and zero) but that produce silent nonsense at runtime:
      - -t 0 / -t -5  -> ThreadPoolExecutor(max_workers<=0) crashes with
        ValueError deep inside the loop, exit 1 + traceback.
      - --timeout 0 / -1 -> socket.create_connection clamped to 0 (probe always
        "times out" instantly), user sees misleading "端口不可达" everywhere.
      - --delay -1 -> silent no-op (guarded by `if delay > 0` in common.py),
        or worse if guard is removed in future.
      - --max-errors 0 / -1 -> first ERROR (or any ERROR) immediately triggers
        abort, producing spurious "consecutive protocol errors" stops.

    :param args: argparse Namespace (must have threads/timeout/delay/max_errors)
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
    # Bug fix L10 (2026-06-29): --output 指向一个已存在的目录, save_result 会
    # 用 "a" 模式把整段 host:port 当文件内容写到 dir 里 (Linux: EISDIR; Windows:
    # PermissionError), swallow 后 exit 0 让用户以为成功. 早拒.
    if os.path.isdir(path):
        logger.error(
            f"--output 路径是已存在的目录, 必须是文件: {path!r}"
        )
        sys.exit(2)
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
    p = argparse.ArgumentParser(
        description="TCP 全端口扫描 (真实 connect, 仅限授权测试)",
        epilog="示例: python scan_port.py -H 192.168.88.66 -p 1-1024 -t 200",
    )
    p.add_argument("-H", "--host", required=True, help="目标 IP")
    p.add_argument("-p", "--port", default=None,
                   help="端口规格: 单端口 80 | 范围 1-1024 | 列表 22,80,443 | 全部 all")
    p.add_argument("--top", type=int, choices=sorted(TOP_PORTS.keys()), default=None,
                   help=f"扫常见端口档位 {sorted(TOP_PORTS.keys())} "
                        f"(档位是分层名, 非端口个数; 100 档≈全量常用集)")
    p.add_argument("--wordlist", default=None,
                   help="端口字典文件 (优先级最高, 每行/逗号/range 都支持, "
                        "格式参考 wordlists/ports_nmap_top1000.txt)")
    p.add_argument("-t", "--threads", type=int, default=THREADS_DEFAULT,
                   help=f"并发线程数 (默认 {THREADS_DEFAULT}, 替代原硬编码 5000)")
    p.add_argument("--timeout", type=float, default=TIMEOUT_DEFAULT,
                   help=f"单次连接超时秒数 (默认 {TIMEOUT_DEFAULT})")
    p.add_argument("--delay", type=float, default=0,
                   help="每次尝试间隔秒数 (per-worker jitter, "
                        "默认 0, 推荐 0.05)")
    p.add_argument("--max-errors", type=int, default=MAX_ERRORS_DEFAULT,
                   help=f"协议错误累计上限 (默认 {MAX_ERRORS_DEFAULT}, "
                        f"跟 run_scan 共用同一计数器)")
    p.add_argument("--no-color", action="store_true",
                   help="关闭 ANSI 颜色输出 (也可通过 NO_COLOR=1 环境变量). "
                        "强制绿色 [+] 命中行变成纯文本, 适合管道 / 日志归档")
    p.add_argument("--report", choices=['html', 'json', 'md'], default=None,
                   help='扫描后自动生成报告 (html/json/md, 默认不生成, 保持向后兼容)')
    # === P0-2 chain flag: 端口扫到服务时自动跑对应 brute ===
    p.add_argument("--brute-then", action="store_true",
                   help="端口扫到已知服务时自动跑对应 brute (mysql/redis/ssh/mssql/pg/mongo)")
    p.add_argument("--brute-deny-list", type=str, default="",
                   help="排除的服务, 逗号分隔, e.g. \"mysql,ssh\" (避免敏感服务被误爆)")
    p.add_argument("--no-chain", action="store_true",
                   help="强制关闭 chain 行为 (即使传了 --brute-then)")
    p.add_argument("--quiet", action="store_true",
                   help="完全关闭 progress 日志, 只输出命中行 (stderr 也静默). "
                        "适合 stdout 重定向到文件时使用")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="显示 INFO 进度日志 (scan start / progress / scan complete). "
                        "默认隐藏, 只输出 [+] 命中行 + ERROR/WARNING")
    p.add_argument("--service", action="store_true",
                   help="命中端口后抓 banner 解析服务/版本 (走 recon/tools/service_detect, "
                        "默认 off, 不加 flag 时 0 性能损耗)")
    p.add_argument("--cve", action="store_true",
                   help="在 --service 基础上查 CVE 静态规则 (走 tools.cve_match). "
                        "隐含启用 --service. 默认 off")
    p.add_argument("--output", help="保存开放端口到文件 (权限 0600)")
    # 断点恢复 (P1-4 v3.0.1.x): --resume / --state-output 走 helper.
    from tools.scan_state import add_resume_args
    add_resume_args(p)
    return p


def main():
    """scan-port CLI 入口.

    流程: argparse 解析 → 颜色开关 → startup validate (-t / --timeout /
    --delay / --max-errors 数值边界) → --output 父目录 pre-check →
    --quiet 静音 + 默认 INFO 隐藏 → _resolve_ports + 空端口检查 →
    单端口 precheck → run_scan → 落盘 (若指定).

    :return: 0 成功 / 1 落盘失败 / 2 参数错.
    """
    args = build_parser().parse_args()

    # 断点恢复: --resume / --state-output 冲突校验 + 父目录 pre-check.
    from tools.scan_state import validate_resume_args
    validate_resume_args(args)

    # Logger handler 挂载: 走 `python -m recon.scan_port` 直接路径时 root
    # logger 无 handler, INFO 调用被静默丢弃 (没输出, 也不报错).
    # 走 `darkhunter recon scan-port` 调度路径时 darkhunter.logging_setup
    # 已挂, 这里再 basicConfig 是 no-op (level 已存在 handler 不重复).
    # level 取决于 verbose / quiet: 默认 WARNING, -v → INFO, --quiet → CRITICAL
    # (后续 logging.disable(CRITICAL) 会兜底).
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
        # darkhunter 调度路径已挂 handler, 仅同步 level 即可
        logging.getLogger().setLevel(log_level)

    # 统一颜色开关: --no-color 或 NO_COLOR 环境变量 → 关闭
    if args.no_color or color.env_disables_color():
        color.set_enabled(False)

    # 数值参数 startup validate (修 -t / --timeout / --delay / --max-errors
    # 边界静默接受问题, 见 _validate_runtime_args docstring).
    _validate_runtime_args(args)

    # --output 父目录 pre-check (save_result 内部 swallow 路径错误导致 exit 0,
    # 见 _validate_output_path docstring).
    if args.output:
        _validate_output_path(args.output)

    # --quiet: 静音所有 logger 输出 (not just progress). 不静默的话用户
    # 重定向 stdout 到文件时会看到 stderr 上的 "scan start ..." / "scan
    # complete ..." / "results saved ..." 噪声, 跟 --quiet 的语义不符.
    # 注意: 上面 basicConfig 已把 root 设为 CRITICAL, 但 disable(CRITICAL)
    # 会把所有 logger (含第三方) 全静默, 更彻底.
    if args.quiet:
        logging.disable(logging.CRITICAL)

    try:
        ports = _resolve_ports(args)
    except FileNotFoundError as e:
        # --wordlist 指定文件不存在 (load_ports 内层抛 FileNotFoundError)
        # Bug fix (2026-06-27): 之前 _resolve_ports 只捕 ValueError,
        # load_ports 抛 FileNotFoundError 冒到顶层, 出丑陋 traceback.
        logger.error(
            f"--wordlist 文件不存在: {e} (传入: {args.wordlist!r})"
        )
        sys.exit(2)
    except ValueError as e:
        # _parse_port_spec / --top 校验失败 → 端口参数非法
        logger.error(f"端口参数错误: {e}")
        sys.exit(2)

    # Bug T (2026-06-27): --wordlist 存在但内容空 / 默认字典缺失 → load_ports
    # 返空 list, run_scan 静默 0 hits, exit 0. 显式拒.
    if not ports:
        logger.error(
            "端口列表为空 (--wordlist 内容空 / 默认字典缺失 / --port 解析后无有效端口)"
        )
        sys.exit(2)

    # 单端口 + 小范围时, 用 _precheck_port 快速判断目标通不通
    # 全端口扫时跳过 precheck(本身就是要穷举)
    if len(ports) == 1 and not _precheck_port(args.host, ports[0], timeout=min(args.timeout, 2)):
        logger.error(f"[-] {args.host}:{ports[0]} 端口不可达或未开放")
        sys.exit(0)

    def probe(port, timeout):
        """Worker probe for run_scan: delegate to try_port_open.

        :param port: candidate TCP port number
        :param timeout: per-connect timeout in seconds
        :return: ScanResult (FOUND=open / NOT_FOUND=closed / UNREACHABLE / ERROR)
        """
        result = try_port_open(args.host, port, timeout)
        # --service / --cve: FOUND 时二次连接抓 banner + 可选查 CVE,
        # 把 service/cve 序列化到 result.detail (用 || 分隔), 由 _format_hit 拆开渲染.
        if result.status.name == "FOUND" and (args.service or args.cve):
            extras = _probe_service_and_cve(
                args.host, port, timeout=timeout, with_cve=bool(args.cve),
            )
            if extras:
                # 保留原始 detail (默认空) 与新 extras 拼接, 走 _format_hit 拆解.
                result.detail = extras
        return result

    # 自适应 progress 频率: 大端口数扫时降低日志噪声,
    # 避免 1310 行 progress 把 6 行 [+] 命中淹没.
    # 阈值参考: ≤100 不打, 100-1000 每 100, 1k-10k 每 500,
    # ≥10k (含 65535 all) 每 2000.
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
        # 断点恢复 (P1-4): 同 host 同 port 集合可 resume.
        state_db=args.resume or args.state_output,
        state_cli_name="scan-port",
        state_extra=(("service", bool(args.service)), ("cve", bool(args.cve))),
    )
    # === P0-2 chain: --brute-then 触发对应 brute (按 service+port 路由) ===
    if (getattr(args, 'brute_then', False)
            and not getattr(args, 'no_chain', False)
            and hits):
        try:
            from tools.audit_log import log_chain_event
            from setting.color import cprint

            _deny_list = {
                s.strip().lower() for s in (getattr(args, 'brute_deny_list', '') or '').split(',')
                if s.strip()
            }
            for _port, _line in hits:
                # _line 在 --service 模式下形如:
                #   "[+] host:port  hit (service: service=MySQL version=5.7.30)"
                # 不加 --service 时不带 "hit (service: ...)", 跳过 (避免误判).
                # v2.3.0 codereview R-003: _host_port_str 提前到 for 顶部赋值,
                # 避免 deny-list 分支 (line 616) 引用时触发 UnboundLocalError
                # (跟 v2.2.0 P1-3 修过的 15 个 brute CLI UnboundLocalError 同款)。
                _host_port_str = f"{args.host}:{_port}"
                _marker = "(service: "
                _idx = _line.find(_marker)
                if _idx == -1:
                    continue
                _tail = _line[_idx + len(_marker):]
                _end = _tail.find(")")
                if _end != -1:
                    _tail = _tail[:_end]
                _svc_part = _tail.strip()
                if not _svc_part.startswith("service="):
                    continue
                _svc_raw = _svc_part[len("service="):]
                # 拆 service / version
                _svc_name = ""
                _ver = ""
                if "version=" in _svc_raw:
                    _svc_name, _, _ver = _svc_raw.partition("version=")
                    _svc_name = _svc_name.strip()
                    _ver = _ver.strip()
                else:
                    _svc_name = _svc_raw.strip()
                if not _svc_name or _svc_name.lower() in _deny_list:
                    if _svc_name and _svc_name.lower() in _deny_list:
                        cprint(
                            f"[chain] --brute-then 跳过 {_host_port_str}: {_svc_name} (deny-list)",
                            color='yellow',
                        )
                        log_chain_event(
                            '--brute-then',
                            f"{args.host}:{_port}",
                            f"{_svc_name} {_ver}".strip(),
                            [],
                            'denied',
                            {'reason': 'deny_list'},
                        )
                    continue
                cprint(
                    f"[chain] --brute-then 调 {_svc_name}-brute 跑 {_host_port_str} "
                    f"(version={_ver or '?'})",
                    color='green',
                )
                log_chain_event(
                    '--brute-then',
                    _host_port_str,
                    f"{_svc_name} {_ver}".strip(),
                    [],
                    'confirmed',
                )
                # P0-2 闭环 (v3.0.1.x Chain-#2): 走 pivot_table 查 svc_name → brute_module
                # (解决 MariaDB → mysql_brute / Apache Tomcat → web_brute 别名),
                # 拿默认凭据后派发对应 brute 子进程.
                try:
                    from recon.tools.pivot_table import lookup_pivot, apply_default_creds
                    from tools.chain_runner import dispatch_brute

                    _rules = lookup_pivot(_svc_name, _ver or None)
                    if not _rules:
                        cprint(
                            f"[chain] --brute-then 跳过 {_host_port_str}: {_svc_name} (无 pivot 规则)",
                            color='yellow',
                        )
                        log_chain_event(
                            '--brute-then', _host_port_str, f"{_svc_name} {_ver}".strip(),
                            [], 'failed', {'reason': 'no_pivot_rule'},
                        )
                        continue
                    _rule = _rules[0]  # priority 升序第一条
                    _brute_module = _rule['brute_module']
                    _creds = apply_default_creds(_svc_name, _ver or None)
                    if not _creds:
                        log_chain_event(
                            '--brute-then', _host_port_str, f"{_svc_name} {_ver}".strip(),
                            [], 'failed', {'reason': 'no_creds'},
                        )
                        continue
                    _creds_used = _creds[:max(1, getattr(args, 'max_pivot_targets', 10))]

                    _dispatch = dispatch_brute(
                        trigger_flag='--brute-then',
                        target=_host_port_str,
                        brute_module=_brute_module,
                        creds=_creds_used,
                        extra_flags={
                            'cms_name': _svc_name,
                            'pivot_path': _rule.get('brute_path', ''),
                            'version': _ver or '',
                        },
                    )
                    cprint(
                        f"[chain] --brute-then 派发 {_host_port_str} ({_svc_name} {_ver}) "
                        f"-> {_brute_module} outcome={_dispatch.outcome} "
                        f"rc={_dispatch.rc} reason={_dispatch.reason}",
                        color='green' if _dispatch.outcome == 'success' else 'yellow',
                    )
                except Exception as _e:  # noqa: BLE001 — chain 派发失败不阻断主流程
                    logger.debug(f"[chain] --brute-then dispatch_brute 失败 (不阻断): {_e}")
        except (OSError, ValueError, KeyError, AttributeError) as e:
            logger.debug(f"[chain] --brute-then 触发失败 (不阻断): {e}")
        except Exception as e:  # noqa: BLE001  # 兜底: 任何未预期异常都不阻断 scan 主流程
            logger.debug(f"[chain] --brute-then 未预期异常 (不阻断): {type(e).__name__}: {e}")
    # 落盘: 写 host:port 每行一条 (与其它 scan_* 工具对齐).
    # --service / --cve 启用时, 命中行附 " service/version" 后缀 (不破坏
    # 现有 "host:port" 格式, 仅当有 service 信息时多写一段).
    # save_result 内部 swallow OSError / PermissionError 仅打 logger.error,
    # 不抛异常. Bug R (2026-06-27): 之前落盘失败 exit 0, 看起来成功实际没写.
    # 现外层 try/except 兜住 → 退出码 1, 让 shell 脚本能感知落盘失败.
    if hits and args.output:
        try:
            for port, line in hits:
                # Bug fix M6 (2026-06-29): 不再二次调 _probe_service_and_cve
                # (原 timeout=2.0 二次探测会重连 + 可能 timeout + 跟 stdout
                # 探测结果不一致). 直接从 stdout 已渲染的 line 解析 service/version,
                # 保证落盘内容跟用户看到的一致.
                #
                # _format_hit 在 --service / --cve 命中时输出形如:
                #   "[+] host:port  hit (service: service=X version=Y)"
                # 其中 "service: " 后整段 (含 "version=Y") 就是原始 extras 串.
                svc_ver = ""
                marker = "(service: "
                idx = line.find(marker)
                if idx != -1:
                    tail = line[idx + len(marker):]
                    # 可能在 cve 路径下, line 以 \n[!] 收尾 (CVE 多行); 截到行尾
                    end = tail.find("\n")
                    if end != -1:
                        tail = tail[:end]
                    # 截到第一个 ')' (service 段结束)
                    end = tail.find(")")
                    if end != -1:
                        tail = tail[:end]
                    svc_ver = tail.strip()
                if svc_ver:
                    # 把 "service=X version=Y" 拆成 "X/Y" 或 "X" (ver 为空)
                    # 原 _probe_service_and_cve 用 " ".join 保证 ver 空时无 version=,
                    # 这里反解析: 找 "version=" 是否在串里.
                    if "version=" in svc_ver:
                        svc_raw, _, ver_raw = svc_ver.partition("version=")
                        svc_name = svc_raw[len("service="):].strip() if svc_raw.strip().startswith("service=") else svc_raw.strip()
                        ver_name = ver_raw.strip()
                        if ver_name:
                            save_result(
                                args.output,
                                f"{args.host}:{port} {svc_name}/{ver_name}",
                            )
                        else:
                            save_result(
                                args.output,
                                f"{args.host}:{port} {svc_name}",
                            )
                    else:
                        # 只有 service= (无 version 段, 含 ver 为空被过滤的情况)
                        svc_name = svc_ver[len("service="):].strip() if svc_ver.startswith("service=") else svc_ver.strip()
                        if svc_name:
                            save_result(
                                args.output,
                                f"{args.host}:{port} {svc_name}",
                            )
                        else:
                            save_result(args.output, f"{args.host}:{port}")
                else:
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
                'tool': 'scan-port',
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