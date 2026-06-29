#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : dict_loader.py
@Author : 星澄河阮
@Time : 2026/6/26
@脚本说明 : 项目字典集中加载器
           统一管理 wordlists/ 下的所有字典 + 通用解析(支持 nmap 逗号+range / TSV / 逐行 等格式)

设计原则(对齐 [[python-arch-rules]]):
- 工具模块,无副作用(纯函数)
- 与业务模块(scan_*)解耦:dict_loader 只管"读+解析",业务模块决定用哪份字典
- 加载失败时返空 list,由调用方决定 fallback
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

# wordlists/ 目录(相对项目根)
# __file__ = tools/dict_loader.py → 上两级 = 项目根
PROJECT_ROOT = Path(__file__).resolve().parent.parent
WORDLISTS_DIR = PROJECT_ROOT / "wordlists"


# ============================================================
# 通用工具:行规范化(去空/去重/保序)
# ============================================================
def _clean_lines(lines: list[str]) -> list[str]:
    """去空行 / 去首尾空白 / 去重保序"""
    return list(dict.fromkeys(
        ln.strip() for ln in lines if ln and ln.strip()
    ))


# ============================================================
# 通用 load_lines(R4 — 4 个 brute 的 load_file/load_passwords 统一用它)
# ============================================================
def load_lines(path: str | Path, *, keep_empty: bool = False) -> list[str]:
    """通用"每行一条"加载器(R4 — 替代 4 个 *_brute.py 里的 load_file/load_passwords)

    - 去空行 / 去重 / 保序
    - 跳过 None / 异常时打 logger.error 返空 list
    - keep_empty=False(默认) 过滤空行;True 保留空行(很少用,留接口)

    与现有 4 个 load_xxx 的区别:
    - 不做额外规范化(不去控制字符 / 不补 / / 不归一化)
    - 适用范围:用户名 / 密码字典这种"每行一条字符串"的纯文本

    Raises:
        不抛异常,文件不存在时 logger.error + 返空 list(与 load_dirs/load_subdomains 行为对齐)
    """
    p = Path(path)
    if not p.is_file():
        logger.error(f"文件不存在: {p}")
        return []
    try:
        # utf-8-sig 自动剥 UTF-8 BOM(兼容 Windows Notepad / PowerShell
        # Out-File 写的带 BOM 文件); 无 BOM 文件与 utf-8 行为一致
        raw = p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as e:
        logger.error(f"读取文件失败: {e}")
        return []
    if keep_empty:
        return [ln.rstrip() for ln in raw.splitlines()]
    return _clean_lines(raw.splitlines())


# ============================================================
# 端口列表解析(支持 4 种格式)
# ============================================================
# 单个端口或范围:"80" / "1-1024"
_PORT_TOKEN = re.compile(r"^(\d+)(?:\s*-\s*(\d+))?$")


def _parse_port_token(token: str) -> list[int]:
    """解析 "80" / "1-1024" / "3 - 4" 这样的单个 token"""
    m = _PORT_TOKEN.match(token.strip())
    if not m:
        return []
    start, end = int(m.group(1)), int(m.group(2) or m.group(1))
    if not (1 <= start <= 65535) or not (1 <= end <= 65535) or start > end:
        return []
    return list(range(start, end + 1))


def _extract_port_tokens(line: str) -> list[str]:
    """从一行里抽出"可能是端口"的 token 序列
    - 跳过注释 (# 开头)
    - 跳过服务名前缀(如 "Java RMI: 1090,1098,..." 取 ":" 后半截)
    - 跳过 TSV 中"非数字开头"列(tcp_ports.txt 是 端口\\t协议\\t... 第一列是端口)
    - 用逗号 / 空白 / tab 切分
    """
    # 注释行直接返
    if line.lstrip().startswith("#"):
        return []
    # 找到第一个 "纯数字或纯数字-数字" token 出现的行段(TSV / 含服务名前缀 / 纯端口都覆盖)
    # 简化:把整行按非数字非逗号非横线的字符切,保留数字段
    # 但服务名前缀(如 "Java RMI:")含字母,会被切掉,符合预期
    tokens = re.split(r"[,\s\t]+", line)
    return [t for t in tokens if t]


def load_ports(path: str | Path) -> list[int]:
    """通用端口列表解析(去重保序,只保留 1-65535)

    支持格式:
    - 逐行: "80" / " 80 "
    - 逗号分隔: "22,80,443"
    - range: "1-1024" / "3-4"
    - 混合: "1,3-4,6-7,9,13,17,19-26,30,32-33" (nmap 官方格式)
    - 含服务名: "Java RMI: 1090,1098,1099,4444" (rce_ports.txt)
    - TSV: "80\\tTCP\\tHTTP\\t..." (tcp_ports.txt,取第一列)
    - 注释行: # 开头

    Raises:
        FileNotFoundError: 路径不存在
    """
    p = Path(path)
    if not p.is_file():
        logger.error(f"端口字典不存在: {p}")
        raise FileNotFoundError(p)

    raw = p.read_text(encoding="utf-8-sig", errors="replace")
    out: list[int] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        for tok in _extract_port_tokens(line):
            for p_int in _parse_port_token(tok):
                if p_int not in out:  # O(n) 控规模(港口通常 < 10W)
                    out.append(p_int)
    return out


# ============================================================
# 子域名前缀(逐行)
# ============================================================
def load_subdomains(path: str | Path) -> list[str]:
    """子域名前缀(每行一个,如 "www" / "admin" / "api")

    - 去空 / 去重 / 保序
    - 去掉含空白 / 控制字符的行(含空格/tab/换行的子域几乎都是错)
    - 不强制小写(交给调用方按需)

    Raises:
        FileNotFoundError: 路径不存在
    """
    p = Path(path)
    if not p.is_file():
        logger.error(f"子域名字典不存在: {p}")
        raise FileNotFoundError(p)
    raw = p.read_text(encoding="utf-8-sig", errors="replace")
    return [
        ln for ln in _clean_lines(raw.splitlines())
        if not re.search(r"[\s\x00-\x1f\x7f]", ln)  # 排除含控制字符的脏行
    ]


# ============================================================
# 目录路径(逐行)
# ============================================================
def load_dirs(path: str | Path) -> list[str]:
    """目录路径(每行一个,如 "/admin" / "/wp-login.php")

    - 去空 / 去重 / 保序
    - 自动补前导 /
    - 归一化连续斜杠 "//" → "/" (Spring Boot Actuator 字典常错)
    - 去尾空格 (含 \\t)
    - 跳过空行 + 路径中含空格的行(基本是错行)

    Raises:
        FileNotFoundError: 路径不存在
    """
    p = Path(path)
    if not p.is_file():
        logger.error(f"目录字典不存在: {p}")
        raise FileNotFoundError(p)
    raw = p.read_text(encoding="utf-8-sig", errors="replace")
    out: list[str] = []
    for ln in _clean_lines(raw.splitlines()):
        # 去尾部空白(tab / 空格)
        ln = ln.rstrip()
        if " " in ln or "\t" in ln:
            continue  # 路径中段含空格基本是错的
        if not ln.startswith("/"):
            ln = "/" + ln
        # 归一化连续斜杠(// → /)
        ln = re.sub(r"/+", "/", ln)
        out.append(ln)
    return out


# ============================================================
# 路径常量(供调用方直接用)
# ============================================================
PATH_SUBDOMAINS_TOP200 = WORDLISTS_DIR / "subdomains_top200.txt"
PATH_SUBDOMAINS_TOP1000 = WORDLISTS_DIR / "subdomains_top1000.txt"
PATH_SUBDOMAINS_WYDOMAIN_3000 = WORDLISTS_DIR / "subdomains_wydomain_3000.txt"
PATH_DIRS_400 = WORDLISTS_DIR / "dirs_400.dict"
PATH_DIRS_1000 = WORDLISTS_DIR / "dirs_1000.dict"
PATH_DIRS_SPRINGBOOT = WORDLISTS_DIR / "dirs_springboot_actuator.txt"
PATH_DIRS_API = WORDLISTS_DIR / "dirs_api.txt"
PATH_PORTS_NMAP_TOP1000 = WORDLISTS_DIR / "nmap-ports-top1000.txt"
PATH_PORTS_COMMON_HTTP = WORDLISTS_DIR / "common-http-ports.txt"
PATH_PORTS_RCE = WORDLISTS_DIR / "rce_ports.txt"
PATH_PORTS_TCP = WORDLISTS_DIR / "tcp_ports.txt"
PATH_USERAGENTS = WORDLISTS_DIR / "useragents.dict"

# === 2026-06-28 充实:从 D:\Tools\渗透测试资产\通用密码本 精选合并 ===
# 密码字典 (通用, load_lines)
PATH_PASSWORDS_TOP19576 = WORDLISTS_DIR / "passwords_top19576.txt"          # 19576 条 (中外混合, 大字典)
PATH_PASSWORDS_TOP1000 = WORDLISTS_DIR / "passwords_top1000.txt"            # 1000 条 (西方, fast brute)
PATH_PASSWORDS_SSH_VPS_TOP100 = WORDLISTS_DIR / "passwords_ssh_vps_top100.txt"  # 100 条 (SSH/VPS 常见)

# 用户名字典 (通用, load_lines)
PATH_USERNAMES_PINYIN_TOP500 = WORDLISTS_DIR / "usernames_pinyin_top500.txt"  # 426 条 (拼音姓名)

# 端口字典 (load_ports)
PATH_PORTS_TOP30 = WORDLISTS_DIR / "ports_top30.txt"                          # 30 条 (高频)

# web 路径字典 (load_dirs)
PATH_DIRS_PHP = WORDLISTS_DIR / "dirs_php.txt"                              # 74001 条 (PHP, 大字典, opt-in)
PATH_DIRS_JSP = WORDLISTS_DIR / "dirs_jsp.txt"                              # 10275 条 (JSP/Action)
PATH_DIRS_CTF = WORDLISTS_DIR / "dirs_ctf.txt"                              # 199 条 (CTF/.git/.svn 等)
PATH_DIRS_API_TOP212 = WORDLISTS_DIR / "dirs_api_top212.txt"                # 211 条 (API 路径)

# User-Agent 字典 (load_lines)
PATH_USERAGENTS_CHROME_TOP842 = WORDLISTS_DIR / "useragents_chrome_top842.txt"  # 842 条 (Chrome)

# 子域名字典 (load_subdomains)
PATH_SUBDOMAINS_DNSPOD_TOP2000 = WORDLISTS_DIR / "subdomains_dnspod_top2000.txt"  # 1932 条

# MySQL 默认凭据 (TSV: user<TAB>pass, load_lines 后 split)
PATH_MYSQL_DEFAULT_CREDS = WORDLISTS_DIR / "mysql_default_creds.txt"        # 267 行
PATH_MYSQL_DEFAULT_USERS = WORDLISTS_DIR / "mysql_default_users.txt"        # 6 个
PATH_MYSQL_DEFAULT_PASSWD = WORDLISTS_DIR / "mysql_default_passwd.txt"      # 164 个

# SSH 默认凭据 (TSV: user<TAB>pass)
PATH_SSH_DEFAULT_CREDS = WORDLISTS_DIR / "ssh_default_creds.txt"            # 126 行
