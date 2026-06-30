#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : brute/tools/credential_pool.py
@脚本说明: 凭据池 — 凭据横移 (brute-reuse) 的输入解析与落盘文件加载.

设计要点:
1. 2 种输入格式:
   - 命令行: --cred user:pass[:source] (action="append" 多次传)
   - 落盘文件: result_writer 落盘的 hit 行 (4 种历史格式兼容)
2. 严格 P3.1 (跨 Python 兼容): from __future__ import annotations + Union/Optional
   (不引入 PEP 604 的 X | Y)
3. 全 stdlib, 不引第三方依赖 (本项目 §2.2)
4. 文件不存在 → raise FileNotFoundError 让 CLI 报清晰错误
5. 错误格式跳过 + logger.debug, 不抛 (跟落盘文件的脏行兼容)
6. 凭据去重用 dict.fromkeys 保序 (输入顺序 = 横移尝试顺序)
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import List, Optional

logger = logging.getLogger(__name__)


@dataclass
class Credential:
    """单个凭据 (username + password + 来源标签)."""
    username: str
    password: str
    source: str          # 来源标签: "cli" / "from-hit:found.txt" / 任意
    src_line: int        # 来源行号 (调试用; CLI 模式时为 0)


# 宽松匹配落盘文件 (4 种历史输出 + 各种 1-shot 落盘格式):
#   "[+] 192.168.88.66:3306 存在弱口令! 用户名: root | 密码: 666888"  (mysql_brute 原始)
#   "192.168.88.66 root:***d"                                          (result_writer 简化)
#   "192.168.88.66:22 ssh hit user:***d"                               (ssh_brute 原始)
#   "用户名:admin 密码:admin"                                          (result_writer 一行)
_USER_RE = re.compile(r"(?:user(?:name)?|用户名|账号|account)\s*[:=]\s*(\S+)", re.IGNORECASE)
_PASS_RE = re.compile(r"(?:pass(?:word)?|密码|口令|pwd)\s*[:=]\s*(\S+)", re.IGNORECASE)

# L1 (PLAUSIBLE → 修): 检测 password 是否已被 mask_credential 遮蔽 (前 0-3 任意字符 +
# 至少 1 个 '*' + 后 0-3 任意字符, 全部 '*' 不算 — 必须有非 '*' 字符)。
# 命中 → 抛 MaskedCredentialError, brute-reuse 横移跳过 (避免拿 "66***8" 当真密码去投)。
_MASKED_PASSWORD_RE = re.compile(r"^[^*]{0,3}\*+[^*]{0,3}$")


class MaskedCredentialError(ValueError):
    """凭据文件中 password 字段已被 mask_credential 遮蔽 (前 2 + *** + 末 1 格式).

    P2-L1 修复 (2026-06-29 brute codereview):
    brute-reuse 横移 (--from-hit) 时, 如果落盘文件中的密码已被遮蔽 (例如 "66***8"),
    把它当真实密码去投其它协议必然失败 — 既无意义消耗, 又干扰结果计数。

    当前默认行为 (load_creds_from_file): 行内检测 → logger.warning + continue,
    不抛 (跟"错误格式跳过 + logger.debug" 风格对齐, 避免一行 mask 污染后续凭据)。

    该 exception 类作为公开 API 保留, 供未来 --strict-mask 严格模式或 caller 自定义
    校验逻辑复用 (例如 web 平台希望直接 raise 中断)。
    """


def parse_cred_args(cred_args: Optional[List[str]]) -> List[Credential]:
    """解析 --cred 参数列表, 格式 "user:pass" 或 "user:pass:source".

    :param cred_args: 命令行 --cred 参数列表, 每个元素是 "user:pass[:source]"
                      None / 空列表 → 返回空列表.
    :return: Credential 列表 (去重保序).
    :raises ValueError: 单条格式错 (缺 : 或 username/password 为空).
    """
    if not cred_args:
        return []
    creds: List[Credential] = []
    for idx, item in enumerate(cred_args):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"--cred 第 {idx + 1} 条为空或非字符串")
        parts = item.split(":")
        if len(parts) < 2:
            raise ValueError(
                f"--cred 格式错 (需 user:pass[:source], 收到 {item!r})"
            )
        username = parts[0].strip()
        password = parts[1]
        source = ":".join(parts[2:]).strip() if len(parts) > 2 else "cli"
        if not username:
            raise ValueError(f"--cred 第 {idx + 1} 条 username 为空: {item!r}")
        if password is None:
            raise ValueError(f"--cred 第 {idx + 1} 条 password 缺失: {item!r}")
        creds.append(Credential(
            username=username,
            password=password,
            source=source or "cli",
            src_line=0,
        ))
    return _dedup_creds(creds)


def load_creds_from_file(filepath: str) -> List[Credential]:
    """从 result_writer 落盘文件加载凭据.

    兼容多种历史输出格式 (正则宽松匹配):
    - "192.168.88.66:3306 存在弱口令! 用户名: root | 密码: 666888"   (mysql_brute 原始)
    - "192.168.88.66:22 用户名:root 密码:***d"                          (result_writer 保存)
    - "192.168.88.66:22 ssh hit user:***d"                              (ssh_brute 原始)
    - 任何含 user/用户名 + pass/密码 键值对的行
    错误格式行 (无 user 或 pass) 跳过 + logger.debug, 不抛.

    :param filepath: 落盘文件路径.
    :return: Credential 列表 (去重保序).
    :raises FileNotFoundError: 文件不存在.
    """
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"凭据文件不存在: {filepath}")
    creds: List[Credential] = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\r\n")
            if not line.strip():
                continue
            # 跳过注释行
            if line.lstrip().startswith("#"):
                continue
            user_match = _USER_RE.search(line)
            pass_match = _PASS_RE.search(line)
            if not user_match or not pass_match:
                logger.debug(
                    f"skip malformed line {lineno}: {line[:80]}"
                )
                continue
            username = user_match.group(1).strip()
            password = pass_match.group(1).strip()
            # P2-L1 (PLAUSIBLE → 修, 2026-06-29 brute codereview):
            # 若 password 已被 mask_credential 处理 (前 2 + *** + 末 1, 例 "66***8"),
            # 横移必然失败 (拿遮蔽串投协议 → DENIED, 干扰结果 + 浪费连接)。
            # 行内跳过 + logger.warning, 不抛 — 跟现有"错误格式跳过 + logger.debug"风格对齐,
            # 保证一行 mask 不会污染后续凭据加载。
            if _is_masked_password(password):
                logger.warning(
                    f"已 mask 凭据 {username!r} 跳过 brute-reuse 横移 "
                    f"(line {lineno}, password={password!r})"
                )
                continue
            if not username:
                continue
            creds.append(Credential(
                username=username,
                password=password,
                source=f"from-hit:{os.path.basename(filepath)}",
                src_line=lineno,
            ))
    return _dedup_creds(creds)


def _is_masked_password(s: str) -> bool:
    """判断字符串是否已是 mask_credential 格式 (前 2 + *** + 末 1).

    本项目 §2.4 / tools/result_writer.mask_credential 规则:
    - len <= 3 → 全 "***"
    - 否则 → f"{value[:2]}***{value[-1:]}"

    横移 (brute-reuse) 不接受已 mask 的凭据 (命中必失败)。判定:
    - 全 *** 不算 (没保留首末特征, 短密码遮蔽特例) — 仍当作有效空/短密码尝试.
    - 含 1+ 个 '*' 且前后各 0-3 非 '*' 字符 → 判定为 mask.

    :param s: password 字符串.
    :return: True = 已被 mask_credential 处理.
    """
    if not isinstance(s, str) or not s:
        return False
    if "*" not in s:
        return False
    # 全 '*' 不算 (mask_credential len<=3 分支)
    if set(s) == {"*"}:
        return False
    return bool(_MASKED_PASSWORD_RE.match(s))


def _dedup_creds(creds: List[Credential]) -> List[Credential]:
    """按 (username, password, source) 去重保序.

    dict.fromkeys 需 hashable key, Credential 是 dataclass (默认 eq=True),
    但为安全起见显式 tuple-key.
    """
    seen = set()
    out: List[Credential] = []
    for c in creds:
        k = (c.username, c.password, c.source)
        if k in seen:
            continue
        seen.add(k)
        out.append(c)
    return out