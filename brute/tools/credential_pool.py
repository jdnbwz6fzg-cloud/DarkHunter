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
            # result_writer 保存的简化格式密码已是 mask_credential (含 ***),
            # 横移时不重复遮蔽 (mask_credential 输入是 mask 也只是 mask); 但保留原样,
            # 横移时仍按原密码字段调用 try_*_login — 若用户明确给了 mask, 会失败,
            # 这属于"用户传错"范畴, 我们不打 unmask 试图恢复.
            if not username:
                continue
            creds.append(Credential(
                username=username,
                password=password,
                source=f"from-hit:{os.path.basename(filepath)}",
                src_line=lineno,
            ))
    return _dedup_creds(creds)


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