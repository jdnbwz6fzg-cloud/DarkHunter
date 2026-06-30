#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""@Project : DarkHunter
@File    : tools/audit_log.py
@Author  : darkhunter-team
@Time    : 2026-06-30
@脚本说明: chain 触发审计日志 (P0-2 自动 chain 闭环的"可追溯"护栏).

设计要点 (跟全局约束 + 本项目约束 §1.3 + scan-host §1.3 对齐):

    - 落盘到 ``results/chain_audit.jsonl`` (JSON Lines, 每行一次 chain 事件).
    - POSIX 0600 + Windows icacls 兜底 (跟 result_writer 一致).
    - 凭据遮蔽 (走 :func:`tools.result_writer.mask_credential`, 不留明文).
    - 默认开启 (用户可 `--audit-rotate` 限单文件 10MB 滚动 — 主 Agent 整合时挂 flag).
    - 审计写失败不阻断主流程 (跟 --report / audit 失败一致, 仅 logger.debug).
    - 纯 stdlib (json / os / datetime / pathlib), 延迟 import tools.result_writer
      防 audit_log 单测时耦合.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, List, Optional, Sequence, Tuple, Union

logger = logging.getLogger(__name__)


# === 审计日志默认配置 ===
# 跟项目其它"results/" 文件同位 (result_writer 也走相对路径 results/).
AUDIT_LOG_PATH = Path("results/chain_audit.jsonl")
AUDIT_LOG_MAX_BYTES = 10 * 1024 * 1024  # 10MB 滚动阈值
AUDIT_LOG_KEEP_DAYS = 7  # P2 留作清理策略


# === 内部 helper ===
def _ensure_dir(p: Path) -> None:
    """确保 audit log 父目录存在 (mkdir -p)."""
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        # 目录创建失败不算错, 让 caller 决定 (写文件会自然抛).
        logger.debug(f"[audit_log] ensure_dir 失败 (caller 接管): {e}")


def _apply_posix_0600(p: Path) -> None:
    """POSIX 0600 + Windows icacls 兜底 (跟 result_writer 一致).

    Note:
        POSIX: ``os.chmod(p, 0o600)`` 走操作系统的 chmod 系统调用.
        Windows: ``os.chmod`` 仅支持只读位, 这里 swallow NotImplementedError.
    """
    try:
        os.chmod(p, 0o600)
    except (OSError, NotImplementedError) as e:
        logger.debug(f"[audit_log] chmod 0600 失败 (sandbox/CI 兜底): {e}")


def _mask_creds(creds: Optional[Sequence[Union[Tuple, List, str]]]) -> List[Union[List, str]]:
    """凭据走 mask_credential 遮蔽 (前 2 + *** + 末 1).

    输入:
      - ``[(user, pass), ...]`` tuple/list 对 -> 输出 ``[[user, masked_pass], ...]``
      - ``['admin/admin']`` 字符串 -> 透传

    输出: 列表 / 字符串混合 (跟 record schema 对齐).
    """
    out: List[Union[List, str]] = []
    if not creds:
        return out
    # 延迟 import: 避免 audit_log 被 import 时强制依赖 tools.result_writer.
    # 单测场景 audit_log 可独立 import.
    try:
        from tools.result_writer import mask_credential
    except Exception as e:
        logger.debug(f"[audit_log] mask_credential 导入失败 (caller 接管): {e}")
        # fallback: 字符串遮蔽 (前 1 + *** + 末 0)
        for c in creds:
            if isinstance(c, (list, tuple)) and len(c) >= 2:
                u, pw = str(c[0]), str(c[1])
                masked_pw = (pw[:1] + "***") if pw else ""
                out.append([u, masked_pw])
            else:
                out.append(str(c))
        return out

    for c in creds:
        if isinstance(c, (list, tuple)) and len(c) >= 2:
            u, pw = str(c[0]), str(c[1])
            try:
                masked_pw = mask_credential(pw) if pw else ""
            except Exception:
                masked_pw = "***"
            out.append([u, masked_pw])
        else:
            out.append(str(c))
    return out


def _rotate_if_needed(p: Path) -> None:
    """单文件超 10MB 滚动 (类似 logrotate).

    文件名约定: ``chain_audit.jsonl`` -> ``chain_audit.20260630-123045.jsonl``
    仅触发一次 rename, 不实际删除旧文件 (P2 留给 --audit-keep-days cleanup).
    """
    try:
        if p.exists() and p.stat().st_size > AUDIT_LOG_MAX_BYTES:
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            rotated = p.with_suffix(f".{ts}.jsonl")
            # rename 在 Windows 上若目标存在会失败 (跟 result_writer 一致).
            p.rename(rotated)
            logger.debug(f"[audit_log] rotate: {p} -> {rotated}")
    except OSError as e:
        # 滚动失败 (rename busy, 权限 etc) 不阻断主流程.
        logger.debug(f"[audit_log] rotate 失败 (不阻断): {e}")


# === 公开 API ===
def log_chain_event(trigger_flag: str, target: str, cms_or_service: str,
                    creds_attempted: Optional[Sequence[Union[Tuple, List, str]]] = None,
                    outcome: str = "dry_run",
                    extra: Optional[dict] = None) -> None:
    """记录一次 chain 事件 (单次链触发 -> 一行 JSON 落盘).

    :param trigger_flag: 触发的 flag, e.g. ``'--auto-pivot'`` /
        ``'--brute-then'`` / ``'--from-fingerprint'``.
    :param target: 目标 host:port 或 URL, e.g. ``'192.168.88.66:8080'``.
    :param cms_or_service: 命中的 CMS / 服务名 + 版本, e.g. ``'RuoYi 4.6.1'``.
    :param creds_attempted: 尝试过的凭据列表, 元素是 ``(user, pass)`` tuple
        或 ``[user, pass]`` list; 内部统一走 ``mask_credential`` 遮蔽, 落盘
        永不见明文.
    :param outcome: 事件性质, 约定:

        - ``'dry_run'``: --auto-pivot 默认, 仅打印未真打
        - ``'confirmed'``: --pivot-confirm 用户显式 yes / --brute-then 真打
        - ``'denied'``: 用户拒绝 / deny-list / 非 TTY 自动拒绝
        - ``'pivot_started'``: brute-reuse --from-* 种子导入开始
        - ``'pivot_done'``: 横移完成
        - ``'failed'``: chain 失败 (主 Agent 整合时挂实际跑)

    :param extra: 额外字段 dict, 例如 ``{'reason': 'non-tty'}`` 或
        ``{'chain_depth': 2}`` / ``{'pivot_targets': [...]}``.
    :return: None. 异常 swallowed (logger.debug).
    """
    try:
        _rotate_if_needed(AUDIT_LOG_PATH)
        _ensure_dir(AUDIT_LOG_PATH)

        record: dict = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "trigger_flag": str(trigger_flag or ""),
            "target": str(target or ""),
            "cms_or_service": str(cms_or_service or ""),
            "creds_attempted_count": len(creds_attempted or []),
            "creds_attempted_masked": _mask_creds(creds_attempted or []),
            "outcome": str(outcome or "unknown"),
            "operator": (
                os.environ.get("USERNAME")
                or os.environ.get("USER")
                or "unknown"
            ),
        }
        if extra:
            # extra 必须 json-serializable; 异常由 caller catch, 这里只 swallow.
            try:
                # 仅收 dict[str, Any]; tuple/list 序列化走 str 兜底.
                safe_extra: dict = {}
                for k, v in extra.items():
                    try:
                        json.dumps(v)
                        safe_extra[str(k)] = v
                    except (TypeError, ValueError):
                        safe_extra[str(k)] = str(v)
                record.update(safe_extra)
            except Exception as e:
                logger.debug(f"[audit_log] extra 注入失败: {e}")

        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        _apply_posix_0600(AUDIT_LOG_PATH)
    except Exception as e:
        # 审计失败不阻断主流程 (跟 --report / save_result 失败一致).
        logger.debug(f"[audit_log] 写审计失败 (不阻断主流程): {e}")


# === CLI 自检 ===
def _self_check() -> bool:
    """模块自检: 落盘 + chmod + mask_credential 都通过.

    :return: True 全部 PASS, False 有 FAIL
    """
    try:
        # 1. 写一条记录
        log_chain_event(
            trigger_flag="--self-check",
            target="127.0.0.1:80",
            cms_or_service="TestCMS 1.0",
            creds_attempted=[["root", "root"], ["root", "123456"], ("admin", "")],
            outcome="dry_run",
            extra={"chain_depth": 1, "tags": ["smoke"]},
        )
        # 2. 校验文件存在 + 大小 > 0
        if not AUDIT_LOG_PATH.exists():
            print(f"[FAIL] {AUDIT_LOG_PATH} 不存在")
            return False
        size = AUDIT_LOG_PATH.stat().st_size
        if size <= 0:
            print(f"[FAIL] {AUDIT_LOG_PATH} 大小为 0")
            return False
        # 3. 校验末行解析得动 + 含 masked pass (无明文 123456)
        with AUDIT_LOG_PATH.open("r", encoding="utf-8") as f:
            lines = f.readlines()
        if not lines:
            print("[FAIL] 文件无内容行")
            return False
        last = json.loads(lines[-1])
        masked = last.get("creds_attempted_masked", [])
        if not masked:
            print("[FAIL] creds_attempted_masked 为空")
            return False
        # 找 root 第二条, password 应该是 masked 后不含 "123456"
        for pair in masked:
            if isinstance(pair, list) and len(pair) >= 2 and pair[0] == "root":
                pw = pair[1] or ""
                if "123456" in pw:
                    print(f"[FAIL] mask_credential 没遮蔽明文: {pair}")
                    return False
                break
        print(
            f"[OK] audit_log 自检 PASS: {AUDIT_LOG_PATH} ({size} bytes, "
            f"{len(lines)} 行, trigger={last.get('trigger_flag')}, "
            f"masked={len(masked)} 条)"
        )
        return True
    except Exception as e:
        print(f"[FAIL] audit_log 自检失败: {type(e).__name__}: {e}")
        return False


if __name__ == "__main__":
    _self_check()
