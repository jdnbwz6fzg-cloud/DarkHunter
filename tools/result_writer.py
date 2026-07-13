#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : result_writer.py
@Author : 星澄河阮
@Time : 2026/6/24
@脚本说明 : 结果落盘 + 凭据遮蔽(所有 *_brute 工具共享,打破反向依赖)
"""
import logging
import os
import csv
import subprocess
import sys

logger = logging.getLogger(__name__)


def mask_credential(value, keep_full: bool = False):
    """遮蔽密码:保留首2+末1字符,中间用 ***,空/None 显示为 <empty>

    Args:
        value: 要遮蔽的字符串
        keep_full: True=不遮蔽原样返回(用于需保留完整信息二次处理的场景,如解析命中后
                   自动登入目标;默认 False 仍走遮蔽)
    """
    if keep_full:
        return value or "<empty>"
    if not value:
        return "<empty>"
    if len(value) <= 3:
        return "***"
    return f"{value[:2]}***{value[-1:]}"


def _tighten_windows_acl(filepath: str) -> None:
    """NTFS 上把文件 ACL 收紧为仅当前用户可修改(替代无效的 0o600 位)

    POSIX 走 os.open(..., 0o600) 已生效;Windows 上 os.open 的 mode 参数被
    静默忽略(0o600 等于 0o777 与默认无差),此处用 icacls 关掉继承并只授
    当前用户 M(Modify)。Modify 允许当前用户重命名/替换自己创建的敏感
    文件, 支持 Job JSON 的原子 ``replace`` 重写, 不扩大到其他用户可读。
    """
    principal = _current_windows_principal()
    if not principal:
        return
    # /inheritance:r 移除继承; /grant:r 替换匹配项; M 仅授予当前用户修改权限
    cmd = ["icacls", filepath, "/inheritance:r", "/grant:r", f"{principal}:(M)"]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            logger.debug(
                f"Windows ACL 收紧失败(NTFS 默认权限已生效): {result.stderr.strip() or result.stdout.strip()}"
            )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.debug(f"icacls 不可用: {e}")


def _current_windows_principal() -> str:
    """返回可传给 ``icacls /grant`` 的当前 Windows 主体.

    :return: 优先返回 ``*SID`` (避免中文用户名 codepage 乱码), 失败时回退用户名.
    """
    try:
        result = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            rows = list(csv.reader(result.stdout.splitlines()))
            if rows and len(rows[0]) >= 2 and rows[0][1].startswith("S-"):
                return "*" + rows[0][1]
    except (csv.Error, FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.debug(f"whoami SID 获取失败: {e}")
    return os.environ.get("USERNAME") or os.environ.get("USER") or ""


def tighten_file_permissions(filepath: str) -> None:
    """Tighten a sensitive output file to current-user read/write.

    :param filepath: Target file path whose permissions should be tightened.
    :return: None.
    :raises OSError: POSIX chmod errors are raised to callers that choose strict handling.
    """
    if sys.platform == "win32":
        _tighten_windows_acl(filepath)
        return
    os.chmod(filepath, 0o600)


def save_result(filepath, content):
    """追加保存结果。

    POSIX:  os.open(..., 0o600) 生效
    WinNT: os.open 的 mode 被忽略,改用 icacls 收紧 ACL 为仅当前用户

    落盘失败时先 logger.error 记录, 再 ``raise`` 抛出原始异常(不吞异常):
    各 scan_*/brute_* 调用方统一用 ``try: save_result(...) except OSError:
    sys.exit(1)`` 兜底, 据此返回 "1=落盘失败" 退出码。早期版本在此处吞掉
    FileNotFoundError/PermissionError 不重抛, 导致外层 except 永远接不到、
    用户拿到命中却静默 exit 0(2026-06-29 codereview H1/X1 修)。

    :param filepath: 目标文件路径
    :param content: 要追加写入的一行内容(自动补换行)
    :raises OSError: 落盘失败时(记录日志后)抛出, 由调用方决定退出码
    """
    try:
        # 首次创建时强制 0600(POSIX);Windows 忽略此参数,下方补 ACL 收紧
        fd = os.open(filepath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            with os.fdopen(fd, 'a', encoding='utf-8') as f:
                f.write(content + '\n')
        except Exception:
            os.close(fd)
            raise
        if sys.platform == "win32":
            _tighten_windows_acl(filepath)
    except FileNotFoundError:
        logger.error(f"路径无效: {filepath}")
        raise
    except PermissionError:
        logger.error(f"权限不足,无法写入 {filepath}")
        raise
    except Exception as e:
        logger.error(f"写入失败: {e}")
        raise
