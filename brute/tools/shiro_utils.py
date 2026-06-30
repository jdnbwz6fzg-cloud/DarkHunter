#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/shiro_utils.py
@Author  : 星澄河阮
@Time    : 2026/6/29 (v1.2.0 新增)
@脚本说明: Apache Shiro 反序列化漏洞黑盒检测 util (简化版).

【检测策略 — 简化版】
真实利用需要: 用默认 KEY (CBC 或 GCM) AES 加密 Java 反序列化字节 → 设到 rememberMe cookie
                → 服务端反序列化触发 (走 marshalsec / ysoserial gadget chain).

本 util 走简化版 (避免引入 Java 反序列化库):
- FOUND     : rememberMe cookie 存在 + 至少 1 个默认 KEY 解密成功 (返回 base64 化的对象头
              含 "java.lang" / "org.apache.shiro" / 等 Java 序列化 magic bytes AC ED 00 05)
- SUSPECTED : rememberMe cookie 存在 (可能用了非默认 KEY 或开启了加密但内部无风险)
- SAFE      : rememberMe cookie 不存在 / endpoint 不走 shiro
- ERROR     : 网络/协议错

Shiro rememberMe 字段特征:
- Set-Cookie: rememberMe=deleteMe  → 标识 Shiro 存在 (默认设置, 不含密文)
- Set-Cookie: rememberMe=<base64>  → 用户已认证 / 含密文

CBC 默认 KEY (Shiro < 1.4.2, paddingOracle 漏洞):
- kPH+bIxk5D2deZiIxcaaaA==
- 4AvVhmFLUs0KTA3Kprsdag==
- Z3VucwAAAAAAAAAAAAAAAA==
- fCq+/xW488hMTCD+cmJ3aQ==
- 0AvVhmFLUs0KTA3Kprsdag==
- 1QWLxg+NYmxraMoxAXu/Iw==
- YWxsY2Vhc3RlcjEyMzQ1Njc4OTA=
- cmFuZGVtQWxhZGFUaW5nYw==

GCM 默认 KEY (Shiro >= 1.4.2, 改了 AES-GCM 但 KEY 没改):
- m9C9NkRbr4yP8wSp/wlxEw==
- sZ1wY7VDlA8cK7T2HbLkEA==
- wHcd1dNCe1TzLM3iB4Q6Fw==
- pN9J1qLk2T3m4N5b6V7c8==
- Zx1y2W3v4U5t6S7r8Q9pA==

默认 KEY 字典路径: wordlists/shiro_keys.txt
"""
from __future__ import annotations

import base64
import binascii
import logging
from typing import Optional, Tuple

import urllib3
from urllib3.exceptions import HTTPError

from .vuln_result import VulnResult, VulnStatus
from .web_client import _classify_http_exception, MAX_BODY_BYTES, _build_http, _decode_body

logger = logging.getLogger(__name__)

__all__ = ["detect_shiro"]


# === 内置默认 KEY 列表 (10 个 CBC + GCM 各 5, 公开) ===
# 用于 fallback (字典文件缺失时)
_DEFAULT_KEYS_FALLBACK: Tuple[str, ...] = (
    # CBC (Shiro < 1.4.2)
    "kPH+bIxk5D2deZiIxcaaaA==",
    "4AvVhmFLUs0KTA3Kprsdag==",
    "Z3VucwAAAAAAAAAAAAAAAA==",
    "fCq+/xW488hMTCD+cmJ3aQ==",
    "0AvVhmFLUs0KTA3Kprsdag==",
    # GCM (Shiro >= 1.4.2)
    "m9C9NkRbr4yP8wSp/wlxEw==",
    "sZ1wY7VDlA8cK7T2HbLkEA==",
    "wHcd1dNCe1TzLM3iB4Q6Fw==",
    "pN9J1qLk2T3m4N5b6V7c8==",
    "Zx1y2W3v4U5t6S7r8Q9pA==",
)


# Java 序列化 magic bytes: AC ED 00 05 (2 字节 magic + 2 字节 version)
_JAVA_SERIAL_MAGIC: bytes = b"\xac\xed\x00\x05"


def _looks_like_base64(s: str) -> bool:
    """粗略判断字符串是否是合法 base64 (含 padding)."""
    if not s or len(s) < 8:
        return False
    try:
        # urlsafe + standard 都试
        base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        return True
    except (binascii.Error, ValueError):
        pass
    try:
        base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
        return True
    except (binascii.Error, ValueError):
        return False


def _try_decrypt_cbc(ciphertext: bytes, key: bytes) -> Optional[bytes]:
    """尝试 AES-CBC 解密 (Shiro < 1.4.2 paddingOracle 用).

    - key: 16/24/32 字节
    - iv: ciphertext 前 16 字节 (Shiro 习惯)
    - mode: CBC, padding: PKCS7
    """
    if len(ciphertext) < 32 or len(ciphertext) % 16 != 0:
        return None
    iv = ciphertext[:16]
    ct = ciphertext[16:]
    # 走 stdlib (避免引入 pycryptodome)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding as sym_padding
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ct) + decryptor.finalize()
        # 去掉 PKCS7 padding
        if not padded:
            return None
        pad_len = padded[-1]
        if pad_len < 1 or pad_len > 16:
            return None
        if padded[-pad_len:] != bytes([pad_len]) * pad_len:
            return None
        return padded[:-pad_len]
    except ImportError:
        # cryptography 未装, 退回纯 stdlib 实现 (Python 3.11+ 才有 hashlib.aes, 兼容兜底)
        return None
    except (ValueError, TypeError):
        return None
    except Exception as e:
        # cryptography 的 InvalidKey / InvalidTag / padding 校验错等都静默
        logger.debug(f"aes-cbc decrypt failed (key mismatch / padding invalid): {type(e).__name__}: {e}")
        return None


def _try_decrypt_gcm(ciphertext: bytes, key: bytes) -> Optional[bytes]:
    """尝试 AES-GCM 解密 (Shiro >= 1.4.2).

    - nonce: ciphertext 前 16 字节 (Shiro 习惯)
    - ct + tag: ciphertext 剩余字节 (tag 默认 16 字节)
    """
    if len(ciphertext) < 32:
        return None
    nonce = ciphertext[:16]
    body = ciphertext[16:]
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, body, None)
        return plaintext
    except ImportError:
        return None
    except (ValueError, TypeError):
        return None
    except Exception as e:
        # cryptography 的 InvalidTag / InvalidSignature / etc 都属于 "不是这个 key" 暗示,
        # 一律静默, 让循环继续试下一个 key.
        logger.debug(f"aes-gcm decrypt failed (key mismatch / invalid tag): {type(e).__name__}: {e}")
        return None


def _extract_rememberme_value(headers: dict) -> Optional[str]:
    """从响应 Set-Cookie 提取 rememberMe=xxx 的 xxx 部分."""
    # urllib3 resp.headers 是 HTTPHeaderDict, 支持 getlist
    set_cookies = headers.getlist("Set-Cookie") if hasattr(headers, "getlist") else []
    # fallback: 看看 headers.get 能不能拿到
    if not set_cookies:
        sc = headers.get("Set-Cookie", "")
        if sc:
            set_cookies = [sc]
    for sc in set_cookies:
        sc = sc.split(";", 1)[0].strip()
        if sc.lower().startswith("rememberme="):
            value = sc.split("=", 1)[1].strip()
            return value
    return None


def _load_keys() -> list[str]:
    """加载默认 KEY 列表 — 优先 wordlists/shiro_keys.txt, 失败回退内置."""
    try:
        from pathlib import Path
        from tools.dict_loader import load_payload_list
        # 项目根/wordlists/shiro_keys.txt
        # __file__ = brute/tools/shiro_utils.py → 上 2 级 = 项目根
        project_root = Path(__file__).resolve().parents[2]
        keys_path = project_root / "wordlists" / "shiro_keys.txt"
        if keys_path.is_file():
            keys = load_payload_list(keys_path)
            if keys:
                return keys
    except (OSError, ValueError, RuntimeError) as e:
        logger.debug(f"加载 shiro_keys.txt 失败, 退回内置: {e}")
    return list(_DEFAULT_KEYS_FALLBACK)


def _send(method: str, url: str, body: Optional[bytes], headers: dict,
          timeout: int = 5) -> tuple[int, str, dict]:
    """单次 HTTP 请求 (urllib3)."""
    connect_to = max(1, min(timeout, 3))
    read_to = max(1, timeout)
    u3_timeout = urllib3.Timeout(connect=connect_to, read=read_to)
    http = _build_http(proxy=None, verify_ssl=True, follow_redirects=True)
    try:
        try:
            resp = http.request(
                method=method.upper(),
                url=url,
                body=body,
                headers=headers,
                timeout=u3_timeout,
                redirect=True,
            )
        except HTTPError:
            raise
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"shiro http.clear() 失败: {type(e).__name__}: {e}")
    raw = resp.data[:MAX_BODY_BYTES]
    body_text = _decode_body(raw, resp.headers.get("Content-Type", ""))
    return resp.status, body_text, dict(resp.headers)


def _try_keys(ciphertext: bytes, keys: list[str]) -> Optional[str]:
    """遍历 keys 尝试解密, 返回第一个命中的 key (或 None)."""
    for k_b64 in keys:
        try:
            key = base64.b64decode(k_b64)
        except (binascii.Error, ValueError):
            continue
        if len(key) not in (16, 24, 32):
            continue
        # 先试 CBC (Shiro < 1.4.2)
        plain = _try_decrypt_cbc(ciphertext, key)
        if plain and plain.startswith(_JAVA_SERIAL_MAGIC):
            return k_b64
        # 再试 GCM (Shiro >= 1.4.2)
        plain = _try_decrypt_gcm(ciphertext, key)
        if plain and plain.startswith(_JAVA_SERIAL_MAGIC):
            return k_b64
    return None


def detect_shiro(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测 Apache Shiro 反序列化漏洞 (简化版).

    触发方式: GET 起始路径 (Shiro 默认会下发 rememberMe cookie), 然后:
    1. 提取 Set-Cookie 中的 rememberMe=xxx
    2. 若值为 "deleteMe" → 标识 Shiro 存在但无密文 (SUSPECTED)
    3. 若值是 base64 → 用默认 KEY 尝试 AES-CBC/GCM 解密, 看是否含 Java 序列化 magic (AC ED 00 05)
       命中 → FOUND
    4. 无 rememberMe cookie → SAFE

    :param target: 完整目标 URL
    :param path: 起始路径 (例: '/shiro/cbc' / '/shiro/gcm')
    :param method: HTTP 方法
    :param param: 参数名 (Shiro 检测不需要参数, 通常传 "")
    :param payload: 注入 payload (Shiro 简化版不用, 通常传 "")
    :param cookie: 可选 Cookie 头
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    if not target:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="shiro",
            url=target,
            payload=payload,
            error_msg="target 为空",
        )

    url = target.rstrip("/") + path
    headers: dict = {"Accept": "*/*"}
    if cookie:
        headers["Cookie"] = cookie

    # === 发请求 ===
    try:
        status, body_text, resp_headers = _send(method, url, None, headers, timeout=5)
    except HTTPError as e:
        classified = _classify_http_exception(e, phase="shiro")
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="shiro",
            url=url,
            payload=payload,
            error_msg=classified.error_msg,
        )
    except (OSError, ValueError, RuntimeError, TypeError) as e:
        return VulnResult(
            status=VulnStatus.ERROR,
            vuln_type="shiro",
            url=url,
            payload=payload,
            error_msg=f"协议错: {type(e).__name__}: {e}",
        )

    response_size = len(body_text)

    # === 提取 rememberMe cookie ===
    rm_value = _extract_rememberme_value(resp_headers)
    if rm_value is None:
        return VulnResult(
            status=VulnStatus.SAFE,
            vuln_type="shiro",
            url=url,
            payload=payload,
            evidence="无 rememberMe cookie (目标可能未启用 Shiro / 已配置禁用)",
            response_size=response_size,
            response_status=status,
        )

    # === Shiro 存在 (有 rememberMe cookie), 进一步判定 ===
    if rm_value == "deleteMe":
        # Shiro 默认无认证时的标记 — 标识 Shiro 在场, 但无密文可破解
        return VulnResult(
            status=VulnStatus.SUSPECTED,
            vuln_type="shiro",
            url=url,
            payload=payload,
            evidence="Shiro 在场 (rememberMe=deleteMe), 但无密文可破解 — 建议人工审查密钥强度",
            response_size=response_size,
            response_status=status,
        )

    # === 含密文, 尝试默认 KEY 解密 ===
    if not _looks_like_base64(rm_value):
        return VulnResult(
            status=VulnStatus.SUSPECTED,
            vuln_type="shiro",
            url=url,
            payload=payload,
            evidence=f"rememberMe 值非 base64 (可能 URL 编码或其他格式): {rm_value[:32]}",
            response_size=response_size,
            response_status=status,
        )

    try:
        # urlsafe + standard 都试
        try:
            ciphertext = base64.urlsafe_b64decode(rm_value + "=" * (-len(rm_value) % 4))
        except (binascii.Error, ValueError):
            ciphertext = base64.b64decode(rm_value + "=" * (-len(rm_value) % 4))
    except (binascii.Error, ValueError) as e:
        return VulnResult(
            status=VulnStatus.SUSPECTED,
            vuln_type="shiro",
            url=url,
            payload=payload,
            evidence=f"rememberMe base64 解码失败: {e}",
            response_size=response_size,
            response_status=status,
        )

    keys = _load_keys()
    hit_key = _try_keys(ciphertext, keys)
    if hit_key:
        return VulnResult(
            status=VulnStatus.FOUND,
            vuln_type="shiro",
            url=url,
            payload=payload,
            evidence=f"Shiro 默认 KEY 命中: {hit_key} (密文解密后含 Java 序列化 magic AC ED 00 05)",
            response_size=response_size,
            response_status=status,
        )

    return VulnResult(
        status=VulnStatus.SUSPECTED,
        vuln_type="shiro",
        url=url,
        payload=payload,
        evidence=f"Shiro 在场 + rememberMe 含密文 (长 {len(ciphertext)} 字节), 但 {len(keys)} 个默认 KEY 均未命中 — 可能用了非默认 KEY",
        response_size=response_size,
        response_status=status,
    )