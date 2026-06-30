#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : DarkHunter
@File    : brute/tools/crypto_utils.py
@Author  : 星澄河阮 (agent-misc)
@Time    : 2026/6/29
@脚本说明:
v1.2.0 web-vuln-scan / crypto_utils.py — 前端加密表单绕过检测 (VulnResult 4 态)。

核心逻辑 (简化版, 不实际执行 JS 加密):
1. 抓取页面 HTML/JS
2. 用内置 ~28 条关键字字典 (CryptoJS / JSEncrypt / Forge / Web Crypto API 等) 正则匹配
3. 命中 → SUSPECTED (有加密, 但还没证明绕过)
4. 提取 key / 加密参数 (简化版: 用 regex 抓疑似密钥, 不实际加密)
5. 不实际发送加密 payload — 真实加密绕过需要 JS 执行环境 (Selenium / Playwright / Node.js),
   留作 v2 升级, 当前版本只做"加密库检测"

⚠️ 简化版实现选择 (与任务要求对齐):
- 不执行 JS (避免引入 Selenium / Node.js 等重型依赖)
- 只检测加密库存在 → SUSPECTED
- 实际绕过验证 (用提取的 key 加密 payload 重发) 需要 v2 升级

Vulinbox 验证:
- /crypto/challenge-api-docs → 200 + 含 CryptoJS → SUSPECTED
- /crypto/js/lib/aes/cbc → 200 + 含 CryptoJS → SUSPECTED
- /crypto/js/lib/aes/ecb/sqli → 200 + 含 CryptoJS → SUSPECTED
"""
from __future__ import annotations

import logging
import re
from typing import Optional

import urllib3
from urllib3.exceptions import HTTPError, MaxRetryError, ProxyError
from urllib3.exceptions import TimeoutError as U3Timeout
from urllib3.exceptions import (
    NewConnectionError, ConnectTimeoutError, ReadTimeoutError,
    SSLError, LocationValueError, LocationParseError,
)
from urllib3.util.retry import Retry

from .vuln_result import VulnResult, VulnStatus

logger = logging.getLogger(__name__)

__all__ = ["detect_crypto_form"]


# === 加密库关键字字典 (28 条, 覆盖 6 大类) ===
# === CryptoJS (最常见 — CryptoJS.AES.encrypt / CryptoJS.MD5 / CryptoJS.SHA256) ===
_CRYPTOJS_PATTERNS: tuple[str, ...] = (
    r"CryptoJS\.AES\.encrypt\s*\(",
    r"CryptoJS\.DES\.encrypt\s*\(",
    r"CryptoJS\.RC4\.encrypt\s*\(",
    r"CryptoJS\.TripleDES\.encrypt\s*\(",
    r"CryptoJS\.MD5\s*\(",
    r"CryptoJS\.SHA1\s*\(",
    r"CryptoJS\.SHA256\s*\(",
    r"CryptoJS\.SHA512\s*\(",
    r"CryptoJS\.HmacSHA256\s*\(",
    r"CryptoJS\.HmacMD5\s*\(",
    r"CryptoJS\.lib\.WordArray\.random\s*\(",
    r"CryptoJS\.enc\.Hex\.parse\s*\(",
    r"CryptoJS\.enc\.Base64\.parse\s*\(",
    r"CryptoJS\.enc\.Utf8\.parse\s*\(",
)

# === jsencrypt / JSEncrypt (RSA 前端加密) ===
_JSENCRYPT_PATTERNS: tuple[str, ...] = (
    r"new\s+JSEncrypt\s*\(",
    r"JSEncrypt\.prototype\.encrypt",
    r"\.setPublicKey\s*\(",
    r"RSA\.encrypt\s*\(",
)

# === Forge (Node.js + 浏览器通用, RSA/AES/TLS) ===
_FORGE_PATTERNS: tuple[str, ...] = (
    r"forge\.pki\.rsa\.encrypt\s*\(",
    r"forge\.pki\.publicKeyFromPem\s*\(",
    r"forge\.cipher\.createCipher\s*\(",
    r"forge\.md\.algorithm\.create\s*\(",
)

# === Web Crypto API (浏览器原生) ===
_WEBCRYPTO_PATTERNS: tuple[str, ...] = (
    r"window\.crypto\.subtle\.encrypt\s*\(",
    r"crypto\.subtle\.encrypt\s*\(",
    r"crypto\.subtle\.decrypt\s*\(",
    r"crypto\.subtle\.sign\s*\(",
    r"crypto\.subtle\.verify\s*\(",
    r"crypto\.subtle\.digest\s*\(",
    r"crypto\.subtle\.generateKey\s*\(",
)

# === SJCL (Stanford JavaScript Crypto Library) ===
_SJCL_PATTERNS: tuple[str, ...] = (
    r"sjcl\.encrypt\s*\(",
    r"sjcl\.decrypt\s*\(",
    r"sjcl\.hash\.sha256\s*\(",
)

# === SM2/SM3/SM4 国密 (政务 / 金融场景) ===
_SM_PATTERNS: tuple[str, ...] = (
    r"sm2\.doEncrypt\s*\(",
    r"sm3\.hash\s*\(",
    r"sm4\.encrypt\s*\(",
)

# === 全部加密库关键字 (按类别) ===
_ALL_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("CryptoJS", _CRYPTOJS_PATTERNS),
    ("JSEncrypt", _JSENCRYPT_PATTERNS),
    ("Forge", _FORGE_PATTERNS),
    ("Web Crypto API", _WEBCRYPTO_PATTERNS),
    ("SJCL", _SJCL_PATTERNS),
    ("SM 国密", _SM_PATTERNS),
)

# === 硬编码密钥特征 (简化版 — 抓疑似 key 不实际加密) ===
_KEY_PATTERNS: tuple[str, ...] = (
    # RSA 公钥 (PEM 格式)
    r"-----BEGIN PUBLIC KEY-----",
    r"-----BEGIN RSA PUBLIC KEY-----",
    # hex 编码的 key (128/256 bit AES key)
    r"(?:key|KEY)\s*[:=]\s*[\"']([0-9a-fA-F]{16,64})[\"']",
    r"(?:secretKey|SECRET_KEY|secret_key)\s*[:=]\s*[\"']([0-9a-fA-F]{16,64})[\"']",
    # base64 编码的 key
    r"(?:key|KEY)\s*[:=]\s*[\"']([A-Za-z0-9+/=]{16,})[\"']",
)


# === 启发式 body 解码 ===
_FALLBACK_ENCODINGS: tuple[str, ...] = ("utf-8", "gbk", "gb18030", "big5")
_CONTENT_TYPE_CHARSET = re.compile(r"charset\s*=\s*[\"']?([^\"';;\s]+)", re.IGNORECASE)


def _decode_body_simple(raw: bytes, content_type: str = "") -> str:
    """启发式编码探测 (简化版, 复用其他工具的同名函数)."""
    if not raw:
        return ""
    if content_type:
        m = _CONTENT_TYPE_CHARSET.search(content_type)
        if m:
            declared = m.group(1).strip().lower()
            if declared in _FALLBACK_ENCODINGS or declared in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                try:
                    return raw.decode(declared)
                except (UnicodeDecodeError, LookupError):
                    pass
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for enc in _FALLBACK_ENCODINGS[1:]:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _classify_http_exception(exc: BaseException, phase: str) -> VulnResult:
    """urllib3 异常 → VulnResult (ERROR)."""
    if isinstance(exc, MaxRetryError):
        cause = exc.reason
        return VulnResult(
            status=VulnStatus.ERROR,
            error_msg=f"{phase} 重试失败: {type(cause).__name__}: {cause}",
        )
    if isinstance(exc, (U3Timeout, ConnectTimeoutError, ReadTimeoutError,
                        NewConnectionError, ProxyError)):
        return VulnResult(
            status=VulnStatus.ERROR,
            error_msg=f"{phase} 网络错: {type(exc).__name__}: {exc}",
        )
    if isinstance(exc, (SSLError, LocationValueError, LocationParseError)):
        return VulnResult(
            status=VulnStatus.ERROR,
            error_msg=f"{phase} 协议错: {type(exc).__name__}: {exc}",
        )
    return VulnResult(
        status=VulnStatus.ERROR,
        error_msg=f"{phase} 请求异常: {type(exc).__name__}: {exc}",
    )


def _scan_for_crypto_libs(body_text: str) -> tuple[list[str], Optional[str]]:
    """扫描 body (HTML+JS) 命中加密库关键字.

    :param body_text: 完整页面响应 (含 <script> 标签)
    :return: (命中的库类别列表, evidence 描述)
    """
    if not body_text:
        return [], None

    matched_cats: list[str] = []
    matched_patterns: list[str] = []

    for cat_name, patterns in _ALL_PATTERNS:
        for pat in patterns:
            try:
                if re.search(pat, body_text):
                    if cat_name not in matched_cats:
                        matched_cats.append(cat_name)
                    matched_patterns.append(pat)
                    break  # 一类命中一条即可, 避免重复
            except re.error:
                continue

    if not matched_cats:
        return [], None

    # 简化 evidence: 列命中的库类别
    cats_str = " / ".join(matched_cats)
    evidence = f"页面检测到加密库: {cats_str} (共 {len(matched_patterns)} 条 API 命中)"
    return matched_cats, evidence


def _scan_for_hardcoded_keys(body_text: str) -> list[str]:
    """扫描硬编码 key (简化版 — 不实际加密, 仅报告)."""
    if not body_text:
        return []
    found: list[str] = []
    for pat in _KEY_PATTERNS:
        for m in re.finditer(pat, body_text):
            if pat.startswith(r"-----BEGIN"):
                # PEM 格式: 取前 30 字符作为证据
                found.append(f"PEM key detected ({m.group(0)[:30]}...)")
            elif m.groups():
                found.append(f"key pattern ({m.group(0)[:60]})")
            else:
                found.append(f"key marker ({m.group(0)[:60]})")
    return found


def detect_crypto_form(
    target: str,
    path: str,
    method: str,
    param: str,
    payload: str,
    cookie: str = "",
) -> VulnResult:
    """黑盒检测前端加密表单漏洞 (简化版).

    抓取页面 → 检测加密库关键字 → 命中 → SUSPECTED.
    不实际执行 JS 加密 (避免引入 Selenium / Node.js 等重型依赖).
    真实加密绕过 (用 key 重加密 payload) 需要 v2 升级.

    :param target: 完整目标 URL (例: 'http://127.0.0.1:9909')
    :param path: 起始路径 (例: '/crypto/js/lib/aes/cbc')
    :param method: HTTP 方法 — 推荐 'GET' (抓页面用)
    :param param: 参数名 — 当前未使用
    :param payload: 注入 payload — 当前未使用
    :param cookie: 可选 Cookie 头
    :return: VulnResult (FOUND/SUSPECTED/SAFE/ERROR)
    """
    method_u = method.upper() if method else "GET"
    if method_u not in ("GET", "HEAD", "POST"):
        method_u = "GET"

    headers: dict[str, str] = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    if cookie:
        headers["Cookie"] = cookie

    timeout = 10
    retries = Retry(total=0, redirect=True)
    cert_reqs = "CERT_NONE"

    http = urllib3.PoolManager(cert_reqs=cert_reqs, retries=retries)
    try:
        try:
            url = target.rstrip("/") + (path if path.startswith("/") else "/" + path)
            resp = http.request(
                method=method_u,
                url=url,
                headers=headers,
                timeout=urllib3.Timeout(connect=3, read=timeout),
                redirect=True,
            )

            status = resp.status
            raw = (resp.data or b"")[: 1 * 1024 * 1024]
            body_text = _decode_body_simple(raw, resp.headers.get("Content-Type", ""))

            if not (200 <= status < 400):
                return VulnResult(
                    status=VulnStatus.SAFE,
                    vuln_type="crypto",
                    url=url,
                    payload="",
                    evidence=f"页面响应 {status}, 无加密库可检测",
                    response_size=len(raw),
                    response_status=status,
                )

            # === 扫描加密库 ===
            matched_cats, crypto_evidence = _scan_for_crypto_libs(body_text)
            if not matched_cats:
                return VulnResult(
                    status=VulnStatus.SAFE,
                    vuln_type="crypto",
                    url=url,
                    payload="",
                    evidence=f"页面未检测到已知加密库关键字 (CryptoJS/JSEncrypt/Forge/Web Crypto/SJCL/SM)",
                    response_size=len(raw),
                    response_status=status,
                )

            # === 简化版: 命中加密库 → SUSPECTED ===
            # v2 升级点: 提取 key + 用 JSEncrypt / CryptoJS 在服务端加密 payload + 重发,
            # 才能从 SUSPECTED 升级到 FOUND。当前不做实际加密。
            keys = _scan_for_hardcoded_keys(body_text)

            extra = ""
            if keys:
                extra = f"; 额外检测到 {len(keys)} 处疑似硬编码 key"

            return VulnResult(
                status=VulnStatus.SUSPECTED,
                vuln_type="crypto",
                url=url,
                payload=" / ".join(matched_cats),
                evidence=f"{crypto_evidence}{extra} (v1 简化版, 未实际加密 payload; 实际绕过验证需 v2 JS 执行)",
                response_size=len(raw),
                response_status=status,
            )
        except HTTPError as e:
            result = _classify_http_exception(e, phase="crypto GET")
            result.vuln_type = "crypto"  # 补 vuln_type 字段
            return result
    finally:
        try:
            http.clear()
        except (OSError, ValueError, RuntimeError) as e:
            logger.debug(f"crypto http.clear() 失败: {type(e).__name__}: {e}")