#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : web_autodetect.py
@Author : 星澄河阮
@Time : 2026/6/25
@脚本说明 :
登录端点自动识别(供 web_brute --auto-detect 使用)
纯被动扫描:GET 登录页 → 解析 HTML/JS → 推断 method / body_format /
字段名 / CSRF / vcode URL。**不**做 probe 验证,**不**做 active exploit。
全部失败 → 返回全 default 的 AutoDetectConfig,绝不抛错。

设计要点:
1. 复用 .web_client.web_request 走单次 GET,异常 → return default
2. 解析用 stdlib html.parser(无新依赖),regex 只补 JS 字符串扫描
3. 多个 form 时取第一个含 password 字段的;都没有则取第一个 form
4. vcode URL 区分绝对/相对,绝对原样返回,相对保留
5. iframe 检测 → warn + 不递归 GET(防 SSRF/无限循环)
6. CSRF v1 只支持静态 hidden input(v2 走 cookie 占位,见 csrf_cookie 字段)
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional

from .web_client import web_request

logger = logging.getLogger(__name__)

__all__ = [
    "AutoDetectConfig",
    "detect_login_config",
    "USER_FIELD_ALIASES",
    "PASS_FIELD_ALIASES",
    "CSRF_FIELD_ALIASES",
]

# === 别名表(优先级:列表前 > 后)===
USER_FIELD_ALIASES: tuple[str, ...] = (
    "username", "user", "email", "login", "account",
    "name", "userid", "uid", "mobile", "phone", "uname",
)
PASS_FIELD_ALIASES: tuple[str, ...] = (
    "password", "passwd", "pass", "pwd", "secret", "userpass",
)
CSRF_FIELD_ALIASES: tuple[str, ...] = (
    "csrfmiddlewaretoken", "csrf_token", "_token",
    "authenticity_token", "_csrf", "csrf", "antiforgerytoken",
    "__RequestVerificationToken",
)
VCODE_URL_KEYWORDS: tuple[str, ...] = (
    "vcode", "captcha", "verifycode", "kaptcha", "yzm", "code", "validate",
)
VCODE_FIELD_KEYWORDS: tuple[str, ...] = (
    "captcha", "vcode", "verifycode", "yzm", "kaptcha", "code", "validate",
)
# HTML5 标准 default enctype
DEFAULT_FORM_ENCTYPE = "application/x-www-form-urlencoded"

# M5:detect 阶段 body 上限(爆破阶段 web_request 1MB,detect 解析更重 + ReDoS 风险,折半)
MAX_DETECT_BODY_BYTES = 256 * 1024


@dataclass
class AutoDetectConfig:
    """自动识别结果(失败时所有字段为 default)"""
    method: str = "POST"
    body_format: str = "form"
    user_field: str = "username"
    pass_field: str = "password"
    password_transform: Optional[str] = None
        # None / "md5" / "sha1" / "sha256" / "base64"
        # 客户端 JS 端先做密码变换再 POST,服务端按变换后的值校验
        # 例:index_03 走 md5(password),index_04 走 btoa(password)
    csrf_field: Optional[str] = None
    csrf_value: Optional[str] = None
    csrf_cookie: Optional[str] = None    # v2 占位:detect 时记名,不入 request
    vcode_url: Optional[str] = None
    vcode_field: Optional[str] = "verifycode"
    confidence: dict = field(default_factory=dict)
        # 各项 high / medium / low / none


# === 内部 parser state ===
class _FormScanResult:
    """单个 <form> 的解析结果"""
    __slots__ = ("method", "enctype", "action", "inputs", "has_password")

    def __init__(self, method: str, enctype: str, action: str,
                 inputs: list, has_password: bool):
        self.method = method
        self.enctype = enctype
        self.action = action
        self.inputs = inputs
        self.has_password = has_password


class _HTMLFormParser(HTMLParser):
    """只 track form / input / img / iframe / script 标签。

    - form 内 input 收(其它 form 外 input 忽略)
    - 所有 <img src> 收(不区分 form 内/外,验证码图常在 form 外)
    - <iframe src> 出现 → has_iframe = True(防 SSRF,本工具不递归)
    - <script> 文本收(给 JS 扫描用)
    - 多个 form 时全部保存,在 detect_login_config 里取第一个有 password 的
    """
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list = []
        self.img_srcs: list = []
        self.has_iframe: bool = False
        self._current_form: Optional[dict] = None
        self._in_form: bool = False
        self._in_script: bool = False
        self._script_buf: list = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and not self._in_form:
            self._current_form = {
                # form 无 method 属性时 HTML5 默认 GET;但本工具只探测 login 端点,
                # login 几乎都是 POST,默认 POST 更贴近实际(用户可 --method 覆盖)
                "method": (a.get("method") or "POST").upper(),
                "enctype": (a.get("enctype") or DEFAULT_FORM_ENCTYPE).lower(),
                "action": a.get("action") or "",
                "inputs": [],
                "has_password": False,
            }
            self._in_form = True
        elif tag == "input" and self._in_form:
            name = a.get("name")
            if name:
                self._current_form["inputs"].append({
                    "name": name,
                    "type": (a.get("type") or "text").lower(),
                    "value": a.get("value") or "",
                })
                if (a.get("type") or "").lower() == "password":
                    self._current_form["has_password"] = True
        elif tag == "img":
            src = a.get("src")
            if src:
                self.img_srcs.append(src)
        elif tag == "iframe":
            self.has_iframe = True
        elif tag == "script":
            self._in_script = True

    def handle_endtag(self, tag):
        if tag == "form" and self._in_form:
            f = self._current_form
            self.forms.append(_FormScanResult(
                method=f["method"],
                enctype=f["enctype"],
                action=f["action"],
                inputs=f["inputs"],
                has_password=f["has_password"],
            ))
            self._current_form = None
            self._in_form = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)

    @property
    def script_text(self) -> str:
        return "".join(self._script_buf)


# === JS 扫描 ===
def _scan_js_for_json(js: str) -> tuple[bool, Optional[str], Optional[str]]:
    """扫 JS 文本返回 (is_json_likely, method, endpoint)。

    命中任一:
    - Content-Type.*application/json(头里直接声明)
    - JSON.stringify\\(
    - axios.(post|put)\\(('<url>'
    - fetch\\(('<url>'.*method.*\\w+
    """
    if not js:
        return False, None, None

    # 1. Content-Type 头声明
    if re.search(r"Content-Type['\"]?\s*[:=]\s*['\"]application/json", js, re.I):
        return True, "POST", None

    # 2. JSON.stringify (强证据)
    if re.search(r"JSON\.stringify\s*\(", js):
        method_m = re.search(r"method['\"]?\s*[:=]\s*['\"](\w+)", js, re.I)
        return True, (method_m.group(1).upper() if method_m else "POST"), None

    # 3. axios.post / put
    m = re.search(r"axios\.(post|put)\s*\(\s*['\"]([^'\"]+)", js, re.I)
    if m:
        return True, m.group(1).upper(), m.group(2)

    # 4. fetch — M5:`[^)]*` 改成 `[^)]{0,200}?` 避免 ReDoS 回溯
    m = re.search(
        r"fetch\s*\(\s*['\"]([^'\"]+)[^)]{0,200}?method['\"]?\s*[:=]\s*['\"](\w+)",
        js, re.I | re.S,
    )
    if m:
        return True, m.group(2).upper(), m.group(1)

    return False, None, None


# === JS 扫描密码变换 ===
# 客户端 JS 端把密码变换后再 POST,服务端按变换后的值校验
def _scan_js_for_transform(js: str) -> Optional[str]:
    """扫 JS 文本返回密码变换方式。

    命中任一返回对应值:
    - md5\\( 或 CryptoJS.MD5\\( 或 hex_md5\\( → "md5"
    - sha1\\( 或 CryptoJS.SHA1\\( → "sha1"
    - sha256\\( 或 CryptoJS.SHA256\\( → "sha256"
    - btoa\\( → "base64"
    - base64encode\\( / Base64.encode\\( → "base64"
    否则 None
    """
    if not js:
        return None

    # md5 优先匹配(最常见)
    if re.search(r"(?:\bmd5\s*\(|\bhex_md5\s*\(|\bMD5\s*\(|CryptoJS\.MD5\s*\()", js):
        return "md5"
    if re.search(r"(?:\bsha1\s*\(|\bSHA1\s*\(|CryptoJS\.SHA1\s*\()", js):
        return "sha1"
    if re.search(r"(?:\bsha256\s*\(|\bSHA256\s*\(|CryptoJS\.SHA256\s*\()", js):
        return "sha256"
    if re.search(r"(?:\bbtoa\s*\(|\bbase64encode\s*\(|\bBase64\.encode\s*\()", js, re.I):
        return "base64"

    return None


# === vcode URL 检测 ===
def _vcode_keyword_in_path(src: str) -> Optional[str]:
    """检查 src 的 path 段内是否含 VCODE 关键字,返回最长匹配 keyword。

    路径段切分:/ - _ .  ?  #
    - "/vcode" → ["vcode"] → 命中 "vcode" ✓
    - "/vcode.jpg" → ["vcode", "jpg"] → 命中 "vcode" ✓
    - "/image/wecode.jpg" → ["image", "wecode", "jpg"] → "wecode" 不是 keyword,不命中
    - "/api/code/123" → ["api", "code", "123"] → 命中 "code"(低优先级)
    """
    path = src.split("?")[0].split("#")[0]
    segments = [s for s in re.split(r"[/\-_.?#]", path.lower()) if s]
    best: Optional[str] = None
    for kw in VCODE_URL_KEYWORDS:
        if kw in segments:
            if best is None or len(kw) > len(best):
                best = kw
    return best


def _detect_vcode_url(img_srcs: list) -> Optional[str]:
    """从所有 <img src> 里挑 path 段内含 VCODE 关键字的最具体一个。

    跳过 data: URL(内嵌 base64,常见于 SPA 框架图标)。
    绝对 URL 原样返回,相对 URL 保留原样(由 caller 拼 host)。
    多 src 时按"最长 keyword 命中"排序,避免 "wecode"(匹配 "code")
    误抢 "vcode" 之类的真实验证码图。
    """
    best_src: Optional[str] = None
    best_kw: Optional[str] = None
    for src in img_srcs:
        if not src or src.startswith("data:"):
            continue
        kw = _vcode_keyword_in_path(src)
        if kw and (best_kw is None or len(kw) > len(best_kw)):
            best_src = src
            best_kw = kw
    return best_src


# === CSRF 检测 ===
def _detect_csrf(inputs: list) -> tuple[Optional[str], Optional[str]]:
    """从 form input 里找 csrf 隐藏 input(name 命中 CSRF_FIELD_ALIASES)。

    返回 (field_name, value);v1 只支持静态 value。
    value 缺失时仍返回 field_name(让 caller 知道存在性,可能 v2 走 cookie)。
    """
    for inp in inputs:
        if inp.get("type") != "hidden":
            continue
        name = inp.get("name") or ""
        name_low = name.lower()
        if not name_low:
            continue
        for alias in CSRF_FIELD_ALIASES:
            if name_low == alias or alias in name_low:
                return name, (inp.get("value") or None)
    return None, None


# === 字段名检测 ===
def _detect_fields(inputs: list) -> tuple[Optional[str], Optional[str]]:
    """从 form input 列表里找 user_field 和 pass_field。

    - pass_field:优先 type=password,再过 alias 表
    - user_field:非 password / hidden / submit,过 alias 表(按优先级)
    """
    user_field: Optional[str] = None
    pass_field: Optional[str] = None

    for inp in inputs:
        if inp.get("type") == "password" and not pass_field:
            name = inp.get("name") or ""
            name_low = name.lower()
            # alias 优先
            for alias in PASS_FIELD_ALIASES:
                if name_low == alias or alias in name_low:
                    pass_field = name
                    break
            if not pass_field:
                # 没命中 alias 但有 type=password,直接用(罕见,降级)
                pass_field = name

    for inp in inputs:
        itype = inp.get("type")
        if itype in ("password", "hidden", "submit", "button"):
            continue
        name = inp.get("name") or ""
        name_low = name.lower()
        for alias in USER_FIELD_ALIASES:
            if name_low == alias or alias in name_low:
                user_field = name
                break
        if user_field:
            break

    return user_field, pass_field


# === vcode field 检测 ===
def _detect_vcode_field(inputs: list) -> Optional[str]:
    """从 form input 里找 vcode 字段(name 命中 VCODE_FIELD_KEYWORDS)"""
    for inp in inputs:
        itype = inp.get("type")
        if itype in ("hidden", "submit", "button"):
            continue
        name = inp.get("name") or ""
        name_low = name.lower()
        if any(k in name_low for k in VCODE_FIELD_KEYWORDS):
            return name
    return None


# === 主入口 ===
def detect_login_config(
    host: str,
    port: int,
    scheme: str,
    *,
    path: str,
    get_path: Optional[str] = None,
    ua: Optional[str] = None,
    proxy: Optional[str] = None,
    verify_ssl: bool = True,
    timeout: int = 5,
) -> AutoDetectConfig:
    """探测登录端点 → AutoDetectConfig。

    流程:
    1. GET `get_path`(默认 = `path`)
    2. 解析 HTML(form / input / img / iframe / script)
    3. JS 扫描(优先级高于 form,SPA 的 form 是 JS 渲染)
    4. 各项填 cfg,标 confidence

    **全部失败** → 返回全 default 的 AutoDetectConfig(confidence={*: 'none'}),不抛错。
    """
    cfg = AutoDetectConfig()
    cfg.confidence = {k: "none" for k in (
        "method", "body_format", "user_field", "pass_field",
        "password_transform", "csrf", "vcode_url", "vcode_field",
    )}

    target = get_path or path
    url = f"{scheme}://{host}:{port}{target}"

    headers: dict = {}
    # UA 兜底 — 防止上层传 ua=None 时 urllib3 默认值
    # ``python-urllib/2.x.x`` 被现代 WAF/CDN 反爬直接拒绝 (症状同 python-requests UA)。
    # 单一来源从 web_utils.FALLBACK_UA 取 (跟 try_web_login / web_request 三处一致)。
    from .web_utils import FALLBACK_UA
    headers["User-Agent"] = ua if ua else FALLBACK_UA

    # === 1. GET 登录页 ===
    try:
        status, body_text, resp_headers, err = web_request(
            method="GET", url=url,
            headers=headers, body=None,
            timeout=timeout, proxy=proxy,
            verify_ssl=verify_ssl, follow_redirects=True,
        )
    except Exception as e:
        logger.warning(f"[auto-detect] web_request 异常(已吞): {type(e).__name__}: {e}")
        return cfg

    if err is not None:
        logger.warning(f"[auto-detect] GET {url} 失败: {err.error_msg},fallback 到 default")
        return cfg

    if not (200 <= status < 400):
        logger.warning(f"[auto-detect] GET {url} status={status},fallback 到 default")
        return cfg

    # === M5:detect 阶段 body 上限 256KB(爆破阶段是 1MB,detect 解析更重,折半) ===
    # 避免 Vue/React bundled 站点(2-5MB JS)把整段 body 喂 HTMLParser + ReDoS regex
    if len(body_text) > MAX_DETECT_BODY_BYTES:
        logger.debug(
            f"[auto-detect] body 截断 {len(body_text)} → {MAX_DETECT_BODY_BYTES} bytes"
        )
        body_text = body_text[:MAX_DETECT_BODY_BYTES]

    # === 2. 解析 HTML ===
    parser = _HTMLFormParser()
    try:
        parser.feed(body_text or "")
        parser.close()
    except Exception as e:
        logger.warning(f"[auto-detect] HTML 解析失败(已吞): {type(e).__name__}: {e}")
        return cfg

    if parser.has_iframe:
        logger.warning(
            "[auto-detect] 检测到 <iframe>,实际表单可能在子页"
            "(本工具不递归 GET,需手动配 --get-path 指向真实登录页)"
        )

    # 选 form:有 password 字段的胜出;都没有则取第一个 form
    chosen_form = next((f for f in parser.forms if f.has_password), None) \
        or (parser.forms[0] if parser.forms else None)

    # === 3. JS 扫描(优先级高于 form enctype,SPA 的 form 是 JS 渲染)===
    js_text = parser.script_text
    js_is_json, js_method, _js_endpoint = _scan_js_for_json(js_text)
    js_transform = _scan_js_for_transform(js_text)

    # --- method ---
    if js_is_json and js_method:
        cfg.method = js_method
        cfg.confidence["method"] = "high"
    elif chosen_form and chosen_form.method:
        cfg.method = chosen_form.method
        cfg.confidence["method"] = "high"
    else:
        # 维持 default POST,但 confidence=low
        cfg.confidence["method"] = "low"

    # --- body_format ---
    if js_is_json:
        cfg.body_format = "json"
        cfg.confidence["body_format"] = "medium"
    elif chosen_form and chosen_form.enctype:
        if "json" in chosen_form.enctype:
            cfg.body_format = "json"
            cfg.confidence["body_format"] = "high"
        elif "multipart" in chosen_form.enctype:
            cfg.body_format = "form"
            cfg.confidence["body_format"] = "medium"
        elif "text/plain" in chosen_form.enctype:
            cfg.body_format = "raw"
            cfg.confidence["body_format"] = "high"
        else:
            cfg.body_format = "form"
            cfg.confidence["body_format"] = "high"
    else:
        cfg.confidence["body_format"] = "low"

    # --- password_transform(JS 端做密码变换的场景)---
    if js_transform:
        cfg.password_transform = js_transform
        cfg.confidence["password_transform"] = "high"
    # else: 维持 None + confidence=none(没变换 → 明文密码)

    # === 4. 字段名 / CSRF / vcode field(从 form 抽)===
    if chosen_form:
        user_field, pass_field = _detect_fields(chosen_form.inputs)
        if user_field:
            cfg.user_field = user_field
            cfg.confidence["user_field"] = "high"
        else:
            cfg.confidence["user_field"] = "low"
        if pass_field:
            cfg.pass_field = pass_field
            cfg.confidence["pass_field"] = "high"
        else:
            cfg.confidence["pass_field"] = "low"

        csrf_field, csrf_value = _detect_csrf(chosen_form.inputs)
        if csrf_field:
            cfg.csrf_field = csrf_field
            cfg.csrf_value = csrf_value
            cfg.confidence["csrf"] = "high" if csrf_value else "medium"
        # else: csrf_field=None,confidence=维持 none

        vcode_field = _detect_vcode_field(chosen_form.inputs)
        if vcode_field:
            cfg.vcode_field = vcode_field
            cfg.confidence["vcode_field"] = "high"
    else:
        cfg.confidence["user_field"] = "low"
        cfg.confidence["pass_field"] = "low"

    # === 5. vcode URL(从所有 <img src> 抽)===
    vcode_url = _detect_vcode_url(parser.img_srcs)
    if vcode_url:
        cfg.vcode_url = vcode_url
        cfg.confidence["vcode_url"] = "high"
    else:
        # 没找到 → 可能是 SPA / 滑块 / 点选,confidence=low
        cfg.confidence["vcode_url"] = "low"

    return cfg
