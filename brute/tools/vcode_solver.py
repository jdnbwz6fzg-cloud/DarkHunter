#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
@Project : PycharmProject
@File : vcode_solver.py
@Author : 星澄河阮
@Time : 2026/6/25
@@说明 :
基于 ddddocr 的本地验证码识别封装(供 web_brute 使用)

设计要点:
1. 懒加载:DdddOcr 实例在第一次 solve() 时创建 — 避免 import 时下载模型阻塞启动
2. 双模型单例:standard + beta,各自线程安全锁;按需创建(beta 模型首次访问才下载)
3. 失败容错:识别失败 / 返回空 / 抛异常 都返回 None,由 caller 决定重试或报 ERROR
4. 字符白名单:字母+数字(覆盖 99% 站点);不做大小写归一(交给 caller 按站定)
5. 依赖可选:ddddocr 未装时 import 报错,但 get_solver() 单例模式延迟到首次调用
6. 长度后处理:--vcode-length N 启用,裁剪到 N 位(短于 N 视为 None 触发 retry)
"""
from __future__ import annotations

import logging
import threading
from typing import Optional

logger = logging.getLogger(__name__)

# 懒加载单例(避免 import 时下载模型)
# 双模型独立单例:standard 是 ddddocr 默认模型,beta 是另一套权重(部分场景更准)
# L11:锁也拆成两个,beta 模型首次加载(联网下载)不阻塞 standard 并发调用
_solver_standard: Optional["DdddOcr"] = None
_solver_beta: Optional["DdddOcr"] = None
_solver_lock_standard = threading.Lock()
_solver_lock_beta = threading.Lock()

__all__ = ["solve", "get_ocr"]


def get_ocr(model: str = "standard"):
    """获取 DdddOcr 单例(首次调用触发模型加载)

    Args:
        model: "standard"(默认) | "beta"
            - standard: ddddocr.DdddOcr(show_ad=False),通用场景
            - beta: ddddocr.DdddOcr(show_ad=False, beta=True),部分大小写混合码更准

    Returns:
        DdddOcr 实例;ddddocr 未装 → ImportError
    """
    global _solver_standard, _solver_beta
    if model == "beta":
        if _solver_beta is not None:
            return _solver_beta
        with _solver_lock_beta:
            if _solver_beta is not None:
                return _solver_beta
            try:
                import ddddocr
                logger.info("ddddocr beta 模型加载(首次会联网下载)...")
                _solver_beta = ddddocr.DdddOcr(show_ad=False, beta=True)
                logger.info("ddddocr beta 模型就绪")
                return _solver_beta
            except ImportError as e:
                logger.error(f"ddddocr 未安装,pip install ddddocr: {e}")
                raise
    # standard
    if _solver_standard is not None:
        return _solver_standard
    with _solver_lock_standard:
        if _solver_standard is not None:
            return _solver_standard
        try:
            import ddddocr
            logger.info("ddddocr standard 模型加载(首次会联网下载)...")
            _solver_standard = ddddocr.DdddOcr(show_ad=False)
            logger.info("ddddocr standard 模型就绪")
            return _solver_standard
        except ImportError as e:
            logger.error(f"ddddocr 未安装,pip install ddddocr: {e}")
            raise


# === 向后兼容别名(保留 _get_ocr 旧名,新代码用 get_ocr)===
def _get_ocr(model: str = "standard"):
    return get_ocr(model)


def solve(
    image_bytes: bytes,
    *,
    model: str = "standard",
    length: Optional[int] = None,
) -> Optional[str]:
    """识别图片验证码,返回字符串;失败返回 None

    Args:
        image_bytes: 验证码图片原始 bytes
        model: "standard"(默认) | "beta"
        length: 期望长度(整数);为 None 时不裁剪
            - 识别结果长度 == length → 原样返回
            - 识别结果长度 > length → 截前 length 位
            - 识别结果长度 < length → 返回 None(让 caller 触发 retry)

    失败场景:
    - ddddocr 未装 → ImportError(让 caller 终止爆破,不应静默跳过)
    - 图片解析失败 / 识别抛异常 → 返 None,caller 可重试
    - 识别结果为空字符串 → 返 None(防假阳性)
    - 识别结果短于 length → 返 None(让 caller 触发 retry)
    """
    if not image_bytes:
        return None
    try:
        ocr = get_ocr(model)
        result = ocr.classification(image_bytes)
        # ddddocr 返回 str;空 / 空白都视为识别失败
        if not result or not result.strip():
            return None
        text = result.strip()
        # 长度后处理:--vcode-length 启用时
        if length is not None and length > 0:
            if len(text) > length:
                logger.debug(f"vcode 识别 {len(text)} 位,裁到 {length} 位: {text}")
                text = text[:length]
            elif len(text) < length:
                logger.debug(f"vcode 识别 {len(text)} 位,期望 {length} 位,丢弃(触发 retry)")
                return None
        return text
    except ImportError:
        raise
    except (OSError, ValueError, RuntimeError, TypeError) as e:
        # Round 4: 异常缩窄 — ddddocr 识别异常通常是图片解析错或模型加载错
        # 不吞 UnknownException (基类 Exception), 让未知错误上抛便于调试
        logger.warning(f"验证码识别失败: {type(e).__name__}: {e}")
        return None
