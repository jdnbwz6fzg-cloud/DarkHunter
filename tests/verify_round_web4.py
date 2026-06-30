"""Round 4 静态验证脚本:异常细化 + vcode 错误归类"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_UTILS = PROJECT_ROOT / "brute" / "tools" / "web_utils.py"
VCODE_SOLVER = PROJECT_ROOT / "brute" / "tools" / "vcode_solver.py"


def test_verify_round_web4():
    web_utils_src = WEB_UTILS.read_text(encoding="utf-8")
    vcode_src = VCODE_SOLVER.read_text(encoding="utf-8")

    # 1) vcode GET HTTP 429 → UNREACHABLE (rate limit, 让 max_errors 不计)
    assert "vcode URL rate-limited (HTTP 429)" in web_utils_src, \
        "vcode HTTP 429 未归 UNREACHABLE"
    assert "建议加大 --delay" in web_utils_src, \
        "vcode 429 缺 --delay 提示"
    print("OK  vcode GET HTTP 429 → UNREACHABLE + --delay 提示")

    # 2) vcode GET HTTP 5xx → ERROR (服务端故障)
    assert "vcode URL 服务端故障 (HTTP" in web_utils_src, \
        "vcode HTTP 5xx 未归 ERROR"
    print("OK  vcode GET HTTP 5xx → ERROR (服务端故障)")

    # 3) vcode GET HTTP 4xx → ERROR (客户端错, 非 rate limit)
    assert "vcode URL 客户端错 (HTTP" in web_utils_src, \
        "vcode HTTP 4xx 未归 ERROR"
    print("OK  vcode GET HTTP 4xx → ERROR (客户端错)")

    # 4) vcode 空响应 body → ERROR
    assert "vcode URL 空响应 body" in web_utils_src, \
        "vcode 空响应未归 ERROR"
    print("OK  vcode 空响应 body → ERROR")

    # 5) vcode OCR 识别为空 → ERROR (而非 None)
    assert "vcode OCR 识别为空" in web_utils_src, \
        "vcode OCR 空未归 ERROR"
    print("OK  vcode OCR 识别为空 → ERROR")

    # 6) http.clear() + http_post.clear() 异常缩窄到 (OSError, ValueError, RuntimeError)
    http_clear = web_utils_src.count("http.clear() 失败 (fd 可能已释放)")
    http_post_clear = web_utils_src.count("http_post.clear() 失败 (fd 可能已释放)")
    assert http_clear >= 1, f"http.clear() finally 块数 >= 1, 实际 {http_clear}"
    assert http_post_clear >= 1, f"http_post.clear() finally 块数 >= 1, 实际 {http_post_clear}"
    # 检查缩窄
    assert "(OSError, ValueError, RuntimeError) as e:" in web_utils_src, \
        "http.clear() 异常未缩窄到 (OSError, ValueError, RuntimeError)"
    print(f"OK  http.clear() / http_post.clear() 异常缩窄 ({http_clear}+{http_post_clear} finally 块)")

    # 7) vcode_solver.py bare `except Exception` → `(OSError, ValueError, RuntimeError, TypeError)`
    assert "except (OSError, ValueError, RuntimeError, TypeError) as e:" in vcode_src, \
        "vcode_solver.py bare except Exception 未缩窄"
    print("OK  vcode_solver.py 异常缩窄 (OSError, ValueError, RuntimeError, TypeError)")

    # 8) _vcode_attempt OCR 失败分支保留 ImportError 重抛 (ddddocr 未装)
    # ImportError 在 vcode_solver.solve 中重抛; web_utils 捕到后返 ERROR
    assert "except ImportError:" in vcode_src, \
        "vcode_solver.solve 缺 ImportError 重抛分支"
    assert "except ImportError:" in web_utils_src and "ddddocr 未装" in web_utils_src, \
        "web_utils 缺 ImportError → ERROR 分支"
    print("OK  vcode_solver ImportError 重抛 (ddddocr 未装 → ERROR)")

    print("\n--- Round 4 决策依据 ---")
    print("  web 协议层错误细分: 4xx (客户端) / 5xx (服务端) / 429 (rate limit)")
    print("  4xx + 5xx + 空 body → ERROR (计入 max_errors)")
    print("  429 → UNREACHABLE (不计 max_errors, 仅提示加 --delay)")
    print("  OCR 识别为空 → ERROR (非 None, 避免静默走 fail-string 假阳路径)")
    print("  bare except Exception → (OSError, ValueError, RuntimeError, TypeError)")
    print("  未知错误上抛便于调试")

    print("\n=== Round 4 静态验证: 8/8 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web4()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
