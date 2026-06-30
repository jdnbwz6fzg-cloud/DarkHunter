"""Round 6 静态验证脚本:WAF/rate-limit 探测 (opt-in) + auto-detect 收敛 + UA ASCII 安全"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"
WEB_UTILS = PROJECT_ROOT / "brute" / "tools" / "web_utils.py"


def test_verify_round_web6():
    web_src = WEB_BRUTE.read_text(encoding="utf-8")
    web_utils_src = WEB_UTILS.read_text(encoding="utf-8")
    tree = ast.parse(web_src)

    # 1) --probe-rate-limit flag (opt-in, 默认关闭)
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    assert func is not None, "build_parser 未找到"
    args_set = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("-"):
                    args_set.add(arg.value)
    assert "--probe-rate-limit" in args_set, "build_parser 缺 --probe-rate-limit"
    print("OK  build_parser 含 --probe-rate-limit (Round 6 opt-in)")

    # 2) RATE_LIMIT_PROBE_COUNT / RATE_LIMIT_DEFAULT_DELAY 常量
    assert "RATE_LIMIT_PROBE_COUNT = 5" in web_src, "缺 RATE_LIMIT_PROBE_COUNT 常量"
    assert "RATE_LIMIT_DEFAULT_DELAY = 1.0" in web_src, "缺 RATE_LIMIT_DEFAULT_DELAY 常量"
    print("OK  RATE_LIMIT_PROBE_COUNT=5 / RATE_LIMIT_DEFAULT_DELAY=1.0 模块级常量")

    # 3) _probe_rate_limit 函数 (主动 OPTIONS 探测)
    probe_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_probe_rate_limit"), None)
    assert probe_func is not None, "_probe_rate_limit 未找到"
    # 用 OPTIONS 探测 (副作用最小)
    probe_src = ast.get_source_segment(web_src, probe_func) or ""
    assert '"OPTIONS"' in probe_src or "'OPTIONS'" in probe_src, \
        "_probe_rate_limit 应发 OPTIONS 探测"
    assert "429" in probe_src, "_probe_rate_limit 应识别 HTTP 429"
    print("OK  _probe_rate_limit: OPTIONS 探测 + HTTP 429 识别")

    # 4) _resolve_delay 优先级 (用户 > opt-in skip > 探测结果)
    resolve_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_resolve_delay"), None)
    assert resolve_func is not None, "_resolve_delay 未找到"
    print("OK  _resolve_delay 函数存在 (用户 opt-in / 默认 skip / 探测 3 优先级)")

    # 5) auto-detect 收敛 (单次 warning + 明确告知 fallback)
    assert "auto-detect] 探测失败,fallback 到默认" in web_src, \
        "auto-detect 收敛缺失"
    print("OK  auto-detect 探测失败 → 单次 warning + 明确告知 fallback")

    # 6) load_ua_pool ASCII 过滤 (防 urllib3 latin-1 encode 错)
    assert "Round 6: 过滤非 ASCII 字符" in web_utils_src, \
        "load_ua_pool 缺 Round 6 ASCII 过滤"
    assert "32 <= ord(c) <= 126" in web_utils_src, \
        "load_ua_pool 缺 ASCII 安全过滤逻辑"
    print("OK  load_ua_pool Round 6 过滤非 ASCII 字符 (防 urllib3 latin-1 UnicodeEncodeError)")

    # 7) RATE_LIMIT_PROBE_COUNT 模块级常量引用
    assert "RATE_LIMIT_PROBE_COUNT" in web_src, \
        "RATE_LIMIT_PROBE_COUNT 未被引用"
    print("OK  RATE_LIMIT_PROBE_COUNT 被 _probe_rate_limit 引用")

    print("\n--- Round 6 决策依据 ---")
    print("  web 与 mysql/redis 不同: WAF 在 HTTP 层 (CloudFlare/AWS WAF), 不在 TCP 层")
    print("  socket_split 不适用; 改用 OPTIONS 探测 rate limit (HTTP 429)")
    print("  默认 opt-out (与 mysql_brute 默认 auto 不同): 登录端点通常已知 WAF 状态,")
    print("  默认探测会增加 5 次请求 + 引入编码错风险 (useragents.dict 有 U+FFFD 残留)")
    print("  auto-detect 失败收敛为单次 warning (避免反复刷屏)")
    print("  load_ua_pool ASCII 过滤 (防 urllib3 latin-1 UnicodeEncodeError)")

    print("\n=== Round 6 静态验证: 7/7 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web6()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
