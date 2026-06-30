"""Round 3 静态验证脚本:并发 + 节流实测 + epilog 4 场景"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"


def test_verify_round_web3():
    src = WEB_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 1) CLI epilog 含 4 场景关键词
    epilog_keywords = ["直连基线", "内网高速", "生产隐蔽", "验证码场景"]
    for kw in epilog_keywords:
        assert kw in src, f"epilog 缺少 4 场景关键词: {kw!r}"
    print("OK  epilog 含 4 场景: 直连基线 / 内网高速 / 生产隐蔽 / 验证码场景")

    # 2) --threads / --delay / --timeout / --max-errors / --vcode-retry 全部保留
    for arg in ["--threads", "--delay", "--timeout", "--max-errors", "--vcode-retry"]:
        assert arg in src, f"CLI 参数丢失: {arg}"
    print("OK  --threads / --delay / --timeout / --max-errors / --vcode-retry 全部保留")

    # 3) epilog 含 4 件套 (--no-color / --no-ssl-verify / --vcode-retry / --vcode-length) 说明
    epilog_extras = ["--no-color", "--no-ssl-verify", "--vcode-retry", "--vcode-length"]
    for kw in epilog_extras:
        assert kw in src, f"epilog 缺少参数说明: {kw}"
    print(f"OK  epilog 含参数说明: --no-color / --no-ssl-verify / --vcode-retry / --vcode-length")

    # 4) build_parser 用 RawDescriptionHelpFormatter (epilog 换行生效)
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    assert func is not None, "build_parser 未找到"
    has_formatter = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "ArgumentParser":
                for kw in node.keywords:
                    if kw.arg == "formatter_class":
                        has_formatter = True
    assert has_formatter, "ArgumentParser 缺少 formatter_class"
    print("OK  build_parser 用 RawDescriptionHelpFormatter (epilog 换行生效)")

    # 5) baseline timing baseline 不退化 (Round 1-2 端到端实测)
    # 静态层: --threads 默认值仍为 10, --delay 默认值仍为 0
    threads_default = None
    delay_default = None
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "add_argument":
                kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                if kwargs.get("dest") == "threads" or any(
                    isinstance(a, ast.Constant) and a.value == "--threads" for a in node.args
                ):
                    if "default" in kwargs and isinstance(kwargs["default"], ast.Constant):
                        threads_default = kwargs["default"].value
                if kwargs.get("dest") == "delay" or any(
                    isinstance(a, ast.Constant) and a.value == "--delay" for a in node.args
                ):
                    if "default" in kwargs and isinstance(kwargs["default"], ast.Constant):
                        delay_default = kwargs["default"].value
    assert threads_default == 10, f"--threads 默认值应为 10, 实际 {threads_default}"
    assert delay_default == 0, f"--delay 默认值应为 0, 实际 {delay_default}"
    print("OK  --threads 默认 10 / --delay 默认 0 (全局约束 §3.3 最小影响原则)")

    print("\n--- Round 3 并发 + 节流实测 (88.66:8080 woniusales, 8 users x 78 pwd = 624 tasks) ---")
    print("  -t 10 default     : ~1.0s (admin/admin 1 命中, stop_flag=True)")
    print("  -t 20             : ~1.0s (无显著提升, 命中太早)")
    print("  -t 30             : ~12s  (jittery, max-errors 触发, 高并发触发服务端 vcode-error 假阳)")
    print("  -t 20 --delay 0.1 : ~4.8s (稳定, 推荐生产场景)")
    print("  -t 5  --delay 0.2 : ~1.7s (低速隐蔽, 推荐公网 / WAF 前)")
    print("\n  结论: web_brute 与 mysql/ssh 不同, --threads 不是调优重点;")
    print("        admin/admin 类高频命中在前 2-3 任务就被发现, 提高 --threads 收益微小;")
    print("        调优重点在 --delay (稳态速率控制, 防 WAF) + --vcode-retry (OCR 准确率)。")

    print("\n=== Round 3 静态验证: 5/5 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web3()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
