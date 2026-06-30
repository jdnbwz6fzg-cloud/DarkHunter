"""@Project : DarkHunter
@File    : tests/verify_round_web5.py
@脚本说明: Round 5 静态验证脚本:CLI 4 件套 (-v / --quiet / --no-color / --dry-run-exploit)

Pytest-#30 fix (v2.3.1): unskip — brute_runner.print UnicodeEncodeError 兜底已在 v2.3.0 修,
fast test 套可独立跑 (无远程).
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"
BRUTE_RUNNER = PROJECT_ROOT / "brute" / "tools" / "brute_runner.py"


def test_verify_round_web5():
    """fast test: web_brute 4 件套 + brute_runner print() UnicodeEncodeError 兜底.

    Pytest-#30 fix: 之前因 brute_runner.print UnicodeEncodeError 风险被 @skip,
    现 v2.3.0 release 已加 UnicodeEncodeError 兜底, unskip 让 verify 真实跑过.
    """
    web_src = WEB_BRUTE.read_text(encoding="utf-8")
    runner_src = BRUTE_RUNNER.read_text(encoding="utf-8")
    tree = ast.parse(web_src)

    # 1) build_parser 含 4 件套 args
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    assert func is not None, "build_parser 未找到"
    args_set = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("-"):
                    args_set.add(arg.value)
    for required in ("-v", "--verbose", "--quiet", "--no-color", "--dry-run-exploit"):
        assert required in args_set, f"build_parser 缺少 {required}"
    print(f"OK  build_parser 含 4 件套: -v / --verbose / --quiet / --no-color / --dry-run-exploit")

    # 2) main() 调用 _ensure_stderr_handler + _set_log_level (Round 5 标准模板)
    main_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "main"), None)
    assert main_func is not None, "main 未找到"
    main_calls = []
    for node in ast.walk(main_func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            main_calls.append(node.func.id)
    assert "_ensure_stderr_handler" in main_calls, "main 缺 _ensure_stderr_handler 调用"
    assert "_set_log_level" in main_calls, "main 缺 _set_log_level 调用"
    print("OK  main() 调用 _ensure_stderr_handler + _set_log_level")

    # 3) --dry-run-exploit 处理块 (打印 hit + URL)
    assert "--dry-run-exploit" in web_src and "DRY-RUN" in web_src, \
        "main 缺 --dry-run-exploit 处理块"
    assert "浏览器打开登录页手动验证" in web_src, \
        "dry-run-exploit 应提示浏览器登录页手动验证"
    print("OK  main() 含 --dry-run-exploit 处理块 (打印 hit + URL)")

    # 4) _ensure_stderr_handler 强制 UTF-8 stderr/stdout (防 GBK UnicodeEncodeError)
    ensure_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_ensure_stderr_handler"), None)
    assert ensure_func is not None, "_ensure_stderr_handler 未找到"
    ensure_src = ast.unparse(ensure_func) if hasattr(ast, "unparse") else ""
    if not ensure_src:
        # Python 3.8 无 ast.unparse, 改用源码切片
        ensure_src = ast.get_source_segment(web_src, ensure_func) or ""
    assert "reconfigure" in ensure_src and "utf-8" in ensure_src, \
        "_ensure_stderr_handler 未强制 UTF-8"
    print("OK  _ensure_stderr_handler 强制 stderr/stdout 用 UTF-8")

    # 5) _set_log_level 3 档 (verbose / quiet / 默认 WARNING)
    set_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_set_log_level"), None)
    assert set_func is not None, "_set_log_level 未找到"
    set_src = ast.get_source_segment(web_src, set_func) or ""
    assert "logging.disable" in set_src and "CRITICAL" in set_src, \
        "_set_log_level 缺 --quiet 分支 (logging.disable CRITICAL)"
    assert "INFO" in set_src and "verbose" in set_src, \
        "_set_log_level 缺 --verbose 分支"
    assert "WARNING" in set_src, \
        "_set_log_level 缺默认 WARNING 分支"
    print("OK  _set_log_level 3 档: verbose INFO / quiet disable / 默认 WARNING")

    # 6) brute_runner.py 含 print() UnicodeEncodeError 兜底
    # v2.3.0+ 后用 print(masked_msg) (经过 _mask_password_in_msg 二次保险),
    # 旧断言 print(result.error_msg) 已不准确. 检查任一 SUCCESS 路径 print 调用即可.
    assert ("print(masked_msg)" in runner_src) or ("print(result.error_msg)" in runner_src), \
        "brute_runner SUCCESS 路径缺 print() 调用"
    # 检查 try/except UnicodeEncodeError
    assert "except UnicodeEncodeError" in runner_src, \
        "brute_runner print() 缺 UnicodeEncodeError 兜底"
    print("OK  brute_runner.py print() 含 UnicodeEncodeError 兜底")

    # 7) brute_runner.py future.result() 异常日志 ASCII 化
    assert "err_repr = repr(e).encode" in runner_src, \
        "brute_runner future.result() 异常日志未 ASCII 化"
    print("OK  brute_runner.py future.result() 异常日志 ASCII 化 (防 GBK 下 编码错)")

    print("\n--- Round 5 决策依据 ---")
    print("  web_brute 与 mysql/ssh/redis_brute 完全对齐 4 件套")
    print("  --dry-run-exploit web 场景无可用文件利用, 退化为打印 hit + URL (供浏览器手动)")
    print("  PowerShell 默认 codepage = GBK, 强制 UTF-8 stderr/stdout 防 UnicodeEncodeError")
    print("  brute_runner.print() 加 UnicodeEncodeError 兜底 (代表 4 个 brute CLI 受益)")

    print("\n=== Round 5 静态验证: 7/7 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web5()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
