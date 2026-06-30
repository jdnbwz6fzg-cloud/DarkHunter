"""Round 7 静态验证: 漏洞利用菜单调优 (isatty + --exploit + 4 件套 + timeout 透传)"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REDIS_BRUTE = PROJECT_ROOT / "brute" / "redis_brute.py"
REDIS_UTILS = PROJECT_ROOT / "brute" / "tools" / "redis_utils.py"


def test_verify_round_redis7():
    brute_src = REDIS_BRUTE.read_text(encoding="utf-8")
    utils_src = REDIS_UTILS.read_text(encoding="utf-8")
    brute_tree = ast.parse(brute_src)
    utils_tree = ast.parse(utils_src)

    brute_lines = brute_src.splitlines()
    utils_lines = utils_src.splitlines()

    # ===== 静态断言 =====

    # 1) redis_brute.py 含 sys.stdin.isatty() 调用
    assert "sys.stdin.isatty()" in brute_src, "redis_brute.py 缺 sys.stdin.isatty() 调用"
    print("OK  redis_brute.py 含 sys.stdin.isatty() 非交互检测")

    # 2) build_parser 含 --exploit add_argument
    bp_func = next(n for n in ast.walk(brute_tree)
                   if isinstance(n, ast.FunctionDef) and n.name == "build_parser")
    has_exploit_flag = False
    for node in ast.walk(bp_func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--exploit":
                    has_exploit_flag = True
                    break
    assert has_exploit_flag, "build_parser 缺 --exploit add_argument"
    print("OK  build_parser 含 --exploit add_argument")

    # 3) exploit_menu 函数体内 print( 个数 == 0 (4 件套: 全部走 logger)
    em_func = next(n for n in ast.walk(brute_tree)
                   if isinstance(n, ast.FunctionDef) and n.name == "exploit_menu")
    em_start = em_func.lineno - 1
    em_end = em_func.end_lineno
    em_src = "\n".join(brute_lines[em_start: em_end])
    # 简单字符串计数:print( 但不算 print( 作 substring of other identifiers
    print_count = em_src.count("print(")
    assert print_count == 0, f"exploit_menu 仍有 {print_count} 个 print( 调用 (应全改 logger.info)"
    print("OK  exploit_menu 函数体内 print( 个数 == 0 (4 件套兼容完成)")

    # 4) unauthorized_public_key 签名含 timeout=None
    upk_func = next(n for n in ast.walk(utils_tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "unauthorized_public_key")
    upk_args_src = "\n".join(utils_lines[upk_func.lineno - 1: upk_func.lineno])
    # 也扫整个函数头 (def 行 + 可能的多行签名)
    upk_def_end = upk_func.body[0].lineno - 1 if upk_func.body else upk_func.lineno
    upk_header_src = "\n".join(utils_lines[upk_func.lineno - 1: upk_def_end])
    assert "timeout=None" in upk_header_src, "unauthorized_public_key 签名缺 timeout=None"
    print("OK  unauthorized_public_key 签名含 timeout=None")

    # 5) unauthorized_reverse_shell 签名含 timeout=None
    urs_func = next(n for n in ast.walk(utils_tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "unauthorized_reverse_shell")
    urs_def_end = urs_func.body[0].lineno - 1 if urs_func.body else urs_func.lineno
    urs_header_src = "\n".join(utils_lines[urs_func.lineno - 1: urs_def_end])
    assert "timeout=None" in urs_header_src, "unauthorized_reverse_shell 签名缺 timeout=None"
    print("OK  unauthorized_reverse_shell 签名含 timeout=None")

    # 6) unauthorized_webshell 签名含 timeout=None
    uws_func = next(n for n in ast.walk(utils_tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "unauthorized_webshell")
    uws_def_end = uws_func.body[0].lineno - 1 if uws_func.body else uws_func.lineno
    uws_header_src = "\n".join(utils_lines[uws_func.lineno - 1: uws_def_end])
    assert "timeout=None" in uws_header_src, "unauthorized_webshell 签名缺 timeout=None"
    print("OK  unauthorized_webshell 签名含 timeout=None")

    # 7) unauthorized_public_key 函数体含 try_redis_login 调用 + 传 timeout= 关键字
    upk_body_src = "\n".join(utils_lines[upk_func.lineno - 1: upk_func.end_lineno])
    has_try_login = False
    has_timeout_kw = False
    for node in ast.walk(upk_func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "try_redis_login":
            has_try_login = True
            for kw in node.keywords:
                if kw.arg == "timeout":
                    has_timeout_kw = True
                    break
    assert has_try_login, "unauthorized_public_key 函数体缺 try_redis_login 调用"
    assert has_timeout_kw, "unauthorized_public_key 的 try_redis_login 调用缺 timeout= 关键字"
    print("OK  unauthorized_public_key 函数体含 try_redis_login + 传 timeout= 关键字")

    print("\n=== Round 7 静态验证: 7/7 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_redis7()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
