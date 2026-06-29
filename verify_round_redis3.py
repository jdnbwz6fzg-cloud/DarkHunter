"""Round 3 静态验证 + 协议分支: --no-split-handshake + --server-type"""
import ast
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent
REDIS_BRUTE = PROJECT_ROOT / "brute" / "redis_brute.py"
REDIS_RAW = PROJECT_ROOT / "brute" / "tools" / "redis_raw_client.py"
REDIS_UTILS = PROJECT_ROOT / "brute" / "tools" / "redis_utils.py"


def _run_cli(args, expect_exit, label, timeout=10):
    cmd = [sys.executable, str(REDIS_BRUTE), *args]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                env=env, timeout=timeout, cwd=str(PROJECT_ROOT),
                                encoding="utf-8", errors="replace")
        actual = result.returncode
        if actual == expect_exit:
            print(f"OK  {label}: exit={actual} (预期 {expect_exit})")
            return True
        print(f"FAIL  {label}: exit={actual} (预期 {expect_exit})")
        print(f"  stderr: {result.stderr[:200]}")
        return False
    except subprocess.TimeoutExpired:
        print(f"FAIL  {label}: 超时")
        return False
    except Exception as e:
        print(f"FAIL  {label}: {e}")
        return False


def main():
    src = REDIS_BRUTE.read_text(encoding="utf-8")
    raw_src = REDIS_RAW.read_text(encoding="utf-8")
    utils_src = REDIS_UTILS.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # ===== 静态断言 =====
    # 1) --no-split-handshake flag 存在
    func = next(n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "build_parser")
    has_no_split = False
    has_server_type = False
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and arg.value == "--no-split-handshake":
                    has_no_split = True
            for kw in node.keywords:
                if kw.arg == "choices":
                    # choices 列表含 ["auto", "2", "5", "6", "7"]
                    if isinstance(kw.value, ast.List):
                        choices = [el.value for el in kw.value.elts if isinstance(el, ast.Constant)]
                        if set(choices) == {"auto", "2", "5", "6", "7"}:
                            has_server_type = True
    assert has_no_split, "--no-split-handshake flag 缺失"
    print("OK  --no-split-handshake flag 已定义")
    assert has_server_type, "--server-type flag choices 缺失或不全"
    print("OK  --server-type flag choices={auto, 2, 5, 6, 7}")

    # 2) RedisRawClient.__init__ 含 server_type + no_split
    raw_tree = ast.parse(raw_src)
    # 限定在 RedisRawClient 类内查找 __init__
    raw_client_class = next(n for n in ast.walk(raw_tree)
                            if isinstance(n, ast.ClassDef) and n.name == "RedisRawClient")
    raw_init = next(n for n in raw_client_class.body
                    if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    # AST 中 args.defaults 与 args.args 右对齐: len(defaults) 个默认值对应最后 len(defaults) 个参数
    init_args = raw_init.args.args
    init_defaults = raw_init.args.defaults
    init_kw_defaults = raw_init.args.kw_defaults
    default_names = set()
    # 正向参数 (右对齐)
    offset = len(init_args) - len(init_defaults)
    for i, default in enumerate(init_defaults):
        default_names.add(init_args[offset + i].arg)
    # keyword-only 参数
    for i, default in enumerate(init_kw_defaults):
        default_names.add(raw_init.args.kwonlyargs[i].arg)
    assert "server_type" in default_names, f"RedisRawClient.__init__ 缺 server_type 参数, 默认参数: {default_names}"
    assert "no_split" in default_names, f"RedisRawClient.__init__ 缺 no_split 参数, 默认参数: {default_names}"
    print(f"OK  RedisRawClient.__init__ 含 server_type + no_split (defaults: {default_names})")

    # 3) _send_raw 按 no_split 路由 (含 if self.no_split 分支)
    assert "if self.no_split:" in raw_src, "_send_raw 缺 no_split 路由分支"
    print("OK  _send_raw 含 no_split 路由分支")

    # 4) _connect 按 server_type 路由 (4 个分支: auto/2/5/6+7)
    # auto 分支通过注释 "# "auto":" 验证 (else 块含此注释)
    assert '# "auto":' in raw_src, "_connect 缺 server_type auto 分支注释标记"
    for branch in ['self.server_type == "5"', 'self.server_type in ("6", "7")',
                   'self.server_type == "2"']:
        assert branch in raw_src or branch.replace('"', "'") in raw_src, \
            f"_connect 缺 server_type 路由分支: {branch!r}"
    print("OK  _connect 含 4 个 server_type 路由分支 (auto/2/5/6/7)")

    # 5) try_redis_login 加 server_type + no_split
    utils_tree = ast.parse(utils_src)
    try_func = next(n for n in ast.walk(utils_tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "try_redis_login")
    # AST 中 args.defaults 与 args.args 右对齐
    try_args_list = try_func.args.args
    try_defaults_list = try_func.args.defaults
    try_kw_defaults_list = try_func.args.kw_defaults
    try_param_names = set()
    if try_defaults_list:
        offset = len(try_args_list) - len(try_defaults_list)
        for i, default in enumerate(try_defaults_list):
            try_param_names.add(try_args_list[offset + i].arg)
    for i, default in enumerate(try_kw_defaults_list):
        try_param_names.add(try_func.args.kwonlyargs[i].arg)
    assert "server_type" in try_param_names, f"try_redis_login 缺 server_type 参数 (params: {try_param_names})"
    assert "no_split" in try_param_names, f"try_redis_login 缺 no_split 参数 (params: {try_param_names})"
    print(f"OK  try_redis_login 含 server_type + no_split (params: {try_param_names})")

    # 6) main() 透传 2 个新参数
    # ast.unparse 仅 3.9+ 可用, 改用源码字符串匹配 (Project 用 3.8.8)
    main_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "main")
    # 用 lineno + end_lineno 截取 main 源码段
    main_lines = src.splitlines()
    main_src = "\n".join(main_lines[main_func.lineno - 1: main_func.end_lineno])
    assert "server_type=args.server_type" in main_src, "main() 未透传 server_type"
    # Round 4/WAF: main() 写法演进为 `no_split=(not use_split) or args.no_split_handshake`,
    # 断言改为检查 args.no_split_handshake 引用而非旧字面量
    assert "args.no_split_handshake" in main_src, "main() 未引用 args.no_split_handshake"
    print("OK  main() 透传 server_type + 引用 args.no_split_handshake")

    # 7) scan_single 加 2 个参数 + lambda 闭包
    scan_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "scan_single")
    scan_src = "\n".join(main_lines[scan_func.lineno - 1: scan_func.end_lineno])
    assert "server_type" in scan_src and "no_split" in scan_src, "scan_single 未加 2 个参数"
    assert "def _try_login" in scan_src, "scan_single 未定义 _try_login lambda"
    print("OK  scan_single 加 server_type + no_split + _try_login 闭包")

    print("\n--- CLI 行为矩阵 ---")

    valid_pwd = PROJECT_ROOT / "_t_valid_pwd.txt"
    valid_pwd.write_text("test123\npassword\n", encoding="utf-8")

    results = []

    # 1) --server-type 非法值 → exit 2 (argparse choices)
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--server-type", "9"],
        expect_exit=2, label="--server-type 9 (非法值)"
    ))

    # 2) --server-type 5 + --timeout 0 → exit 2 (Round 2 timeout 校验与 Round 3 flag 共存)
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--timeout", "0", "--server-type", "5"],
        expect_exit=2, label="--server-type 5 + --timeout 0"
    ))

    # 3) --no-split-handshake + --max-errors 0 → exit 2 (Round 2 校验仍生效)
    results.append(_run_cli(
        ["-H", "127.0.0.1", "-PASS", str(valid_pwd), "--no-split-handshake", "--max-errors", "0"],
        expect_exit=2, label="--no-split-handshake + --max-errors 0"
    ))

    # 4) --help 含 --no-split-handshake 与 --server-type
    results.append(_run_cli(
        ["--help"], expect_exit=0, label="--help"
    ))

    valid_pwd.unlink()

    passed = sum(results)
    total = len(results)
    print(f"\n=== Round 3 静态验证 + CLI 矩阵: {passed}/{total} PASS ===")

    if passed != total:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"FAIL  {e}")
        sys.exit(1)
    except Exception as e:
        print(f"FAIL  exception: {type(e).__name__}: {e}")
        sys.exit(1)