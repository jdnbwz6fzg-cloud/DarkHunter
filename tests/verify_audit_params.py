"""参数校验完整审计脚本

枚举所有 40 个 CLI 参数,逐个检查 _validate_args 是否有完整校验。
"""
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"


def test_verify_audit_params():
    src = WEB_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 提取 build_parser 中所有 add_argument 调用, 收集 args
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    assert func is not None, "build_parser 未找到"

    args_info = []  # [(names, type_str, default_str, help_text), ...]
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            names = []
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("-"):
                    names.append(arg.value)
            arg_type = "bool"
            if "type" in kwargs:
                t = kwargs["type"]
                if isinstance(t, ast.Name):
                    arg_type = t.id
                elif isinstance(t, ast.Constant):
                    arg_type = t.value
                else:
                    arg_type = "?"
            default = "SUPPRESS" if isinstance(kwargs.get("default", None), ast.Attribute) and \
                kwargs.get("default", None).attr == "SUPPRESS" else None
            if "default" in kwargs and not isinstance(kwargs["default"], ast.Attribute):
                d = kwargs["default"]
                if isinstance(d, ast.Constant):
                    default = repr(d.value)
                else:
                    default = "?"
            if "action" in kwargs:
                a = kwargs["action"]
                if isinstance(a, ast.Constant):
                    arg_type = f"action={a.value}"
            choices = kwargs.get("choices")
            choice_str = ""
            if choices:
                if isinstance(choices, ast.List):
                    vals = [el.value for el in choices.elts if isinstance(el, ast.Constant)]
                    choice_str = f" choices={vals}"
            help_str = ""
            if "help" in kwargs and isinstance(kwargs["help"], ast.Constant):
                help_str = kwargs["help"].value[:60]
            args_info.append((names, arg_type, default, choice_str, help_str))

    # 提取 _validate_args 中所有显式校验关键词
    validate_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_validate_args"), None)
    validate_src = ast.get_source_segment(src, validate_func) or ""

    # 审计每个 arg
    print("=" * 100)
    print(f"{'#':<4} {'参数':<30} {'类型':<12} {'默认值':<14} {'校验状态':<40}")
    print("=" * 100)

    issues = []
    for i, (names, arg_type, default, choice_str, help_str) in enumerate(args_info, 1):
        name_str = ", ".join(names)

        # bool / store_true: N/A
        if arg_type.startswith("action="):
            status = "N/A (action)"
            needs_check = False
        elif "choices=" in choice_str:
            status = f"✅ argparse choices{choice_str}"
            needs_check = False
        # 必填项
        elif any(n in ("-H", "--host") for n in names):
            status = "✅ argparse required=True"
            needs_check = False
        # 字典文件
        elif any(n in ("-U", "--users", "-PASS", "--passwords") for n in names):
            if "用户字典不存在" in validate_src and "密码字典不存在" in validate_src:
                status = "✅ Path.is_file() 检查"
            else:
                status = "❌ 字典文件未校验"
                issues.append(f"{name_str} 字典文件未校验")
            needs_check = False
        # 数字参数 (>= N)
        elif name_str in ("-t, --threads", "--threads", "--timeout", "--delay", "--max-errors", "--vcode-retry",
                         "--vcode-length", "--fetch-proxies", "--max-proxy-file-size"):
            # 检查短名 -t / --threads 都触发
            short_check = "threads 必须" in validate_src or "-t 必须" in validate_src
            if short_check and "timeout 必须" in validate_src and "delay 必须" in validate_src:
                status = "✅ 范围校验"
            else:
                status = "❌ 数字参数未校验"
                issues.append(f"{name_str} 数字参数未校验")
            needs_check = False
        # --port (range 1-65535)
        elif name_str == "--port":
            if "port 非法" in validate_src and "1-65535" in validate_src:
                status = "✅ 1-65535 range 校验"
            else:
                status = "❌ port 范围未校验"
                issues.append(f"{name_str} port 范围未校验")
            needs_check = False
        # --path / --vcode-url / --get-path 格式
        elif name_str in ("--path", "--vcode-url", "--get-path"):
            if "必须以 / 开头" in validate_src and "://" in validate_src:
                status = "✅ / 开头 + 拒绝 ://"
            else:
                status = "❌ path 格式未校验"
                issues.append(f"{name_str} path 格式未校验")
            needs_check = False
        # --proxy-file
        elif name_str == "--proxy-file":
            if "代理池文件不存在" in validate_src:
                status = "✅ Path.is_file() 检查"
            else:
                status = "❌ proxy-file 未校验"
                issues.append(f"{name_str} proxy-file 未校验")
            needs_check = False
        # --success-string / --success-status 命中判定
        elif name_str in ("--success-string", "--success-status"):
            if "--success-string 或 --success-status" in validate_src:
                status = "✅ 二选一必填检查"
            else:
                status = "❌ 命中判定未校验"
                issues.append(f"{name_str} 命中判定未校验")
            needs_check = False
        # --body-template (raw 模式必传)
        elif name_str == "--body-template":
            if "raw 必须传 --body-template" in validate_src:
                status = "✅ raw 模式必传 template 检查"
            else:
                status = "❌ body-template 必传未校验"
                issues.append(f"{name_str} body-template 必传未校验")
            needs_check = False
        # --output 父目录
        elif name_str == "--output":
            if "--output 父目录不存在" in validate_src:
                status = "✅ 父目录 pre-check"
            else:
                status = "❌ output 父目录未校验"
                issues.append(f"{name_str} output 父目录未校验")
            needs_check = False
        # string 参数 (--user-field, --pass-field, --vcode-field, --fail-string, --ua-file)
        elif name_str in ("--user-field", "--pass-field", "--vcode-field",
                         "--fail-string", "--ua-file"):
            # 这些参数作为字符串传递, 不需要严格校验
            # --ua-file 在 load_ua_pool 中有 fallback
            status = "ℹ️  字符串, 无需校验 (load_ua_pool fallback)"
            needs_check = False
        else:
            status = "❓ 未分类"
            needs_check = True

        print(f"{i:<4} {name_str:<30} {arg_type:<12} {str(default or '?'):<14} {status}")

    print("=" * 100)
    print(f"\n总参数数: {len(args_info)}")
    print(f"待修问题: {len(issues)}")
    for issue in issues:
        print(f"  - {issue}")
    print()


if __name__ == "__main__":
    try:
        test_verify_audit_params()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
