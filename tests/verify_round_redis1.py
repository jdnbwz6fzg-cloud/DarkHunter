"""Round 1 静态验证脚本:字典优先级扩展 + CLI epilog"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REDIS_BRUTE = PROJECT_ROOT / "brute" / "redis_brute.py"


def test_verify_round_redis1():
    src = REDIS_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 1) REDIS_PRIORITY 长度 == 9
    priority = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "REDIS_PRIORITY":
                    if isinstance(node.value, ast.List):
                        priority = [el.value for el in node.value.elts if isinstance(el, ast.Constant)]
    assert priority is not None, "REDIS_PRIORITY 未找到"
    assert len(priority) == 9, f"REDIS_PRIORITY 长度应为 9, 实际 {len(priority)}"
    print(f"OK  REDIS_PRIORITY 长度 == 9: {priority}")

    # 2) 包含特定 9 条
    expected = ['', 'redis', 'Redis@123', 'redis123', '123456', '666888', 'password', 'admin', 'test']
    for pwd in expected:
        assert pwd in priority, f"REDIS_PRIORITY 缺少: {pwd!r}"
    print(f"OK  REDIS_PRIORITY 9 条全部包含: {expected}")

    # 3) '' (空密码) 在第一位 (最高优先级)
    assert priority[0] == '', f"REDIS_PRIORITY[0] 应为空密码, 实际 {priority[0]!r}"
    print(f"OK  REDIS_PRIORITY[0] 是空密码")

    # 4) build_parser 有 epilog 参数
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    assert func is not None, "build_parser 未找到"
    has_epilog = False
    has_formatter = False
    # 查内部 argparse.ArgumentParser(...) 调用
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "ArgumentParser":
                for kw in node.keywords:
                    if kw.arg == "epilog":
                        has_epilog = True
                    if kw.arg == "formatter_class":
                        has_formatter = True
    assert has_epilog, "ArgumentParser 缺少 epilog 参数"
    assert has_formatter, "ArgumentParser 缺少 formatter_class 参数 (RawDescriptionHelpFormatter)"
    print("OK  ArgumentParser 含 epilog + formatter_class=RawDescriptionHelpFormatter")

    # 5) epilog 文案含 4 场景关键词
    for kw in ["默认基线", "内网高速", "生产隐蔽", "ACL"]:
        assert kw in src, f"epilog 缺少关键词: {kw!r}"
    print("OK  epilog 含 4 场景关键词: 默认基线 / 内网高速 / 生产隐蔽 / ACL")

    # 6) 模块顶部 docstring 仍存在 (没被破坏)
    assert src.startswith('"""') or '"""' in src[:2000], "模块顶部 docstring 缺失"
    print("OK  模块顶部 docstring 存在")

    print("\n=== Round 1 静态验证: 6/6 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_redis1()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
