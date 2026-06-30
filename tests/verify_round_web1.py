"""Round 1 静态验证脚本:字典扩展 + CLI epilog"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"


def test_verify_round_web1():
    src = WEB_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 1) WEB_PRIORITY_USERS 长度 == 8
    priority_users = None
    priority_passes = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if target.id == "WEB_PRIORITY_USERS" and isinstance(node.value, ast.List):
                        priority_users = [el.value for el in node.value.elts if isinstance(el, ast.Constant)]
                    elif target.id == "WEB_PRIORITY_PASSES" and isinstance(node.value, ast.List):
                        priority_passes = [el.value for el in node.value.elts if isinstance(el, ast.Constant)]
    assert priority_users is not None, "WEB_PRIORITY_USERS 未找到"
    assert priority_passes is not None, "WEB_PRIORITY_PASSES 未找到"
    assert len(priority_users) == 8, f"WEB_PRIORITY_USERS 长度应为 8, 实际 {len(priority_users)}"
    print(f"OK  WEB_PRIORITY_USERS 长度 == 8: {priority_users}")
    assert len(priority_passes) == 12, f"WEB_PRIORITY_PASSES 长度应为 12, 实际 {len(priority_passes)}"
    print(f"OK  WEB_PRIORITY_PASSES 长度 == 12: {priority_passes}")

    # 2) priority_users/passes 包含关键凭据
    assert "admin" in priority_users and "root" in priority_users
    assert "" in priority_passes and "admin" in priority_passes and "P@ssw0rd" in priority_passes
    print("OK  WEB_PRIORITY_USERS/PASSES 包含关键凭据 (admin/root/admin/P@ssw0rd)")

    # 3) '' (空密码) 在 WEB_PRIORITY_PASSES 第一位
    assert priority_passes[0] == "", f"WEB_PRIORITY_PASSES[0] 应为空密码, 实际 {priority_passes[0]!r}"
    print("OK  WEB_PRIORITY_PASSES[0] 是空密码")

    # 4) build_parser 有 epilog + formatter_class
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_parser"), None)
    assert func is not None, "build_parser 未找到"
    has_epilog = False
    has_formatter = False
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
    for kw in ["直连基线", "内网高速", "生产隐蔽", "验证码场景"]:
        assert kw in src, f"epilog 缺少关键词: {kw!r}"
    print("OK  epilog 含 4 场景关键词: 直连基线 / 内网高速 / 生产隐蔽 / 验证码场景")

    # 6) scan_target 内不再有内联 priority_users/passes (已替换为模块级常量)
    scan_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "scan_target"), None)
    assert scan_func is not None, "scan_target 未找到"
    for node in ast.walk(scan_func):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ("priority_users", "priority_passes"):
                    raise AssertionError(f"scan_target 仍有内联 priority_users/passes, 应改用模块级常量")
    print("OK  scan_target 不再有内联 priority_users/passes, 已替换为 WEB_PRIORITY_*")

    print("\n=== Round 1 静态验证: 6/6 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web1()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
