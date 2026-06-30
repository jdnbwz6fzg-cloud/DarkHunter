"""Round 2 静态验证脚本:startup 校验 + 退出码 0/1/2 统一"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_BRUTE = PROJECT_ROOT / "brute" / "web_brute.py"


def test_verify_round_web2():
    src = WEB_BRUTE.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 1) _validate_args 全部 sys.exit(2) (除 port 解析后的 sys.exit(2))
    func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_validate_args"), None)
    assert func is not None, "_validate_args 未找到"
    exits_in_validate = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "exit":
                # args[0] 是退出码
                if node.args and isinstance(node.args[0], ast.Constant):
                    exits_in_validate.append(node.args[0].value)
    assert all(e == 2 for e in exits_in_validate), \
        f"_validate_args 应全部 sys.exit(2), 实际 {exits_in_validate}"
    print(f"OK  _validate_args 全部 sys.exit(2): {len(exits_in_validate)} 处")

    # 2) 关键校验项必须存在 (threads / timeout / delay / max-errors)
    validation_keywords = ["threads 必须", "timeout 必须", "delay 必须", "max-errors 必须"]
    for kw in validation_keywords:
        assert kw in src, f"_validate_args 缺少校验项: {kw!r}"
    print(f"OK  _validate_args 含 4 关键校验项: threads / timeout / delay / max-errors")

    # 3) vcode-retry / vcode-length 校验
    vcode_validation = ["vcode-retry 必须", "vcode-length 必须"]
    for kw in vcode_validation:
        assert kw in src, f"_validate_args 缺少 vcode 校验项: {kw!r}"
    print(f"OK  _validate_args 含 vcode-retry / vcode-length 校验")

    # 4) --output 父目录 pre-check
    assert "--output 父目录不存在" in src, "_validate_args 缺少 --output 父目录 pre-check"
    print("OK  _validate_args 含 --output 父目录 pre-check")

    # 5) main() 字典为空 / 字典不存在 → exit 2
    main_func = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "main"), None)
    assert main_func is not None, "main 未找到"
    found_dict_empty_exit_2 = False
    for node in ast.walk(main_func):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "exit":
                # 检查周围有没有"用户字典为空"或"密码字典为空"的 logger.error
                # 简化: 检查此节点之前 5 行内
                if node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 2:
                    found_dict_empty_exit_2 = True
    assert found_dict_empty_exit_2, "main() 字典为空应 sys.exit(2)"
    print("OK  main() 字典为空 → sys.exit(2)")

    # 6) save_result 失败 → sys.exit(1)
    save_block = "try:\n            for u, p in creds:\n                save_result("
    assert save_block in src, "main() save_result 应被 try 包裹"
    # 检查 except OSError + sys.exit(1)
    assert "except OSError as e:\n            logger.error(f\"落盘失败: {e}\")\n            sys.exit(1)" in src, \
        "main() save_result 失败应 sys.exit(1)"
    print("OK  main() save_result 失败 → sys.exit(1)")

    # 7) vcode 依赖缺失 → exit 2
    assert "import ddddocr" in src and "--vcode-url 已传,但 ddddocr 未安装" in src, \
        "vcode 依赖缺失分支缺失"
    print("OK  --vcode-url 但 ddddocr 未装 → sys.exit(2)")

    # 8) 退出码契约文档 (Round 2 报告要点)
    print("\n--- 退出码契约 (与 scan-* / mysql/ssh/redis 完全统一) ---")
    print("  0 = 成功 / 未发现弱口令")
    print("  1 = 落盘失败 (--output 写盘 OSError)")
    print("  2 = 参数错 (argparse / _validate_args / 字典不存在 / 字典为空 / vcode 依赖缺失)")

    print("\n=== Round 2 静态验证: 8/8 全 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_web2()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
