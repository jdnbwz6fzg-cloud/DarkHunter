"""Round 5 静态验证: 利用层加固 (SSH fingerprint / 软链审计 / IP 白名单 / 异常兜底)"""
import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REDIS_UTILS = PROJECT_ROOT / "brute" / "tools" / "redis_utils.py"


def test_verify_round_redis5():
    src = REDIS_UTILS.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # ===== 静态断言 =====
    # 1) _audit_symlink_chain 函数已定义
    utils_funcs = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert "_audit_symlink_chain" in utils_funcs, "_audit_symlink_chain 函数缺失"
    print("OK  _audit_symlink_chain 函数已定义")

    # 2) _is_lhost_in_lan 函数已定义
    assert "_is_lhost_in_lan" in utils_funcs, "_is_lhost_in_lan 函数缺失"
    print("OK  _is_lhost_in_lan 函数已定义")

    # 3) ALLOWED_LHOST_RANGES 含 4 个内网段
    allowed_nets = [n for n in ast.walk(tree)
                    if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "ALLOWED_LHOST_RANGES"
                            for t in n.targets)]
    assert allowed_nets, "ALLOWED_LHOST_RANGES 缺失"
    net = allowed_nets[0]
    # 3.8 兼容: 用 lineno/end_lineno 切片代替 ast.unparse (3.9+)
    src_lines = src.splitlines()
    nets_str = "\n".join(src_lines[net.lineno - 1: net.end_lineno])
    for expected in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]:
        assert expected in nets_str, f"ALLOWED_LHOST_RANGES 缺 {expected}"
    print(f"OK  ALLOWED_LHOST_RANGES 含 4 个内网段: 10/8, 172.16/12, 192.168/16, 127/8")

    # 4) _validate_ssh_public_key 含 fingerprint 计算
    ssh_func = next(n for n in ast.walk(tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "_validate_ssh_public_key")
    # 3.8 兼容: 用 lineno/end_lineno 切片代替 ast.unparse (3.9+)
    ssh_src = "\n".join(src_lines[ssh_func.lineno - 1: ssh_func.end_lineno])
    assert "hashlib.sha256" in ssh_src, "_validate_ssh_public_key 缺 hashlib.sha256 fingerprint"
    print("OK  _validate_ssh_public_key 含 hashlib.sha256 fingerprint 计算")

    # 5) _validate_webshell_path 内部调用 _audit_symlink_chain
    ws_func = next(n for n in ast.walk(tree)
                   if isinstance(n, ast.FunctionDef) and n.name == "_validate_webshell_path")
    # 3.8 兼容: 用 lineno/end_lineno 切片代替 ast.unparse (3.9+)
    ws_src = "\n".join(src_lines[ws_func.lineno - 1: ws_func.end_lineno])
    assert "_audit_symlink_chain" in ws_src, "_validate_webshell_path 未调用 _audit_symlink_chain"
    print("OK  _validate_webshell_path 调用 _audit_symlink_chain")

    # 6) _validate_reverse_shell_target 调用 _is_lhost_in_lan + 公网 warning
    rsh_func = next(n for n in ast.walk(tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "_validate_reverse_shell_target")
    # 3.8 兼容: 用 lineno/end_lineno 切片代替 ast.unparse (3.9+)
    rsh_src = "\n".join(src_lines[rsh_func.lineno - 1: rsh_func.end_lineno])
    assert "_is_lhost_in_lan" in rsh_src, "_validate_reverse_shell_target 未调用 _is_lhost_in_lan"
    assert "公网" in rsh_src or "不内网" in rsh_src, "_validate_reverse_shell_target 缺公网 warning"
    print("OK  _validate_reverse_shell_target 调用 _is_lhost_in_lan + 公网 warning")

    # 7) _dump_payload 兜底异常缩小
    dump_func = next(n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name == "_dump_payload")
    # 3.8 兼容: 用 lineno/end_lineno 切片代替 ast.unparse (3.9+)
    dump_src = "\n".join(src_lines[dump_func.lineno - 1: dump_func.end_lineno])
    # 应该有 except (OSError, ValueError, UnicodeDecodeError) 分支
    has_narrow_except = False
    for node in ast.walk(dump_func):
        if isinstance(node, ast.ExceptHandler):
            if node.type and isinstance(node.type, ast.Tuple):
                # 3.8 兼容: 源码切片代替 ast.unparse (3.9+)
                for elt in node.type.elts:
                    elt_src = "\n".join(src_lines[elt.lineno - 1: elt.end_lineno])
                    if "OSError" in elt_src and "ValueError" in elt_src:
                        has_narrow_except = True
                        break
                if has_narrow_except:
                    break
    assert has_narrow_except, "_dump_payload 兜底异常未缩小 (仍用 bare except Exception)"
    print("OK  _dump_payload 兜底异常缩小到 (OSError, ValueError, UnicodeDecodeError)")

    # 8) import hashlib 已加
    assert "import hashlib" in src, "缺 import hashlib"
    print("OK  import hashlib 已加")

    print("\n=== Round 5 静态验证: 8/8 PASS ===")


if __name__ == "__main__":
    try:
        test_verify_round_redis5()
        sys.exit(0)
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
