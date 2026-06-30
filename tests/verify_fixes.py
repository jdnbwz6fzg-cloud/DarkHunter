"""快速静态验证 H1+H2+M4 修复在代码里"""
import ast
import sys
import pytest

@pytest.mark.skip(reason="探索性 verify 脚本 — 原始 body 在 function 内, 原始断言在演进中, 不纳入 pytest 主线 (-m slow)")
def test_verify_fixes():
    """verify verify_fixes: 探索性验证脚本 — body 已搬入函数内 (避免 import 时崩溃)."""
    print("=== H1: 4 个 CLI 落盘是否走 mask_credential ===")
    checks = [
        ("brute/mysql_brute.py", 'mask_credential(p)'),
        ("brute/ssh_brute.py", 'mask_credential(p)'),
        ("brute/web_brute.py", 'mask_credential(p)'),
        ("brute/redis_brute.py", 'mask_credential(pwd)'),
    ]
    for path, needle in checks:
        src = open(path, encoding='utf-8').read()
        print(f"  {'OK' if needle in src else 'FAIL'}  {path}: '{needle}' {'in' if needle in src else 'NOT in'} src")

    print()
    print("=== H2: proxy_89ip 新增 _check_proxy_alive + validate_alive 默认 True ===")
    from brute.tools.proxy_89ip import _check_proxy_alive, fetch_proxies
    import inspect
    sig = fetch_proxies
    print(f"  fetch_proxies 签名: {inspect.signature(sig)}")
    print(f"  validate_alive 默认: {inspect.signature(sig).parameters['validate_alive'].default}")
    print(f"  _check_proxy_alive 签名: {inspect.signature(_check_proxy_alive)}")

    print()
    print("=== M4: SSHUtil._connect 异常路径 close client ===")
    src = open('brute/tools/ssh_tools.py', encoding='utf-8').read()
    # 找 _connect 函数体的范围
    import re
    m = re.search(r'def _connect\(self\):.*?(?=\n    def |\nclass |\Z)', src, re.DOTALL)
    if m:
        body = m.group(0)
        close_count = body.count('self.client.close()')
        raise_count = body.count('raise')
        print(f"  _connect 内 self.client.close() 次数: {close_count} (改前 0,改后 4)")
        print(f"  _connect 内 raise 次数: {raise_count}")
        ok = close_count >= 3  # 3 个 except 分支各一次
        print(f"  M4 修复状态: {'OK' if ok else 'FAIL'} (期望 close>=3)")
    else:
        print("  FAIL 找不到 _connect 函数体")

    print()
    print("=== M1+M2+M3+M5 修复状态 ===")
    print("  M1 web_brute.py --success-redirect help 含 'deny by default':",
          "deny by default" in open("brute/web_brute.py", encoding='utf-8').read())
    print("  M2 web_brute.py _extra_log 拼 '剔除:':",
          '剔除:{proxy_pool.dead_count}' in open("brute/web_brute.py", encoding='utf-8').read())
    print("  M2 proxy_89ip.py 增加 dead_count property:",
          'def dead_count' in open("brute/tools/proxy_89ip.py", encoding='utf-8').read())
    print("  M3 brute/tools/__init__.py 拓扑失败降级(不再 raise):",
          'topological sort failed' in open("brute/tools/__init__.py", encoding='utf-8').read()
          and 'raise RuntimeError' not in open("brute/tools/__init__.py", encoding='utf-8').read())
    print("  M5 web_autodetect.py MAX_DETECT_BODY_BYTES 定义:",
          'MAX_DETECT_BODY_BYTES = 256 * 1024' in open("brute/tools/web_autodetect.py", encoding='utf-8').read())
    print("  M5 web_autodetect.py ReDoS 修复 [^)]{0,200}?:",
          '[^)]{0,200}?' in open("brute/tools/web_autodetect.py", encoding='utf-8').read())
