"""第 2 轮 (L1+L2+L3) 静态验证脚本"""
import ast
import subprocess
import sys

print("=== L1: precheck_port 唯一定义在 net_utils.py ===")
files_l1 = [
    ("brute/tools/net_utils.py", 1),
    ("brute/mysql_brute.py", 0),
    ("brute/ssh_brute.py", 0),
    ("tools/redis_brute_io.py", 0),
]
all_ok = True
for f, expected in files_l1:
    src = open(f, encoding="utf-8").read()
    n = sum(1 for node in ast.walk(ast.parse(src))
            if isinstance(node, ast.FunctionDef) and node.name == "precheck_port")
    ok = (n == expected)
    all_ok = all_ok and ok
    print(f"  {'OK ' if ok else 'FAIL'}  {f}: {n} 个 def (期望 {expected})")

print()
print("=== L1 (附加): ssh except 已收窄 (不能有 bare 'except Exception' 紧跟 socket) ===")
src = open("brute/ssh_brute.py", encoding="utf-8").read()
has_bare = "except Exception:" in src
print(f"  {'OK ' if not has_bare else 'FAIL'}  bare except Exception: {has_bare}")

print()
print("=== L2: load_useragents 已删, load_ua_pool utf-8-sig ===")
import os
hits = []
for root in ["brute", "tools"]:
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if fn.endswith(".py"):
                fp = os.path.join(dirpath, fn)
                with open(fp, encoding="utf-8") as fh:
                    for ln_no, line in enumerate(fh, 1):
                        if "load_useragents" in line:
                            hits.append(f"{fp}:{ln_no}:{line.rstrip()}")
print(f"  'load_useragents' 命中: {len(hits)} 行 (期望 0)")
for h in hits:
    print(f"    {h}")
all_ok = all_ok and (len(hits) == 0)

src = open("brute/tools/web_utils.py", encoding="utf-8").read()
utf8sig_ok = 'encoding="utf-8-sig"' in src
print(f"  {'OK ' if utf8sig_ok else 'FAIL'}  web_utils.py 含 utf-8-sig: {utf8sig_ok}")
all_ok = all_ok and utf8sig_ok

print()
print("=== L3: 4 CLI 走 configure_root_logger, 无 logging.basicConfig ===")
clis = ["brute/mysql_brute.py", "brute/redis_brute.py", "brute/ssh_brute.py", "brute/web_brute.py"]
for f in clis:
    src = open(f, encoding="utf-8").read()
    has_basic = "logging.basicConfig" in src
    has_root = "configure_root_logger" in src
    ok = (not has_basic) and has_root
    all_ok = all_ok and ok
    print(f"  {'OK ' if ok else 'FAIL'}  {f}: basicConfig={has_basic}, configure_root_logger={has_root}")

print()
print("=== L3 (附加): 4 CLI --help 直接运行 (非 dispatch) ===")
for f in clis:
    r = subprocess.run([sys.executable, f, "--help"],
                       capture_output=True, text=True, cwd=".")
    # argparse --help 会 print usage 并以 sys.exit(0) 收尾,PowerShell 表现为 exit 255 是正常
    head = r.stdout.strip().splitlines()[0] if r.stdout.strip() else (r.stderr.strip().splitlines()[0] if r.stderr.strip() else "(无输出)")
    ok = ("usage:" in r.stdout) or ("usage:" in r.stderr)
    all_ok = all_ok and ok
    print(f"  {'OK ' if ok else 'FAIL'}  {f}: {head[:70]}")

print()
print("=== 综合: brute/tools/__init__.py 注入项目根(让 darkhunter 在直接运行下可见) ===")
src = open("brute/tools/__init__.py", encoding="utf-8").read()
inj = "sys.path.insert(0, _PROJECT_ROOT)" in src
print(f"  {'OK ' if inj else 'FAIL'}  sys.path 注入: {inj}")
all_ok = all_ok and inj

print()
print("=== 总评: %s ===" % ("ALL PASS" if all_ok else "SOME FAILED"))
sys.exit(0 if all_ok else 1)