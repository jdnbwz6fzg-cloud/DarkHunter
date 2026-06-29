# AGENTS.md — DarkHunter

> Rules for any AI agent (Claude Code / Cursor / Codex / Copilot / Cline / Devin / OpenCode / Hermes …)
> working inside this repo. Read once, follow every time.
> Full project dev constraints: `document/开发规范(本项目).md` (9 节) + global `~/.claude/claude开发约束.md`.

---

## 1. Ponytail ladder (default code style)

This repo adopts the [Ponytail](https://github.com/DietrichGebert/ponytail) "lazy senior dev"
convention as the default code style. Before writing any code, stop at the first rung that
holds (from Ponytail's `AGENTS.md`, full text at
`~/.claude/plugins/marketplaces/ponytail/AGENTS.md` — read that file in full the first time):

```
1. Does this need to exist?           → no: skip it (YAGNI)
2. Already in this codebase?          → reuse it, don't rewrite
3. Stdlib does it?                    → use it
4. Native platform feature?           → use it
5. Already-installed dependency?      → use it
6. Can this be one line?              → one line
7. Only then: the minimum that works
```

Hard rules inherited from Ponytail:

- No abstractions that weren't explicitly requested.
- No new dependency if it can be avoided.
- No boilerplate nobody asked for.
- Deletion over addition. Boring over clever. Fewest files possible.
- Bug fix = root cause, not symptom. Grep every caller of the function you touch.
- Mark intentional simplifications with a `# ponytail:` comment, naming the ceiling and upgrade path.
- Never lazy about: understanding the problem (read it fully, trace the real flow),
  input validation at trust boundaries, error handling that prevents data loss, security,
  anything explicitly requested.

---

## 2. DarkHunter overrides (over Ponytail defaults)

DarkHunter is a *pentest / security tool*, so three project-specific rules **override** Ponytail
when they conflict. When in doubt, **DarkHunter wins**.

### 2.1 方案 / 流程文档 **REQUIRED** (overrides Ponytail YAGNI)

Ponytail says "don't write docs nobody asked for". DarkHunter says: for any non-trivial change,
the **plan comes first, code second**. Required in `document/开发计划(方案)/YYYY-MM-DD-方案名称.md`
when ANY of:

- new business module · 3rd-party integration · DB schema change
- core flow change · architecture change · significant perf optimization
- ≥ 3 files / ≥ 2 modules / risky business / large scope

Plan → user confirms → fork subagent to implement → verify script. No plan, no merge.

### 2.2 Subagent for multi-file work (overrides Ponytail "fewest agents")

Ponytail implies one agent handles it all. DarkHunter **requires** parallel subagents when:

- ≥ 3 files to modify
- ≥ 2 independent modules
- tasks are decomposable and parallel-safe

Use the 3-agent pattern (顶层 / recon / brute) when scope allows. Each subagent must declare
(a) which files it touches, (b) which files it does NOT touch, (c) acceptance commands.

### 2.3 docstring **REQUIRED** (overrides Ponytail "no boilerplate")

Ponytail flags docstrings as boilerplate. DarkHunter requires them on every class / method /
field / constant. **Project-specific style (§1.1 of `开发规范(本项目).md`)**:

```python
"""@Project : DarkHunter
@File    : <path>
@脚本说明: <one-line purpose>.

设计要点:
    - <why this exists, when to use it>
    - <key invariants the caller must respect>
"""
def foo(x: int, *, timeout: float = 5.0) -> bool:
    """<one-line 功能描述>.

    :param x: <业务含义, not just "input x">.
    :param timeout: <业务含义>; 0 means no timeout.
    :return: <True means ...>.
    :raises ValueError: <when and why>.
    """
```

Field / constant uses inline `#` (not a docstring). Single-line `//` style is forbidden.

---

## 3. Project quirks (read once)

| Quirk | Why |
|---|---|
| **Brand**: `DarkHunter` (not `DarkHunter` k-variant — see `CHANGELOG.md`). Subtool CLI names keep `darkhunter` prefix. | Project rename 2026-06-27 |
| **No git on Windows PowerShell** — use `pathlib`, `glob`, `difflib` instead of `git` invocations. | Env constraint, see `~/.claude/CLAUDE.md` |
| **PowerShell GBK codepage** — set `PYTHONIOENCODING=utf-8` for scripts that print `µ — … →`; or call `sys.stdout.reconfigure(encoding='utf-8')`. | Env constraint |
| **Yak / Yakit MCP** at `http://127.0.0.1:11432/mcp`; fallback to `D:\Tools\Yakit\yakit-projects\yak-engine\yak.exe` when MCP server is down. | See `reference-yakit-cli-usage.md` |
| **12 CLI subtools + 横向基建** — all stable as of 2026-06-28. Don't refactor `darkhunter.py` / `darkhunter/` / `tools/` / `setting/` without a plan. | See `project-top-infra-baseline.md` |
| **测试靶机**: `192.168.88.66` (MySQL/Redis/SSH/Web 默认凭据) + `192.168.88.130` (Apache OA). 内网 `192.168.3.0/24`. | See `project-test-target-88.66.md` |

---

## 4. Don't do these (DarkHunter-specific landmines)

- Don't add `requests` / `packaging` / any new runtime dep without a plan (§2.1) — use stdlib
  + already-vendored `urllib3` + `paramiko`.
- Don't touch `setting/color.py` ANSI values — they break every subtool's theme.
- Don't delete `tools/_shared_loader.py` — legacy compat shim, still imported.
- Don't change `darkhunter.py` dispatch shape without updating all 12 subtools.
- Don't refactor `recon/common.py::run_scan` — 6 subtools depend on its 4 态 semantics + Ctrl+C handler.
- Don't drop `result_writer.save_result` permissions tightening (POSIX 0600 / Windows icacls) —
  credential leakage is a real blast radius for a pentest tool.

---

## 5. Verification contract

Every non-trivial change ships with a `verify_<feature>.py` that exits 0 on PASS, non-zero on FAIL.
Examples: `verify_fingerprint.py`, `verify_cve_match.py`, `verify_brute_reuse.py`. Pattern:

```python
def main() -> int:
    """...:return: 0 PASS, 1 FAIL, 2 SKIP (no target available)."""
```

Real-target end-to-end runs on `192.168.88.66` are the gold standard. Localhost-only verify is a
necessary but not sufficient condition for merge.

---

*Last updated: 2026-06-29 — adopted Ponytail v4.8.3 as default code style, with 3 explicit
DarkHunter overrides (§2.1 / §2.2 / §2.3) and 6 project quirks (§3) + 6 landmines (§4).*