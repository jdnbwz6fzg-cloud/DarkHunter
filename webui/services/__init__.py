"""@Project : DarkHunter
@File    : webui/services/__init__.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI services 包初始化.

设计要点:
    - 子进程化调 CLI (recon.scan_*) 而非 importlib, 保证 sys.argv 隔离 + Ctrl+C 干净退出
      (与 webui/__init__.py 同款约束).
    - 本包只编排业务, 不重写 mask_credential / 4 态语义 / save_result (AGENTS.md §4 landmines).
    - JobManager 是单进程全局单例, 挂在 ``app.state.job_manager`` (lifespan 创建 + 销毁).
"""