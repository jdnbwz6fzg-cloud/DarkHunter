"""@Project : DarkHunter
@File    : data/__init__.py
@脚本说明: 内置规则资源包.

设计要点:
    - 让 setuptools package-data 能把 ``data/cve_rules.json`` 安装到 ``site-packages/data``.
    - 运行时代码仍通过 ``tools.cve_match`` 的 project-root fallback 读取规则文件.
"""

