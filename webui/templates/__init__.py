"""@Project : DarkHunter
@File    : webui/templates/__init__.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: Jinja2 模板目录 package 标记 (空文件).

设计要点:
    - Jinja2 ``Templates(directory=...)`` 不要求 ``__init__.py``, 但保留空文件
      让 ``webui.templates.*`` 走 import 体系可被静态分析识别为 package.
    - 不在模板目录写 Python 代码; 模板本身由 ``base.html`` / ``index.html`` /
      ``jobs/*.html`` / ``results/view.html`` / ``credentials/list.html`` 组成.
"""