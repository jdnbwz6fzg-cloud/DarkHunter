"""@Project : DarkHunter
@File    : wordlists/__init__.py
@脚本说明: 内置字典资源包.

设计要点:
    - 让 setuptools package-data 能把 ``wordlists/*.txt`` / ``*.dict`` 安装到
      ``site-packages/wordlists``.
    - 运行时代码仍通过 ``tools.dict_loader.WORDLISTS_DIR`` 读取实际文件, 本包不暴露 API.
"""

