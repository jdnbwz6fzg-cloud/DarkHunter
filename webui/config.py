"""@Project : DarkHunter
@File    : webui/config.py
@Author  : darkhunter-team
@Time    : 2026-07-01
@脚本说明: WebUI 配置 (dataclass + argparse 工厂).

设计要点:
    - 工厂模式 ``WebUIConfig.from_argv`` 让 verify_webui_startup.py 等测试
      可注入任意 config 而不依赖真实 argv.
    - 默认值匹配方案 §6.2 (host=127.0.0.1 / port=8765 / max_concurrent=3 / jobs_dir=./data/webui_jobs/).
    - ``jobs_dir_path`` 走 pathlib.Path 让 create_app.lifespan 直接 ``mkdir(parents=True, exist_ok=True)``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path


@dataclass
class WebUIConfig:
    """WebUI 运行配置 (不可变快照, 由 main / from_argv 构造一次).

    :param host: 监听地址, 默认 127.0.0.1 (本地开发); 局域网用 0.0.0.0.
    :param port: 监听端口, 默认 8765 (避开 Yakit 8080 / 内网常用 8000 / 9000).
    :param auth_token: 启用后 API 可带 ``Authorization: Bearer <token>``,
        浏览器登录后走签名 cookie; 留空 = 不鉴权 (仅本地开发).
    :param jobs_dir: 任务状态 JSON 文件持久化目录; 启动时自动 ``mkdir -p``.
    :param max_concurrent: 同时运行的最大子进程数 (asyncio.Semaphore),
        防 brute 200 线程 × N 把底层资源耗尽.
    """

    host: str = "127.0.0.1"
    port: int = 8765
    auth_token: str = None  # type: ignore[assignment]
    jobs_dir: str = "./data/webui_jobs/"
    max_concurrent: int = 3

    @property
    def jobs_dir_path(self) -> Path:
        """``Path(self.jobs_dir)`` — 让 lifespan / service 层 ``mkdir(parents=True, exist_ok=True)``."""
        return Path(self.jobs_dir)

    @classmethod
    def from_argv(cls, argv: list = None) -> "WebUIConfig":
        """``argparse`` 工厂; ``argv=None`` 时走 ``sys.argv[1:]``.

        :param argv: 测试可注入 ``['--port', '9999']`` 等; None = 真实命令行.
        :return: 完整 ``WebUIConfig`` 快照.
        """
        parser = argparse.ArgumentParser(
            prog="darkhunter-webui",
            description="DarkHunter WebUI 配置 (内部由 create_app + main 调用)",
        )
        parser.add_argument("--host", default="127.0.0.1", help="监听地址 (默认 127.0.0.1)")
        parser.add_argument("--port", type=int, default=8765, help="端口 (默认 8765)")
        parser.add_argument("--token", default=None, help="WebUI 鉴权 token (API Bearer / 浏览器登录)")
        parser.add_argument("--jobs-dir", default="./data/webui_jobs/", help="任务状态持久化目录")
        parser.add_argument("--max-concurrent", type=int, default=3, help="最大并发任务数")
        args = parser.parse_args(argv)
        return cls(
            host=args.host,
            port=args.port,
            auth_token=args.token,
            jobs_dir=args.jobs_dir,
            max_concurrent=args.max_concurrent,
        )
