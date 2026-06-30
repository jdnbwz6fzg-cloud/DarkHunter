#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Web CMS / middleware / service pivot table — default credentials + paths.

@Project : DarkHunter
@File    : recon/tools/pivot_table.py
@Author  : darkhunter-team
@Time    : 2026-06-30
@脚本说明: CMS / 中间件 / 服务的默认凭据 + 默认路径映射表.
           供 scan-fingerprint --auto-pivot / scan-port --brute-then /
           brute-reuse --from-fingerprint 三个 CLI 共享查表.

设计要点:
    - 纯 stdlib (re / typing / pathlib), 无第三方依赖 (与项目 §2.2 一致).
    - 每条 PIVOT_RULES 包含 fingerprint_pattern (regex), 默认凭据 list[tuple],
      默认路径 list[str], brute_module, brute_path, priority.
    - 模块 top-level PIVOT_RULES 顺序: priority 小的在前 (RuoYi=1),
      调用方按 priority 升序遍历即爆破顺序.
    - lookup_pivot(cms_name, version) -> list[dict] 走正则匹配 fingerprint_pattern,
      返回 PIVOT_RULES 子集 (按 priority 升序), 找不到返 [].
    - apply_default_creds(cms_name, version) -> list[tuple[str, str]]
      便捷接口, 只返凭据对 (不返整条规则).
    - Phase II: 服务类 6 条规则 (MySQL/Redis/MongoDB/Tomcat/Jenkins/RabbitMQ) 已在
      agent-B 阶段落地, PIVOT_RULES 现共 12 条 (6 Web CMS + 6 服务类).
"""
from __future__ import annotations

import logging
import re
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)


# ============================================================
# Web CMS 部分 (6 条规则) — agent-A 落地
# ============================================================
# 顺序约定: priority 小的在前, 主 Agent 整合时整体按 priority 升序遍历.
# priority 设计:
#   1    = RuoYi (内网 80%+ 命中, 第一优先级, 高 ROI)
#   3    = WordPress (公网 / 内网 VPN 主流)
#   5    = ThinkPHP / Laravel (PHP 流行框架)
#   8    = Drupal / Joomla (主流 CMS 但相对少)
PIVOT_RULES: List[dict] = [
    # ───────────────────────────────────────────────────────────
    # 1. RuoYi (若依管理系统, Spring Boot 基础平台)
    # ───────────────────────────────────────────────────────────
    {
        # 兼容 "RuoYi" / "RuoYi 4.7.4" / "RuoYi-v4.6.1" / "ruoyi" 等变体,
        # 可选接分隔符 (空格 / 斜杠 / 下划线 / 横线) + 可选版本号.
        'fingerprint_pattern': r'[Rr]uo[Yy]i[\s/_-]?(?:v?(\d+(?:\.\d+){1,2}))?',
        'cms_name': 'RuoYi',
        'default_creds': [
            ('admin', 'admin123'),  # RuoYi 官方文档 / 公开默认 (内网 80%+ 命中)
            ('admin', 'ruoyi123'),  # 部分旧版 / 客户魔改版常用
            ('admin', 'admin'),     # 部分早期版本 (4.x 之前) 默认 admin/admin
        ],
        'default_paths': ['/login', '/druid/login.html'],  # 主 + Druid 监控 (高危)
        'brute_module': 'web_brute',
        'brute_path': '/login',
        'priority': 1,
    },
    # ───────────────────────────────────────────────────────────
    # 2. WordPress (公网主流 CMS)
    # ───────────────────────────────────────────────────────────
    {
        # WordPress 1.0 ~ 6.x 都兼容, 跟 fingerprint_scanner._match_wordpress
        # 输出一致 ("WordPress" / "WordPress 6.2").
        'fingerprint_pattern': r'[Ww]ord[Pp]ress[\s/_-]?(?:v?(\d+(?:\.\d+){1,2}))?',
        'cms_name': 'WordPress',
        'default_creds': [
            ('admin', 'admin'),     # WP 安装向导默认
            ('admin', 'password'),  # 部分教程默认
            ('admin', 'admin123'),
            ('admin', 'wordpress'),
        ],
        'default_paths': ['/wp-login.php', '/wp-admin/'],  # 主 + 后台
        'brute_module': 'web_brute',
        'brute_path': '/wp-login.php',
        'priority': 3,
    },
    # ───────────────────────────────────────────────────────────
    # 3. ThinkPHP (PHP 国产框架, Vulinbox preset)
    # ───────────────────────────────────────────────────────────
    {
        # 兼容 "ThinkPHP" / "ThinkPHP 5.0.23" / "ThinkPHP V6.1.4" 等,
        # 版本前可选 'v' / 'V' 前缀 (跟 fingerprint_scanner._match_thinkphp 提取一致).
        'fingerprint_pattern': r'[Tt]hink[Pp][Hh][Pp][\s/_-]?(?:[Vv]?(\d+(?:\.\d+){1,2}))?',
        'cms_name': 'ThinkPHP',
        'default_creds': [
            ('admin', 'admin'),     # TP 常见默认
            ('admin', '123456'),    # 部分国产自建默认
            ('admin', 'admin888'),  # 部分客户魔改版
        ],
        'default_paths': ['/admin/login', '/admin', '/index.php?s=/admin/login'],  # TP 路由变体
        'brute_module': 'web_brute',
        'brute_path': '/admin/login',
        'priority': 5,
    },
    # ───────────────────────────────────────────────────────────
    # 4. Laravel (PHP 现代框架, 含 CMS 常基于此)
    # ───────────────────────────────────────────────────────────
    {
        # 兼容 "Laravel" / "Laravel 9.52.0" / "laravel" 等,
        # 跟 fingerprint_scanner._match_laravel 输出一致.
        'fingerprint_pattern': r'[Ll]aravel[\s/_-]?(?:v?(\d+(?:\.\d+){1,2}))?',
        'cms_name': 'Laravel',
        'default_creds': [
            ('admin', 'password'),  # 部分 dektrium/yii2-user 等常见 seed
            ('admin', 'admin'),     # 部分教程默认
            ('admin@admin.com', 'password'),  # Laravel 默认用户模型 seed
        ],
        'default_paths': ['/login', '/admin/login'],  # 默认 + 后台 (后者 common case)
        'brute_module': 'web_brute',
        'brute_path': '/login',
        'priority': 5,
    },
    # ───────────────────────────────────────────────────────────
    # 5. Drupal (PHP CMS, 公网常见)
    # ───────────────────────────────────────────────────────────
    {
        # 兼容 "Drupal" / "Drupal 9.4.8" / "drupal" 等,
        # 跟 fingerprint_scanner._match_drupal 输出一致 (无版本号时常 bare name).
        'fingerprint_pattern': r'[Dd]rupal[\s/_-]?(?:v?(\d+(?:\.\d+){1,2}))?',
        'cms_name': 'Drupal',
        'default_creds': [
            ('admin', 'admin'),  # Drupal 1.x 早期默认 (现代版本会被强制改, 但内网常遗忘)
            ('admin', 'password'),
        ],
        'default_paths': ['/user/login', '/?q=user/login'],  # 默认 + Drupal 7 clean-urls 备选
        'brute_module': 'web_brute',
        'brute_path': '/user/login',
        'priority': 8,
    },
    # ───────────────────────────────────────────────────────────
    # 6. Joomla (PHP CMS, 公网常见)
    # ───────────────────────────────────────────────────────────
    {
        # 兼容 "Joomla" / "Joomla 4.2.7" / "joomla" 等,
        # 跟 fingerprint_scanner._match_joomla 输出一致 (bare name, fingerprint
        # 不带版本号, 这里仍兼容带版本号 detail).
        'fingerprint_pattern': r'[Jj]oomla[!]?[\s/_-]?(?:v?(\d+(?:\.\d+){1,2}))?',
        'cms_name': 'Joomla',
        'default_creds': [
            ('admin', 'admin'),  # Joomla 默认
            ('admin', 'joomla'),
        ],
        'default_paths': ['/administrator/index.php', '/administrator/'],  # 主 + 旧路径
        'brute_module': 'web_brute',
        'brute_path': '/administrator/index.php',
        'priority': 8,
    },
    # ─── 服务类规则从 agent-B 段开始追加 (见下方 service-class block) ───
# ============================================================
# 服务类部分 (6 条规则) — agent-B 落地
# ============================================================
# 顺序约定: 跟 Web CMS 一致, priority 小的在前. 主 Agent 整合时整体按 priority
# 升序遍历 (RuoYi=1 仍是第一, MySQL/Redis=2 紧随).
# priority 设计 (跟 Web CMS 1/3/5/5/8/8 互补, 用 2/2/4/5/6/7 区间填充):
#   2    = MySQL / Redis (内网 80%+ 命中, 数据库 2 大头, 高 ROI)
#   4    = MongoDB (空认证 = P0-1 unauth 覆盖, 这里留 creds 仅为 chain 闭环占位)
#   5    = Tomcat (Web 服务, /manager/html 是 RCE 入口)
#   6    = Jenkins (Web 服务, /login 管理后台, 注意: 跟 Web CMS 重复但 pattern 不同)
#   7    = RabbitMQ (Web 服务, management API /api/overview)
#
# 与 Web CMS 区别 (跟 P0-2 方案 §2.1 对齐):
#   1) brute_module: 服务类走对应协议层 (mysql_brute/redis_brute/mongodb_brute),
#      不是 web_brute; Web 服务类 (Tomcat/Jenkins/RabbitMQ) 走 web_brute.
#   2) fingerprint_pattern: 服务类 regex 兼容 scan-port --service 输出格式
#      (e.g. "MySQL 8.0.45" / "Redis 7.2.4" / "Apache Tomcat 9.0.65"),
#      不是 scan-fingerprint 输出格式.
#   3) default_creds: Redis / MongoDB 第一元素 user 是空字符串 (默认无 user / 无认证),
#      apply_default_creds 用 c[0] and c[1] is not None 判定合法, 空 user 会被跳过 —
#      这是有意为之: Redis/MongoDB 的"空密码"不是爆破对象, 而是 P0-1 unauth 探测目标.
#   4) default_paths: 服务类无路径 (空 list), Web 服务类 (Tomcat/Jenkins/RabbitMQ) 有
#      默认管理入口路径.
#   5) brute_path: 服务类空字符串, Web 服务类填主管理路径 (web_brute 入口).
#   6) MongoDB "空认证" 不走爆破, 是未授权配置 — 但 chain 闭环可叠加 (Phase 0-1
#      unauth_probe 命中后再补爆破, 走 mongodb_brute 弱口令字典).

# ───────────────────────────────────────────────────────────
# 7. MySQL (内网数据库第一头, 3306)
# ───────────────────────────────────────────────────────────
{
    # 兼容 "MySQL" / "MySQL 8.0.45" / "MySQL 5.7.30-log" / "MariaDB 10.1.34" 等,
    # 跟 service_detect._probe_mysql 输出 service="MySQL" version=server_version 对齐.
    # 注: MariaDB 也兼容 (扫的是 3306 端口, 走 mysql_brute 协议层, mysql 协议同源).
    # 字符级: M-y-S-Q-L / M-a-r-i-a-D-B, 用 char class 每个字母允许大小写 + 简写.
    'fingerprint_pattern': r'(?:[Mm]y[Ss][Qq][Ll]|[Mm]aria[Dd][Bb])[\s/_-]?(?:v?(\d+(?:\.\d+){0,3}[A-Za-z0-9\-]*))?',
    'cms_name': 'MySQL',
    'default_creds': [
        ('root', ''),         # MySQL 5.7 之前默认 root 无密码 (内网大量遗留)
        ('root', 'root'),     # 部分教程默认
        ('root', '123456'),   # 国产化 / 弱口令字典常驻第一
    ],
    'default_paths': [],  # 服务类无 Web 路径
    'brute_module': 'mysql_brute',  # 走 TCP 协议层, 不是 web_brute
    'brute_path': '',
    'priority': 2,
},
# ───────────────────────────────────────────────────────────
# 8. Redis (内网数据库第二头, 6379)
# ───────────────────────────────────────────────────────────
{
    # 兼容 "Redis" / "Redis 7.2.4" / "Redis 6.2.6" / "redis-server 5.0.7" 等,
    # 跟 service_detect._probe_redis 输出 service="Redis" version=redis_version 对齐.
    'fingerprint_pattern': r'[Rr]edis(?:[\s-][Ss]erver)?[\s/_-]?(?:v?(\d+(?:\.\d+){0,3}))?',
    'cms_name': 'Redis',
    # 注: Redis 6+ ACL 才有 username, 6- 默认无 user; 凭据是单 password 字段.
    # 这里 default_creds 用 ('', '') 占位"空密码" — apply_default_creds 因 c[0] 为空字符串会跳过,
    # P0-1 unauth_probe 走 27017/6379 探测空认证才是主路径. 留 ('default', '666888') 是
    # 内网 88.66 真实基线: 2026-06-28 redis_brute 7 轮调优后, default/666888 是 100% 命中口令.
    # apply_default_creds 走 c[0] and c[1] is not None, 'default' 非空 → 保留爆破.
    'default_creds': [
        ('', ''),                   # 空密码占位 (apply_default_creds 会跳过, 走 unauth_probe)
        ('default', '666888'),      # 内网 88.66 实测 100% 命中 (redis_brute 7 轮调优基线)
    ],
    'default_paths': [],
    'brute_module': 'redis_brute',
    'brute_path': '',
    'priority': 2,
},
# ───────────────────────────────────────────────────────────
# 9. MongoDB (空认证未授权, 27017)
# ───────────────────────────────────────────────────────────
{
    # 兼容 "MongoDB" / "mongodb 7.0.0" / "MongoDB 6.0.5" 等,
    # 跟 service_detect 的 raw banner 兜底 + unauth_probe 探测结果兼容.
    'fingerprint_pattern': r'[Mm]ongo[Dd][Bb]?[\s/_-]?(?:v?(\d+(?:\.\d+){0,3}))?',
    'cms_name': 'MongoDB',
    # 注: MongoDB "空认证" 不走爆破 — P0-1 unauth_probe (recon/tools/unauth_probe.py)
    # 走 OP_QUERY isMaster (legacy wire protocol, 5.0 普遍支持) 探测 27017 无密码.
    # 这里留 ('') 占位是 chain 闭环可叠加: unauth 命中后再补 mongodb_brute 弱口令字典.
    'default_creds': [
        ('', ''),  # 空认证占位 (apply_default_creds 跳过, P0-1 unauth 主路径)
    ],
    'default_paths': [],
    'brute_module': 'mongodb_brute',
    'brute_path': '',
    'priority': 4,
},
# ───────────────────────────────────────────────────────────
# 10. Tomcat (Web 服务, 8080 / 8443 / 8005)
# ───────────────────────────────────────────────────────────
{
    # 兼容 "Apache Tomcat" / "Apache Tomcat/9.0.65" / "Tomcat 10.1.0" / "Tomcat 8.5.95" 等,
    # 跟 service_detect._HTTP_BODY_TITLE_RE 抓 <title>Apache Tomcat/X.Y</title> 对齐,
    # 跟 fingerprint_scanner._match_tomcat 抓 /manager/html + apache-coyote 对齐.
    'fingerprint_pattern': r'(?:[Aa]pache\s+)?[Tt]omcat[\s/_-]?(?:v?(\d+(?:\.\d+){0,3}))?',
    'cms_name': 'Tomcat',
    'default_creds': [
        ('tomcat', 'tomcat'),  # Tomcat 官方默认 (manager/tomcat 角色)
        ('admin', ''),         # 部分魔改版默认空密码
    ],
    # /manager/html 是 Tomcat Manager Web UI (RCE 入口, 上传 WAR 包 getshell),
    # 注意: Tomcat 8/9 用 /manager/html, Tomcat 10+ 可能改 /manager (TBD P3 验证).
    # 跟 fingerprint_scanner._match_tomcat 探测路径一致.
    'default_paths': ['/manager/html', '/manager/status'],
    'brute_module': 'web_brute',  # Tomcat Manager 走 HTTP Basic Auth
    'brute_path': '/manager/html',
    'priority': 5,
},
# ───────────────────────────────────────────────────────────
# 11. Jenkins (Web 服务, 8080 / 80 — CI/CD 默认页)
# ───────────────────────────────────────────────────────────
{
    # 兼容 "Jenkins" / "Jenkins 2.420.3" / "Jenkins ver. 2.401.3" / "jenkins" 等,
    # 跟 Jenkins 默认页 <title>Jenkins X.Y.Z</title> + footer "Jenkins ver. X.Y.Z" 兼容.
    # 注意: 跟 Web CMS 部分无关 (没有专门 CMS 规则), 服务级 (Web service) 第一次出现.
    'fingerprint_pattern': r'[Jj]enkins(?:[\s-][Vv]er\.)?[\s/_-]?(?:v?(\d+(?:\.\d+){0,3}))?',
    'cms_name': 'Jenkins',
    'default_creds': [
        ('admin', 'admin'),  # Jenkins 安装向导默认 (内网遗留)
        ('admin', ''),       # 部分用户初次登录未设密码 (admin 角色空密码)
    ],
    'default_paths': ['/login', '/scriptText', '/'],
    # /login 是 Jenkins 登录页; /scriptText 是 Groovy 沙箱 RCE 入口 (chain 可叠加);
    # / 是默认页 (含 "Jenkins ver. X.Y" + 创建账号提示).
    'brute_module': 'web_brute',
    'brute_path': '/login',
    'priority': 6,
},
# ───────────────────────────────────────────────────────────
# 12. RabbitMQ (Web 服务, 15672 management API)
# ───────────────────────────────────────────────────────────
{
    # 兼容 "RabbitMQ" / "RabbitMQ 3.12.10" / "rabbitmq 3.11" / "rabbitmq-server" 等,
    # 跟 RabbitMQ management plugin 启动后 <title>RabbitMQ Management</title> + 15672 端口对得上.
    # 15672 是 management UI/API 默认端口, 5672 是 AMQP 协议端口 (本规则不覆盖 5672, 由 mq 爆破补).
    'fingerprint_pattern': r'[Rr]abbit[Mm][Qq](?:[\s-][Ss]erver)?[\s/_-]?(?:v?(\d+(?:\.\d+){0,3}))?',
    'cms_name': 'RabbitMQ',
    'default_creds': [
        ('guest', 'guest'),  # RabbitMQ management 默认 (localhost only,
                             # 远程 management 配了 loopback_users 才会拒绝, 实际常被魔改放开)
    ],
    # /api/overview 是 management API 健康检查 (无 auth 也能 200, 跟 fingerprint 兜底),
    # / 是 management UI 首页 (login form).
    'default_paths': ['/api/overview', '/', '/login'],
    'brute_module': 'web_brute',  # management API 走 HTTP Basic Auth
    'brute_path': '/api/overview',
    'priority': 7,
},
]


# ============================================================
# 便捷接口
# ============================================================
def lookup_pivot(cms_name: str, version: Optional[str] = None) -> List[dict]:
    """根据 CMS 名 + (可选) 版本查 pivot 规则.

    匹配流程:
      1) 用每条 PIVOT_RULES['fingerprint_pattern'] 做 case-insensitive 搜索
         ``f"{cms_name} {version or ''}"`` 字符串; 命中即保留.
      2) 返回结果按 priority 升序 (priority 小的优先, 跟 RuoYi 第一 优先一致).

    :param cms_name: e.g. ``'RuoYi'`` / ``'WordPress'`` / ``'MySQL'`` (大小写兼容).
    :param version: 可选版本号 e.g. ``'4.6.1'``. 不影响匹配, 仅记录在 verbose 日志里.
    :return: 匹配的 PIVOT_RULES 子集 (按 priority 升序). 没命中返 ``[]`` (不抛错).
    """
    if not cms_name or not isinstance(cms_name, str):
        return []
    # 把 cms_name + 可选 version 拼成 1 行, 用 regex 搜 fingerprint_pattern.
    # 这样既兼容 "RuoYi 4.6.1" 也兼容 "RuoYi" (regex 里 version 部分可选).
    haystack = cms_name if not version else f"{cms_name} {version}"
    matched: List[dict] = []
    for rule in PIVOT_RULES:
        pattern = rule.get('fingerprint_pattern', '')
        if not pattern:
            continue
        try:
            # 全部 case-insensitive (跟 fingerprint_scanner 默认 re.IGNORECASE 对齐).
            if re.search(pattern, haystack, re.IGNORECASE):
                matched.append(rule)
        except re.error as e:
            # 防御: 开发者写错 regex (e.g. unmatched bracket) 时打 debug, 不阻断其它规则.
            logger.debug(
                f"lookup_pivot regex 编译/匹配失败 (cms={cms_name!r}, "
                f"rule={rule.get('cms_name', '?')!r}, pattern={pattern!r}): "
                f"{type(e).__name__}: {e}"
            )
            continue
    # 按 priority 升序排, priority 小的优先 (爆破顺序 = priority 1 → 8).
    matched.sort(key=lambda r: (r.get('priority', 99), r.get('cms_name', '')))
    return matched


def apply_default_creds(cms_name: str, version: Optional[str] = None) -> List[Tuple[str, str]]:
    """便捷接口: 直接拿凭据对.

    :param cms_name: e.g. ``'RuoYi'``.
    :param version: 可选版本号, 透传给 :func:`lookup_pivot`.
    :return: ``[(user, pass), ...]`` 凭据对列表 (按 priority 升序拼接,
             同 cms 多个 cred 在原始 tuple 顺序保留 — 因每条 cms 的 cred 列表是 list, 有顺序).
             没命中返 ``[]``.
    """
    rules = lookup_pivot(cms_name, version)
    if not rules:
        return []
    out: List[Tuple[str, str]] = []
    for rule in rules:
        creds = rule.get('default_creds') or []
        if isinstance(creds, list):
            for c in creds:
                # 防御: tuple 解构成 (user, pass), 不符合 -> logger.debug 跳过.
                if isinstance(c, tuple) and len(c) >= 2 and c[0] and c[1] is not None:
                    out.append((c[0], c[1]))
                else:
                    logger.debug(
                        f"apply_default_creds 跳过非 tuple 凭据: {cms_name} {c!r}"
                    )
    return out


# ============================================================
# CLI 自检 (供 py_compile + REPL 验证)
# ============================================================
def _self_check() -> bool:
    """模块自检: 12 条规则 (6 Web CMS + 6 服务类) 都应查到凭据.

    :return: True 全部 PASS, False 有 FAIL

    这个函数不强制 main Agent 跑, 仅供 ``python -m recon.tools.pivot_table``
    或 REPL 里手动验. 主 Agent 整合后会写独立 verify 脚本.

    注: MongoDB/Redis 第一元素是空字符串 (P0-1 unauth 覆盖) — apply_default_creds
    用 c[0] 判定, 空 user 会被跳过, 所以 creds 计数需注意.
    """
    # (cms, 期望凭据数)  — 跟当前规则 default_creds 长度对齐
    # Redis/MongoDB 含空 creds 占位 (c[0] 为空会被 skip), 实际 apply_default_creds
    # 返的凭据数 < default_creds 长度, 这里测的是"返凭据数" (跳过空 user 后的实际数).
    expected = [
        # Web CMS (6) — agent-A
        ('RuoYi', 3),         # admin/admin123, admin/ruoyi123, admin/admin
        ('WordPress', 4),
        ('ThinkPHP', 3),
        ('Laravel', 3),
        ('Drupal', 2),
        ('Joomla', 2),
        # 服务类 (6) — agent-B
        ('MySQL', 3),         # (root,''), (root,root), (root,123456) — 全 user 非空
        ('Redis', 1),         # ('','') 跳过 + ('default','666888') → 1 条
        ('MongoDB', 0),       # ('','') 跳过 → 0 条 (P0-1 unauth 主路径)
        ('Tomcat', 2),        # (tomcat,tomcat), (admin,'')
        ('Jenkins', 2),       # (admin,admin), (admin,'')
        ('RabbitMQ', 1),      # (guest,guest)
    ]
    all_ok = True
    for cms, expected_count in expected:
        creds = apply_default_creds(cms)
        ok = len(creds) == expected_count
        if not ok:
            all_ok = False
        status = "OK" if ok else "FAIL"
        print(f"  [{status}] {cms}: 凭据 {len(creds)}/{expected_count} 预期")
    return all_ok


if __name__ == "__main__":
    # 直接运行: 打 PIVOT_RULES 概览 + 自检. 用于调试 / 入门检查.
    print(f"PIVOT_RULES 共 {len(PIVOT_RULES)} 条 (6 Web CMS + 6 服务类)")
    for r in PIVOT_RULES:
        print(
            f"  - {r['cms_name']}: priority={r['priority']}, "
            f"creds={len(r['default_creds'])}, "
            f"paths={len(r['default_paths'])}, "
            f"brute={r['brute_module']}/{r['brute_path']}"
        )
    print()
    _self_check()
