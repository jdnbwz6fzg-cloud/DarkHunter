# python_tool 独立项目化 — 实施方案

> 本方案将 `python_tool` 从"父目录 `D:\PycharmProject\` 下的一个目录"升级为**可独立分发、独立维护**的标准 Python 项目。
> 当前痛点:无 git / 无 venv / 无打包配置 / 无 README / 无 `.gitignore`;与其他项目混在 `D:\PycharmProject\` 下,边界模糊。

## 一、目标

把 `python_tool` 改造成符合 **PEP 517 / 518 / 621** 标准的现代 Python 项目,具备:
1. **版本独立**:`git init` + 完整 `.gitignore` + 首次提交
2. **依赖独立**:项目级 `venv/` + `requirements.txt` + `pyproject.toml` 声明
3. **打包独立**:`pip install -e .` 后任意目录可 `import python_tool.*`,子项目脚本注册为 `console_scripts`(免 `cd recon` 步骤)
4. **文档独立**:`README.md` + `LICENSE`(可选) + 已有 `USAGE.md` / `document/`
5. **物理位置**:**保持** `D:\PycharmProject\python_tool\`(不移动,避免 IDE / 终端引用断链 + 移动需 escalate 权限)

## 二、当前状态诊断

| 维度 | 现状 | 缺失 |
|------|------|------|
| Git 仓库 | ❌ | 首次 init + .gitignore + commit |
| Venv | ❌ | 项目内创建 `venv/` |
| 打包配置 | ❌ | `pyproject.toml` |
| 依赖锁定 | ❌ | `requirements.txt` |
| README | ❌ | 写 `README.md` |
| 入口脚本 | 子项目脚本须 `cd recon / brute` | 可选:注册 `console_scripts` |
| Python 版本要求 | 3.8+ 已在 USAGE.md 说明 | 写入 `pyproject.toml` 的 `requires-python` |

## 三、目录结构目标

**保持 flat 布局**(不动现有 recon/ brute/ 工具,只新增标准项目元数据文件):

```
python_tool/
├── .git/                      # git init 后生成
├── .gitignore                 # 新增 (Python 标准模板 + 本项目特化)
├── .python-version            # 新增 (可选,声明推荐 Python 版本)
├── README.md                  # 新增 (项目说明)
├── LICENSE                    # 新增 (可选,MIT)
├── pyproject.toml             # 新增 (PEP 621 标准元数据)
├── requirements.txt           # 新增 (运行时依赖)
├── requirements-dev.txt       # 新增 (开发依赖,可选)
├── venv/                      # 新增 (gitignored,项目级虚拟环境)
├── recon/                     # 现有
├── brute/                     # 现有
├── tools/                     # 现有
├── wordlists/                 # 现有
├── document/                  # 现有
└── USAGE.md                   # 现有
```

## 四、关键决策

### 4.1 物理位置 — **保持** `D:\PycharmProject\python_tool\`

**理由**:
- 当前 IDE 引用、终端别名、文档链接都指向此路径
- 物理移动需 escalate 权限(沙箱外操作)且不可逆
- 独立化主要靠"项目元数据 + 依赖隔离 + 版本控制"实现,无需物理移动

### 4.2 目录布局 — **保持 flat**

**理由**:
- 现有 `recon/` `brute/` 是两个**独立子项目**,各自 4 个 CLI 脚本
- 子项目通过 `tools/__init__.py` + `importlib.util` re-export 共享父目录 `tools/` 模块
- 改成 `src/python_tool/` 单包布局会破坏子项目独立性,改动太大,得不偿失
- flat 布局是项目**设计选择**,不是技术债

### 4.3 打包系统 — **setuptools** (PEP 621 via pyproject.toml)

| 选项 | 优 | 劣 | 选 |
|------|----|----|---|
| setuptools | 最广兼容,3.8+ 全支持,文档最丰富 | 配置稍冗长 | ✅ **选** |
| hatchling | 现代,配置极简 | 3.8 兼容性需测试 | ❌ |
| poetry | 用户体验好 | lock 文件复杂,3.8 兼容性问题 | ❌ |
| flit | 极简 | 只支持纯 Python 单包项目 | ❌ |

### 4.4 入口脚本注册 — **注册 console_scripts** (推荐)

注册后**任意目录**可直接:
```powershell
scan-host -H 8.8.8.8
scan-port -H 8.8.8.8 -p 80
scan-dir -H target.com
scan-subdomain -H target.com
scan-ip2domain -H 8.8.8.8
mysql-brute -H 8.8.8.8
redis-brute -H 8.8.8.8
ssh-brute -H 8.8.8.8
web-brute -H 8.8.8.8 --port 8080
```

**实现**:`pyproject.toml` 用 `[project.scripts]` + `recon/xxx.py:main` 入口。
**保留**:`cd recon` 旧方式仍可用(向后兼容)。

### 4.5 依赖清单

| 依赖 | 必需 | 约束 |
|------|------|------|
| `paramiko` | ✅ (ssh_brute) | >= 3.0,实测 3.5.1 |
| `urllib3` | ✅ (web_* + proxy_89ip) | >= 1.21,实测 1.26.20 / 2.7.0 |
| `bcrypt` | 间接(paramiko 拉) | 不显式声明 |
| `cryptography` | 间接(paramiko 拉) | 不显式声明 |
| `requests` | ❌ **已脱钩,不再需要** | 不写入 |

## 五、实施步骤

### Phase A:写新文件(非破坏性,可独立完成)

1. `.gitignore` — Python 标准模板 + 本项目特化(`venv/` / `.pytest_cache/` / `*.log` / `*.txt` 测试产物 / `.idea/` / `__pycache__/`)
2. `pyproject.toml` — PEP 621 元数据 + setuptools 后端 + console_scripts 入口 + 依赖声明
3. `requirements.txt` — 运行时依赖最小集(paramiko + urllib3)
4. `requirements-dev.txt` — 开发依赖(pytest / flake8 等,本项目暂不强制)
5. `README.md` — 项目说明 + 快速开始 + 目录结构 + 安全声明

### Phase B:依赖隔离(等用户确认)

6. `python -m venv venv` — 项目级虚拟环境
7. `.\venv\Scripts\pip install -e .` — 可编辑安装,自动装 paramiko / urllib3
8. `.\venv\Scripts\python -c "import recon; import brute; print('OK')"` — 验证包结构
9. `.\venv\Scripts\scan-host --help` — 验证 console_scripts 入口

### Phase C:版本控制(等用户确认)

10. `git init` + `git add` + `git commit -m "init: 独立项目化 v1.0"` — 首次提交
11. 验证 `git log` / `git status` 干净

### Phase D:回归验证(等用户确认)

12. 在 venv 中跑全部 CLI 的 `--help`
13. 在 venv 中跑 `web_brute.py` mock 请求(双版本 Python:3.8 + 3.12)
14. 在系统 Python 中跑同样 CLI(向后兼容)

## 六、风险与回退

| 风险 | 应对 |
|------|------|
| `pip install -e .` 后,子项目脚本可能因 import path 改变而失败 | console_scripts 入口走 `from python_tool.xxx import main` 显式路径,绕开 `cd recon` 魔法 |
| venv 占用磁盘空间 (~500MB) | 项目内可选项;用户也可继续用系统 Python 跑 |
| 旧 USAGE.md 中的"cd recon"指令失效 | 不失效(子项目脚本仍在 `recon/`,原方式仍可) |
| `pyproject.toml` 3.8 兼容性 | 避免使用 3.10+ 才有的 `[project]` 字段(`license` dict 格式等),全部用最小子集 |

## 七、Subagent 评估(约束 §2)

本任务涉及 5 个新文件 + 3 个执行阶段,**可拆维度**:
- 维度 A:写 4 个新文件(.gitignore / pyproject.toml / requirements.txt / README.md)— **完全独立**
- 维度 B:venv 创建 + 验证 — 依赖 A
- 维度 C:git init + commit — 依赖 A

**结论**:Phase A 完全可独立,Phase B/C 串行依赖。**Phase A 由我主 Agent 直接写(简单文件操作,Subagent 反而是 overhead)**,Phase B/C 等用户确认后执行。

## 八、验证矩阵

| 验证项 | 期望 |
|--------|------|
| `pip install -e .` 成功 | 无 error |
| `python -c "from tools.scan_result import ScanStatus"` 成功 | (v0 子项目根目录 import) |
| `scan-host --help` 输出 | usage 信息 |
| `git status` 在首次 commit 后 | clean |
| venv + 3.8 / 3.12 双跑 web_brute mock | UNREACHABLE |
| 系统 Python(非 venv) 跑旧 CLI | 向后兼容 |

## 九、向后兼容

- `cd recon / brute` 旧运行方式**完全保留**
- `pyproject.toml` 的 `package-dir` 配置兼容现有 flat 布局
- `tools/` 共享模块的 re-export 机制不破坏
- `USAGE.md` 不需大改(只需在 §3 补 venv 章节)