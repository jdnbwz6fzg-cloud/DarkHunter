# DarkHunter WebUI 批次 1 — agent-B Prompt (API + WS + 进程)

> **生成日期**: 2026-07-01
> **上游方案**: `document/开发计划(方案)/2026-07-01-webui-方案.md` §4 接口契约 / §7.1 批次拆分
> **依赖**: agent-A 已完成的 models + app.py + config.py (在主 Agent 调度下, agent-A 完成后启动本 agent)
> **下游**: agent-C (前端 + 解析) 强依赖本 agent 的 API 形状

---

## 一、任务总览

为 DarkHunter WebUI 批次 1 实施 **agent-B 部分 (API + WS + 进程层)**。

agent-A 已交付:
- `pyproject.toml` (追加 4 dep + darkhunter-webui console_script)
- `webui/{__init__,app,config}.py`
- `webui/models/{job,result,tool,__init__}.py`

**你的职责**: 在 agent-A 基础上, 接入 REST API + WebSocket + 子进程调度 + 结果解析 + 凭据遮蔽。

完成后, 用户能:
- POST `/api/v1/jobs` 启动 `scan-port -H 88.66 --top 100`
- WS `/ws/jobs/{id}` 实时收 progress 帧
- GET `/api/v1/jobs/{id}/results` 拿命中行 (凭据已 mask)

---

## 二、必读的 3 个 SPEC

按顺序读完, 不要跳:

1. **`D:\Woniu\DarkHunter\document\开发计划(方案)\2026-07-01-webui-方案.md`** §4 接口契约 (你的设计来源)
2. **`D:\Woniu\DarkHunter\document\开发规范(本项目).md`** §1.3 finally 块 / §2.5 4 态语义 / §3.1 3.8 兼容
3. **`D:\Woniu\DarkHunter\AGENTS.md`** §4 landmines / §5 verify 契约

agent-A 已写的 Pydantic schemas 是你的依赖, 不要修改它们的字段名 (下游 agent-C 按这个对接)。

---

## 三、SCOPE (创建 8 个文件)

```
webui/api/__init__.py             # 暴露 routers
webui/api/jobs.py                # POST /api/v1/jobs, GET /api/v1/jobs, GET /api/v1/jobs/{id}
webui/api/results.py             # GET /api/v1/jobs/{id}/results
webui/api/tools.py               # GET /api/v1/tools (move from app.py)
webui/ws/__init__.py             # 空
webui/ws/jobs.py                 # WS /ws/jobs/{id}
webui/services/__init__.py       # 触发副作用注册
webui/services/job_manager.py    # 任务生命周期: create / start / monitor / finish
webui/services/process_runner.py # asyncio.subprocess 封装
webui/services/result_parser.py  # 解析 CLI 落盘 TXT → list[ResultItem]
webui/services/credential_mask.py # 复用 tools.result_writer.mask_credential
```

实际 10 个文件 (包括 __init__.py)。

**注意**: 你需要**修改** `webui/app.py`:
- 把 `/api/v1/tools` 从 app.py 移到 `api/tools.py`
- 注册 `api/{jobs,results,tools}.py` 的 router
- 注册 `ws/jobs.py` 的 WebSocket route

---

## 四、接口契约 (锁死, agent-C 按这个对接)

### 4.1 REST 端点 (实现)

```python
# webui/api/jobs.py — 任务生命周期
POST /api/v1/jobs
    Body: JobCreate
        {"tool": "scan-port", "args": ["-H", "88.66", "--top", "100"]}
    Response 201: JobResponse
        {"id": "uuid4", "tool": "scan-port", "args": [...], "status": "PENDING",
         "created_at": "2026-07-01T...", "started_at": null, "finished_at": null,
         "exit_code": null, "progress": null, "output_file": null}
    Errors:
        422: tool 空 / 超过 64 字符 / args 含非字符串
        400: tool 不在 BATCH1_TOOLS 注册表
        409: 同时运行任务数 >= max_concurrent

GET /api/v1/jobs
    Query: status (可选, JobStatus 值), tool (可选), page (默认 1), size (默认 20)
    Response 200: list[JobSummary]
    Errors: 422: status 取值非法

GET /api/v1/jobs/{id}
    Response 200: JobResponse
    Errors: 404: id 不存在
```

```python
# webui/api/results.py — 结果查询
GET /api/v1/jobs/{id}/results
    Query: status (可选, ScanStatus 值), page (默认 1), size (默认 50)
    Response 200: list[ResultItem]
        [{"tool": "scan-port", "host": "192.168.88.66", "port": 22,
          "status": "FOUND", "detail": "OpenSSH 8.2", "evidence": "SSH-2.0-OpenSSH_8.2",
          "timestamp": "2026-07-01T..."}, ...]
    Errors:
        404: id 不存在
        409: 任务未完成 (status 是 PENDING / RUNNING)
```

```python
# webui/api/tools.py — 从 app.py 移过来
GET /api/v1/tools
    Response 200: list[ToolMetadata] (4 个: scan-host/scan-port/scan-fingerprint/scan-dir)
```

### 4.2 WebSocket 端点

```python
# webui/ws/jobs.py
WS /ws/jobs/{id}
    客户端发: 不需要 (server push)
    服务端推: ProgressEvent JSON 帧
        {"type": "progress", "timestamp": "2026-07-01T...", "data": {"completed": 50, "total": 100, "errors": 0}}
        {"type": "log", "timestamp": "...", "data": {"line": "[*] Scanning 192.168.88.66:22..."}}
        {"type": "done", "timestamp": "...", "data": {"exit_code": 0, "output_file": "data/webui_jobs/xxx.log"}}
        {"type": "error", "timestamp": "...", "data": {"message": "Tool not found: scan-xxx"}}

    错误: 1008 (Policy Violation) id 不存在
    关闭: 任务 SUCCESS / FAILED / TIMEOUT 后 5s 自动关闭
```

### 4.3 services 层接口签名

```python
# webui/services/job_manager.py
class JobManager:
    """任务生命周期: 全局单例, 内存索引 + JSON 文件持久化."""

    def __init__(self, config: WebUIConfig):
        self.config = config
        self._jobs: Dict[str, JobRecord] = {}  # job_id -> JobRecord
        self._semaphore = asyncio.Semaphore(config.max_concurrent)
        self._load_existing()  # 启动时读 data/webui_jobs/*.json

    async def create(self, tool: str, args: List[str]) -> JobRecord:
        """创建任务, 立即启动子进程 (非阻塞), 返回 JobRecord.
        Raises: ValueError tool 不在 BATCH1_TOOLS / RuntimeError 并发满
        """

    async def get(self, job_id: str) -> Optional[JobRecord]:
        """查任务. None = 不存在."""

    async def list(self, status: Optional[JobStatus] = None,
                   tool: Optional[str] = None,
                   page: int = 1, size: int = 20) -> List[JobRecord]:
        """分页 + 过滤."""

    async def stop(self, job_id: str) -> bool:
        """发 SIGTERM, 5s 后 SIGKILL."""

    def _persist(self, record: JobRecord) -> None:
        """落盘 data/webui_jobs/<id>.json (POSIX 0600 + Windows icacls)."""

    def _load_existing(self) -> None:
        """启动时扫 data/webui_jobs/, 已 PENDING/RUNNING 标 UNKNOWN (Phase 1 不做断点恢复)."""


@dataclass
class JobRecord:
    """内部记录, 落盘 JSON. 跟 Pydantic JobResponse 字段对齐 + extra fields."""
    id: str
    tool: str
    args: List[str]
    status: JobStatus
    created_at: datetime
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    exit_code: Optional[int] = None
    progress: Optional[dict] = None
    output_file: Optional[str] = None
    process: Optional[asyncio.subprocess.Process] = None  # 不落盘, 运行时字段
    output_path: Optional[Path] = None  # --output 落盘路径, 解析用
```

```python
# webui/services/process_runner.py
class ProcessRunner:
    """asyncio.subprocess 封装, stdout 实时解析."""

    async def start(self, tool: str, args: List[str],
                    output_file: Optional[Path] = None) -> Tuple[asyncio.subprocess.Process, Path]:
        """启动 CLI 子进程.
        自动在 args 末尾追加 --output <output_file> (若 user 没给).
        cwd = project_root (从 conftest 同款推导).
        Returns: (process, output_file_path)
        """

    async def stream(self, process: asyncio.subprocess.Process,
                     on_line: Callable[[str], None]) -> int:
        """异步读 stdout (行缓冲), 调 on_line 每行. 进程退出后返回 exit_code.
        进度解析: 正则 r'(\d+)\s*/\s*(\d+)' 或 'completed' 关键字 (避免改子工具打点).
        """

    async def stop(self, process: asyncio.subprocess.Process,
                   grace_seconds: float = 5.0) -> int:
        """SIGTERM → 等 grace_seconds → SIGKILL. 返回 exit_code (-9/-15)."""
```

```python
# webui/services/result_parser.py
def parse_cli_output(txt_path: Path, tool: str) -> List[ResultItem]:
    """解析 tools.result_writer 落盘的 TXT → list[ResultItem].

    TXT 格式参考 (每个 CLI 落盘格式可能略不同, 走 grep 通用关键字):
        [FOUND] host=192.168.88.66 port=22 detail="OpenSSH 8.2" evidence="SSH-2.0-..."
        [NOT_FOUND] host=192.168.88.66 port=3306
        [UNREACHABLE] host=192.168.88.66:6379

    走 brute.tools.login_result.LoginResult 字段名复用 (4 态语义).
    """
```

```python
# webui/services/credential_mask.py
"""复用 tools.result_writer.mask_credential, 不重写."""

from tools.result_writer import mask_credential  # 复用

def mask_result_evidence(item: ResultItem) -> ResultItem:
    """对 ResultItem.evidence 走 mask_credential, 返回新对象."""
    return item.model_copy(update={"evidence": mask_credential(item.evidence)})
```

---

## 五、必须复用的现有模块 (不重写)

| webui 需要 | 复用 | 文件 |
|-----------|------|------|
| 凭据遮蔽 | `mask_credential()` | `tools/result_writer.py` |
| 4 态枚举 | `LoginResult.Status` / `recon.tools.scan_result.ScanStatus` | 跨包 |
| 落盘 ACL | `save_result()` POSIX 0600 + Windows icacls | `tools/result_writer.py` |
| 根 logger | `configure_root_logger()` | `darkhunter/logging_setup.py` (有就用, 没有走 stdlib logging.basicConfig) |

**不要重写** mask_credential / 4 态语义 / save_result。

---

## 六、风格硬约束

1. **docstring 三引号** (开发规范 §1.1):
   ```python
   """@Project : DarkHunter
   @File    : webui/api/jobs.py
   @Author  : darkhunter-team
   @Time    : 2026-07-01
   @脚本说明: <一句话说明>.
   """
   ```

2. **Python 3.8 兼容** (开发规范 §3.1):
   - 文件顶部 `from __future__ import annotations`
   - `Dict[K, V]` / `List[X]` / `Optional[X]` / `Tuple[X, Y]`
   - 不用 `X | Y` (PEP 604)
   - 不用 `match/case`

3. **错误处理** (开发规范 §1.3): finally 块用 `logger.debug`, 不 swallow

4. **类型**: 用 `typing.Dict/List/Tuple/Optional/Union`, 不要 `dict[str, str]`

5. **Pydantic v2**: 用 `.model_copy(update=...)`, 不用 `.copy(update=...)`

6. **不新增依赖**: pyproject.toml 已锁, 不加新包

---

## 七、不要做的事 (防 scope creep)

- ❌ **不要写** `webui/templates/*` `webui/static/*` — agent-C 做
- ❌ **不要写** `webui/tools/` 子目录
- ❌ **不要改** `darkhunter.py` `recon/*` `brute/*` `tools/*` `setting/*` — AGENTS.md §4 landmines
- ❌ **不要改** agent-A 已写的 `webui/{app,config,__init__}.py` 和 `webui/models/*` 的**字段名** (改实现可以, 改签名会破坏 agent-C)
- ❌ **不要写** `verify_*.py` (主 Agent 串行阶段补)
- ❌ **不要写** `tests/conftest.py` (复用现有)
- ❌ **不要** 引入 websockets / aiofiles 等额外依赖 (用 stdlib + 已装的 fastapi/uvicorn)
- ❌ **不要做** 断点恢复 (Phase 2)
- ❌ **不要做** Docker / 多用户 / RBAC (Phase 2)

---

## 八、测试靶机 (来自 AGENTS.md §3)

- `192.168.88.66` (主)
- `192.168.88.130` (备)
- 不可达 → verify 阶段会 SKIP (跟 `verify_fingerprint.py` 风格一致)

---

## 九、VERIFY 步骤 (你自己跑通)

```powershell
cd D:\Woniu\DarkHunter
.\venv\Scripts\Activate.ps1
$env:PYTHONIOENCODING='utf-8'

# 1. 静态 import
python -c "from webui.api.jobs import router; from webui.ws.jobs import ws_router; from webui.services.job_manager import JobManager; print('imports OK')"
# 期望: imports OK

# 2. 启动 webui (后台)
Start-Process darkhunter-webui -ArgumentList '--port 8766' -RedirectStandardOutput 'webui_b.log' -NoNewWindow
Start-Sleep -Seconds 3

# 3. 工具列表
curl http://127.0.0.1:8766/api/v1/tools | ConvertFrom-Json | Measure-Object
# 期望: Count = 4

# 4. 启动任务
$job = curl -X POST http://127.0.0.1:8766/api/v1/jobs -H 'Content-Type: application/json' -d '{"tool":"scan-host","args":["-H","192.168.88.66","-t","10","--timeout","1"]}'
$jobId = ($job | ConvertFrom-Json).id
Write-Host "Job: $jobId"

# 5. 查询任务
curl http://127.0.0.1:8766/api/v1/jobs/$jobId | ConvertFrom-Json | Select-Object status, exit_code

# 6. 关闭
Get-Process darkhunter-webui | Stop-Process -Force
```

5 步全 PASS 才算 agent-B 完成。

---

## 十、DELIVERABLE 报告

```
=== agent-B 完成报告 ===
10 个文件实际行数:
  webui/api/__init__.py             NN 行
  webui/api/jobs.py                 NN 行
  webui/api/results.py              NN 行
  webui/api/tools.py                NN 行
  webui/ws/__init__.py              NN 行
  webui/ws/jobs.py                  NN 行
  webui/services/__init__.py        NN 行
  webui/services/job_manager.py     NN 行
  webui/services/process_runner.py  NN 行
  webui/services/result_parser.py   NN 行
  webui/services/credential_mask.py NN 行
app.py 改动: (移 /api/v1/tools 到 api/tools.py + 注册 routers)

5 步验证结果:
  1. 静态 imports                  PASS/FAIL
  2. 启动 darkhunter-webui          PASS/FAIL
  3. GET /api/v1/tools             PASS/FAIL (4 个)
  4. POST /api/v1/jobs scan-host   PASS/FAIL (返回 JobResponse)
  5. GET /api/v1/jobs/{id}         PASS/FAIL (status 字段流转)
  6. 干净关闭                       PASS/FAIL

踩到的 landmine: (按理不该有, 跟踪记录)
```

---

## 十一、提示

- agent-A 的模型 (`JobCreate` / `JobResponse` / `JobSummary` / `JobStatus` / `ProgressEvent` / `ScanStatus` / `ResultItem` / `ToolMetadata` / `ToolParam` / `WebUIConfig`) 都是**只读**依赖
- 子进程化调用: `["python", "-m", "recon.scan_port"] + user_args` 或 `["scan-port"] + user_args` (后者依赖 pip install -e 注册, 优先用)
- 进度解析: 现有 CLI 不打点, 走 stdout 关键字 (`"completed"` / `"%"` / `"scan complete"`) 启发式解析, 不保证精确
- WS 推送: 用 `asyncio.Queue` per-connection, 不要共享全局状态
- 落盘文件: `data/webui_jobs/<id>.json` (状态) + `data/webui_jobs/<id>.log` (stdout)
- Windows 上 `asyncio.subprocess.Popen` 的 ProactorEventLoop 兼容性问题已知, 走 `SelectorEventLoop` 默认即可

开始干活。

---

## 十二、agent-A 交接提示 (2026-07-01 实际跑通后追加)

1. **jobs-dir 路径**: 落盘走 `cfg.jobs_dir_path / "<job_id>.json"` — lifespan 启动时已 `mkdir(parents=True, exist_ok=True)`, 不要重复创建
2. **子进程调用**: 用 `cmd = [tool] + args` (28 个 console_script 已注册, **不需要** `python -m recon.scan_port`), 例如 `["scan-port", "-H", "88.66", "--top", "100"]`
3. **WebUIConfig 字段**: 别加新字段 (向后兼容测试用例), 当前稳定字段: `host` / `port` / `auth_token` / `jobs_dir` / `max_concurrent` (+ property `jobs_dir_path`)
4. **Windows 进程清理**: 子进程测试时, 杀 darkhunter-webui 用 `taskkill /F /T /PID <pid>` (不能用 SIGTERM, Windows 不支持); bash 后台 `$!` 是 git-bash fork PID, **不是** Windows PID, 要从 netstat 拿 LISTENING 行的 PID
5. **环境编码**: Python 子进程 stdout/stderr 跑前先 `sys.stdout.reconfigure(encoding="utf-8", errors="replace")` (跟 `conftest.py` 一样), 避免 Windows GBK UnicodeEncodeError
6. **Pydantic v2 字段别名**: 已统一用 `Field(..., min_length=1, max_length=64)`, 不要改
7. **测试数据**: 实际跑通的端口是 8765 (跟你验证用一致); agent-A 启动后 `curl /health` 返 `{"status":"ok","version":"3.1.0","tools":4}` (注意 tools=4, 这是已注册的工具数, 你后续可在 app.py 的 /health 里扩展)
8. **接口契约稳定性**: agent-A 写下的 `JobCreate` / `JobResponse` / `JobSummary` / `JobStatus` / `ProgressEvent` / `ScanStatus` / `ResultItem` / `ToolMetadata` / `ToolParam` / `BATCH1_TOOLS` 字段名 + 类型已锁, **不要改** (改实现可以, 改签名会破坏 agent-C)