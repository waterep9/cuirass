# Cuirass · 漏洞暴露面治理平台

> **Cuirass（胸甲）** 是一个把「扫描结果 → 漏洞判定 → 风险定级 → SLA 时限 → 例外治理 → 可审计证明」串成闭环的控制面。
> 它不重复造扫描器，也不抓取上游情报，而是把最容易失真、最需要审计的部分做成确定性的领域内核与事务性服务：
> **OSV 风格版本区间匹配（fail-closed）、风险优先级加权模型、只收紧不放宽的 SLA 策略、带分权审批与强制到期的例外、公告修订单调与异步重评估、审计哈希链与不变量巡检。**

- 技术栈：Python 3.12 · FastAPI · SQLite（WAL）· 原生 JS 单页控制台 · 零外部服务依赖
- 代码规模：服务端 30+ 个模块 + 单文件控制台；127 个 pytest 用例、143 条 HTTP 演练断言、8 种负载压测
- 入口：`cuirass serve / seed / tick / worker / verify / keygen` + HTTP API + `/` 控制台 + `/metrics`

---

## 1. 解决什么问题

安全团队每天会从 Trivy、Grype、Dependabot 等处拿到大量「某资产某组件某版本受某 CVE 影响」的扫描结果，真正难的不是扫出来，而是：

| 真实痛点 | Cuirass 的回答 |
| --- | --- |
| 同一个 CVE 在核心交易服务和实验环境价值不同，按 CVSS 一刀切会淹没真正紧急的 | 显式风险公式：`CVSS × 利用活跃度 × 资产关键度 × 公网暴露 × 运行环境`，输出 0–100 分与 P0–P3，每个分档可复算可解释 |
| SLA 承诺一到手就「讲不清」——谁改过策略、哪条发现按哪版策略计时 | 版本化 SLA 策略（只追加），发现开启/重开/升级时钉住 `sla_policy_version` 与 `sla_due_at`；**只收紧不放宽**，降级不能延长承诺 |
| 业务方要「先接受风险」或「这是误报」，审批靠聊天记录，到期没人记得 | 例外必须写理由、必须设到期时间（上限按发现最严格档位）、申请人不能自批；**同一条发现同时只能有一条生效例外**；有效状态读时叠加，到期瞬间失效 |
| 公告被上游撤回或修订，历史判定不会自动纠正 | 公告 `revision` 单调修订并校验内容摘要；撤回同事务关闭 open 发现（`advisory_withdrawn`）；新版本入队异步重评估 |
| 扫描器推了脏数据（版本无法解析、重复槽位、旧快照、重放）把系统带偏 | 版本不可解析 → 建 `unverified` 发现并照常进 SLA（fail-closed）；同槽位多版本 422；`scanned_at` 严格递增拒迟到；`scan_id` 摘要幂等 |
| 审计日志本身也可能被修改，事后无法自证 | 每条写操作落审计哈希链（`prev|ts|actor|action|target|detail`），`/api/audit/verify` 与 `/api/verify` 可随时校验并定位断点 |

## 2. 架构总览

```
                    ┌──────────────────────────────────────────────┐
   扫描器 / CI ───▶ │  HTTP API (FastAPI)   ·   单页控制台 (/)      │ ◀─── 安全/运维/审批人
   公告管道   ───▶ │  鉴权 API Key → 作用域 → 令牌桶 → 幂等闸门     │
                    │  请求体上限 413 · 统一错误信封 · /metrics      │
                    └───────────────────┬──────────────────────────┘
                                        │ 单个写事务：业务写 + 事件 + 审计 + 幂等响应
              ┌─────────────────────────▼──────────────────────────────┐
              │ 应用服务层                                              │
              │  资产台账  扫描摄入  公告目录  例外审批  SLA 策略        │
              │  发现状态机（唯一入口）  读模型/总览/SLA 报表            │
              │  租约队列 + worker（异步重评估 / sweep 巡检）            │
              └─────────────────────────┬──────────────────────────────┘
                                        │ 纯函数（无 IO，可单测）
              ┌─────────────────────────▼──────────────────────────────┐
              │ 领域内核                                                │
              │  SemVer/PEP440 比较器 · OSV 区间匹配(fail-closed)        │
              │  CVSS 3.1 Roundup 评分 · 风险加权与 P0–P3 · 有效状态叠加 │
              └─────────────────────────┬──────────────────────────────┘
                                        │
              ┌─────────────────────────▼──────────────────────────────┐
              │ 基础设施：SQLite WAL（线程局部连接 + 进程写锁 +           │
              │ BEGIN IMMEDIATE）· 审计哈希链 · 租约队列 · 令牌桶 · 指标  │
              └────────────────────────────────────────────────────────┘
```

更完整的模块职责、表结构、状态机与设计取舍见 [`docs/architecture.md`](docs/architecture.md)。

### 核心不变量（由测试与巡检共同守护）

1. **open 发现必在活跃资产上**，且在当前组件清单里有对应槽位，且对应公告未撤回，且有合法的 SLA 截止时间。
2. **同一条 open 发现不会被多条生效例外覆盖**（数据库部分唯一索引 + `overlap` 范围检查 + 巡检三保险）。
3. **SLA 只收紧**：上下文/公告导致的优先级升级会收紧截止时间，降级不变的截止时间。
4. **到期即失效**：有效状态读时计算，`sweep` 落库只是补记录与发事件。
5. **幂等与业务同事务**：`Idempotency-Key`、`scan_id`、公告 `(revision, content_sha)`、例外唯一索引。
6. **fail-closed**：无法解析的版本、不一致的 CVSS 向量/等级、巡检失败一律按更严格方向处理。

## 3. 控制台截图

| 总览 | 暴露发现 |
| --- | --- |
| ![总览](docs/console-overview.png) | ![发现](docs/console-findings.png) |

| 资产 | 公告目录 |
| --- | --- |
| ![资产](docs/console-assets.png) | ![公告](docs/console-advisories.png) |

| 例外与审批 | 运维 · 审计 · 巡检 |
| --- | --- |
| ![例外](docs/console-exceptions.png) | ![运维](docs/console-ops.png) |

## 4. 快速开始

### 4.1 本地运行

```bash
python -m venv .venv
.venv/Scripts/activate            # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"           # 若处在代理环境，先清空 HTTP(S)_PROXY

# 1) 初始化演示库（7 资产 / 6 公告 / 9 扫描 / 16 发现，覆盖全部状态）
cuirass seed --db data/cuirass.db

# 2) 启动服务（含后台 worker 与单页控制台）
cuirass serve --db data/cuirass.db --host 127.0.0.1 --port 8080

# 3) 浏览器打开控制台，粘贴 admin 令牌（见 data/demo_tokens.json 或 data/cuirass.token）
#    http://127.0.0.1:8080/
```

演示库生成的 `data/demo_tokens.json` 包含 6 个不同作用域的 Key（明文仅此一份）：

| Key | 作用域 | 用途 |
| --- | --- | --- |
| `admin` | `*` | 全部管理操作（首次启动也会写入 `data/cuirass.token`） |
| `appsec` | `read, assets:write, advisories:write, exceptions:write` | 提交例外申请 |
| `ciso` | `read, exceptions:approve` | 审批例外（不能审批自己提交的） |
| `scanner` | `scans:write` | 扫描器上报 |
| `ops` | `read, ops:write` | 驱动任务队列 `/api/jobs/tick` |
| `sre` | `read` | 只读查询 |

常用 CLI：

```bash
cuirass seed   --db data/cuirass.db      # 写入演示数据（非空库幂等返回概览）
cuirass verify --db data/cuirass.db      # 审计哈希链 + 7 项领域不变量巡检
cuirass tick   --db data/cuirass.db      # 进程内处理到期任务直到队列空
cuirass worker --db data/cuirass.db      # 单独运行后台任务处理器
cuirass keygen --name ci --scopes read,scans:write --db data/cuirass.db
```

### 4.2 Docker Compose

```bash
docker compose up --build -d
docker compose exec cuirass cuirass seed --db /data/cuirass.db   # 可选：写入演示库
curl http://127.0.0.1:8080/healthz
```

> 说明：开发环境（Windows，无 Docker 守护进程）未实际执行镜像构建与容器启动；已做的验证是：
> `docker-compose.yml` 与 `.github/workflows/ci.yml` 通过 PyYAML 结构校验、以 `pip install --no-deps --no-build-isolation --target` 验证非可编辑安装包含 `static/index.html`、`cuirass` 入口脚本可用。容器内 `WORKDIR /app` 与 `/data` 卷路径见 `Dockerfile`。

### 4.3 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `CUIRASS_DB` | `data/cuirass.db` | SQLite 文件路径 |
| `CUIRASS_WORKER` | `1` | `0` 关闭后台 worker（由 `/api/jobs/tick` 手动驱动） |
| `CUIRASS_WORKER_INTERVAL` | `0.25` | 空闲轮询间隔（秒） |
| `CUIRASS_SWEEP_INTERVAL` | `60` | 下一次 `sweep` 的间隔（秒） |
| `CUIRASS_LEASE_SECONDS` | `30` | 任务租约时长（秒） |
| `CUIRASS_JOB_BACKOFF` | `2.0` | 失败退避基数（秒），实际等待 `base·2^(attempts-1)`，封顶 3600 |
| `CUIRASS_JOB_MAX_ATTEMPTS` | `5` | 任务最大尝试次数，超过转死信 |
| `CUIRASS_RATE_CAPACITY` | `1200` | 新 Key 默认令牌桶容量 |
| `CUIRASS_RATE_REFILL` | `600` | 新 Key 默认令牌补充速率（个/秒） |
| `CUIRASS_BODY_LIMIT` | `2097152` | 请求体上限（字节），超出 413 |
| `CUIRASS_MAX_COMPONENTS` | `5000` | 单次扫描组件数上限 |
| `CUIRASS_HOST` / `CUIRASS_PORT` | `127.0.0.1` / `8080` | `cuirass serve` 监听地址 |

## 5. API 文档

统一约定：

- 鉴权：`Authorization: Bearer cr_<key_id>.<secret>`；缺少/格式错/已吊销 → 401。
- 错误信封：`{"error": {"code": "...", "message": "...", "details": ...}}`；状态码 400/401/403/404/409/413/422/429/500。
- 变更接口支持 `Idempotency-Key`（1..128 字符）：同键同体重放原始响应并带 `Idempotent-Replay: true`；同键异体 409 `idempotency_conflict`。
- 时间字段接受 epoch 秒或 ISO-8601 字符串。
- 交互式文档：`/docs`（OpenAPI 3），`/openapi.json`。

### 资产

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `POST /api/assets` | `assets:write` | 创建资产：`asset_id`（`^[a-z0-9][a-z0-9:._-]{2,63}$`）、`kind`（service/repo/image/host）、`name`、`owner_team`、`criticality`（low/medium/high/critical）、`environment`（prod/staging/dev）、`internet_exposed`、`tags`（≤32 键） |
| `GET /api/assets` | `read` | 列表，支持 `state/owner_team/environment/criticality` 过滤；带 `findings_open/overdue/excepted/fixed/closed/top_priority/components_count` |
| `GET /api/assets/{asset_id}` | `read` | 详情：资产 + 当前组件清单 + 最近 10 次扫描 + 发现汇总 + 该资产全部发现 |
| `PATCH /api/assets/{asset_id}` | `assets:write` | 更新 `name/owner_team/criticality/environment/internet_exposed/tags`；可带 `revision` 做乐观锁（冲突 409 `revision_conflict`）；上下文变化自动重算开放发现（返回 `reprioritized`） |
| `POST /api/assets/{asset_id}/decommission` | `assets:write` | 下线资产：同事务关闭其 open 发现（`closed/asset_decommissioned`） |

### 扫描摄入

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `POST /api/scans` | `scans:write` | 提交扫描：`scan_id`、`asset_id`、`scanner`、`scanned_at`、`components[{ecosystem, package, version, path?, direct?, purl?}]`。返回 `{replayed, seq, digest, opened, updated, reopened, fixed, unchanged, unverified_components}` |
| `GET /api/scans` | `read` | 扫描列表（`asset_id` 过滤，按 `received_at DESC`） |
| `GET /api/scans/{scan_id}` | `read` | 单次扫描记录 |

扫描规则：生态仅 `npm/go/cargo/pypi`；包名按生态规范化（pypi PEP 503 小写、npm 小写）；同 `(生态,包,路径)` 槽位版本不一致 422 `duplicate_component`；`scanned_at` 必须严格大于该资产上次扫描时间否则 409 `stale_scan`；同 `scan_id` 同内容重放、异内容 409 `scan_id_conflict`。

### 公告目录

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `POST /api/advisories` | `advisories:write` | 以 `revision` 幂等 upsert 公告；`affected[]` 使用 OSV 风格 `ranges[].events`（`introduced/fixed/last_affected/limit`，可多区间）或显式 `versions[]`；提供 `cvss_vector` 时服务端按 CVSS 3.1 计算 `cvss_score/severity` |
| `GET /api/advisories` | `read` | 过滤：`ecosystem/package/severity/exploit_status/withdrawn/q` |
| `GET /api/advisories/{advisory_id}` | `read` | 公告详情 + `finding_counts{open,fixed,closed}` |

### 发现

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `GET /api/findings` | `read` | 过滤：`asset_id/advisory_id/priority/state/effective_status`（逗号分隔）/`package/ecosystem/unverified`；排序 `sort=risk|due|recent` |
| `GET /api/findings/{finding_id}` | `read` | 详情：发现字段 + `advisory` 摘要 + `asset` + `events` 时间线 + `exceptions` + `active_exception` |

有效状态（`effective_status`）：`open / overdue / risk_accepted / false_positive / mitigated`（仅 open 状态发现）与 `fixed / closed`。`unverified=true` 表示组件版本不可解析，按 fail-closed 进入 SLA。

### 例外与审批

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `POST /api/exceptions` | `exceptions:write` | 申请例外：`scope_type=finding` 需 `finding_id`；`scope_type=advisory` 需 `advisory_id` 与可选范围 `asset_id/owner_team/environment`；`kind ∈ {risk_accepted, false_positive, mitigated}`；`justification` 10..2000 字；`expires_at` 必填且受档位上限约束 |
| `GET /api/exceptions` | `read` | 过滤：`status/kind/advisory_id/finding_id/scope_type`；每行带 `live_status`（approved 且过期 → `expired`） |
| `GET /api/exceptions/{exception_id}` | `read` | 例外详情 |
| `POST /api/exceptions/{id}/approve` | `exceptions:approve` | 审批通过（申请人不能自批 403 `self_approval_forbidden`；非 pending 409） |
| `POST /api/exceptions/{id}/reject` | `exceptions:approve` | 驳回 |
| `POST /api/exceptions/{id}/revoke` | `exceptions:write` | 撤回 pending/approved 例外 |

### SLA 策略 / 总览 / 运维

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `GET /api/sla-policies`、`GET /api/sla-policies/active` | `read` | 策略版本列表 / 当前生效版本 |
| `POST /api/sla-policies` | `*` | 追加新策略版本：`bands.{P0..P3}.hours` 与 `exception_max_days.{P0..P3}`；校验失败 422 `invalid_sla_policy` |
| `GET /api/overview` | `read` | 总览：资产/公告/扫描/发现状态分布/优先级分布/有效状态分布/SLA 合规与 MTTR/例外台账/任务队列/最高风险 Top5/最近事件 |
| `GET /api/reports/sla` | `read` | 按 P0–P3 的 SLA 报表（open/overdue/excepted/fixed_on_time/fixed_late/mttr/compliance） |
| `GET /api/events` | `read` | 领域事件流：`since_id/subject/type/limit` |
| `GET /api/jobs`、`POST /api/jobs/tick` | `read` / `ops:write` | 任务队列查看 / 进程内推进队列（`{"max_jobs": 1..500}`） |
| `GET /api/audit`、`GET /api/audit/verify` | `read` | 审计记录 / 哈希链校验 `{ok, checked, broken_at}` |
| `GET /api/verify` | `read` | 全量巡检（审计链 + 7 项领域不变量） |
| `GET /api/whoami`、`GET /api/meta` | — / `read` | 当前 Key 身份 / 服务元信息 |
| `POST /api/keys`、`GET /api/keys`、`POST /api/keys/{id}/revoke` | `*` | API Key 管理（明文只返回一次；列表不含密钥） |
| `GET /healthz`、`GET /metrics` | — / `read` | 健康检查（免鉴权）/ Prometheus 文本指标 |

## 6. 演示数据

`cuirass seed` 在空库上回放一条完整时间线（全部走与 API 相同的领域服务，不直接写业务表）：

```
7 个资产（6 active + 1 decommissioned） · 6 条公告（5 active + 1 withdrawn） · 9 次扫描 · 20 个当前组件
16 条发现：open 11 / fixed 3 / closed 2
开放发现优先级：P0 4 · P1 3 · P2 3 · P3 1
开放发现有效状态：open 6 · overdue 1 · risk_accepted 2 · false_positive 1 · mitigated 1（其中 unverified 1）
SLA：按时修复 2 · 超时修复 1 · 开放逾期 1 · 按时修复率 66.67% · MTTR 45.67h
例外：pending 1 · approved 生效 4 · expired 0
任务：done 1（sweep）· queued 1（下一次 sweep）
审计 40 条（链校验通过） · 领域事件 55 条
verify: ok=true（8 项检查全部通过）
```

覆盖的业务情形：P0 逾期未修、版本不可解析的 unverified 发现、按时修复 / 超时修复、重开与计次、公告撤回关单、重新发布重开、资产下线关单、finding 级与 advisory 级例外、风险接受 / 缓解 / 误报、待审批例外、自审批被拒、范围重叠被拒。

## 7. 测试与验证结果

以下均为本机实测（Windows 11 · Python 3.12 · 单进程 SQLite）：

| 验证 | 命令 | 结果 |
| --- | --- | --- |
| 静态检查 | `python -m pyflakes src tests scripts` | 0 条告警 |
| 单元 + 集成 + 并发测试 | `python -m pytest tests` | **127 passed**（1 条 Starlette TestClient 弃用告警） |
| HTTP 故障/一致性演练 | `python scripts/scenarios.py` | **143/143 断言通过**（10 组场景） |
| 演示库巡检 | `cuirass seed` + `cuirass verify` | `ok=true`，审计链 40 条连续 |
| 基础压测 | `python scripts/bench.py` | 8 负载 × 3 并发共 24 档，**0 错误** |

测试覆盖：SemVer/PEP 440 边界与预发布比较、OSV 多区间与 `last_affected/limit`、10 个 CVSS 3.1 公开基准向量、风险公式与分档边界、SLA 策略校验、扫描对账/幂等/时钟单调/槽位冲突、公告修订单调与重评估、例外唯一性与范围重叠、审批分权与到期、审计链与巡检、以及 4 个并发用例（并发扫描只留下单调快照、并发审批仅一次成功、并发例外申请仅一条落库、并发同幂等键请求只执行一次）。

`scripts/scenarios.py` 的 10 组场景：

```
S01 幂等键 / 请求闸门 / 严格模型          S06 扫描冲突与资产下线
S02 版本区间匹配与 fail-closed            S07 租约队列：围栏 / 退避 / 死信
S03 优先级与 SLA 只收紧                   S08 鉴权 / 作用域 / 令牌桶
S04 例外生命周期（唯一性/自审批/到期）     S09 审计哈希链与不变量巡检（篡改注入）
S05 公告撤回 / 重评估 / 修订单调           S10 总览 / SLA 报表 / Prometheus 口径
```

### 压测结果（`scripts/bench.py`）

口径：每个并发档先预热 0.8s，再取 2.0s 稳态窗口；只统计**窗口内完成**的请求，预热线程创建/建连开销不计入吞吐。单进程 uvicorn + SQLite WAL，Windows 本机回环，专用无限流 Key（容量/速率 1e6）。

| 负载 | c=1 req/s (p50 ms) | c=4 req/s (p50 ms) | c=8 req/s (p50 ms) |
| --- | --- | --- | --- |
| `read_overview`（总览聚合） | 438.8 (2.19) | 227.5 (17.31) | 173.0 (45.29) |
| `findings_list`（发现筛选排序） | 359.4 (2.67) | 216.5 (18.41) | 169.5 (46.65) |
| `finding_detail`（详情+事件+例外） | 588.4 (1.53) | 440.9 (9.08) | 353.9 (22.80) |
| `assets_list`（资产+统计） | 457.0 (2.07) | 286.0 (13.89) | 230.0 (33.56) |
| `exceptions_list` | 533.9 (1.74) | 599.9 (6.14) | 629.2 (11.94) |
| `scan_ingest`（扫描写入+对账） | 562.8 (1.55) | 600.9 (5.72) | 633.4 (10.88) |
| `asset_patch`（乐观锁改上下文+重定级） | 515.8 (1.68) | 762.8 (4.66) | 740.3 (9.75) |
| `scan_and_sweep`（扫描 + 驱动队列） | 329.9 (2.78) | 387.4 (9.38) | 309.4 (22.11) |

结果解读（如实记录）：

- 读路径 c=1 的 p50 在 1.5–2.7ms；`read_overview` 随并发升高吞吐下降、延迟近似线性上升，源于单进程事件循环 + SQLite 读连接与 Python 聚合争 GIL（`overview` 需要多表聚合与 16 条发现装饰），不是锁竞争——写路径 `scan_ingest` / `asset_patch` 在 c=4/8 时反而更高（约 600–760 req/s），因为 2ms JSON + 小事务在并发下更能填满事件循环。
- 这些数字代表**单进程**容量上限；生产多实例扩展路径见 `docs/architecture.md` §5（PostgreSQL + `SKIP LOCKED`、Redis 令牌桶）。

## 8. 目录结构

```
cuirass/
├── pyproject.toml            # 包定义、入口脚本 cuirass、pytest/pyflakes 配置
├── README.md                 # 本文件
├── LICENSE                   # MIT
├── Dockerfile / docker-compose.yml / Makefile / .dockerignore
├── docs/
│   ├── architecture.md       # 模块职责、表结构、状态机、设计取舍、扩展方向
│   └── console-*.png         # 6 张控制台截图（演示库）
├── scripts/
│   ├── scenarios.py          # 10 组 HTTP 演练（143 断言）
│   └── bench.py              # 自启临时服务压测（8 负载 × 3 并发）
├── src/cuirass/
│   ├── main.py app 工厂/异常映射       api.py 路由/鉴权/幂等闸门
│   ├── db.py schema/连接/写事务        config.py 环境变量配置
│   ├── versions.py / matching.py / cvss.py / priorities.py  # 纯函数内核
│   ├── overlay.py 有效状态叠加         findings_core.py 状态机
│   ├── findings_read.py 读模型/总览    assets.py scans.py advisories.py
│   ├── exceptions.py 例外治理          policies.py SLA 策略
│   ├── jobs.py 租约队列原语            worker.py 处理器/sweep
│   ├── auth.py Key/作用域/令牌桶       idempotency.py 幂等
│   ├── audit.py 审计链/事件            verify.py 巡检
│   ├── middleware.py 体积/指标中间件   metrics.py Prometheus 文本
│   ├── bootstrap.py 首次引导           ctx.py 上下文/时钟
│   ├── seed.py 演示数据                cli.py 命令行
│   ├── models.py pydantic 严格模型     errors.py 错误类型
│   └── static/index.html 原生 JS 控制台
└── tests/                    # 127 个用例（内核/API/并发/巡检）
```

## 9. 设计取舍与边界

- **为什么用 SQLite 而不是 PostgreSQL**：单进程内用「线程局部连接 + 进程级 `RLock` + `BEGIN IMMEDIATE`」把写事务严格串行化，读走 WAL 快照，零外部依赖即可本地/Docker 一键启动；代价是多实例水平扩展需要替换存储层（接口已隔离在 `db.py` 与 `jobs.claim`）。
- **为什么有效状态是读时叠加**：例外到期必须立即生效，不能等 `sweep`；`sweep` 只负责把过期行落库并发事件/审计。代价是每次读发现需查一次生效例外（已在同库内以 `expires_at > now` 索引扫描，开销可控）。
- **为什么公告修订走异步重评估**：一条公告可能影响大量资产，同步全表匹配会拉长写事务；撤回例外（同事务关单，语义必须立即生效）。
- **为什么版本解析失败要建发现**：宁可让安全团队看到一条 `unverified`，也不静默丢弃；这符合「fail-closed」原则，扫描器应在下次扫描修正版本格式。
- **为什么 CVSS 由服务端重算**：避免客户端自报「低分高分」绕过优先级；向量与 severity 不一致直接 422。
- **已知边界**：单进程部署（无多副本一致性协调）；不内置通知/工单投递；不抓取外部公告源；`/api/events` 无 WebSocket 推送（轮询 `since_id`）；审计链只防篡改不防有权限者的整链重写（需要外部锚定，如定期将最新 hash 写入不可变存储）；控制台为只读观察台（写操作走 API/CLI，避免在浏览器里存高权限 Key）。

## 10. License

[MIT](LICENSE)
