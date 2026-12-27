# Cuirass 架构说明

> Cuirass（胸甲）是一个「漏洞暴露面治理」控制面：把扫描器上报的 SBOM 组件清单与 OSV 风格公告做版本区间匹配，
> 按「漏洞严重度 × 利用活跃度 × 资产关键度 × 公网暴露 × 运行环境」计算风险与 P0–P3 优先级，
> 用版本化 SLA 策略钉住处置时限，并用带审批分权与到期约束的例外（风险接受 / 误报 / 缓解）治理噪声。
> 它不执行扫描、不抓取上游情报——这两件事是可替换的上游，系统专注在**判定、时限、例外与可审计**。

## 1. 分层与模块

```
 ┌──────────────────────────── 接入层 ─────────────────────────────┐
 │  FastAPI 路由 (api.py)   RequestMiddleware(middleware.py, 413)   │
 │  原生 JS 单页控制台 (static/index.html)  /healthz  /metrics      │
 └───────────────┬─────────────────────────────────────────────────┘
                 │ 认证(API Key sha256) → 作用域 → 令牌桶限流
 ┌───────────────▼──────────── 应用服务层 ──────────────────────────┐
 │ assets       资产台账 / 上下文体量变化触发重定级 / 下线          │
 │ scans        扫描摄入（整资产替换组件 + 同步匹配 + 发现对账）      │
 │ advisories   公告目录（不可变修订单调 + 撤回 + 异步重评估）        │
 │ exceptions   例外申请 / 审批 / 撤回 / 到期回收                    │
 │ findings_core 发现状态机（开启/更新/重开/关闭/重定级，唯一入口）   │
 │ findings_read 读模型（有效状态叠加、筛选排序、总览/SLA 报表）      │
 │ policies     SLA 策略版本（只追加）                               │
 │ audit        审计哈希链 + 领域事件流                              │
 │ verify       一致性巡检（审计链 + 7 项领域不变量，fail-closed）    │
 │ worker       租约队列处理器（reeval_asset_advisory / sweep）      │
 └───────────────┬─────────────────────────────────────────────────┘
                 │ 单个写事务内「业务写 + 事件 + 投递 + 审计 + 幂等响应」
 ┌───────────────▼──────────── 领域内核（纯函数）───────────────────┐
 │ versions     SemVer 2.0 / PEP 440 比较器（npm/go/cargo/pypi）      │
 │ matching     OSV 风格 affected/ranges/events 区间匹配、fail-closed │
 │ cvss         CVSS 3.1 基础评分（FIRST Roundup 规范）               │
 │ priorities   风险加权公式 + P0–P3 分档 + SLA 策略校验              │
 │ overlay      有效状态叠加（读时计算，到期即失效）                   │
 └───────────────┬─────────────────────────────────────────────────┘
                 │
 ┌───────────────▼──────────── 基础设施层 ──────────────────────────┐
 │ db.py        SQLite WAL + 线程局部连接 + 进程级 RLock + BEGIN IMMEDIATE
 │ idempotency  Idempotency-Key：(key, method, path, body_sha256) 存响应 │
 │ jobs.py      租约队列：dedupe 部分唯一索引 / lease_token 围栏 / 指数退避 / 死信
 │ auth.py      API Key（只存 sha256）+ 8 作用域 + 进程内令牌桶        │
 │ metrics.py   自实现 Prometheus 文本指标                            │
 │ config.py    环境变量配置（12 项）                                 │
 └──────────────────────────────────────────────────────────────────┘
```

### 模块职责速查

| 模块 | 职责 | 关键不变量 |
| --- | --- | --- |
| `db.py` | 建表、连接管理、可重入写事务 | 所有写在一个进程内串行化（`RLock` + `BEGIN IMMEDIATE`）；每个连接显式 `synchronous=NORMAL` |
| `versions.py` | 版本解析与比较 | 不可解析 → `InvalidVersion`，绝不猜测 |
| `matching.py` | 公告区间求值 | `evaluate_advisory` 只返回 `affected / not_affected / unknown`；`unknown` 按受影响处理并标 `unverified` |
| `cvss.py` | CVSS 3.1 基础分 | 服务端重算，拒绝自报分数；与 `severity` 不一致直接 422 |
| `priorities.py` | 风险与优先级、SLA 策略校验 | `risk = min(100, cvss*10 × f_exploit × f_crit × f_expose × f_env)`；SLA hours 自 P0 到 P3 非递减 |
| `overlay.py` | 有效状态叠加 | `effective_status ∈ {open, overdue, risk_accepted, false_positive, mitigated, fixed, closed}`；例外到期即失效 |
| `findings_core.py` | 发现状态转换唯一入口 | SLA 只收紧不放宽（升级取 `min(旧截止, now+新档)`，降级不动截止时间）；重开重置 SLA 并 `reopen_count+1` |
| `scans.py` | 扫描摄入 | `scanned_at` 每资产严格递增；`scan_id` 全局幂等；同槽位多版本 422；整资产组件替换与发现对账同事务 |
| `advisories.py` | 公告修订 | `revision` 单调递增；同修订同内容重放、异内容 409；撤回关单、重新发布入队重评估 |
| `exceptions.py` | 例外治理 | 必须带到期时间；上限按「覆盖发现中最严格档位」的 `exception_max_days`；同一发现仅一条 pending/approved；公告级范围不得重叠；申请人不能审批自己的例外 |
| `jobs.py` / `worker.py` | 异步重评估与巡检 | `dedupe_key` 仅在 queued 时唯一；租约令牌围栏；退避 `base·2^(n-1)` 封顶 3600s；达上限转 dead |
| `audit.py` | 审计链与事件 | `hash = sha256(prev|ts|actor|action|target|detail_json)`；对落库字符串直接哈希 |
| `idempotency.py` | 请求级幂等 | 同键同体重放响应、同键异体 409、键长 1..128 |
| `verify.py` | 巡检 | 审计链 + 7 项领域不变量，任一失败返回 `ok=false`（fail-closed） |

## 2. 数据模型（SQLite）

```
api_keys(key_id, prefix, secret_sha256, name, scopes, rate_capacity, rate_refill, created_at, revoked_at)
assets(asset_id, kind, name, owner_team, criticality, environment, internet_exposed, tags,
       state, revision, last_scan_id, last_scanned_at, scan_seq, created_at, updated_at, decommissioned_at)
components(asset_id, ecosystem, package, path, version, direct, purl, version_valid, first_seen_scan, last_seen_scan)
scans(scan_id, asset_id, scanner, scanned_at, received_at, component_count, digest, seq,
      opened, updated, fixed, reopened, unverified)
advisories(advisory_id, revision, content_sha, title, summary, severity, cvss_vector, cvss_score,
           exploit_status, published_at, modified_at, withdrawn, refs, affected, created_at, updated_at)
advisory_packages(advisory_id, ecosystem, package)        -- 仅未撤回公告建立，扫描匹配走此倒排索引
findings(finding_id, asset_id, advisory_id, ecosystem, package, path, introduced_version,
         detected_version, fixed_version, state, state_reason, resolved_at, resolved_by_scan,
         first_seen_at, last_seen_at, last_scan_id, severity, cvss_score, exploit_status,
         risk_score, priority, sla_policy_version, sla_due_at, unverified, reopen_count,
         overdue_notified_at, revision)
exceptions(exception_id, scope_type, finding_id, advisory_id, asset_id, owner_team, environment,
           kind, justification, expires_at, status, requester, requester_id,
           reviewer, review_note, decided_at, revoked_at, expired_at, created_at, revision)
sla_policies(version, config, created_at, created_by)
jobs(job_id, kind, payload, dedupe_key, status, attempts, max_attempts, visible_at,
     lease_owner, lease_token, lease_until, last_error, created_at, updated_at, finished_at)
idempotency(principal_id, idem_key, method, path, body_sha256, status, response, created_at)
events(id, ts, type, subject, actor, data)
audit_log(id, ts, actor, action, target, detail, prev_hash, hash)
meta(key, value)
```

关键索引与约束：

- `findings` 唯一：`(asset_id, advisory_id, ecosystem, package, path)`——发现 ID 由这五元组哈希得到（`f` + sha256 前 19 位 hex），天然幂等。
- `exceptions` 部分唯一索引 `uq_exc_finding_active`：`(finding_id) WHERE scope_type='finding' AND status IN ('pending','approved')`——并发重复申请由数据库兜底。
- `jobs` 部分唯一索引 `uq_jobs_dedupe_queued`：`(dedupe_key) WHERE status='queued' AND dedupe_key IS NOT NULL`。
- `advisory_packages` 主键 `(advisory_id, ecosystem, package)`，在 `(ecosystem, package)` 上建索引，作为「包 → 候选公告」倒排。
- `components` 主键 `(asset_id, ecosystem, package, path)`，`(ecosystem, package)` 上建索引供公告重评估反查资产。

## 3. 核心流程

### 3.1 扫描摄入（`POST /api/scans`）

一个写事务内完成：

1. 校验资产存在且 `state='active'`；规范化组件（生态白名单、包名按生态规范化、同槽位不同版本 → 422、不可解析版本照常入库并记 `version_valid=0`）。
2. `scan_id` 幂等：已存在且资产与摘要一致 → `replayed:true`；否则 409 `scan_id_conflict`。
3. 时间单调：`scanned_at <= asset.last_scanned_at` → 409 `stale_scan`。
4. 整资产替换 `components`（资产清单是一次扫描的完整快照，不做增量合并）。
5. 通过 `advisory_packages` 倒排取候选公告，对每个组件求值：`affected/unknown` 进入待落库槽位，`unknown` 记为 `unverified`。
6. 对账：曾 open 但本次不再命中的槽位 → `fixed`（`no_longer_detected`，`resolved_by_scan`）；命中的槽位调用 `apply_finding`（opened / updated / reopened / unchanged）。
7. 写 `scans` 行、更新资产指针、写审计 `scan.ingested` 与事件、更新指标。

事务提交后，对 `stale_scan`/并发写入零容忍：两个并发扫描同一资产，后完成的一个会遇到 `last_scanned_at` 已前进而得到 409，或先到者正常提交——最终库内组件与发现始终对应**同一个最新快照**。

### 3.2 发现状态机（`findings_core`）

```
 (无) ──匹配──▶ open ──不再命中/扫描──▶ fixed ──重新命中──▶ open (reopen_count+1, SLA 重计时)
                  │  └─公告撤回──────▶ closed(advisory_withdrawn)
                  │  └─资产下线──────▶ closed(asset_decommissioned)
                  └─上下文/公告重算──▶ open（更新 priority/risk/fixed_version；分档升级才收紧 SLA）
```

- 新开发现：`sla_due_at = now + bands[priority].hours * 3600`，钉住当时的 `sla_policy_version`。
- 已有 open 发现重算：只有分档**升级**才可能收紧截止时间（`min(old_due, now + hours(new_band))`）；降级只改优先级标签，不延长截止时间，防止通过给资产降级规避 SLA。
- 重开：保留 `first_seen_at` 与 `reopen_count`，`sla_due_at` 从当前时刻重新计时，`overdue_notified_at` 清零。
- 关闭（fixed/closed）：清 `unverified=0`，记录 `resolved_at` 与 `resolved_by_scan`，发 `finding.fixed` / `finding.closed`。

### 3.3 风险优先级与 SLA 策略

```
base = cvss_score * 10（无向量时按 severity 取中位分：none 0 / low 3.0 / medium 5.5 / high 8.0 / critical 9.5）
risk = min(100, base × f_exploit × f_criticality × f_exposure × f_environment)
  f_exploit:     none 1.00 / poc 1.10 / weaponized 1.25 / kev 1.40
  f_criticality: low 0.85 / medium 1.00 / high 1.20 / critical 1.40
  f_exposure:    内网 1.00 / 公网 1.15
  f_environment: dev 0.70 / staging 0.85 / prod 1.00
分档：P0 ≥ 90 / P1 ≥ 70 / P2 ≥ 45 / P3 < 45
默认 SLA：P0 72h / P1 168h / P2 720h / P3 2160h
默认例外上限：P0 14d / P1 30d / P2 90d / P3 180d
```

`POST /api/sla-policies` 只追加版本（v1、v2…），`validate_sla_policy` 严格校验字段白名单、四档齐全、整数范围、P0→P3 小时数非递减。新版本只作用于之后**新开 / 重开 / 升级**的发现，已有截止时间不被批量改写——已承诺的 SLA 不追溯。

### 3.4 例外与有效状态叠加

例外生命周期：`pending ─▶ approved ─▶ expired`，或 `pending/approved ─▶ revoked`，`pending ─▶ rejected`。

- 创建校验：理由 10..2000 字、`expires_at > now`、`kind ∈ {risk_accepted, false_positive, mitigated}`；finding 级要求发现当前为 open 且公告未撤回、不接受范围过滤字段；advisory 级要求范围内至少有一条 open 发现（不允许空白支票）、按 `(asset_id, owner_team, environment)` 三维做 AND 语义重叠检查。
- TTL 上限取「所覆盖发现中最严格档位」的 `exception_max_days`，超限 422 `exception_ttl_exceeded` 并返回 `{band, max_days}`。
- 审批分权：按 API Key 的 `key_id` 判定，`requester_id == principal.key_id` → 403 `self_approval_forbidden`；重复审批靠条件更新（`status='pending'`）保证只有一次成功。
- 有效状态是**读时叠加**（`overlay.effective_status`）：`load_active_exceptions` 只取 `status='approved' AND expires_at > now`，所以到期瞬间即在读路径失效；`sweep` 任务负责把过期行落库为 `expired` 并补发事件/审计。这避免了「等定时任务跑完才失效」的窗口。
- finding 级例外优先于 advisory 级；同层取最近决策的一条。

### 3.5 公告修订、撤回与异步重评估

公告按 `revision` 单调修订（`content_sha` 覆盖除 revision 外的规范化内容）：

- 同 revision 同内容 → 重放（`replayed:true`，不入队）；
- 同 revision 异内容 → 409 `advisory_conflict`；低 revision → 409 `stale_revision`；
- 新版本且未撤回 → 为持有受影响包的资产入队 `reeval_asset_advisory`（去重键 `reeval:{advisory_id}:{asset_id}`），返回 `jobs_enqueued`；
- 撤回 → 同事务直接关闭所有 open 发现（`closed/advisory_withdrawn`），并清空 `advisory_packages`（后续扫描不再匹配）；
- 重新发布（更高 revision 且 `withdrawn=false`）→ 重新入队重评估，命中槽位走 `apply_finding` 的 reopen 路径。

`reeval_asset_advisory` 幂等：资产已下线跳过；公告已撤回则关单；否则按资产当前组件清单重算该公告的发现集合，不再命中的 open 发现以 `closed/no_longer_affected` 关闭。

### 3.6 租约队列与后台 worker

- `POST /api/jobs/tick`（需 `ops:write`）同步驱动直到队列无可领取任务；`cuirass serve` 默认启动后台 `Worker` 线程（`CUIRASS_WORKER=0` 可关）。
- 领取：回收过期租约（未达 `max_attempts` 重新排队 `last_error='lease_expired'`，达上限转 `dead` 并写 `job.dead` 事件）→ 取最早可见 queued 任务，`attempts+1`，发放随机 `lease_token`。
- 处理：在**同一个写事务**内复核 `(job_id, status='leased', lease_token)` → 执行处理函数 → 条件更新为 done；租约丢失抛 `LeaseLost` 直接放弃（业务副作用随事务回滚，杜绝「旧持有者写成功」）。
- 失败：捕获异常后若仍持有令牌，调用 `jobs.fail` 计算退避 `min(base·2^(attempts-1), 3600)`，超过 `max_attempts` 转 dead 并发 `job.dead`。
- `sweep`：过期例外落库、对 `open 且 sla_due_at < now 且 overdue_notified_at IS NULL` 的发现发一次性 `finding.sla_breached` 并置位、重排下一次 sweep（`visible_at = now + sweep_interval`）。

### 3.7 幂等与事务边界

所有变更型路由走 `mutation(ctx, principal, request, fn)`：

```
with db.write() as conn:                    # 进程内串行 + BEGIN IMMEDIATE
    if Idempotency-Key:
        row = lookup(key, method, path, body_sha256)
        if row: return replay(row)          # Idempotent-Replay: true
        status, payload = fn(conn)          # 业务写 + 事件 + 审计
        store(key, ..., status, payload)    # 与业务同事务
    else:
        status, payload = fn(conn)
```

幂等记录、业务数据、事件、审计共享同一事务：要么全部落库，要么全部回滚。相同键 + 不同请求体 → 409 `idempotency_conflict`；同一键必须属于同一 API Key（`principal_id` 维度隔离）。

### 3.8 认证、作用域、限流与请求体上限

- API Key 形如 `cr_<key_id>.<secret>`，只存前缀与 `sha256(全文)`，比较用 `hmac.compare_digest`；明文只在创建时返回一次。
- 作用域：`* / read / assets:write / advisories:write / scans:write / exceptions:write / exceptions:approve / ops:write`。`read` 覆盖所有 GET（含 `/metrics`）。
- 限流：每 Key 令牌桶（容量、速率随 Key 存库），进程内 `RateLimiter`；超限 429 `rate_limited` + `Retry-After`。
- 请求体：`RequestMiddleware` 先看 `Content-Length`，再累计分块读取，超过 `CUIRASS_BODY_LIMIT`（默认 2 MiB）返回 413 `payload_too_large`。

### 3.9 审计哈希链与巡检

审计行 `hash = sha256(f"{prev}|{ts:.6f}|{actor}|{action}|{target}|{detail_json}")`，`prev` 从 `"genesis"` 起；`detail_json` 是 `canonical()`（键排序、紧凑分隔符）后的落库字符串，校验时直接对库内字符串重算，不重建 JSON。

`GET /api/verify`（`cuirass verify`）检查：

1. `audit_chain`：逐行重算哈希链，断链返回 `broken_at`；
2. `open_findings_on_active_assets`：open 发现不得挂在已下线资产上；
3. `open_findings_have_component`：open 发现必须能在当前组件清单找到对应槽位；
4. `open_findings_have_active_advisory`：open 发现对应的公告不得是已撤回；
5. `open_findings_have_sla`：open 发现必须有截止时间且钉住的策略版本存在；
6. `finding_exceptions_reference_consistent`：finding 级例外引用的发现必须存在且公告一致（已关闭/下线的发现例外会被关单流程联动处理）；
7. `single_active_exception_per_finding`：同一条 open 发现不得同时被多条生效例外覆盖；
8. `jobs_attempts_within_bounds`：非终态任务 `attempts <= max_attempts`。

## 4. 关键设计取舍

| 取舍 | 选择 | 原因 / 代价 |
| --- | --- | --- |
| 版本不可解析 | fail-closed：建 `unverified` 发现，照常进入 SLA | 漏报比多一条待确认更危险；代价是扫描器需处理脏版本字段 |
| 风险模型 | 确定性显式因子相乘，不用 ML | 每个分档都能被审计复算与解释；调整参数只改常量与测试 |
| SLA 变化 | 只收紧不放宽；策略版本只追加 | 防「改资产标签/拖到新策略」规避承诺；代价是历史发现不会自动享受更宽松的新策略 |
| 例外状态 | 读时叠加 + 异步落库 | 到期瞬间生效，不依赖 sweep 准时；代价是读路径多一次例外表查询 |
| 公告重评估 | 异步租约任务，而非同步全表扫描 | 公告更新可能涉及大量资产，同步会拉长写事务；代价是发现状态存在短暂最终一致（同事务关单的撤回除外） |
| 扫描一致性 | 整资产替换 + 时钟单调 + 摘要幂等 | 避免增量合并的「幽灵组件」；代价是迟到扫描被拒绝，需扫描器保证时间戳 |
| 持久化 | 单文件 SQLite WAL + 进程级写锁 | 单进程内写串行、读并发、零外部依赖；代价是水平扩展需换 PostgreSQL/分库（见 §5） |
| 事件与审计 | 与业务同事务写入，审计独立哈希链 | 事件可重建、审计可验证；代价是写放大（每写多 2 行） |
| 请求幂等 | 响应体存库，与业务同事务 | 重放返回原始响应，可安全重试；代价是需清理过期幂等记录（当前保留期由运维按表清理） |

## 5. 扩展方向

- **多实例**：把 `jobs.claim` 与写事务迁移到 PostgreSQL（`FOR UPDATE SKIP LOCKED` + 部分唯一索引），`RateLimiter` 换成 Redis 令牌桶，`WatchHub`/缓存事件改用 LISTEN/NOTIFY。
- **上游接入**：新增「公告同步连接器」（OSV / NVD / GitHub Advisory）把外部数据映射为 `POST /api/advisories` 的 revision；扫描器侧按 CI 产物推送 `POST /api/scans`。
- **通知与工单**：订阅 `events` 流（`/api/events` 支持 `since_id`），对 `finding.sla_breached`、`exception.requested` 接入 IM/工单；或在同事务加 outbox。
- **报表**：`/api/reports/sla` 已按 P0–P3 聚合，可加时间维度快照表形成趋势。
