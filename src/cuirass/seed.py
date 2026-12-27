"""演示数据种子：7 个资产 / 6 条公告 / 9 次扫描 / 16 个发现，覆盖全部状态与例外类型。

设计要点：
  - 所有时间都相对 `T0 = ctx.now()` 回填，使演示库自带「逾期、按时修复、超时修复、重开风险、
    例外审批（通过 / 驳回? 不，通过的风险接受 / 缓解 / 误报 + 待审批）、公告撤回、资产下线」等历史；
  - 公告先于扫描写入，扫描按资产内 scanned_at 严格递增回放；
  - 所有动作都走与 API 相同的领域服务（同一套优先级 / SLA 收紧 / 审计 / 事件 / 指标逻辑），
    不直接写业务表；
  - 末尾执行一次任务队列（sweep），让逾期发现落 overdue_notified_at 并发送一次性事件。
"""

from __future__ import annotations

import json
from pathlib import Path

from .advisories import upsert_advisory
from .assets import create_asset, decommission_asset
from .auth import Principal, create_key
from .ctx import AppContext
from .exceptions import create_exception, decide_exception
from .findings_read import overview
from .scans import ingest_scan
from .worker import run_until_idle

HOUR = 3600.0
DAY = 86400.0

# 演示 Key：覆盖「扫描器只写 / 应用安全提例外 / CISO 审批 / SRE 只读 / 运维驱动队列」
DEMO_KEYS: tuple[tuple[str, list[str]], ...] = (
    ("appsec", ["read", "assets:write", "advisories:write", "exceptions:write"]),
    ("scanner", ["scans:write"]),
    ("ciso", ["read", "exceptions:approve"]),
    ("sre", ["read"]),
    ("ops", ["read", "ops:write"]),
)

ASSETS: tuple[dict, ...] = (
    {
        "asset_id": "svc:checkout", "kind": "service", "name": "Checkout API", "owner_team": "team-pay",
        "criticality": "critical", "environment": "prod", "internet_exposed": True,
        "tags": {"tier": "1", "data": "pci"},
    },
    {
        "asset_id": "svc:admin", "kind": "service", "name": "Admin Console", "owner_team": "team-core",
        "criticality": "high", "environment": "prod", "internet_exposed": True,
        "tags": {"tier": "1"},
    },
    {
        "asset_id": "repo:web-storefront", "kind": "repo", "name": "Web Storefront", "owner_team": "team-web",
        "criticality": "medium", "environment": "prod", "internet_exposed": False,
        "tags": {"tier": "2"},
    },
    {
        "asset_id": "job:etl", "kind": "service", "name": "Billing ETL", "owner_team": "team-data",
        "criticality": "medium", "environment": "prod", "internet_exposed": False,
        "tags": {"data": "pii"},
    },
    {
        "asset_id": "svc:lab", "kind": "service", "name": "Lab Sandbox", "owner_team": "team-lab",
        "criticality": "low", "environment": "dev", "internet_exposed": False,
        "tags": {"purpose": "demo"},
    },
    {
        "asset_id": "host:legacy", "kind": "host", "name": "Legacy Batch Host", "owner_team": "team-infra",
        "criticality": "medium", "environment": "staging", "internet_exposed": False,
        "tags": {"tier": "3"},
    },
    {
        "asset_id": "svc:retired", "kind": "service", "name": "Retired Pricing API", "owner_team": "team-infra",
        "criticality": "low", "environment": "staging", "internet_exposed": False,
        "tags": {"lifecycle": "retired"},
    },
)


def _adv(advisory_id: str, title: str, vector: str, exploit: str, published_at: float,
         ecosystem: str, package: str, events: list[dict], summary: str) -> dict:
    return {
        "advisory_id": advisory_id, "revision": 1, "title": title, "summary": summary,
        "cvss_vector": vector, "exploit_status": exploit, "published_at": published_at,
        "references": [f"https://nvd.nist.gov/vuln/detail/{advisory_id}"],
        "affected": [{
            "ecosystem": ecosystem, "package": package,
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }],
    }


def _comp(ecosystem: str, package: str, version: str, path: str = "", direct: bool = True) -> dict:
    return {"ecosystem": ecosystem, "package": package, "version": version, "path": path, "direct": direct}


def _scan(scan_id: str, asset_id: str, scanned_at: float, components: list[dict], scanner: str = "trivy") -> dict:
    return {
        "scan_id": scan_id, "asset_id": asset_id, "scanner": scanner,
        "scanned_at": round(scanned_at, 6), "components": components,
    }


def advisory_catalog() -> list[dict]:
    """演示公告目录（OSV 风格区间 + CVSS 3.1 向量）。"""
    return [
        _adv(
            "CVE-2021-23337", "lodash 命令注入", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "poc",
            1613347200.0, "npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.21"}],
            "lodash 的 template / templateSettings 可被注入任意命令。",
        ),
        _adv(
            "CVE-2022-25883", "semver 正则拒绝服务", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "none",
            1687996800.0, "npm", "semver", [
                {"introduced": "0"}, {"fixed": "5.7.2"},
                {"introduced": "6.0.0"}, {"fixed": "6.3.1"},
                {"introduced": "7.0.0"}, {"fixed": "7.5.2"},
            ],
            "semver 处理超长版本号时正则回溯导致 ReDoS；5.x / 6.x / 7.x 三个分支分别修复。",
        ),
        _adv(
            "CVE-2022-28346", "Django 查询表达式 SQL 注入", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "weaponized",
            1650000000.0, "pypi", "Django", [
                {"introduced": "2.2"}, {"fixed": "2.2.28"},
                {"introduced": "3.2"}, {"fixed": "3.2.13"},
                {"introduced": "4.0"}, {"fixed": "4.0.4"},
            ],
            "Column / FilteredRelation 别名拼接未转义，可在特定查询下注入 SQL。",
        ),
        _adv(
            "CVE-2020-14040", "golang.org/x/text 无限循环", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "none",
            1594944000.0, "go", "golang.org/x/text", [{"introduced": "0"}, {"fixed": "0.3.3"}],
            "html / encoding 包处理非法 UTF-8 输入进入无限循环。",
        ),
        _adv(
            "CVE-2021-38193", "smallvec 缓冲区越界读", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "poc",
            1628640000.0, "cargo", "smallvec", [{"introduced": "0"}, {"fixed": "1.6.1"}],
            "smallvec 的 insert_many 在特定容量下可能越过逻辑长度读取。",
        ),
        _adv(
            "CVE-2021-44906", "minimist 原型污染", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "poc",
            1639008000.0, "npm", "minimist", [{"introduced": "0"}, {"fixed": "1.2.6"}],
            "minimist 解析参数时可通过 __proto__ 污染对象原型。",
        ),
    ]


def _fid(conn, asset_id: str, advisory_id: str, package: str, path: str = "") -> str:
    row = conn.execute(
        "SELECT finding_id FROM findings WHERE asset_id=? AND advisory_id=? AND package=? AND path=?",
        (asset_id, advisory_id, package, path),
    ).fetchone()
    assert row is not None, f"finding 不存在: {(asset_id, advisory_id, package, path)}"
    return row["finding_id"]


def seed_demo(ctx: AppContext) -> dict:
    """写入演示数据；库内已有资产时幂等返回既有概览，不重复写入。"""
    t0 = float(ctx.now())
    metrics = ctx.metrics
    max_attempts = ctx.config.job_max_attempts

    with ctx.db.write() as conn:
        existing = conn.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"]
        if existing:
            ov = overview(conn, t0)
            return {
                "seeded": False, "reason": "assets_exist", "asset_count": ov["assets"]["total"],
                "finding_count": ov["findings"]["total"], "findings_by_state": ov["findings"]["by_state"],
            }

        # 1) 演示 Key（明文写入 <db 同目录>/demo_tokens.json，便于控制台与脚本使用）
        tokens: dict[str, str] = {"admin": ctx.bootstrap_token} if ctx.bootstrap_token else {}
        key_ids: dict[str, str] = {"admin": ctx.admin_key_id} if ctx.admin_key_id else {}
        t_keys = round(t0 - 112 * HOUR, 6)
        for name, scopes in DEMO_KEYS:
            created = create_key(conn, "system", name, scopes, t_keys, 200000.0, 100000.0)
            tokens[name] = created["token"]
            key_ids[name] = created["key_id"]

        p_appsec = Principal(key_id=key_ids["appsec"], name="appsec", scopes=tuple(DEMO_KEYS[0][1]))
        p_ciso = Principal(key_id=key_ids["ciso"], name="ciso", scopes=tuple(DEMO_KEYS[2][1]))
        scanner = "scanner"
        ops = "ops"

        # 2) 资产
        t_assets = round(t0 - 115 * HOUR, 6)
        for a in ASSETS:
            create_asset(conn, ops, a, t_assets, metrics=metrics)

        # 3) 公告目录（先于扫描写入，扫描即可直接匹配）
        t_adv = round(t0 - 110 * HOUR, 6)
        catalog = advisory_catalog()
        for body in catalog:
            upsert_advisory(conn, ops, body, t_adv, metrics=metrics, max_attempts=max_attempts)

        # 4) 扫描回放（按 scanned_at 时间顺序；每资产内 scanned_at 严格递增）
        def do_scan(payload: dict, now: float) -> dict:
            return ingest_scan(conn, scanner, payload, now, max_components=ctx.config.max_components, metrics=metrics)

        # svc:checkout 第一次扫描（T0-100h）
        do_scan(_scan("scan-checkout-1", "svc:checkout", t0 - 100 * HOUR, [
            _comp("npm", "lodash", "4.17.15", path="node_modules/lodash"),
            _comp("npm", "semver", "7.3.5", path="node_modules/semver"),
            _comp("npm", "minimist", "1.2.5", path="node_modules/minimist"),
            _comp("pypi", "Django", "3.2.5", path="requirements.txt", direct=False),
            _comp("npm", "requests", "2.28.1", path="node_modules/requests", direct=False),
        ]), round(t0 - 100 * HOUR + 300, 6))

        # repo:web-storefront（T0-60h）
        do_scan(_scan("scan-web-1", "repo:web-storefront", t0 - 60 * HOUR, [
            _comp("npm", "lodash", "4.17.20", path="node_modules/lodash"),
            _comp("npm", "semver", "7.3.5", path="node_modules/semver"),
            _comp("npm", "react", "18.2.0", path="node_modules/react"),
        ]), round(t0 - 60 * HOUR + 300, 6))

        # svc:retired（T0-60h，之后下线）
        do_scan(_scan("scan-retired-1", "svc:retired", t0 - 60 * HOUR, [
            _comp("pypi", "Django", "3.2.0", path="requirements.txt"),
        ]), round(t0 - 60 * HOUR + 300, 6))

        # host:legacy（T0-50h）
        do_scan(_scan("scan-host-1", "host:legacy", t0 - 50 * HOUR, [
            _comp("pypi", "Django", "4.0.3", path="/opt/batch/requirements.txt"),
            _comp("npm", "semver", "5.7.1", path="/opt/batch/package.json", direct=False),
        ]), round(t0 - 50 * HOUR + 300, 6))

        # svc:admin 第一次扫描（T0-40h）→ 之后在 T0-20h 修复
        do_scan(_scan("scan-admin-1", "svc:admin", t0 - 40 * HOUR, [
            _comp("pypi", "Django", "2.2.27", path="requirements.txt"),
            _comp("npm", "semver", "6.3.0", path="node_modules/semver"),
            _comp("npm", "lodash", "4.17.21", path="node_modules/lodash"),
        ]), round(t0 - 40 * HOUR + 300, 6))

        # svc:lab（T0-40h）：smallvec P3 + lodash P2（误报例外）
        do_scan(_scan("scan-lab-1", "svc:lab", t0 - 40 * HOUR, [
            _comp("cargo", "smallvec", "1.6.0", path="Cargo.lock", direct=False),
            _comp("npm", "lodash", "4.17.15", path="node_modules/lodash"),
        ]), round(t0 - 40 * HOUR + 300, 6))

        # job:etl（T0-30h）：Django P0（缓解例外）+ x/text P1（待审批例外）
        do_scan(_scan("scan-etl-1", "job:etl", t0 - 30 * HOUR, [
            _comp("pypi", "Django", "4.0.2", path="requirements.txt"),
            _comp("go", "golang.org/x/text", "0.3.2", path="go.mod", direct=False),
            _comp("go", "golang.org/x/net", "0.1.0", path="go.mod", direct=False),
        ]), round(t0 - 30 * HOUR + 300, 6))

        # svc:admin 第二次扫描（T0-20h）→ 两个发现按时修复
        do_scan(_scan("scan-admin-2", "svc:admin", t0 - 20 * HOUR, [
            _comp("pypi", "Django", "2.2.28", path="requirements.txt"),
            _comp("npm", "semver", "6.3.1", path="node_modules/semver"),
            _comp("npm", "lodash", "4.17.21", path="node_modules/lodash"),
        ]), round(t0 - 20 * HOUR + 300, 6))

        # svc:checkout 第二次扫描（T0-3h）：
        #   - lodash 4.17.15 仍在（逾期未修）
        #   - 新增 vendor/compat 下无法解析的 lodash 4.17.x（unverified，fail-closed）
        #   - Django 升到 4.3.10 → 超时修复（fixed_late）
        do_scan(_scan("scan-checkout-2", "svc:checkout", t0 - 3 * HOUR, [
            _comp("npm", "lodash", "4.17.15", path="node_modules/lodash"),
            _comp("npm", "lodash", "4.17.x", path="vendor/compat/lodash"),
            _comp("npm", "semver", "7.3.5", path="node_modules/semver"),
            _comp("npm", "minimist", "1.2.5", path="node_modules/minimist"),
            _comp("pypi", "Django", "4.3.10", path="requirements.txt", direct=False),
            _comp("npm", "requests", "2.28.1", path="node_modules/requests", direct=False),
        ]), round(t0 - 3 * HOUR + 300, 6))

        # 5) 例外与审批（申请人 appsec ≠ 审批人 ciso）
        def request(body: dict, now: float) -> str:
            created = create_exception(conn, p_appsec, body, now, metrics=metrics)
            return created["exception_id"]

        repo_lodash = _fid(conn, "repo:web-storefront", "CVE-2021-23337", "lodash", "node_modules/lodash")
        exc = request({
            "scope_type": "finding", "finding_id": repo_lodash, "kind": "risk_accepted",
            "justification": "仅开发构建期使用 lodash.template，运行时不可达；计划随下个大版本升级到 4.17.21。",
            "expires_at": round(t0 + 20 * DAY, 6),
        }, round(t0 - 30 * HOUR, 6))
        decide_exception(conn, p_ciso, exc, True, "接受风险，到期前需提交升级 PR", round(t0 - 28 * HOUR, 6), metrics=metrics)

        lab_lodash = _fid(conn, "svc:lab", "CVE-2021-23337", "lodash", "node_modules/lodash")
        exc = request({
            "scope_type": "finding", "finding_id": lab_lodash, "kind": "false_positive",
            "justification": "教学演示依赖，处理输入全部为硬编码常量，命令注入不可触发。",
            "expires_at": round(t0 + 30 * DAY, 6),
        }, round(t0 - 30 * HOUR, 6))
        decide_exception(conn, p_ciso, exc, True, "已核对输入来源，确认误报", round(t0 - 29 * HOUR, 6), metrics=metrics)

        # 公告级例外：CVE-2022-25883 在 team-web / prod 范围内整体风险接受（只覆盖 1 条 open 发现）
        exc = request({
            "scope_type": "advisory", "advisory_id": "CVE-2022-25883", "owner_team": "team-web",
            "environment": "prod", "kind": "risk_accepted",
            "justification": "semver 仅用于离线版本校验脚本，不接受外部输入；等待前端框架统一升级窗口。",
            "expires_at": round(t0 + 15 * DAY, 6),
        }, round(t0 - 25 * HOUR, 6))
        decide_exception(conn, p_ciso, exc, True, "同意按团队范围接受", round(t0 - 24 * HOUR, 6), metrics=metrics)

        etl_django = _fid(conn, "job:etl", "CVE-2022-28346", "django", "requirements.txt")
        exc = request({
            "scope_type": "finding", "finding_id": etl_django, "kind": "mitigated",
            "justification": "WAF 已上线规则拦截 Column 别名注入载荷，Django 升级排在本次发布窗口。",
            "expires_at": round(t0 + 10 * DAY, 6),
        }, round(t0 - 20 * HOUR, 6))
        decide_exception(conn, p_ciso, exc, True, "缓解措施已验证，14 天内完成升级", round(t0 - 18 * HOUR, 6), metrics=metrics)

        etl_text = _fid(conn, "job:etl", "CVE-2020-14040", "golang.org/x/text", "go.mod")
        request({
            "scope_type": "finding", "finding_id": etl_text, "kind": "risk_accepted",
            "justification": "仅转码内部可信文本，待数据平台组评估后决定是否直接升级至 0.3.3。",
            "expires_at": round(t0 + 7 * DAY, 6),
        }, round(t0 - 5 * HOUR, 6))

        # 6) 资产下线：svc:retired 的 open 发现被 closed(asset_decommissioned)
        decommission_asset(conn, ops, "svc:retired", round(t0 - 8 * HOUR, 6), metrics=metrics)

        # 7) 公告撤回：CVE-2021-44906 revision 2 → 关闭 checkout 上仍 open 的 minimist 发现
        withdrawn = dict(catalog[5])
        withdrawn.update({"revision": 2, "withdrawn": True, "summary": "上游复核后撤回：仅影响 0.x 预发布解析路径。"})
        upsert_advisory(conn, ops, withdrawn, round(t0 - 1 * HOUR, 6), metrics=metrics, max_attempts=max_attempts)

    tokens_file = Path(ctx.config.db_path).resolve().parent / "demo_tokens.json"
    tokens_file.parent.mkdir(parents=True, exist_ok=True)
    tokens_file.write_text(json.dumps(tokens, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 8) 驱动一次任务队列：过期例外落库、逾期发现发一次性事件、重排下一次 sweep
    processed = run_until_idle(ctx, max_jobs=200, owner="seed-tick")

    with ctx.db.write() as conn:
        ov = overview(conn, t0)
        counts = {
            "assets": ov["assets"]["total"],
            "advisories": {"active": ov["advisories"]["total_active"], "withdrawn": ov["advisories"]["withdrawn"]},
            "scans": ov["scans"]["total"],
            "components": ov["scans"]["components"],
            "findings": ov["findings"]["total"],
            "findings_by_state": ov["findings"]["by_state"],
            "open_by_priority": ov["findings"]["open_by_priority"],
            "open_by_effective_status": ov["findings"]["open_by_effective_status"],
            "sla": ov["findings"]["sla"],
            "exceptions": ov["exceptions"],
            "jobs": ov["jobs"],
            "audit_entries": conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"],
            "events": conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"],
        }
    return {
        "seeded": True, "tokens_file": str(tokens_file), "jobs_processed": processed,
        "tokens": sorted(tokens), **counts,
    }
