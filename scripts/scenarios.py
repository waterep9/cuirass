#!/usr/bin/env python
"""Cuirass HTTP 演练：10 组端到端场景（幂等 / 匹配 / SLA 只收紧 / 例外 / 公告撤回 / 下线 /
租约队列 / 鉴权限流 / 审计链篡改 / 总览与指标口径），逐条断言并输出 PASS/FAIL。

运行： .venv/Scripts/python.exe scripts/scenarios.py
每个场景组使用独立的临时 SQLite 数据库与可注入时钟，不需要启动外部服务。
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from cuirass import jobs as jobs_mod  # noqa: E402
from cuirass.auth import create_key  # noqa: E402
from cuirass.ctx import Clock  # noqa: E402
from cuirass.main import create_app  # noqa: E402

BASE_NOW = 1_800_000_000.0
HOUR = 3600.0
DAY = 86400.0

RESULTS: list[tuple[str, str, bool, str]] = []
CURRENT = {"group": "?"}


def check(label: str, cond: bool, detail: str = "") -> bool:
    RESULTS.append((CURRENT["group"], label, bool(cond), detail))
    return bool(cond)


def eq(label: str, actual, expected) -> bool:
    return check(label, actual == expected, f"actual={actual!r} expected={expected!r}")


class Env:
    def __init__(self, name: str) -> None:
        os.environ["CUIRASS_WORKER"] = "0"
        self.dir = tempfile.mkdtemp(prefix=f"cuirass_{name}_")
        self.db_path = os.path.join(self.dir, "cuirass.db")
        self.clock = Clock(BASE_NOW)
        self.app = create_app(self.db_path, clock=self.clock, start_worker=False)
        self.ctx = self.app.state.ctx
        self.client = TestClient(self.app)
        self.admin = self.ctx.bootstrap_token
        self.now = BASE_NOW

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass
        try:
            self.ctx.close()
        except Exception:
            pass

    def tok(self, name: str, scopes: list[str], capacity: float = 100000.0, refill: float = 100000.0) -> str:
        with self.ctx.db.write() as conn:
            return create_key(conn, "scenario", name, scopes, self.ctx.now(), capacity, refill)["token"]

    def advance(self, seconds: float) -> None:
        self.now += seconds
        self.clock.set(self.now)

    def at(self, ts: float) -> None:
        self.now = float(ts)
        self.clock.set(self.now)

    def req(self, method: str, path: str, tok: str | None = None, body=None, headers: dict | None = None,
            expect: int | None = None):
        h = {}
        t = self.admin if tok is None else tok
        if t:
            h["Authorization"] = f"Bearer {t}"
        if headers:
            h.update(headers)
        r = self.client.request(method, path, json=body, headers=h)
        if expect is not None and r.status_code != expect:
            raise AssertionError(f"{method} {path} 期望 {expect} 实际 {r.status_code}: {r.text[:400]}")
        return r

    def get(self, path: str, **kw):
        return self.req("GET", path, **kw)

    def post(self, path: str, body=None, **kw):
        return self.req("POST", path, body={} if body is None else body, **kw)

    def patch(self, path: str, body: dict, **kw):
        return self.req("PATCH", path, body=body, **kw)

    def tick(self, tok: str | None = None):
        ops = tok or self.tok("ops", ["read", "ops:write"])
        return self.post("/api/jobs/tick", {"max_jobs": 100}, tok=ops, expect=200).json()


# ---------------------------------------------------------------- payloads

def asset(asset_id: str, **over) -> dict:
    base = {
        "asset_id": asset_id, "kind": "service", "name": asset_id, "owner_team": "team-pay",
        "criticality": "high", "environment": "prod", "internet_exposed": True,
    }
    base.update(over)
    return base


def lodash(rev: int = 1, **over) -> dict:
    base = {
        "advisory_id": "CVE-2021-23337", "revision": rev, "title": "lodash 命令注入",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "exploit_status": "poc",
        "published_at": 1613347200.0,
        "affected": [{"ecosystem": "npm", "package": "lodash",
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
    }
    base.update(over)
    return base


def semver(rev: int = 1, fixed: str = "7.5.2", **over) -> dict:
    base = {
        "advisory_id": "CVE-2022-25883", "revision": rev, "title": "semver ReDoS",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "exploit_status": "none",
        "published_at": 1687996800.0,
        "affected": [{"ecosystem": "npm", "package": "semver",
                      "ranges": [{"type": "ECOSYSTEM", "events": [
                          {"introduced": "0"}, {"fixed": "5.7.2"},
                          {"introduced": "6.0.0"}, {"fixed": "6.3.1"},
                          {"introduced": "7.0.0"}, {"fixed": fixed}]}]}],
    }
    base.update(over)
    return base


def django(rev: int = 1, **over) -> dict:
    base = {
        "advisory_id": "CVE-2022-28346", "revision": rev, "title": "Django SQL 注入",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "exploit_status": "weaponized",
        "published_at": 1650000000.0,
        "affected": [{"ecosystem": "pypi", "package": "Django",
                      "ranges": [{"type": "ECOSYSTEM", "events": [
                          {"introduced": "2.2"}, {"fixed": "2.2.28"},
                          {"introduced": "3.2"}, {"fixed": "3.2.13"},
                          {"introduced": "4.0"}, {"fixed": "4.0.4"}]}]}],
    }
    base.update(over)
    return base


def comp(eco: str, pkg: str, ver: str, path: str = "", direct: bool = True) -> dict:
    return {"ecosystem": eco, "package": pkg, "version": ver, "path": path, "direct": direct}


def scan(asset_id: str, scan_id: str, scanned_at: float, comps: list[dict], **over) -> dict:
    base = {"scan_id": scan_id, "asset_id": asset_id, "scanner": "scenario", "scanned_at": scanned_at, "components": comps}
    base.update(over)
    return base


def exc_body(scope_type: str = "finding", **over) -> dict:
    base = {
        "scope_type": scope_type, "kind": "risk_accepted",
        "justification": "已确认该路径在运行时不可达，计划在下一个发布窗口升级修复。",
        "expires_at": BASE_NOW + 10 * DAY,
    }
    base.update(over)
    return base


# ---------------------------------------------------------------- scenarios

def s01_idempotency_and_gates() -> None:
    e = Env("s01")
    try:
        e.post("/api/assets", asset("svc:a"), expect=201)
        e.post("/api/advisories", lodash(), expect=200)
        body = scan("svc:a", "sc-1", BASE_NOW - 100, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")])
        r1 = e.post("/api/scans", body, expect=201).json()
        eq("首次扫描开启 1 条发现", r1["opened"], 1)
        r2 = e.post("/api/scans", body, expect=201).json()
        check("重复提交同 scan_id 同内容 → replayed", r2["replayed"] is True)
        eq("重放不新增发现", e.get("/api/findings").json()["total"], 1)

        k = "patch-tags-1"
        p1 = e.patch("/api/assets/svc:a", {"tags": {"arena": "s01"}}, headers={"Idempotency-Key": k}, expect=200)
        eq("首次幂等键执行", p1.headers.get("Idempotent-Replay"), "false")
        rev1 = e.get("/api/assets/svc:a").json()["asset"]["revision"]
        p2 = e.patch("/api/assets/svc:a", {"tags": {"arena": "s01"}}, headers={"Idempotency-Key": k}, expect=200)
        eq("同键同体重放标记", p2.headers.get("Idempotent-Replay"), "true")
        eq("重放不重复改库（revision 不变）", e.get("/api/assets/svc:a").json()["asset"]["revision"], rev1)
        eq("重放返回原始响应体", p2.json(), p1.json())
        p3 = e.patch("/api/assets/svc:a", {"tags": {"arena": "other"}}, headers={"Idempotency-Key": k})
        eq("同键异体 → 409", p3.status_code, 409)
        eq("同键异体错误码", p3.json()["error"]["code"], "idempotency_conflict")
        p4 = e.patch("/api/assets/svc:a", {"tags": {"x": "1"}}, headers={"Idempotency-Key": "k" * 200})
        eq("超长幂等键 → 409 invalid_idempotency_key", (p4.status_code, p4.json()["error"]["code"]), (409, "invalid_idempotency_key"))

        big = b'{"scan_id":"sc-big","asset_id":"svc:a","scanner":"x","scanned_at":1,"components":[],"pad":"' + b"a" * (2 * 1024 * 1024 + 64) + b'"}'
        rbig = e.client.post("/api/scans", headers={"Authorization": f"Bearer {e.admin}", "Content-Type": "application/json"}, content=big)
        eq("超过体积上限 → 413", rbig.status_code, 413)
        eq("413 错误码", rbig.json()["error"]["code"], "payload_too_large")

        nf = e.get("/api/findings/does-not-exist")
        eq("未知发现 → 404 not_found", (nf.status_code, nf.json()["error"]["code"]), (404, "finding_not_found"))
        eq("sort 非法 → 422 invalid_sort", (e.get("/api/findings?sort=weird").status_code, e.get("/api/findings?sort=weird").json()["error"]["code"]), (422, "invalid_sort"))
        eq("未知字段被严格模型拒绝 → 422", e.post("/api/assets", {**asset("svc:z"), "surprise": 1}).status_code, 422)
    finally:
        e.close()


def s02_version_matching_fail_closed() -> None:
    e = Env("s02")
    try:
        e.post("/api/assets", asset("svc:match", criticality="medium", tags={}), expect=201)
        e.post("/api/advisories", django(), expect=200)
        e.post("/api/advisories", semver(), expect=200)
        e.post("/api/advisories", lodash(), expect=200)
        r = e.post("/api/scans", scan("svc:match", "sc-m-1", BASE_NOW - 50, [
            comp("pypi", "Django", "3.2.5", "requirements.txt"),
            comp("pypi", "Django", "2.2.27", "legacy/requirements.txt"),
            comp("pypi", "Django", "2.2.28", "fixed/requirements.txt"),
            comp("pypi", "django", "4.0.4rc1", "pre/requirements.txt"),
            comp("npm", "semver", "5.7.1", "node_modules/semver"),
            comp("npm", "semver", "5.7.2", "patched/node_modules/semver"),
            comp("npm", "Lodash", "4.17.X", "broken/node_modules/lodash"),
        ]), expect=201).json()
        eq("区间/分支/显式版本匹配开启数", r["opened"], 5)
        eq("不可解析版本组件计数", r["unverified_components"], 1)
        items = {f["package"] + "@" + f["path"]: f for f in e.get("/api/findings?limit=50").json()["items"]}
        f1 = items["django@requirements.txt"]
        eq("3.2.5 命中 3.2 分支并给出最小修复版本", f1["fixed_version"], "3.2.13")
        eq("2.2.27 命中 2.2 分支", items["django@legacy/requirements.txt"]["fixed_version"], "2.2.28")
        eq("PEP440 预发布 4.0.4rc1 < 4.0.4 命中 4.0 分支", items["django@pre/requirements.txt"]["fixed_version"], "4.0.4")
        check("2.2.28 已修复不产生发现", "django@fixed/requirements.txt" not in items)
        eq("semver 5.7.1 命中 5.x 分支", items["semver@node_modules/semver"]["fixed_version"], "5.7.2")
        check("semver 5.7.2 已在上界不命中", "semver@patched/node_modules/semver" not in items)
        fu = items["lodash@broken/node_modules/lodash"]
        eq("无法解析版本 → 仍建发现（fail-closed）", fu["unverified"], True)
        eq("unverified 发现仍进入 SLA", bool(fu["sla_due_at"]), True)
        uv = e.get("/api/findings?unverified=true").json()
        eq("?unverified=true 过滤", uv["total"], 1)
        eq("包名规范化（Lodash → lodash）", fu["package"], "lodash")
    finally:
        e.close()


def s03_priority_and_sla_tighten_only() -> None:
    e = Env("s03")
    try:
        e.post("/api/advisories", lodash(), expect=200)
        e.post("/api/assets", asset("svc:low", criticality="low", environment="dev", internet_exposed=False), expect=201)
        e.post("/api/scans", scan("svc:low", "sc-l1", BASE_NOW - 10, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]), expect=201)
        f0 = e.get("/api/findings").json()["items"][0]
        eq("低关键度/开发环境 → P2", (f0["priority"], f0["risk_score"]), ("P2", 47.12))
        due0 = f0["sla_due_at"]

        r = e.patch("/api/assets/svc:low", {"criticality": "critical", "environment": "prod", "internet_exposed": True}, expect=200).json()
        eq("上下文变化触发重算", r["reprioritized"], 1)
        f1 = e.get("/api/findings/" + f0["finding_id"]).json()
        eq("升级为 P0 且风险封顶 100", (f1["priority"], f1["risk_score"]), ("P0", 100.0))
        check("升级后 SLA 只收紧", f1["sla_due_at"] < due0, f"{f1['sla_due_at']} vs {due0}")
        tightened = f1["sla_due_at"]

        e.patch("/api/assets/svc:low", {"criticality": "low", "environment": "dev", "internet_exposed": False}, expect=200)
        f2 = e.get("/api/findings/" + f0["finding_id"]).json()
        eq("降级后优先级回落", (f2["priority"], f2["risk_score"]), ("P2", 47.12))
        eq("降级不放宽 SLA（截止时间保持收紧值）", f2["sla_due_at"], tightened)

        stale = e.patch("/api/assets/svc:low", {"criticality": "high", "revision": 1})
        eq("乐观并发：陈旧 revision → 409", (stale.status_code, stale.json()["error"]["code"]), (409, "revision_conflict"))
        empty = e.patch("/api/assets/svc:low", {})
        eq("空补丁 → 422 empty_update", (empty.status_code, empty.json()["error"]["code"]), (422, "empty_update"))
    finally:
        e.close()


def s04_exceptions_approval_and_expiry() -> None:
    e = Env("s04")
    try:
        appsec = e.tok("appsec", ["read", "exceptions:write"])
        ciso = e.tok("ciso", ["read", "exceptions:approve"])
        selfops = e.tok("selfops", ["read", "exceptions:write", "exceptions:approve"])
        e.post("/api/assets", asset("svc:checkout", criticality="critical"), expect=201)
        e.post("/api/advisories", lodash(), expect=200)
        e.post("/api/scans", scan("svc:checkout", "sc-c1", BASE_NOW - 5, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]), expect=201)
        f = e.get("/api/findings").json()["items"][0]
        fid = f["finding_id"]

        r = e.post("/api/exceptions", exc_body(finding_id=fid, expires_at=BASE_NOW + 7 * DAY), tok=appsec, expect=201).json()
        eid = r["exception_id"]
        eq("新例外为 pending", r["status"], "pending")
        dup = e.post("/api/exceptions", exc_body(finding_id=fid, expires_at=BASE_NOW + 7 * DAY), tok=appsec)
        eq("同一发现重复申请 → 409 exception_exists", (dup.status_code, dup.json()["error"]["code"]), (409, "exception_exists"))

        no_scope = e.post("/api/exceptions/" + eid + "/approve", {"note": "ok"}, tok=appsec)
        eq("缺少 exceptions:approve → 403 insufficient_scope", (no_scope.status_code, no_scope.json()["error"]["code"]), (403, "insufficient_scope"))

        s = e.post("/api/exceptions", exc_body(finding_id=fid, expires_at=BASE_NOW + 7 * DAY), tok=selfops)
        eq("唯一约束兜底：并发/重复申请仅允许一条 pending", (s.status_code, s.json()["error"]["code"]), (409, "exception_exists"))
        # 自审批检查：另建一个未占用的发现，由同一把 Key 申请并审批
        e.post("/api/assets", asset("svc:self"), expect=201)
        e.post("/api/scans", scan("svc:self", "sc-s1", BASE_NOW - 5, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]), expect=201)
        fself = [x for x in e.get("/api/findings?limit=20").json()["items"] if x["asset_id"] == "svc:self"][0]
        se = e.post("/api/exceptions", exc_body(finding_id=fself["finding_id"], expires_at=BASE_NOW + 7 * DAY), tok=selfops, expect=201).json()
        self_approve = e.post("/api/exceptions/" + se["exception_id"] + "/approve", {"note": "self"}, tok=selfops)
        eq("申请人不能审批自己的例外 → 403 self_approval_forbidden", (self_approve.status_code, self_approve.json()["error"]["code"]), (403, "self_approval_forbidden"))
        check("重复申请未创建第二条例外", len([x for x in e.get("/api/exceptions?finding_id=" + fid).json()["items"]]) == 1)

        e.post("/api/assets", asset("svc:ttl"), expect=201)
        e.post("/api/scans", scan("svc:ttl", "sc-t1", BASE_NOW - 5, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]), expect=201)
        fttl = [x for x in e.get("/api/findings?limit=20").json()["items"] if x["asset_id"] == "svc:ttl"][0]
        bad_ttl = e.post("/api/exceptions", exc_body(finding_id=fttl["finding_id"], expires_at=BASE_NOW + 20 * DAY), tok=appsec)
        eq("P0 例外超过 14 天上限 → 422 exception_ttl_exceeded", (bad_ttl.status_code, bad_ttl.json()["error"]["code"]), (422, "exception_ttl_exceeded"))
        eq("TTL 拒绝详情带档位与上限", bad_ttl.json()["error"]["details"], {"band": "P0", "max_days": 14})
        short = e.post("/api/exceptions", exc_body(finding_id=fttl["finding_id"], justification="短"), tok=appsec)
        eq("理由过短 → 422 invalid_justification", (short.status_code, short.json()["error"]["code"]), (422, "invalid_justification"))
        past = e.post("/api/exceptions", exc_body(finding_id=fttl["finding_id"], expires_at=BASE_NOW - 1), tok=appsec)
        eq("到期时间在过去 → 422 exception_expires_in_past", (past.status_code, past.json()["error"]["code"]), (422, "exception_expires_in_past"))
        e.post("/api/exceptions/" + se["exception_id"] + "/revoke", {"note": "清理"}, tok=selfops, expect=200)

        ok = e.post("/api/exceptions/" + eid + "/approve", {"note": "同意"}, tok=ciso, expect=200).json()
        eq("审批通过", ok["status"], "approved")
        again = e.post("/api/exceptions/" + eid + "/approve", {"note": "重复"}, tok=ciso)
        eq("重复审批 → 409 exception_already_decided", (again.status_code, again.json()["error"]["code"]), (409, "exception_already_decided"))

        fd = e.get("/api/findings/" + fid).json()
        eq("发现有效状态叠加为 risk_accepted", fd["effective_status"], "risk_accepted")
        eq("发现挂上生效例外 ID", fd["exception_id"], eid)

        e.post("/api/exceptions/" + eid + "/revoke", {"note": "风险已修复"}, tok=appsec, expect=200)
        fd2 = e.get("/api/findings/" + fid).json()
        eq("撤回后恢复为 open", fd2["effective_status"], "open")

        adv = e.post("/api/exceptions", exc_body(scope_type="advisory", advisory_id="CVE-2021-23337",
                                                 owner_team="team-pay", environment="prod", kind="mitigated",
                                                 expires_at=BASE_NOW + 10 * DAY), tok=appsec, expect=201).json()
        check("公告级例外按范围匹配到 open 发现", adv.get("matched_findings", 0) >= 2, json.dumps(adv)[:200])
        overlap = e.post("/api/exceptions", exc_body(scope_type="advisory", advisory_id="CVE-2021-23337", kind="false_positive",
                                                    expires_at=BASE_NOW + 5 * DAY), tok=appsec)
        eq("公告级范围重叠 → 409 exception_scope_overlap", (overlap.status_code, overlap.json()["error"]["code"]), (409, "exception_scope_overlap"))
        nomatch = e.post("/api/exceptions", exc_body(scope_type="advisory", advisory_id="CVE-2021-23337", owner_team="team-none",
                                                    expires_at=BASE_NOW + 5 * DAY), tok=appsec)
        eq("范围内无发现 → 409 no_matching_findings", (nomatch.status_code, nomatch.json()["error"]["code"]), (409, "no_matching_findings"))
        e.post("/api/exceptions/" + adv["exception_id"] + "/approve", {"note": "WAF 已缓解"}, tok=ciso, expect=200)
        fd3 = e.get("/api/findings/" + fid).json()
        eq("公告级例外叠加为 mitigated", fd3["effective_status"], "mitigated")

        e.advance(11 * DAY)
        lazy = e.get("/api/findings/" + fid).json()
        eq("到期后读时叠加立即失效（不再 mitigated）", lazy["effective_status"], "overdue")
        eq("例外 live_status 惰性显示 expired", lazy["active_exception"], None)
        ex_live = e.get("/api/exceptions/" + adv["exception_id"]).json()
        eq("例外接口 live_status=expired", (ex_live["status"], ex_live["live_status"]), ("approved", "expired"))

        e.tick()
        ex_after = e.get("/api/exceptions/" + adv["exception_id"]).json()
        eq("sweep 落库 expired", (ex_after["status"], ex_after["live_status"]), ("expired", "expired"))
        evs = e.get("/api/events?limit=200").json()["items"]
        types = [x["type"] for x in evs]
        check("发出 exception.expired 事件", "exception.expired" in types)
        check("发出一次性 finding.sla_breached 事件", "finding.sla_breached" in types)
        check("发出一次性 finding.sla_breached 事件（3 条开放发现各一次）", len([x for x in evs if x["type"] == "finding.sla_breached"]) == 3)
        e.advance(61)
        e.tick()
        evs2 = e.get("/api/events?limit=200").json()["items"]
        eq("再次 sweep 不重复发事件", len([x for x in evs2 if x["type"] == "finding.sla_breached"]), 3)
    finally:
        e.close()


def s05_advisory_withdraw_reeval_and_revisions() -> None:
    e = Env("s05")
    try:
        e.post("/api/assets", asset("svc:a"), expect=201)
        e.post("/api/advisories", lodash(), expect=200)
        e.post("/api/advisories", semver(fixed="7.5.2"), expect=200)
        e.post("/api/scans", scan("svc:a", "sc-a1", BASE_NOW - 20, [
            comp("npm", "lodash", "4.17.15", "node_modules/lodash"),
            comp("npm", "semver", "7.3.5", "node_modules/semver"),
        ]), expect=201)
        items = {f["package"]: f for f in e.get("/api/findings").json()["items"]}
        eq("初始两条发现", len(items), 2)
        eq("semver 初始修复版本", items["semver"]["fixed_version"], "7.5.2")

        same = e.post("/api/advisories", semver(rev=1, fixed="7.5.2"), expect=200).json()
        check("同 revision 同内容 → replayed", same["replayed"] is True)
        conflict = e.post("/api/advisories", semver(rev=1, fixed="7.5.3"))
        eq("同 revision 异内容 → 409 advisory_conflict", (conflict.status_code, conflict.json()["error"]["code"]), (409, "advisory_conflict"))
        bump = e.post("/api/advisories", semver(rev=2, fixed="7.5.3"), expect=200).json()
        eq("新 revision 触发重评估任务", (bump["replayed"], bump["jobs_enqueued"]), (False, 1))
        e.tick()
        eq("semver 修复版本更新为 7.5.3", e.get("/api/findings/" + items["semver"]["finding_id"]).json()["fixed_version"], "7.5.3")
        stale = e.post("/api/advisories", semver(rev=1, fixed="7.5.2"))
        eq("旧 revision → 409 stale_revision", (stale.status_code, stale.json()["error"]["code"]), (409, "stale_revision"))
        replayed = e.post("/api/advisories", semver(rev=2, fixed="7.5.3"), expect=200).json()
        eq("重放不重复入队", (replayed["replayed"], replayed["jobs_enqueued"]), (True, 0))

        wd = e.post("/api/advisories", lodash(rev=2, withdrawn=True, summary="上游撤回"), expect=200).json()
        eq("撤回关闭 open 发现", wd["closed_findings"], 1)
        fl = e.get("/api/findings/" + items["lodash"]["finding_id"]).json()
        eq("撤回发现进入 closed/advisory_withdrawn", (fl["state"], fl["state_reason"]), ("closed", "advisory_withdrawn"))
        adv = e.get("/api/advisories/CVE-2021-23337").json()
        eq("撤回公告 finding_counts", (adv["advisory"]["withdrawn"], adv["finding_counts"]["closed"]), (True, 1))
        eq("公告列表过滤 withdrawn=false", e.get("/api/advisories?withdrawn=false").json()["total"], 1)
        eq("公告列表过滤 withdrawn=true", e.get("/api/advisories?withdrawn=true").json()["total"], 1)

        back = e.post("/api/advisories", lodash(rev=3, withdrawn=False), expect=200).json()
        eq("重新发布（新 revision）为持有包的资产入队重算", back["jobs_enqueued"], 1)
        e.tick()
        rep = e.get("/api/findings/" + items["lodash"]["finding_id"]).json()
        eq("重算后重新打开并计次", (rep["state"], rep["reopen_count"]), ("open", 1))
        check("重开时 SLA 从现在重新计时", abs(rep["sla_due_at"] - (e.now + 72 * HOUR)) < 5, str(rep["sla_due_at"]))
        check("重开发出 finding.reopened 事件", any(x["type"] == "finding.reopened" for x in e.get("/api/events?subject=" + items["lodash"]["finding_id"]).json()["items"]))
    finally:
        e.close()


def s06_scan_conflicts_and_decommission() -> None:
    e = Env("s06")
    try:
        e.post("/api/assets", asset("svc:a"), expect=201)
        e.post("/api/advisories", lodash(), expect=200)
        e.post("/api/scans", scan("svc:a", "sc-1", BASE_NOW - 50, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]), expect=201)

        conflict = e.post("/api/scans", scan("svc:a", "sc-1", BASE_NOW - 40, [comp("npm", "lodash", "4.17.21", "node_modules/lodash")]))
        eq("同 scan_id 异内容 → 409 scan_id_conflict", (conflict.status_code, conflict.json()["error"]["code"]), (409, "scan_id_conflict"))
        stale = e.post("/api/scans", scan("svc:a", "sc-2", BASE_NOW - 60, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]))
        eq("扫描时间不递增 → 409 stale_scan", (stale.status_code, stale.json()["error"]["code"]), (409, "stale_scan"))
        dup = e.post("/api/scans", scan("svc:a", "sc-3", BASE_NOW - 40, [
            comp("npm", "lodash", "4.17.15", "node_modules/lodash"),
            comp("npm", "lodash", "4.17.20", "node_modules/lodash"),
        ]))
        eq("同槽位不同版本 → 422 duplicate_component", (dup.status_code, dup.json()["error"]["code"]), (422, "duplicate_component"))
        eco = e.post("/api/scans", scan("svc:a", "sc-4", BASE_NOW - 40, [comp("maven", "log4j", "2.14.0", "")]))
        eq("不支持的生态 → 422 unsupported_ecosystem", (eco.status_code, eco.json()["error"]["code"]), (422, "unsupported_ecosystem"))
        miss = e.post("/api/scans", scan("svc:none", "sc-5", BASE_NOW - 40, []))
        eq("扫描未知资产 → 404 asset_not_found", (miss.status_code, miss.json()["error"]["code"]), (404, "asset_not_found"))

        d = e.post("/api/assets/svc:a/decommission", expect=200).json()
        eq("下线关闭 open 发现", d["closed_findings"], 1)
        f = e.get("/api/findings").json()["items"][0]
        eq("发现状态 closed/asset_decommissioned", (f["state"], f["state_reason"]), ("closed", "asset_decommissioned"))
        again = e.post("/api/assets/svc:a/decommission")
        eq("重复下线 → 409 asset_already_decommissioned", (again.status_code, again.json()["error"]["code"]), (409, "asset_already_decommissioned"))
        after = e.post("/api/scans", scan("svc:a", "sc-6", BASE_NOW - 10, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]))
        eq("下线资产拒绝扫描 → 409 asset_inactive", (after.status_code, after.json()["error"]["code"]), (409, "asset_inactive"))
        p = e.patch("/api/assets/svc:a", {"tags": {"x": "1"}})
        eq("下线资产不可修改 → 409 asset_decommissioned", (p.status_code, p.json()["error"]["code"]), (409, "asset_decommissioned"))
        eq("清理后巡检仍通过", e.get("/api/verify").json()["ok"], True)
    finally:
        e.close()


def s07_lease_queue_backoff_dead_letter() -> None:
    e = Env("s07")
    try:
        with e.ctx.db.write() as conn:
            boot = jobs_mod.claim(conn, "bootstrap", e.now, 10.0)
            if boot is not None:
                conn.execute("UPDATE jobs SET status='done' WHERE job_id=?", (boot["job_id"],))
            j1 = jobs_mod.enqueue(conn, "reeval_asset_advisory", {"asset_id": "svc:x", "advisory_id": "CVE-X"},
                                  dedupe_key="d1", now=e.now, max_attempts=2)
            j2 = jobs_mod.enqueue(conn, "reeval_asset_advisory", {"asset_id": "svc:x", "advisory_id": "CVE-X"},
                                  dedupe_key="d1", now=e.now, max_attempts=2)
            check("queued 状态同 dedupe_key 只入队一次", j1 is not None and j2 is None)

            job_a = jobs_mod.claim(conn, "ownerA", e.now, 10.0)
            eq("首个持有者领取成功 attempts=1", (job_a["job_id"], job_a["attempts"], job_a["lease_owner"]), (j1, 1, "ownerA"))
            tok_a = job_a["lease_token"]
            check("领取发放租约令牌", bool(tok_a))

            e.advance(11.0)
            job_b = jobs_mod.claim(conn, "ownerB", e.now, 10.0)
            eq("租约过期被回收并重新领取 attempts=2", (job_b["job_id"], job_b["attempts"], job_b["lease_owner"]), (j1, 2, "ownerB"))
            check("重新领取换发新令牌（旧令牌被围栏）", job_b["lease_token"] != tok_a)

            stale = conn.execute("UPDATE jobs SET status='done' WHERE job_id=? AND lease_token=?", (j1, tok_a))
            eq("旧令牌写回被围栏（rowcount=0）", stale.rowcount, 0)
            row = dict(conn.execute("SELECT * FROM jobs WHERE job_id=?", (j1,)).fetchone())
            status = jobs_mod.fail(conn, row, "boom", e.now, 2.0)
            eq("达到 max_attempts → 死信", status, "dead")
            dead = dict(conn.execute("SELECT * FROM jobs WHERE job_id=?", (j1,)).fetchone())
            eq("死信释放租约并记录错误", (dead["status"], dead["lease_owner"], dead["last_error"]), ("dead", None, "boom"))
            eq("死信后队列无可领取任务", jobs_mod.claim(conn, "ownerC", e.now, 10.0), None)

            j3 = jobs_mod.enqueue(conn, "sweep", {}, dedupe_key="s3", now=e.now, max_attempts=5)
            ja = jobs_mod.claim(conn, "ownerA", e.now, 10.0)
            eq("新任务 attempts=1", (ja["job_id"], ja["attempts"]), (j3, 1))
            eq("失败后状态 queued", jobs_mod.fail(conn, ja, "transient", e.now, 2.0), "queued")
            r3 = dict(conn.execute("SELECT * FROM jobs WHERE job_id=?", (j3,)).fetchone())
            check("首次退避 = base*2^(1-1) = 2s", abs(r3["visible_at"] - (e.now + 2.0)) < 1e-6, str(r3["visible_at"] - e.now))
            eq("退避期内不可领取", jobs_mod.claim(conn, "ownerB", e.now + 1.0, 10.0), None)
            e.advance(2.5)
            jb = jobs_mod.claim(conn, "ownerB", e.now, 10.0)
            eq("到期后再次领取 attempts=2", (jb["job_id"], jb["attempts"]), (j3, 2))
            jobs_mod.fail(conn, jb, "transient-2", e.now, 2.0)
            r4 = dict(conn.execute("SELECT * FROM jobs WHERE job_id=?", (j3,)).fetchone())
            check("退避翻倍 = base*2^(2-1) = 4s", abs(r4["visible_at"] - (e.now + 4.0)) < 1e-6, str(r4["visible_at"] - e.now))

        eq("队列语义测试后巡检通过", e.get("/api/verify").json()["ok"], True)
    finally:
        e.close()


def s08_auth_scopes_and_rate_limit() -> None:
    e = Env("s08")
    try:
        noauth = e.client.get("/api/assets")
        eq("缺少凭据 → 401 missing_credentials", (noauth.status_code, noauth.json()["error"]["code"]), (401, "missing_credentials"))
        bad = e.client.get("/api/assets", headers={"Authorization": "Bearer not-a-key"})
        eq("格式非法 → 401 invalid_credentials", (bad.status_code, bad.json()["error"]["code"]), (401, "invalid_credentials"))
        wrong = e.client.get("/api/assets", headers={"Authorization": f"Bearer {e.admin.split('.')[0]}.wrongsecret"})
        eq("同前缀错密钥 → 401 invalid_credentials", (wrong.status_code, wrong.json()["error"]["code"]), (401, "invalid_credentials"))

        k = e.post("/api/keys", {"name": "ro-key", "scopes": ["read"]}, expect=201).json()
        eq("只读 Key 可读", e.get("/api/assets", tok=k["token"]).status_code, 200)
        denied = e.post("/api/assets", asset("svc:nope"), tok=k["token"])
        eq("只读 Key 写 → 403 insufficient_scope", (denied.status_code, denied.json()["error"]["code"]), (403, "insufficient_scope"))
        eq("403 带 required_scope", denied.json()["error"]["details"]["required_scope"], "assets:write")
        nonadmin = e.post("/api/keys", {"name": "x", "scopes": ["read"]}, tok=k["token"])
        eq("非管理员建 Key → 403", (nonadmin.status_code, nonadmin.json()["error"]["code"]), (403, "insufficient_scope"))
        badscope = e.post("/api/keys", {"name": "bad", "scopes": ["root"]})
        eq("未知作用域 → 422 invalid_scopes", (badscope.status_code, badscope.json()["error"]["code"]), (422, "invalid_scopes"))

        e.post("/api/keys/" + k["key_id"] + "/revoke", expect=200)
        rv = e.get("/api/assets", tok=k["token"])
        eq("吊销后立即失效 → 401 key_revoked", (rv.status_code, rv.json()["error"]["code"]), (401, "key_revoked"))
        rv2 = e.post("/api/keys/" + k["key_id"] + "/revoke")
        eq("重复吊销 → 409 key_already_revoked", (rv2.status_code, rv2.json()["error"]["code"]), (409, "key_already_revoked"))
        eq("列表不暴露密钥", "token" in json.dumps(e.get("/api/keys").json()), False)

        slow = e.post("/api/keys", {"name": "tiny-bucket", "scopes": ["read"], "rate_capacity": 2, "rate_refill": 0.01}, expect=201).json()
        t = slow["token"]
        eq("令牌桶第 1 次通过", e.get("/api/assets", tok=t).status_code, 200)
        eq("令牌桶第 2 次通过", e.get("/api/assets", tok=t).status_code, 200)
        rl = e.get("/api/assets", tok=t)
        eq("令牌耗尽 → 429 rate_limited", (rl.status_code, rl.json()["error"]["code"]), (429, "rate_limited"))
        check("429 带 Retry-After 头", rl.headers.get("retry-after") is not None and int(rl.headers["retry-after"]) >= 1, str(rl.headers.get("retry-after")))
        e.advance(300.0)
        eq("补充令牌后恢复", e.get("/api/assets", tok=t).status_code, 200)
    finally:
        e.close()


def s09_audit_chain_and_invariants() -> None:
    e = Env("s09")
    try:
        e.post("/api/assets", asset("svc:a"), expect=201)
        e.post("/api/advisories", lodash(), expect=200)
        e.post("/api/scans", scan("svc:a", "sc-1", BASE_NOW - 10, [comp("npm", "lodash", "4.17.15", "node_modules/lodash")]), expect=201)

        av = e.get("/api/audit/verify", expect=200).json()
        check("初始审计链完整", av["ok"] is True and av["checked"] > 0, json.dumps(av))
        eq("初始不变量巡检通过", e.get("/api/verify", expect=200).json()["ok"], True)

        with e.ctx.db.write() as conn:
            row = conn.execute("SELECT id FROM audit_log ORDER BY id ASC LIMIT 1 OFFSET 2").fetchone()
            tamper_id = row["id"]
            conn.execute("UPDATE audit_log SET detail = ? WHERE id = ?", ('{"tampered":true}', tamper_id))
        broken = e.get("/api/audit/verify", expect=200).json()
        eq("篡改审计记录后校验失败", broken["ok"], False)
        eq("定位篡改位置", broken["broken_at"], tamper_id)
        vr = e.get("/api/verify", expect=200).json()
        eq("巡检 fail-closed 报出 audit_chain 失败", (vr["ok"], [c for c in vr["checks"] if c["name"] == "audit_chain"][0]["ok"]), (False, False))

        with e.ctx.db.write() as conn:
            conn.execute("DELETE FROM components")
        vr2 = e.get("/api/verify", expect=200).json()
        bad = {c["name"]: c for c in vr2["checks"]}
        eq("巡检发现开放发现缺少组件", (bad["open_findings_have_component"]["ok"], bad["open_findings_have_component"]["violations"]), (False, 1))
    finally:
        e.close()


def s10_overview_metrics_coherence() -> None:
    e = Env("s10")
    try:
        e.at(BASE_NOW - 101 * HOUR)
        for aid in ("svc:late", "svc:open", "svc:ontime", "svc:overdue"):
            e.post("/api/assets", asset(aid, criticality="critical"), expect=201)
        e.post("/api/advisories", lodash(), expect=200)
        e.post("/api/advisories", django(), expect=200)

        # 超时修复：100h 前开启（P0 截止 = 28h 前），3h 前修复
        e.at(BASE_NOW - 100 * HOUR)
        e.post("/api/scans", scan("svc:late", "sc-l1", e.now, [comp("npm", "lodash", "4.17.15", "x/lodash")]), expect=201)
        # 逾期未修：80h 前开启（P0 截止 = 8h 前），仍开放
        e.at(BASE_NOW - 80 * HOUR)
        e.post("/api/scans", scan("svc:overdue", "sc-ov", e.now, [comp("npm", "lodash", "4.17.15", "x/lodash")]), expect=201)
        # 开放但未到期（10h 前开启，截止 = 62h 后）；按时修复案例也在 10h 前开启
        e.at(BASE_NOW - 10 * HOUR)
        e.post("/api/scans", scan("svc:open", "sc-op", e.now, [comp("pypi", "Django", "4.0.2", "requirements.txt")]), expect=201)
        e.post("/api/scans", scan("svc:ontime", "sc-o1", e.now, [comp("pypi", "Django", "4.0.2", "requirements.txt")]), expect=201)
        e.at(BASE_NOW - 3 * HOUR)
        e.post("/api/scans", scan("svc:late", "sc-l2", e.now, [comp("npm", "lodash", "4.17.21", "x/lodash")]), expect=201)
        e.at(BASE_NOW - 2 * HOUR)
        e.post("/api/scans", scan("svc:ontime", "sc-o2", e.now, [comp("pypi", "Django", "4.0.4", "requirements.txt")]), expect=201)
        e.at(BASE_NOW)
        e.tick()

        ov = e.get("/api/overview", expect=200).json()
        f = ov["findings"]
        eq("by_state 口径（open 2 / fixed 2）", (f["by_state"]["open"], f["by_state"]["fixed"], f["by_state"]["closed"]), (2, 2, 0))
        eq("开放按优先级 P0=2", f["open_by_priority"]["P0"], 2)
        eq("逾期开放 1（另一条未到期）", f["open_by_effective_status"]["overdue"], 1)
        eq("未到期开放 1", f["open_by_effective_status"]["open"], 1)
        eq("按时修复 1 / 超时修复 1", (f["sla"]["fixed_on_time"], f["sla"]["fixed_late"]), (1, 1))
        eq("按时修复率 0.5", f["sla"]["compliance_rate"], 0.5)
        eq("MTTR = (97h + 8h) / 2 = 52.5h", f["sla"]["mttr_hours"], 52.5)
        eq("overview 扫描计数（6 次扫描 / 4 个资产当前快照共 4 组件）", (ov["scans"]["total"], ov["scans"]["components"]), (6, 4))
        eq("SLA 报表与总览一致", e.get("/api/reports/sla", expect=200).json()["totals"]["overdue"], 1)

        with e.ctx.db.write() as conn:
            notified = conn.execute(
                "SELECT COUNT(*) AS n FROM findings WHERE state='open' AND overdue_notified_at IS NOT NULL").fetchone()["n"]
        eq("sweep 已为逾期发现写入 overdue_notified_at", notified, 1)

        m = e.get("/metrics", expect=200)
        text = m.text
        check("metrics 为 Prometheus 文本格式", "text/plain" in m.headers.get("content-type", "") and "# TYPE cuirass_findings_open gauge" in text)
        check("gauge: cuirass_findings_open 2", "\ncuirass_findings_open 2\n" in "\n" + text)
        check("gauge: cuirass_findings_overdue_raw 1", "\ncuirass_findings_overdue_raw 1\n" in "\n" + text)
        check("gauge: cuirass_assets_active 4", "\ncuirass_assets_active 4\n" in "\n" + text)
        eq("巡检与总览一致", e.get("/api/verify").json()["ok"], True)
    finally:
        e.close()


SCENARIOS = [
    ("S01 幂等键 / 请求闸门 / 严格模型", s01_idempotency_and_gates),
    ("S02 版本区间匹配与 fail-closed", s02_version_matching_fail_closed),
    ("S03 优先级与 SLA 只收紧", s03_priority_and_sla_tighten_only),
    ("S04 例外生命周期（唯一性 / 自审批 / 到期 / 事件）", s04_exceptions_approval_and_expiry),
    ("S05 公告撤回 / 重评估 / 修订单调", s05_advisory_withdraw_reeval_and_revisions),
    ("S06 扫描冲突与资产下线", s06_scan_conflicts_and_decommission),
    ("S07 租约队列：围栏 / 退避 / 死信", s07_lease_queue_backoff_dead_letter),
    ("S08 鉴权 / 作用域 / 令牌桶", s08_auth_scopes_and_rate_limit),
    ("S09 审计哈希链与不变量巡检（篡改注入）", s09_audit_chain_and_invariants),
    ("S10 总览 / SLA 报表 / Prometheus 口径", s10_overview_metrics_coherence),
]


def main() -> int:
    started = time.time()
    for name, fn in SCENARIOS:
        CURRENT["group"] = name
        before = len(RESULTS)
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            RESULTS.append((name, "场景异常终止", False, f"{type(exc).__name__}: {exc}"))
            traceback.print_exc()
        got = RESULTS[before:]
        ok = sum(1 for x in got if x[2])
        print(f"[{'PASS' if ok == len(got) else 'FAIL'}] {name}  ({ok}/{len(got)})")
        for _, label, passed, detail in got:
            if not passed:
                print(f"    ✗ {label}  {detail}")
    total = len(RESULTS)
    passed = sum(1 for x in RESULTS if x[2])
    print(f"\n=== 演练完成：{passed}/{total} 断言通过，用时 {time.time() - started:.1f}s ===")
    if passed != total:
        for g, label, ok, detail in RESULTS:
            if not ok:
                print(f"FAILED [{g}] {label} :: {detail}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
