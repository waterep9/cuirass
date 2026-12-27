from __future__ import annotations

from cuirass import jobs
from helpers import (
    BASE_NOW, auth, django_advisory, lodash_advisory, post_advisory, post_asset,
    post_scan, scan_payload, semver_advisory, seed_basic, tick,
)


def test_advisory_validation_errors(client, admin):
    r = post_advisory(client, admin, lodash_advisory(cvss_vector="CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert r.status_code == 422 and r.json()["error"]["code"] in ("invalid_cvss_vector", "validation_error")
    r = post_advisory(client, admin, lodash_advisory(severity="critical"))
    assert r.status_code == 422 and r.json()["error"]["code"] == "severity_vector_mismatch"
    assert r.json()["error"]["details"]["derived_severity"] == "high"

    r = post_advisory(client, admin, lodash_advisory(advisory_id="CVE-NOVEC-1", cvss_vector=None, severity="high"))
    assert r.status_code == 200
    adv = r.json()["advisory"]
    assert adv["cvss_score"] == 8.0 and adv["severity"] == "high" and adv["cvss_vector"] is None

    r = post_advisory(client, admin, lodash_advisory(advisory_id="CVE-NOSEV-1", cvss_vector=None, severity=None))
    assert r.status_code == 422 and r.json()["error"]["code"] == "severity_required"

    bad_events = lodash_advisory(advisory_id="CVE-BAD-1", affected=[{
        "ecosystem": "npm", "package": "x", "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0.0"}]}]}])
    r = post_advisory(client, admin, bad_events)
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_affected"

    dup = lodash_advisory(advisory_id="CVE-DUP-1", affected=[
        {"ecosystem": "npm", "package": "lodash", "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]},
        {"ecosystem": "npm", "package": "Lodash", "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]},
    ])
    r = post_advisory(client, admin, dup)
    assert r.status_code == 422 and r.json()["error"]["code"] == "duplicate_affected_package"

    r = post_advisory(client, admin, lodash_advisory(advisory_id="CVE-EMPTY-1", affected=[]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "affected_required"

    r = post_advisory(client, admin, lodash_advisory(advisory_id="CVE-TS-1", published_at=2000000000.0, modified_at=1900000000.0))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_timestamps"

    r = post_advisory(client, admin, lodash_advisory(advisory_id="CVE-ECO-1", affected=[{
        "ecosystem": "maven", "package": "x", "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_affected"

    r = post_advisory(client, admin, lodash_advisory(exploit_status="rumor"))
    assert r.status_code == 422


def test_advisory_idempotent_and_revision_monotonic(client, admin):
    r1 = post_advisory(client, admin, lodash_advisory())
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["replayed"] is False and b1["revision"] == 1 and len(b1["content_sha"]) == 64
    assert b1["advisory"]["cvss_score"] == 7.2 and b1["advisory"]["severity"] == "high"
    assert b1["advisory"]["affected"][0]["package"] == "lodash"

    r2 = post_advisory(client, admin, lodash_advisory())
    assert r2.status_code == 200 and r2.json()["replayed"] is True and r2.json()["content_sha"] == b1["content_sha"]

    r3 = post_advisory(client, admin, lodash_advisory(title="changed title"))
    assert r3.status_code == 409 and r3.json()["error"]["code"] == "advisory_conflict"

    r4 = post_advisory(client, admin, lodash_advisory(revision=2, exploit_status="kev"))
    assert r4.status_code == 200 and r4.json()["replayed"] is False and r4.json()["revision"] == 2
    r5 = post_advisory(client, admin, lodash_advisory(revision=1))
    assert r5.status_code == 409 and r5.json()["error"]["code"] == "stale_revision"
    assert r5.json()["error"]["details"]["current_revision"] == 2

    r6 = post_advisory(client, admin, lodash_advisory(revision=0))
    assert r6.status_code == 422


def test_advisory_update_reevaluates_via_jobs(client, admin, clock, ctx):
    ctx.config.sweep_interval = 100000
    assert tick(client, admin).json()["processed"] == 1  # 先消化初始 sweep
    # 准备三台带 semver 的资产和一台无关资产
    for aid, version in (("svc:npm6", "6.0.0"), ("svc:npm7", "7.3.5"), ("svc:npm5", "5.7.1")):
        assert post_asset(client, admin, aid, criticality="medium", environment="prod", internet_exposed=False).status_code == 201
        r = post_scan(client, admin, scan_payload(asset_id=aid, scan_id=f"scan-{aid}", scanned_at=BASE_NOW - 1000, components=[
            {"ecosystem": "npm", "package": "semver", "version": version}]))
        assert r.status_code == 201
    assert post_asset(client, admin, "svc:other").status_code == 201
    post_scan(client, admin, scan_payload(asset_id="svc:other", scan_id="scan-other", scanned_at=BASE_NOW - 1000, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"}]))

    # rev1 只覆盖 5.x：只有 npm5 命中
    r = post_advisory(client, admin, semver_advisory(revision=1))
    assert r.status_code == 200 and r.json()["jobs_enqueued"] == 3
    assert tick(client, admin).json()["processed"] == 3
    open_items = client.get("/api/findings?state=open", headers=auth(admin)).json()
    assert open_items["total"] == 1 and open_items["items"][0]["asset_id"] == "svc:npm5"
    f5 = open_items["items"][0]
    assert f5["priority"] == "P2" and f5["risk_score"] == 58.3  # 53 * 1.1
    due_after_rev1 = f5["sla_due_at"]

    # 再发布一次同样的 rev1 → 幂等
    assert post_advisory(client, admin, semver_advisory(revision=1)).json()["replayed"] is True

    # rev2 增加 6.x / 7.x 分支 → 3 个 reeval 任务（含未命中的 npm5，验证幂等）
    clock.advance(3600)
    r = post_advisory(client, admin, semver_advisory(revision=2, with_6x=True))
    assert r.status_code == 200 and r.json()["jobs_enqueued"] == 3
    # 任务排队期间重复发布 rev3（仅改 exploits）→ 由 dedupe 合并，不重复入队
    r = post_advisory(client, admin, semver_advisory(revision=3, with_6x=True, exploit_status="kev"))
    assert r.status_code == 200 and r.json()["jobs_enqueued"] == 0
    queued = client.get("/api/jobs?status=queued", headers=auth(admin)).json()
    assert len([j for j in queued["items"] if j["kind"] == "reeval_asset_advisory"]) == 3

    # 处理队列：新命中 2 条（npm6、npm7），npm5 因 exploStatus 升级为 kev 收紧 SLA
    assert tick(client, admin).json()["processed"] == 3
    items = client.get("/api/findings", headers=auth(admin)).json()["items"]
    assert len(items) == 3
    by_asset = {it["asset_id"]: it for it in items}
    assert by_asset["svc:npm6"]["fixed_version"] == "6.3.1" and by_asset["svc:npm6"]["priority"] == "P1"
    assert by_asset["svc:npm7"]["fixed_version"] == "7.5.2"
    # kev：53 * 1.4 = 74.2 → P1，SLA 从 720h 收紧到 168h（自升级时刻起算，min(旧, now+168h)）
    f5b = by_asset["svc:npm5"]
    assert f5b["priority"] == "P1" and f5b["risk_score"] == 74.2 and f5b["exploit_status"] == "kev"
    assert f5b["sla_due_at"] == min(due_after_rev1, BASE_NOW + 3600 + 168 * 3600)
    assert any(e["type"] == "finding.updated" and e["data"]["changes"] and "sla_due_at" in e["data"]["changes"]
               for e in client.get(f"/api/findings/{f5b['finding_id']}", headers=auth(admin)).json()["events"])

    # rev4 降级 exploit → none：优先级回落 P2，但 SLA 截止时间不放宽
    clock.advance(3600)
    r = post_advisory(client, admin, semver_advisory(revision=4, with_6x=True, exploit_status="none"))
    assert r.json()["jobs_enqueued"] == 3
    assert tick(client, admin).json()["processed"] == 3
    f5c = client.get(f"/api/findings/{f5b['finding_id']}", headers=auth(admin)).json()
    assert f5c["priority"] == "P2" and f5c["sla_due_at"] == f5b["sla_due_at"]

    # rev5 把 7.x 区间移除 → npm7 的发现被关闭（closed / no_longer_affected），其余保持 open
    r = post_advisory(client, admin, semver_advisory(revision=5, with_6x=True, with_7x=False, exploit_status="none"))
    assert r.json()["jobs_enqueued"] == 3
    assert tick(client, admin).json()["processed"] == 3
    f7 = client.get(f"/api/findings/{by_asset['svc:npm7']['finding_id']}", headers=auth(admin)).json()
    assert f7["state"] == "closed" and f7["state_reason"] == "no_longer_affected" and f7["effective_status"] == "closed"
    still_open = client.get("/api/findings?state=open", headers=auth(admin)).json()["items"]
    assert sorted(it["asset_id"] for it in still_open) == ["svc:npm5", "svc:npm6"]
    assert tick(client, admin).json()["processed"] == 0

    adv = client.get("/api/advisories/CVE-2022-25883", headers=auth(admin)).json()
    assert adv["advisory"]["revision"] == 5
    assert adv["finding_counts"] == {"open": 2, "fixed": 0, "closed": 1}


def test_advisory_withdraw_and_republish(client, admin):
    f = seed_basic(client, admin)
    assert tick(client, admin).json()["processed"] == 1  # 初始 sweep

    r = post_advisory(client, admin, lodash_advisory(revision=2, withdrawn=True))
    assert r.status_code == 200
    assert r.json()["closed_findings"] == 1 and r.json()["jobs_enqueued"] == 0
    d = client.get(f"/api/findings/{f['finding_id']}", headers=auth(admin)).json()
    assert d["state"] == "closed" and d["state_reason"] == "advisory_withdrawn"
    assert d["advisory"]["withdrawn"] is True
    assert client.get("/api/advisories?withdrawn=false", headers=auth(admin)).json()["total"] == 0
    withdrawn_list = client.get("/api/advisories?withdrawn=true", headers=auth(admin)).json()
    assert withdrawn_list["total"] == 1 and withdrawn_list["items"][0]["withdrawn"] is True
    assert client.get("/api/advisories", headers=auth(admin)).json()["total"] == 1

    # 撤回后：新扫描不再命中；也不能对已关闭发现申请例外
    assert post_asset(client, admin, "svc:fresh").status_code == 201
    r = post_scan(client, admin, scan_payload(asset_id="svc:fresh", scan_id="scan-fresh", scanned_at=BASE_NOW - 10))
    assert r.status_code == 201 and r.json()["opened"] == 0
    r = client.post("/api/exceptions", headers=auth(admin), json={
        "scope_type": "finding", "finding_id": f["finding_id"], "kind": "risk_accepted",
        "justification": "wontfix because reasons", "expires_at": BASE_NOW + 86400})
    assert r.status_code == 409 and r.json()["error"]["code"] == "finding_not_open"

    # 重新启用（rev3，非撤回）→ 持有 lodash 组件的资产都进入重评估：旧发现重开、新资产新增
    r = post_advisory(client, admin, lodash_advisory(revision=3, withdrawn=False))
    assert r.status_code == 200 and r.json()["jobs_enqueued"] == 2
    assert tick(client, admin).json()["processed"] == 2
    d2 = client.get(f"/api/findings/{f['finding_id']}", headers=auth(admin)).json()
    assert d2["state"] == "open" and d2["reopen_count"] == 1
    assert d2["events"][-1]["type"] == "finding.reopened"
    fresh = client.get("/api/findings?asset_id=svc:fresh", headers=auth(admin)).json()
    assert fresh["total"] == 1 and fresh["items"][0]["state"] == "open"


def test_advisory_list_filters(client, admin):
    post_advisory(client, admin, lodash_advisory())
    post_advisory(client, admin, django_advisory())
    post_advisory(client, admin, semver_advisory())
    conn = client.get("/api/advisories", headers=auth(admin)).json()
    assert conn["total"] == 3
    # 默认按 CVSS 降序：django 9.8 → lodash 7.2 → semver 5.3
    assert [i["advisory_id"] for i in conn["items"]] == ["CVE-2022-28346", "CVE-2021-23337", "CVE-2022-25883"]
    assert client.get("/api/advisories?severity=critical", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/advisories?ecosystem=pypi", headers=auth(admin)).json()["items"][0]["advisory_id"] == "CVE-2022-28346"
    assert client.get("/api/advisories?package=django", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/advisories?exploit_status=kev", headers=auth(admin)).json()["total"] == 0
    assert client.get("/api/advisories?q=ReDoS", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/advisories?limit=1&offset=1", headers=auth(admin)).json()["items"][0]["advisory_id"] == "CVE-2021-23337"
    assert client.get("/api/advisories/CVE-NOPE", headers=auth(admin)).status_code == 404


def test_job_retry_backoff_and_dead_letter(client, admin, ctx, clock):
    ctx.config.sweep_interval = 3600
    assert tick(client, admin).json()["processed"] == 1  # 初始 sweep（下一次排在 3600s 后）
    ctx.config.job_backoff = 10.0
    ctx.config.job_max_attempts = 3
    with ctx.db.write() as conn:
        jid = jobs.enqueue(conn, "bogus_kind", {"x": 1}, now=clock.now(), dedupe_key="bogus-1", max_attempts=3)
    assert jid is not None

    assert tick(client, admin).json()["processed"] == 1
    j = [i for i in client.get("/api/jobs?status=queued", headers=auth(admin)).json()["items"] if i["kind"] == "bogus_kind"][0]
    assert j["attempts"] == 1 and "unknown_job_kind" in j["last_error"]
    assert j["visible_at"] == clock.now() + 10.0
    assert tick(client, admin).json()["processed"] == 0  # 退避期内不可见

    clock.advance(10.0)
    assert tick(client, admin).json()["processed"] == 1
    j = [i for i in client.get("/api/jobs?status=queued", headers=auth(admin)).json()["items"] if i["kind"] == "bogus_kind"][0]
    assert j["attempts"] == 2 and j["visible_at"] == clock.now() + 20.0
    assert tick(client, admin).json()["processed"] == 0

    clock.advance(20.0)
    assert tick(client, admin).json()["processed"] == 1
    dead = client.get("/api/jobs?status=dead", headers=auth(admin)).json()["items"]
    assert len(dead) == 1 and dead[0]["job_id"] == jid and dead[0]["attempts"] == 3 and dead[0]["finished_at"] is not None
    ev = client.get(f"/api/events?subject=job:{jid}", headers=auth(admin)).json()["items"]
    assert [e["type"] for e in ev] == ["job.dead"] and ev[0]["data"]["attempts"] == 3
    assert tick(client, admin).json()["processed"] == 0


def test_job_lease_expiry_reclaim_and_fencing(client, admin, ctx, clock):
    ctx.config.sweep_interval = 3600
    assert tick(client, admin).json()["processed"] == 1
    with ctx.db.write() as conn:
        jid = jobs.enqueue(conn, "reeval_asset_advisory", {"asset_id": "svc:ghost", "advisory_id": "CVE-NONE"},
                           now=clock.now(), max_attempts=2)
        claimed = jobs.claim(conn, "crashed-worker", clock.now(), 30.0)
    assert claimed["job_id"] == jid and claimed["status"] == "leased" and claimed["attempts"] == 1
    assert claimed["lease_owner"] == "crashed-worker"
    # 租约未过期：其他人领不走
    assert tick(client, admin).json()["processed"] == 0
    # 过期的租约被回收 → 重新领取（attempts=2）→ 处理器发现资产/公告不存在 → 幂等跳过 → done
    clock.advance(31.0)
    assert tick(client, admin).json()["processed"] == 1
    row = [i for i in client.get("/api/jobs", headers=auth(admin)).json()["items"] if i["job_id"] == jid][0]
    assert row["status"] == "done" and row["attempts"] == 2 and row["last_error"] is None

    # 过期租约且已达上限 → 回收时直接判死，不占用处理器
    with ctx.db.write() as conn:
        jid2 = jobs.enqueue(conn, "sweep", {"note": "manual"}, now=clock.now(), max_attempts=1)
        claimed2 = jobs.claim(conn, "crashed-worker", clock.now(), 30.0)
    assert claimed2["job_id"] == jid2 and claimed2["attempts"] == 1
    clock.advance(31.0)
    assert tick(client, admin).json()["processed"] == 0
    row2 = [i for i in client.get("/api/jobs", headers=auth(admin)).json()["items"] if i["job_id"] == jid2][0]
    assert row2["status"] == "dead" and row2["last_error"] == "lease_expired"
    ev = client.get(f"/api/events?subject=job:{jid2}", headers=auth(admin)).json()["items"]
    assert ev[0]["type"] == "job.dead" and ev[0]["data"]["reason"] == "lease_expired"


def test_queue_dedupe_only_while_queued(client, admin, ctx, clock):
    ctx.config.sweep_interval = 3600
    assert tick(client, admin).json()["processed"] == 1
    now = clock.now()
    with ctx.db.write() as conn:
        a = jobs.enqueue(conn, "reeval_asset_advisory", {"asset_id": "a", "advisory_id": "x"}, dedupe_key="k", now=now)
        b = jobs.enqueue(conn, "reeval_asset_advisory", {"asset_id": "a", "advisory_id": "x"}, dedupe_key="k", now=now)
    assert a is not None and b is None
    # 领取后（leased）去重键不再阻止入队
    with ctx.db.write() as conn:
        jobs.claim(conn, "w1", now, 30.0)
        c = jobs.enqueue(conn, "reeval_asset_advisory", {"asset_id": "a", "advisory_id": "x"}, dedupe_key="k", now=now)
    assert c is not None
