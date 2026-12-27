from __future__ import annotations

from helpers import (
    BASE_NOW, auth, lodash_advisory, make_key, post_advisory, post_asset, post_scan, scan_payload,
    seed_basic, semver_advisory, tick,
)


def test_overview_and_sla_report_flow(client, admin, clock, ctx):
    ctx.config.sweep_interval = 3600.0
    # 三台资产：A（P0 lodash）、B（P3 semver）、C（P2 semver）
    assert post_asset(client, admin, "svc:a").status_code == 201
    assert post_asset(client, admin, "svc:b", owner_team="team-lab", criticality="low", environment="dev",
                      internet_exposed=False).status_code == 201
    assert post_asset(client, admin, "svc:c", owner_team="team-lab", criticality="medium", environment="staging",
                      internet_exposed=False).status_code == 201
    assert post_advisory(client, admin, lodash_advisory()).status_code == 200
    assert post_advisory(client, admin, semver_advisory()).status_code == 200
    t0 = BASE_NOW

    assert post_scan(client, admin, scan_payload(asset_id="svc:a", scan_id="a1", scanned_at=t0 - 1000)).status_code == 201
    assert post_scan(client, admin, scan_payload(asset_id="svc:b", scan_id="b1", scanned_at=t0 - 1000, components=[
        {"ecosystem": "npm", "package": "semver", "version": "5.7.1"}])).status_code == 201
    assert post_scan(client, admin, scan_payload(asset_id="svc:c", scan_id="c1", scanned_at=t0 - 1000, components=[
        {"ecosystem": "npm", "package": "semver", "version": "5.7.1"}])).status_code == 201
    findings = {f["asset_id"]: f for f in client.get("/api/findings", headers=auth(admin)).json()["items"]}
    assert findings["svc:a"]["priority"] == "P0" and findings["svc:b"]["priority"] == "P3"
    assert findings["svc:c"]["priority"] == "P2" and findings["svc:c"]["risk_score"] == 49.55

    # t0+10h：A 在 SLA 内修复（due = t0+72h）
    clock.advance(10 * 3600)
    r = post_scan(client, admin, scan_payload(asset_id="svc:a", scan_id="a2", scanned_at=clock.now(), components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"}]))
    assert r.status_code == 201 and r.json()["fixed"] == 1
    # t0+800h：C 超时修复（due = t0+720h）
    clock.advance(790 * 3600)
    r = post_scan(client, admin, scan_payload(asset_id="svc:c", scan_id="c2", scanned_at=clock.now(), components=[
        {"ecosystem": "npm", "package": "semver", "version": "5.7.2"}]))
    assert r.status_code == 201 and r.json()["fixed"] == 1
    # t0+2200h：B 逾期（due = t0+2160h）；跑一次 sweep
    clock.advance(1400 * 3600)
    assert tick(client, admin).json()["processed"] == 1
    breaches = client.get("/api/events?type=finding.sla_breached", headers=auth(admin)).json()["items"]
    assert len(breaches) == 1 and breaches[0]["subject"] == findings["svc:b"]["finding_id"]

    ov = client.get("/api/overview", headers=auth(admin)).json()
    assert ov["assets"] == {"total": 3, "active": 3, "decommissioned": 0}
    assert ov["advisories"] == {"total": 2, "total_active": 2, "withdrawn": 0}
    assert ov["scans"] == {"total": 5, "components": 3, "last_received_at": ov["scans"]["last_received_at"]}
    assert ov["scans"]["components"] == 3
    fsec = ov["findings"]
    assert fsec["total"] == 3 and fsec["by_state"] == {"open": 1, "fixed": 2, "closed": 0}
    assert fsec["open_by_priority"] == {"P0": 0, "P1": 0, "P2": 0, "P3": 1}
    assert fsec["open_by_effective_status"] == {"open": 0, "overdue": 1, "risk_accepted": 0, "false_positive": 0, "mitigated": 0}
    assert fsec["unverified_open"] == 0 and fsec["excepted_open"] == 0
    assert fsec["sla"] == {"fixed_on_time": 1, "fixed_late": 1, "open_overdue": 1, "compliance_rate": 0.5, "mttr_hours": 405.0}
    assert ov["exceptions"] == {"pending": 0, "approved_active": 0, "approved_lazy_expired": 0, "rejected": 0, "revoked": 0, "expired": 0}
    assert ov["jobs"]["done"] == 1 and ov["jobs"]["queued"] == 1 and ov["jobs"]["dead"] == 0
    assert ov["top_risks"][0]["finding_id"] == findings["svc:b"]["finding_id"]
    assert ov["top_risks"][0]["effective_status"] == "overdue"
    assert ov["recent_events"][0]["type"] == "finding.sla_breached"
    assert ov["sla_policy_version"] == 1

    rep = client.get("/api/reports/sla", headers=auth(admin)).json()
    assert rep["bands"]["P0"] == {"open": 0, "overdue": 0, "excepted": 0, "fixed_on_time": 1, "fixed_late": 0,
                                  "mttr_hours": 10.0, "compliance_rate": 1.0}
    assert rep["bands"]["P2"]["fixed_late"] == 1 and rep["bands"]["P2"]["compliance_rate"] == 0.0
    assert rep["bands"]["P2"]["mttr_hours"] == 800.0
    assert rep["bands"]["P3"]["open"] == 1 and rep["bands"]["P3"]["overdue"] == 1
    assert rep["bands"]["P3"]["compliance_rate"] is None and rep["bands"]["P3"]["mttr_hours"] is None
    assert rep["totals"] == {"open": 1, "overdue": 1, "excepted": 0, "fixed_on_time": 1, "fixed_late": 1,
                             "mttr_hours": 405.0, "compliance_rate": 0.5}


def test_findings_filters_sort_and_pagination(client, admin, clock, ctx):
    f = seed_basic(client, admin)
    ctx.config.sweep_interval = 3600.0
    # 再加一条较低优先级发现（low/dev → P2）
    assert post_asset(client, admin, "svc:lab", owner_team="team-lab", criticality="low", environment="dev",
                      internet_exposed=False).status_code == 201
    clock.advance(10)
    assert post_scan(client, admin, scan_payload(asset_id="svc:lab", scan_id="scan-lab", scanned_at=BASE_NOW - 50)).status_code == 201
    items = client.get("/api/findings", headers=auth(admin)).json()["items"]
    assert [i["asset_id"] for i in items] == ["svc:checkout", "svc:lab"]  # 按风险降序
    assert client.get("/api/findings?priority=P0", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/findings?package=lodash", headers=auth(admin)).json()["total"] == 2
    assert client.get("/api/findings?ecosystem=pypi", headers=auth(admin)).json()["total"] == 0
    assert client.get("/api/findings?state=fixed", headers=auth(admin)).json()["total"] == 0
    assert client.get("/api/findings?effective_status=open,overdue", headers=auth(admin)).json()["total"] == 2
    assert client.get("/api/findings?effective_status=overdue", headers=auth(admin)).json()["total"] == 0
    page = client.get("/api/findings?sort=due&limit=1&offset=1", headers=auth(admin)).json()
    assert page["total"] == 2 and len(page["items"]) == 1 and page["items"][0]["asset_id"] == "svc:lab"
    recent = client.get("/api/findings?sort=recent", headers=auth(admin)).json()["items"]
    assert recent[0]["asset_id"] == "svc:lab"  # 最后看到的更新（晚 10 秒）
    assert client.get("/api/findings?sort=bogus", headers=auth(admin)).status_code == 422
    assert client.get("/api/findings?limit=0", headers=auth(admin)).status_code == 422

    # 到期后 overdue 过滤
    clock.advance(73 * 3600)
    od = client.get("/api/findings?effective_status=overdue", headers=auth(admin)).json()
    assert od["total"] == 1 and od["items"][0]["finding_id"] == f["finding_id"]
    # 资产列表叠加层计数
    assets = {a["asset_id"]: a for a in client.get("/api/assets", headers=auth(admin)).json()["items"]}
    assert assets["svc:checkout"]["findings_overdue"] == 1 and assets["svc:checkout"]["top_priority"] == "P0"
    assert assets["svc:lab"]["findings_overdue"] == 0 and assets["svc:lab"]["findings_open"] == 1
    assert client.get("/api/assets?environment=dev", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/assets?environment=prod&owner_team=team-pay", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/assets?environment=staging", headers=auth(admin)).json()["total"] == 0


def test_events_stream_pagination(client, admin):
    f = seed_basic(client, admin)
    evs = client.get("/api/events", headers=auth(admin)).json()["items"]
    assert [e["type"] for e in evs] == ["asset.created", "advisory.updated", "finding.opened", "scan.ingested"]
    ids = [e["id"] for e in evs]
    assert ids == sorted(ids)
    assert [e["type"] for e in client.get(f"/api/events?since_id={ids[1]}", headers=auth(admin)).json()["items"]] == ["finding.opened", "scan.ingested"]
    assert len(client.get("/api/events?limit=1", headers=auth(admin)).json()["items"]) == 1
    by_subject = client.get(f"/api/events?subject={f['finding_id']}", headers=auth(admin)).json()["items"]
    assert len(by_subject) == 1 and by_subject[0]["data"]["priority"] == "P0"
    assert len(client.get("/api/events?type=scan.ingested", headers=auth(admin)).json()["items"]) == 1
    assert client.get("/api/events?since_id=99999", headers=auth(admin)).json()["items"] == []


def test_audit_chain_and_verify_invariants(client, admin, ctx):
    f = seed_basic(client, admin)
    approver = make_key(ctx, "sec-lead", ["exceptions:approve", "read"])
    body = {"scope_type": "finding", "finding_id": f["finding_id"], "kind": "mitigated",
            "justification": "补偿控制生效，等待排期修复", "expires_at": BASE_NOW + 86400}
    eid = client.post("/api/exceptions", headers=auth(admin), json=body).json()["exception_id"]
    assert client.post(f"/api/exceptions/{eid}/approve", headers=auth(approver), json={"note": "ok"}).status_code == 200
    assert tick(client, admin).json()["processed"] == 1

    chain = client.get("/api/audit/verify", headers=auth(admin)).json()
    assert chain["ok"] is True and chain["broken_at"] is None
    audit = client.get("/api/audit", headers=auth(admin)).json()
    assert chain["checked"] == audit["total"] and audit["total"] >= 7
    actions = [i["action"] for i in audit["items"]]
    assert "exception.expired" not in actions  # 未来才到期（BASE_NOW+1d）
    assert {"asset.created", "advisory.created", "scan.ingested", "exception.requested", "exception.approved"} <= set(actions)
    latest = audit["items"][0]
    assert latest["action"] == "exception.approved" and latest["target"] == eid
    assert isinstance(latest["detail"], dict) and latest["detail"]["kind"] == "mitigated"
    filtered = client.get("/api/audit?action=scan.ingested", headers=auth(admin)).json()
    assert filtered["total"] == 1 and filtered["items"][0]["target"] == "scan-1"
    assert len(client.get("/api/audit?limit=2&offset=1", headers=auth(admin)).json()["items"]) == 2

    report = client.get("/api/verify", headers=auth(admin)).json()
    assert report["ok"] is True
    names = {c["name"] for c in report["checks"]}
    assert {"audit_chain", "open_findings_on_active_assets", "open_findings_have_component",
            "open_findings_have_active_advisory", "open_findings_have_sla",
            "finding_exceptions_reference_consistent", "single_active_exception_per_finding",
            "jobs_attempts_within_bounds"} <= names
    assert all(c["ok"] for c in report["checks"])
    assert report["summary"]["open_findings"] == 1

    # 篡改审计行 → 链校验定位到被改的行，verify 整体 fail-closed
    with ctx.db.write() as conn:
        conn.execute("UPDATE audit_log SET detail = '{\"tampered\":true}' WHERE id = 1")
    chain2 = client.get("/api/audit/verify", headers=auth(admin)).json()
    assert chain2["ok"] is False and chain2["broken_at"] == 1
    report2 = client.get("/api/verify", headers=auth(admin)).json()
    assert report2["ok"] is False
    audit_check = [c for c in report2["checks"] if c["name"] == "audit_chain"][0]
    assert audit_check["ok"] is False and audit_check["broken_at"] == 1


def test_verify_detects_domain_invariant_violations(client, admin, ctx):
    seed_basic(client, admin)
    assert client.get("/api/verify", headers=auth(admin)).json()["ok"] is True
    # 直接改库模拟「绕过服务层把资产下线但不关发现」
    with ctx.db.write() as conn:
        conn.execute("UPDATE assets SET state='decommissioned' WHERE asset_id='svc:checkout'")
    report = client.get("/api/verify", headers=auth(admin)).json()
    assert report["ok"] is False
    check = [c for c in report["checks"] if c["name"] == "open_findings_on_active_assets"][0]
    assert check["ok"] is False and check["violations"] == 1
    # 恢复
    with ctx.db.write() as conn:
        conn.execute("UPDATE assets SET state='active' WHERE asset_id='svc:checkout'")
    assert client.get("/api/verify", headers=auth(admin)).json()["ok"] is True


def test_verify_detects_overlapping_active_exceptions(client, admin, ctx):
    seed_basic(client, admin)
    body = {"scope_type": "advisory", "advisory_id": "CVE-2021-23337", "kind": "mitigated",
            "justification": "WAF 临时缓解，等待下个发布窗口升级", "expires_at": BASE_NOW + 5 * 86400}
    r = client.post("/api/exceptions", headers=auth(admin), json=body)
    assert r.status_code == 201
    eid = r.json()["exception_id"]
    with ctx.db.write() as conn:
        conn.execute("UPDATE exceptions SET status='approved', reviewer='sec-lead', decided_at=? WHERE exception_id=?", (BASE_NOW, eid))
        # 绕过 API 直接插入第二条重叠且 approved 的公告级例外
        conn.execute("""INSERT INTO exceptions(exception_id, scope_type, finding_id, advisory_id, asset_id, owner_team,
                          environment, kind, justification, expires_at, status, requester, requester_id, created_at, revision)
                        VALUES('exc_manual_overlap', 'advisory', NULL, 'CVE-2021-23337', NULL, 'team-pay', NULL,
                               'risk_accepted', 'manual overlapping exception', ?, 'approved', 'x', 'k', ?, 1)""",
                     (BASE_NOW + 5 * 86400, BASE_NOW))
    report = client.get("/api/verify", headers=auth(admin)).json()
    assert report["ok"] is False
    check = [c for c in report["checks"] if c["name"] == "single_active_exception_per_finding"][0]
    assert check["ok"] is False and check["violations"] == 1


def test_metrics_health_meta_and_error_shapes(client, admin):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["service"] == "cuirass"
    seed_basic(client, admin)
    tick(client, admin)
    meta = client.get("/api/meta", headers=auth(admin)).json()
    assert meta["version"] == "1.0.0" and meta["active_policy_version"] == 1

    assert client.get("/metrics").status_code == 401
    r = client.get("/metrics", headers=auth(admin))
    assert r.status_code == 200 and "text/plain" in r.headers["content-type"]
    text = r.text
    assert "# TYPE cuirass_scans_ingested_total counter" in text
    assert "cuirass_scans_ingested_total 1" in text
    assert "cuirass_findings_opened_total 1" in text
    assert "cuirass_http_requests_total " in text
    assert "# TYPE cuirass_findings_open gauge" in text and "cuirass_findings_open 1" in text
    assert "cuirass_assets_active 1" in text and "cuirass_jobs_queued 1" in text

    r = client.get("/api/does-not-exist", headers=auth(admin))
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    r = client.delete("/api/assets/svc:checkout", headers=auth(admin))
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"
    r = client.post("/api/scans", headers={**auth(admin), "Content-Type": "application/json"}, content=b"{not json")
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.get("/api/whoami", headers=auth(admin))
    assert r.json()["name"] == "admin" and r.json()["scopes"] == ["*"]
