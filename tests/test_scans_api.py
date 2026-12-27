from __future__ import annotations

from helpers import (
    BASE_NOW, asset_payload, auth, django_advisory, lodash_advisory, post_advisory, post_asset,
    post_scan, scan_payload,
)


def setup_lodash(client, admin, **asset_over):
    assert post_asset(client, admin, **asset_over).status_code == 201
    assert post_advisory(client, admin, lodash_advisory()).status_code == 200


def test_scan_matches_advisory_and_creates_finding(client, admin):
    setup_lodash(client, admin)
    r = post_scan(client, admin, scan_payload(scanned_at=BASE_NOW - 100))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["replayed"] is False and body["opened"] == 1 and body["component_count"] == 1
    assert body["seq"] == 1 and body["fixed"] == 0 and body["unverified_components"] == 0

    r = client.get("/api/findings", headers=auth(admin))
    assert r.json()["total"] == 1
    f = r.json()["items"][0]
    assert f["advisory_id"] == "CVE-2021-23337"
    assert f["detected_version"] == "4.17.15" and f["introduced_version"] == "4.17.15"
    assert f["fixed_version"] == "4.17.21"
    assert f["priority"] == "P0" and f["risk_score"] == 100.0
    assert f["severity"] == "high" and f["cvss_score"] == 7.2
    assert f["state"] == "open" and f["effective_status"] == "open"
    assert f["sla_due_at"] == BASE_NOW + 72 * 3600
    assert f["sla_policy_version"] == 1 and f["unverified"] is False and f["reopen_count"] == 0
    assert f["owner_team"] == "team-pay" and f["environment"] == "prod"

    asset = client.get("/api/assets/svc:checkout", headers=auth(admin)).json()
    assert asset["asset"]["last_scan_id"] == "scan-1" and asset["asset"]["last_scanned_at"] == BASE_NOW - 100
    assert asset["asset"]["scan_seq"] == 1 and asset["asset"]["components_count"] == 1
    assert asset["components"][0]["version_valid"] is True and asset["components"][0]["direct"] is True
    assert asset["finding_summary"] == {"open": 1, "overdue": 0, "excepted": 0, "fixed": 0, "closed": 0}
    assert asset["scans"][0]["scan_id"] == "scan-1"
    assert len(asset["findings"]) == 1

    scan = client.get("/api/scans/scan-1", headers=auth(admin)).json()
    assert scan["opened"] == 1 and scan["digest"] == body["digest"] and scan["scanner"] == "trivy"
    assert client.get("/api/scans", headers=auth(admin)).json()["total"] == 1
    assert client.get("/api/scans/nope", headers=auth(admin)).status_code == 404


def test_scan_replay_is_idempotent_and_order_insensitive(client, admin):
    setup_lodash(client, admin)
    comps = [
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
        {"ecosystem": "npm", "package": "express", "version": "4.18.2"},
    ]
    r1 = post_scan(client, admin, scan_payload(scan_id="scan-a", scanned_at=BASE_NOW - 10, components=comps))
    assert r1.status_code == 201
    # 相同 scan_id、相同内容但组件顺序不同 → 摘要一致 → 幂等重放
    r2 = post_scan(client, admin, scan_payload(scan_id="scan-a", scanned_at=BASE_NOW - 10, components=list(reversed(comps))))
    assert r2.status_code == 201
    body = r2.json()
    assert body["replayed"] is True and body["opened"] == 1 and body["seq"] == 1
    assert client.get("/api/findings", headers=auth(admin)).json()["total"] == 1

    # 同 scan_id 改内容 → 409
    r3 = post_scan(client, admin, scan_payload(scan_id="scan-a", scanned_at=BASE_NOW - 10, components=[comps[0]]))
    assert r3.status_code == 409 and r3.json()["error"]["code"] == "scan_id_conflict"

    # 同 scan_id 换资产 → 409
    assert post_asset(client, admin, "svc:other").status_code == 201
    r4 = post_scan(client, admin, scan_payload(asset_id="svc:other", scan_id="scan-a", scanned_at=BASE_NOW - 5, components=comps))
    assert r4.status_code == 409 and r4.json()["error"]["code"] == "scan_id_conflict"


def test_scan_idempotency_key(client, admin):
    setup_lodash(client, admin)
    payload = scan_payload(scan_id="scan-idem", scanned_at=BASE_NOW - 10)
    h = {**auth(admin), "Idempotency-Key": "scan-key-1"}
    r1 = client.post("/api/scans", headers=h, json=payload)
    assert r1.status_code == 201 and r1.headers["idempotent-replay"] == "false"
    events_before = len(client.get("/api/events", headers=auth(admin)).json()["items"])
    r2 = client.post("/api/scans", headers=h, json=payload)
    assert r2.status_code == 201 and r2.headers["idempotent-replay"] == "true"
    assert r2.json() == r1.json()
    events_after = len(client.get("/api/events", headers=auth(admin)).json()["items"])
    assert events_after == events_before
    # 同键异体（即使业务上也是冲突请求）→ 幂等冲突 409
    r3 = client.post("/api/scans", headers=h, json={**payload, "scanner": "grype"})
    assert r3.status_code == 409 and r3.json()["error"]["code"] == "idempotency_conflict"
    # 无 Content-Length 的优雅错误：空 Idempotency-Key 被拒
    r4 = client.post("/api/scans", headers={**auth(admin), "Idempotency-Key": "  "}, json=scan_payload(scan_id="scan-x", scanned_at=BASE_NOW))
    assert r4.status_code == 409 and r4.json()["error"]["code"] == "invalid_idempotency_key"


def test_stale_scans_rejected(client, admin):
    setup_lodash(client, admin)
    assert post_scan(client, admin, scan_payload(scan_id="s1", scanned_at=BASE_NOW - 100)).status_code == 201
    r = post_scan(client, admin, scan_payload(scan_id="s2", scanned_at=BASE_NOW - 100))
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_scan"
    assert r.json()["error"]["details"]["last_scan_id"] == "s1"
    r = post_scan(client, admin, scan_payload(scan_id="s3", scanned_at=BASE_NOW - 500))
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_scan"
    r = post_scan(client, admin, scan_payload(scan_id="s4", scanned_at=BASE_NOW - 50))
    assert r.status_code == 201 and r.json()["seq"] == 2
    assert client.get("/api/scans", headers=auth(admin)).json()["total"] == 2


def test_rescan_fix_then_regression_reopens(client, admin, clock):
    setup_lodash(client, admin)
    post_scan(client, admin, scan_payload(scan_id="s1", scanned_at=BASE_NOW - 200, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}]))
    fid = client.get("/api/findings", headers=auth(admin)).json()["items"][0]["finding_id"]

    r = post_scan(client, admin, scan_payload(scan_id="s2", scanned_at=BASE_NOW - 100, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"}]))
    assert r.status_code == 201 and r.json()["fixed"] == 1 and r.json()["opened"] == 0
    d = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d["state"] == "fixed" and d["state_reason"] == "no_longer_detected"
    assert d["resolved_by_scan"] == "s2" and d["resolved_at"] == BASE_NOW
    assert d["sla_breached"] is False and d["effective_status"] == "fixed"

    clock.advance(3600)
    r = post_scan(client, admin, scan_payload(scan_id="s3", scanned_at=BASE_NOW + 1000, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.20"}]))
    assert r.status_code == 201 and r.json()["reopened"] == 1
    d2 = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d2["state"] == "open" and d2["reopen_count"] == 1 and d2["state_reason"] is None
    assert d2["resolved_at"] is None and d2["sla_due_at"] == clock.now() + 72 * 3600
    assert d2["first_seen_at"] == BASE_NOW  # 首次发现时间保持不变
    assert [e["type"] for e in d2["events"]] == ["finding.opened", "finding.fixed", "finding.reopened"]
    assert d2["events"][-1]["data"]["previous_state"] == "fixed"

    # 已修复后超时不算 breach：晚修复才算
    clock.advance(100 * 3600)
    r = post_scan(client, admin, scan_payload(scan_id="s4", scanned_at=BASE_NOW + 400000, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"}]))
    assert r.status_code == 201 and r.json()["fixed"] == 1
    d3 = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d3["sla_breached"] is True and d3["state"] == "fixed"


def test_version_change_updates_finding_in_place(client, admin):
    setup_lodash(client, admin)
    post_scan(client, admin, scan_payload(scan_id="s1", scanned_at=BASE_NOW - 100, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}]))
    f1 = client.get("/api/findings", headers=auth(admin)).json()["items"][0]
    r = post_scan(client, admin, scan_payload(scan_id="s2", scanned_at=BASE_NOW - 50, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.20"}]))
    assert r.status_code == 201 and r.json()["updated"] == 1 and r.json()["fixed"] == 0
    d = client.get(f"/api/findings/{f1['finding_id']}", headers=auth(admin)).json()
    assert d["introduced_version"] == "4.17.15" and d["detected_version"] == "4.17.20"
    assert d["revision"] == f1["revision"] + 1 and d["reopen_count"] == 0
    assert any(e["type"] == "finding.updated" and "detected_version" in e["data"]["changes"] for e in d["events"])
    assert client.get("/api/findings", headers=auth(admin)).json()["total"] == 1


def test_multiple_paths_and_advisories(client, admin):
    setup_lodash(client, admin)
    post_advisory(client, admin, django_advisory())
    post_advisory(client, admin, {
        "advisory_id": "CVE-2024-0001", "revision": 1, "title": "second lodash bug", "severity": "medium",
        "exploit_status": "none", "published_at": 1700000000.0,
        "affected": [{"ecosystem": "npm", "package": "lodash", "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "4.17.0"}, {"last_affected": "4.17.19"}]}]}],
    })
    r = post_scan(client, admin, scan_payload(scan_id="s1", scanned_at=BASE_NOW - 10, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "path": "node_modules/a"},
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "path": "node_modules/b"},
    ]))
    assert r.status_code == 201 and r.json()["opened"] == 4  # 2 路径 × 2 公告
    items = client.get("/api/findings", headers=auth(admin)).json()["items"]
    assert len(items) == 4
    # 无向量的公告以等级中位分代填评分
    low_adv = [f for f in items if f["advisory_id"] == "CVE-2024-0001"]
    assert all(f["cvss_score"] == 5.5 and f["severity"] == "medium" for f in low_adv)
    assert all(f["fixed_version"] is None for f in low_adv)
    # 只移除其中一个路径 → 只修复对应的 2 条
    r = post_scan(client, admin, scan_payload(scan_id="s2", scanned_at=BASE_NOW, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "path": "node_modules/b"}]))
    assert r.json()["fixed"] == 2
    remaining = client.get("/api/findings?state=open", headers=auth(admin)).json()["items"]
    assert len(remaining) == 2 and all(f["path"] == "node_modules/b" for f in remaining)


def test_duplicate_and_invalid_components(client, admin):
    setup_lodash(client, admin)
    r = post_scan(client, admin, scan_payload(components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.20"},
    ]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "duplicate_component"
    assert r.json()["error"]["details"]["versions"] == ["4.17.15", "4.17.20"]

    # 同版本重复 → 合并为一个组件
    r = post_scan(client, admin, scan_payload(scan_id="s-dup", scanned_at=BASE_NOW, components=[
        {"ecosystem": "npm", "package": "Lodash", "version": "4.17.15"},
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "direct": False},
    ]))
    assert r.status_code == 201 and r.json()["component_count"] == 1

    r = post_scan(client, admin, scan_payload(scan_id="s-bad", components=[
        {"ecosystem": "maven", "package": "x", "version": "1.0"}]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsupported_ecosystem"
    r = post_scan(client, admin, scan_payload(scan_id="s-bad2", components=[
        {"ecosystem": "npm", "package": "x", "version": ""}]))
    assert r.status_code == 422
    r = post_scan(client, admin, scan_payload(scan_id="s-bad3", asset_id="svc:none"))
    assert r.status_code == 404 and r.json()["error"]["code"] == "asset_not_found"


def test_unverified_version_fails_closed(client, admin):
    setup_lodash(client, admin)
    r = post_scan(client, admin, scan_payload(scan_id="s1", scanned_at=BASE_NOW - 100, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.x"}]))
    assert r.status_code == 201 and r.json()["unverified_components"] == 1 and r.json()["opened"] == 1
    f = client.get("/api/findings", headers=auth(admin)).json()["items"][0]
    assert f["unverified"] is True and f["fixed_version"] is None and f["state"] == "open"
    assert f["sla_due_at"] is not None  # 未验证也不能被漏掉，照样进入 SLA
    unv = client.get("/api/findings?unverified=true", headers=auth(admin)).json()
    assert unv["total"] == 1

    # 下一次扫描给出合法版本（且不在影响区间）→ 发现被修复、unverified 标记消失
    r = post_scan(client, admin, scan_payload(scan_id="s2", scanned_at=BASE_NOW - 50, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"}]))
    assert r.json()["fixed"] == 1
    assert client.get("/api/findings?unverified=true", headers=auth(admin)).json()["total"] == 0


def test_pypi_django_multi_branch_matching(client, admin):
    post_asset(client, admin)
    post_advisory(client, admin, django_advisory())

    def scan(scan_id, ts, version):
        return post_scan(client, admin, scan_payload(scan_id=scan_id, scanned_at=ts, components=[
            {"ecosystem": "pypi", "package": "django", "version": version}]))

    assert scan("s1", BASE_NOW - 100, "4.0.2").status_code == 201
    f = client.get("/api/findings", headers=auth(admin)).json()["items"][0]
    assert f["fixed_version"] == "4.0.4" and f["package"] == "django"  # 包名规范化
    assert f["priority"] == "P0" and f["exploit_status"] == "weaponized"
    assert scan("s2", BASE_NOW - 80, "4.0.4").json()["fixed"] == 1
    # 3.2.12 命中 → 修复版本 3.2.13
    scan("s3", BASE_NOW - 60, "3.2.12")
    items = client.get("/api/findings?state=open", headers=auth(admin)).json()["items"]
    assert len(items) == 1 and items[0]["fixed_version"] == "3.2.13"
    # 3.1.9 在 [2.2, 2.2.28) 之后、[3.2, ...) 之前，不受影响
    r = scan("s4", BASE_NOW - 40, "3.1.9")
    assert r.json()["fixed"] == 1 and r.json()["opened"] == 0
    # 2.2.27 命中
    scan("s5", BASE_NOW - 20, "2.2.27")
    items = client.get("/api/findings?state=open", headers=auth(admin)).json()["items"]
    assert len(items) == 1 and items[0]["fixed_version"] == "2.2.28"


def test_empty_scan_clears_inventory_and_findings(client, admin):
    setup_lodash(client, admin)
    post_scan(client, admin, scan_payload(scan_id="s1", scanned_at=BASE_NOW - 100))
    assert client.get("/api/findings?state=open", headers=auth(admin)).json()["total"] == 1
    r = post_scan(client, admin, scan_payload(scan_id="s2", scanned_at=BASE_NOW, components=[]))
    assert r.status_code == 201 and r.json()["fixed"] == 1 and r.json()["component_count"] == 0
    detail = client.get("/api/assets/svc:checkout", headers=auth(admin)).json()
    assert detail["components"] == [] and detail["asset"]["components_count"] == 0
    assert detail["finding_summary"]["open"] == 0 and detail["finding_summary"]["fixed"] == 1


def test_too_many_components_limit(tmp_path, clock):
    from cuirass.config import Config
    from cuirass.main import create_app
    from fastapi.testclient import TestClient

    db = str(tmp_path / "limit.db")
    app = create_app(db, clock=clock, start_worker=False, config=Config(db_path=db, max_components=2, worker_enabled=False))
    with TestClient(app) as c:
        tok = app.state.ctx.bootstrap_token
        post_asset(c, tok)
        r = post_scan(c, tok, scan_payload(components=[
            {"ecosystem": "npm", "package": "a", "version": "1.0.0"},
            {"ecosystem": "npm", "package": "b", "version": "1.0.0"},
            {"ecosystem": "npm", "package": "c", "version": "1.0.0"},
        ]))
        assert r.status_code == 422 and r.json()["error"]["code"] == "too_many_components"


def test_scan_requires_scope_and_validates_body(client, admin, ctx):
    from helpers import make_key

    ci = make_key(ctx, "ci", ["scans:write"])
    assert post_asset(client, admin).status_code == 201
    assert post_advisory(client, admin, lodash_advisory()).status_code == 200
    r = post_scan(client, ci, scan_payload(scanned_at=BASE_NOW))
    assert r.status_code == 201
    # 未知字段被严格拒绝
    r = post_scan(client, admin, {**scan_payload(scan_id="s-x", scanned_at=BASE_NOW), "extra": True})
    assert r.status_code == 422
    # 非法扫描时间
    r = post_scan(client, admin, scan_payload(scan_id="s-y", scanned_at=-5))
    assert r.status_code == 422
    # ISO-8601 时间被接受
    r = post_scan(client, admin, scan_payload(scan_id="s-iso", scanned_at="2027-01-15T08:00:30Z"))
    assert r.status_code == 201 and r.json()["seq"] == 2
    # 无 scans:write 作用域的 Key 被拒
    reader = make_key(ctx, "reader", ["read"])
    assert post_scan(client, reader, scan_payload(scan_id="s-r", scanned_at=BASE_NOW + 50)).status_code == 403


def test_asset_payload_helper_defaults(client, admin):
    # 防止 helpers 的默认值漂移影响其他用例
    p = asset_payload()
    assert p["asset_id"] == "svc:checkout" and p["criticality"] == "high" and p["environment"] == "prod"
