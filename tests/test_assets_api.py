from __future__ import annotations

from cuirass.config import Config
from cuirass.main import create_app
from helpers import (
    BASE_NOW, asset_payload, auth, lodash_advisory, make_key, post_advisory, post_asset, post_scan,
    scan_payload, seed_basic, semver_advisory, tick,
)
from fastapi.testclient import TestClient


def test_assets_crud_and_validation(client, admin):
    r = post_asset(client, admin)
    assert r.status_code == 201
    a = r.json()
    assert a["asset_id"] == "svc:checkout" and a["revision"] == 1 and a["state"] == "active"
    assert a["internet_exposed"] is True and a["tags"] == {"tier": "1"}
    assert a["last_scan_id"] is None

    assert post_asset(client, admin).status_code == 409  # duplicate

    r = client.get("/api/assets", headers=auth(admin))
    assert r.status_code == 200 and r.json()["total"] == 1
    item = r.json()["items"][0]
    assert item["components_count"] == 0 and item["findings_open"] == 0

    r = client.post("/api/assets", headers=auth(admin), json=asset_payload("Bad ID!"))
    assert r.status_code == 422
    r = client.post("/api/assets", headers=auth(admin), json={**asset_payload("svc:other"), "unknown": 1})
    assert r.status_code == 422
    r = client.post("/api/assets", headers=auth(admin), json={**asset_payload("svc:other"), "criticality": "urgent"})
    assert r.status_code == 422
    r = client.get("/api/assets/svc:missing", headers=auth(admin))
    assert r.status_code == 404 and r.json()["error"]["code"] == "asset_not_found"


def test_asset_update_optimistic_concurrency(client, admin):
    post_asset(client, admin)
    r = client.patch("/api/assets/svc:checkout", headers=auth(admin), json={"owner_team": "team-core", "revision": 2})
    assert r.status_code == 409 and r.json()["error"]["code"] == "revision_conflict"
    assert r.json()["error"]["details"]["current_revision"] == 1

    r = client.patch("/api/assets/svc:checkout", headers=auth(admin), json={"owner_team": "team-core", "revision": 1})
    assert r.status_code == 200
    body = r.json()
    assert body["changed_fields"] == ["owner_team"] and body["asset"]["revision"] == 2 and body["reprioritized"] == 0

    # 无实际变化：不递增 revision
    r = client.patch("/api/assets/svc:checkout", headers=auth(admin), json={"owner_team": "team-core"})
    assert r.status_code == 200 and r.json()["changed_fields"] == [] and r.json()["asset"]["revision"] == 2

    # 空补丁
    r = client.patch("/api/assets/svc:checkout", headers=auth(admin), json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "empty_update"


def test_asset_context_change_reprioritizes_and_only_tightens_sla(client, admin, clock):
    # 先在开发低敏感环境建档：semver 5.7.1 命中落在 P3（5.3 分 poc），SLA = now + 2160h
    r = post_asset(client, admin, criticality="low", environment="dev", internet_exposed=False)
    assert r.status_code == 201
    post_advisory(client, admin, semver_advisory())
    r = post_scan(client, admin, scan_payload(components=[
        {"ecosystem": "npm", "package": "semver", "version": "5.7.1"}]))
    assert r.status_code == 201
    f = client.get("/api/findings", headers=auth(admin)).json()["items"][0]
    assert f["priority"] == "P3"
    due_p3 = f["sla_due_at"]
    assert due_p3 == BASE_NOW + 2160 * 3600
    assert f["risk_score"] == 34.69  # 53 * 1.1 * 0.85 * 0.7

    # 升档：critical + prod + internet → P0（53 * 1.1 * 1.4 * 1.15 = 93.86），SLA 收紧为 now + 72h
    clock.advance(3600)
    r = client.patch("/api/assets/svc:checkout", headers=auth(admin),
                     json={"criticality": "critical", "environment": "prod", "internet_exposed": True})
    assert r.status_code == 200
    body = r.json()
    assert body["reprioritized"] == 1
    f2 = client.get(f"/api/findings/{f['finding_id']}", headers=auth(admin)).json()
    assert f2["priority"] == "P0" and f2["risk_score"] == 93.86
    assert f2["sla_due_at"] == min(due_p3, BASE_NOW + 3600 + 72 * 3600)
    tightened_due = f2["sla_due_at"]

    # 降档：internet_exposed=False, criticality=low, environment=dev → P3，但截止时间不被放宽
    clock.advance(3600)
    r = client.patch("/api/assets/svc:checkout", headers=auth(admin),
                     json={"criticality": "low", "environment": "dev", "internet_exposed": False})
    assert r.status_code == 200 and r.json()["reprioritized"] == 1
    f3 = client.get(f"/api/findings/{f['finding_id']}", headers=auth(admin)).json()
    assert f3["priority"] == "P3" and f3["sla_due_at"] == tightened_due
    events = [e["type"] for e in f3["events"]]
    assert events.count("finding.opened") == 1
    assert any(e["type"] == "finding.updated" and e["data"].get("band_escalated") for e in f3["events"])


def test_decommission_closes_findings_and_blocks_mutations(client, admin):
    f = seed_basic(client, admin)
    r = client.post("/api/assets/svc:checkout/decommission", headers=auth(admin))
    assert r.status_code == 200 and r.json()["closed_findings"] == 1
    assert r.json()["asset"]["state"] == "decommissioned"
    d = client.get(f"/api/findings/{f['finding_id']}", headers=auth(admin)).json()
    assert d["state"] == "closed" and d["state_reason"] == "asset_decommissioned" and d["effective_status"] == "closed"
    assert any(e["type"] == "finding.closed" for e in d["events"])

    assert client.post("/api/assets/svc:checkout/decommission", headers=auth(admin)).status_code == 409
    assert client.patch("/api/assets/svc:checkout", headers=auth(admin), json={"name": "x"}).status_code == 409
    r = post_scan(client, admin, scan_payload(scan_id="scan-2", scanned_at=BASE_NOW))
    assert r.status_code == 409 and r.json()["error"]["code"] == "asset_inactive"

    # 公告更新也不会给已下线资产建新发现
    rep = lodash_advisory(revision=2, exploit_status="kev")
    assert post_advisory(client, admin, rep).status_code == 200
    assert tick(client, admin).status_code == 200
    assert client.get("/api/findings", headers=auth(admin)).json()["total"] == 1


def test_auth_scopes_and_key_lifecycle(client, admin, ctx):
    assert client.get("/api/assets").status_code == 401  # 缺少凭据
    assert client.get("/api/assets", headers=auth("cr_bad.token")).status_code == 401
    r = client.get("/api/whoami", headers=auth(admin))
    assert r.status_code == 200 and r.json()["scopes"] == ["*"]

    reader = make_key(ctx, "reader", ["read"])
    writer = make_key(ctx, "writer", ["assets:write"])
    r = client.get("/api/overview", headers=auth(reader))
    assert r.status_code == 200
    r = post_asset(client, reader, "svc:ro")
    assert r.status_code == 403 and r.json()["error"]["code"] == "insufficient_scope"
    r = post_asset(client, writer, "svc:wo")
    assert r.status_code == 201
    r = client.get("/api/assets", headers=auth(writer))
    assert r.status_code == 403
    r = client.post("/api/keys", headers=auth(reader), json={"name": "x", "scopes": ["read"]})
    assert r.status_code == 403

    # 管理员创建受限 Key → 用该 Key 访问 → 吊销 → 401
    r = client.post("/api/keys", headers=auth(admin), json={"name": "ci", "scopes": ["scans:write", "read"]})
    assert r.status_code == 201
    created = r.json()
    assert created["token"].startswith("cr_") and created["scopes"] == ["scans:write", "read"]
    key_id = created["key_id"]
    assert client.get("/api/whoami", headers=auth(created["token"])).json()["name"] == "ci"
    r = client.post(f"/api/keys/{key_id}/revoke", headers=auth(admin))
    assert r.status_code == 200
    r = client.get("/api/whoami", headers=auth(created["token"]))
    assert r.status_code == 401 and r.json()["error"]["code"] == "key_revoked"
    assert client.post(f"/api/keys/{key_id}/revoke", headers=auth(admin)).status_code == 409
    keys = client.get("/api/keys", headers=auth(admin)).json()["items"]
    assert all("secret" not in k and "token" not in k for k in keys)
    # 管理员 Key 在创建后不再出现在任何响应中
    assert client.post("/api/keys", headers=auth(admin), json={"name": "bad name!", "scopes": ["read"]}).status_code == 422
    assert client.post("/api/keys", headers=auth(admin), json={"name": "x", "scopes": ["nope"]}).status_code == 422


def test_rate_limit_per_key(client, admin):
    r = client.post("/api/keys", headers=auth(admin),
                    json={"name": "tiny", "scopes": ["read"], "rate_capacity": 2, "rate_refill": 0.5})
    assert r.status_code == 201
    tok = r.json()["token"]
    assert client.get("/api/whoami", headers=auth(tok)).status_code == 200
    assert client.get("/api/whoami", headers=auth(tok)).status_code == 200
    r = client.get("/api/whoami", headers=auth(tok))
    assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"
    assert int(r.headers["retry-after"]) >= 1
    # 其他 Key 不受影响
    assert client.get("/api/whoami", headers=auth(admin)).status_code == 200


def test_body_limit_413(tmp_path, clock):
    app = create_app(str(tmp_path / "body.db"), clock=clock, start_worker=False,
                     config=Config(db_path=str(tmp_path / "body.db"), body_limit=600, worker_enabled=False))
    with TestClient(app) as c:
        tok = app.state.ctx.bootstrap_token
        small = asset_payload("svc:small")
        assert c.post("/api/assets", headers=auth(tok), json=small).status_code == 201
        big = asset_payload("svc:big", tags={"k": "x" * 900})
        r = c.post("/api/assets", headers=auth(tok), json=big)
        assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_sla_policy_versioning_and_admin_only(client, admin, ctx, clock):
    reader = make_key(ctx, "reader", ["read"])
    r = client.get("/api/sla-policies/active", headers=auth(reader))
    assert r.status_code == 200 and r.json()["version"] == 1
    new_cfg = {
        "bands": {"P0": {"hours": 48}, "P1": {"hours": 120}, "P2": {"hours": 600}, "P3": {"hours": 1800}},
        "exception_max_days": {"P0": 7, "P1": 21, "P2": 60, "P3": 120},
    }
    r = client.post("/api/sla-policies", headers=auth(reader), json=new_cfg)
    assert r.status_code == 403
    r = client.post("/api/sla-policies", headers=auth(admin), json=new_cfg)
    assert r.status_code == 201 and r.json()["version"] == 2
    r = client.post("/api/sla-policies", headers=auth(admin),
                    json={**new_cfg, "bands": {"P0": {"hours": 200}, "P1": {"hours": 100}, "P2": {"hours": 600}, "P3": {"hours": 1800}}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_sla_policy"
    policies = client.get("/api/sla-policies", headers=auth(admin)).json()["items"]
    assert [p["version"] for p in policies] == [1, 2]

    # 新策略只作用于之后新开的发现
    post_asset(client, admin)
    post_advisory(client, admin, lodash_advisory())
    post_scan(client, admin, scan_payload())
    f = client.get("/api/findings", headers=auth(admin)).json()["items"][0]
    assert f["sla_policy_version"] == 2 and f["sla_due_at"] == BASE_NOW + 48 * 3600
