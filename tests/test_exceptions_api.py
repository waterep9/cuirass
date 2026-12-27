from __future__ import annotations

from helpers import (
    BASE_NOW, auth, django_advisory, lodash_advisory, make_key, post_advisory, post_asset, post_scan,
    scan_payload, seed_basic, tick,
)


def exc_body(finding_id: str, **over) -> dict:
    base = {
        "scope_type": "finding", "finding_id": finding_id, "kind": "risk_accepted",
        "justification": "补偿性控制已上线，等待下个发布窗口修复", "expires_at": BASE_NOW + 3 * 86400,
    }
    base.update(over)
    return base


def post_exc(client, token: str, body: dict):
    return client.post("/api/exceptions", headers=auth(token), json=body)


def test_create_approve_overlay_and_revoke(client, admin, ctx):
    f = seed_basic(client, admin)
    fid = f["finding_id"]
    approver = make_key(ctx, "sec-lead", ["exceptions:approve", "read"])

    r = post_exc(client, admin, exc_body(fid))
    assert r.status_code == 201, r.text
    exc = r.json()
    assert exc["status"] == "pending" and exc["live_status"] == "pending"
    assert exc["requester"] == "admin" and exc["kind"] == "risk_accepted"
    assert exc["advisory_id"] == "CVE-2021-23337" and exc["scope_type"] == "finding"

    # 待审批不改变有效状态
    assert client.get(f"/api/findings/{fid}", headers=auth(admin)).json()["effective_status"] == "open"
    # 同一发现不允许第二条 pending/approved 例外
    r2 = post_exc(client, admin, exc_body(fid, kind="mitigated"))
    assert r2.status_code == 409 and r2.json()["error"]["code"] == "exception_exists"

    # 申请人不能审批自己的例外
    r = client.post(f"/api/exceptions/{exc['exception_id']}/approve", headers=auth(admin), json={"note": "self"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "self_approval_forbidden"
    r = client.post(f"/api/exceptions/{exc['exception_id']}/approve", headers=auth(approver), json={"note": "已评估，同意"})
    assert r.status_code == 200
    approved = r.json()
    assert approved["status"] == "approved" and approved["reviewer"] == "sec-lead" and approved["decided_at"] == BASE_NOW
    assert approved["review_note"] == "已评估，同意"

    d = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d["effective_status"] == "risk_accepted" and d["exception_id"] == exc["exception_id"]
    assert d["overdue"] is False and d["active_exception"]["exception_id"] == exc["exception_id"]
    assert len(d["exceptions"]) == 1
    lst = client.get("/api/findings?effective_status=risk_accepted", headers=auth(admin)).json()
    assert lst["total"] == 1 and lst["items"][0]["finding_id"] == fid
    ov = client.get("/api/overview", headers=auth(admin)).json()
    assert ov["findings"]["open_by_effective_status"]["risk_accepted"] == 1
    assert ov["exceptions"]["approved_active"] == 1 and ov["exceptions"]["pending"] == 0

    # 不能重复决策
    for action in ("approve", "reject"):
        r = client.post(f"/api/exceptions/{exc['exception_id']}/{action}", headers=auth(approver), json={"note": "again"})
        assert r.status_code == 409 and r.json()["error"]["code"] == "exception_already_decided"
    # 不可审批的人只有 403
    r = client.post(f"/api/exceptions/{exc['exception_id']}/revoke", headers=auth(approver), json={"note": "x"})
    assert r.status_code == 403  # approver 没有 exceptions:write

    r = client.post(f"/api/exceptions/{exc['exception_id']}/revoke", headers=auth(admin), json={"note": "风险变化，提前撤回"})
    assert r.status_code == 200 and r.json()["status"] == "revoked" and r.json()["revoked_at"] == BASE_NOW
    d = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d["effective_status"] == "open" and d["exception_id"] is None
    r = client.post(f"/api/exceptions/{exc['exception_id']}/revoke", headers=auth(admin), json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "exception_not_active"
    # 撤回后允许重新申请
    r = post_exc(client, admin, exc_body(fid, expires_at=BASE_NOW + 86400))
    assert r.status_code == 201


def test_reject_flow_and_validation(client, admin, ctx):
    f = seed_basic(client, admin)
    fid = f["finding_id"]
    approver = make_key(ctx, "sec-lead", ["exceptions:approve", "read"])
    bot = make_key(ctx, "sec-bot", ["exceptions:write", "exceptions:approve", "read"])

    # bot 同时有申请与审批作用域，但职责分离按 key_id 判定：自己批自己 403
    r = post_exc(client, bot, exc_body(fid, kind="false_positive"))
    assert r.status_code == 201
    eid = r.json()["exception_id"]
    r = client.post(f"/api/exceptions/{eid}/approve", headers=auth(bot), json={})
    assert r.status_code == 403 and r.json()["error"]["code"] == "self_approval_forbidden"
    r = client.post(f"/api/exceptions/{eid}/reject", headers=auth(approver), json={"note": "证据不足"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    assert client.get(f"/api/findings/{fid}", headers=auth(admin)).json()["effective_status"] == "open"
    # 被驳回后同一发现可重新申请
    r = post_exc(client, bot, exc_body(fid))
    assert r.status_code == 201
    assert client.post(f"/api/exceptions/{r.json()['exception_id']}/revoke", headers=auth(bot), json={}).status_code == 200

    bad_cases = [
        (exc_body(fid, justification="太短"), "invalid_justification"),
        (exc_body(fid, expires_at=BASE_NOW - 1), "exception_expires_in_past"),
        (exc_body(fid, expires_at=BASE_NOW + 15 * 86400), "exception_ttl_exceeded"),
        (exc_body(fid, asset_id="svc:checkout"), "unexpected_fields"),
        ({**exc_body(fid), "finding_id": None}, "finding_id_required"),
    ]
    for body, code in bad_cases:
        r = post_exc(client, bot, body)
        assert r.status_code == 422, (code, r.text)
        assert r.json()["error"]["code"] == code, (code, r.text)
    r = post_exc(client, bot, {**exc_body(fid), "scope_type": "advisory", "finding_id": None})
    assert r.status_code == 422 and r.json()["error"]["code"] == "advisory_id_required"
    r = post_exc(client, bot, exc_body("f" + "0" * 19))
    assert r.status_code == 404 and r.json()["error"]["code"] == "finding_not_found"
    r = post_exc(client, bot, exc_body(fid, kind="nonsense"))
    assert r.status_code == 422
    r = post_exc(client, bot, {**exc_body(fid), "finding_id": "x" * 70})
    assert r.status_code == 422


def test_advisory_scope_band_limits_and_filters(client, admin, ctx, clock):
    # checkout: lodash P0；low/dev 资产: lodash 47.12 → P2
    f0 = seed_basic(client, admin)
    r = post_asset(client, admin, "svc:lowdev", owner_team="team-lab", criticality="low", environment="dev", internet_exposed=False)
    assert r.status_code == 201
    r = post_scan(client, admin, scan_payload(asset_id="svc:lowdev", scan_id="scan-lowdev", scanned_at=BASE_NOW - 50))
    assert r.status_code == 201
    f2 = client.get("/api/findings?asset_id=svc:lowdev", headers=auth(admin)).json()["items"][0]
    assert f2["priority"] == "P2" and f2["risk_score"] == 47.12
    f0b = client.get(f"/api/findings/{f0['finding_id']}", headers=auth(admin)).json()
    assert f0b["priority"] == "P0"

    # 公告级（无过滤）覆盖最严格档位 P0 → 最长 14 天
    body = {"scope_type": "advisory", "advisory_id": "CVE-2021-23337", "kind": "mitigated",
            "justification": "WAF 规则已覆盖该利用路径，等待版本升级窗口"}
    r = post_exc(client, admin, {**body, "expires_at": BASE_NOW + 20 * 86400})
    assert r.status_code == 422 and r.json()["error"]["code"] == "exception_ttl_exceeded"
    assert r.json()["error"]["details"] == {"band": "P0", "max_days": 14}
    r = post_exc(client, admin, {**body, "expires_at": BASE_NOW + 14 * 86400})
    assert r.status_code == 201
    e1 = r.json()
    assert e1["matched_findings"] == 2 and e1["status"] == "pending"
    assert e1["finding_id"] is None and e1["advisory_id"] == "CVE-2021-23337"

    # 仅过滤到低敏感资产的公告级例外 → 最严格档位 P2 → 最长 90 天
    r = post_exc(client, admin, {**body, "owner_team": "team-lab", "expires_at": BASE_NOW + 90 * 86400})
    assert r.status_code == 409 and r.json()["error"]["code"] == "exception_scope_overlap"  # 与无过滤的那条重叠
    r = post_exc(client, admin, {**body, "owner_team": "team-lab", "expires_at": BASE_NOW + 91 * 86400})
    assert r.status_code == 409 and r.json()["error"]["code"] == "exception_scope_overlap"

    # 审批第一条（无过滤）后，两条发现都变为 mitigated；随后新建的资产发现也自动被覆盖
    approver = make_key(ctx, "sec-lead", ["exceptions:approve", "read"])
    r = client.post(f"/api/exceptions/{e1['exception_id']}/approve", headers=auth(approver), json={})
    assert r.status_code == 200
    items = client.get("/api/findings?effective_status=mitigated", headers=auth(admin)).json()
    assert items["total"] == 2 and {i["finding_id"] for i in items["items"]} == {f0["finding_id"], f2["finding_id"]}

    assert post_asset(client, admin, "svc:late", criticality="low", environment="dev", internet_exposed=False).status_code == 201
    post_scan(client, admin, scan_payload(asset_id="svc:late", scan_id="scan-late", scanned_at=BASE_NOW - 10))
    late = client.get("/api/findings?asset_id=svc:late", headers=auth(admin)).json()["items"][0]
    assert late["effective_status"] == "mitigated" and late["exception_id"] == e1["exception_id"]
    assert client.get("/api/exceptions", headers=auth(admin)).json()["total"] == 1


def test_advisory_scope_disjoint_filters_and_finding_override(client, admin, ctx):
    f0 = seed_basic(client, admin)  # team-pay / prod / checkout (P0)
    assert post_asset(client, admin, "svc:lab", owner_team="team-lab", criticality="low", environment="dev",
                      internet_exposed=False).status_code == 201
    post_scan(client, admin, scan_payload(asset_id="svc:lab", scan_id="scan-lab", scanned_at=BASE_NOW - 50))
    approver = make_key(ctx, "sec-lead", ["exceptions:approve", "read"])

    def adv_body(**over):
        base = {"scope_type": "advisory", "advisory_id": "CVE-2021-23337", "kind": "risk_accepted",
                "justification": "分团队处置：各自评估补偿控制", "expires_at": BASE_NOW + 5 * 86400}
        base.update(over)
        return base

    r = post_exc(client, admin, adv_body(owner_team="team-pay"))
    assert r.status_code == 201 and r.json()["matched_findings"] == 1
    r = post_exc(client, admin, adv_body(owner_team="team-lab", expires_at=BASE_NOW + 80 * 86400))
    assert r.status_code == 201 and r.json()["matched_findings"] == 1  # P2 资产，可给到 80 天
    # environment 维度通配 → 与两条都重叠
    r = post_exc(client, admin, adv_body(environment="prod"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "exception_scope_overlap"
    # 同一团队不同 asset 过滤 → 与 owner_team=team-pay 重叠
    r = post_exc(client, admin, adv_body(owner_team=None, asset_id="svc:checkout"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "exception_scope_overlap"
    # 没有命中发现的过滤 → 409 no_matching_findings
    r = post_exc(client, admin, adv_body(owner_team="team-nobody"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_matching_findings"
    r = post_exc(client, admin, adv_body(advisory_id="CVE-UNKNOWN-1"))
    assert r.status_code == 404 and r.json()["error"]["code"] == "advisory_not_found"
    r = post_exc(client, admin, adv_body(asset_id="svc:ghost"))
    assert r.status_code == 404 and r.json()["error"]["code"] == "asset_not_found"

    # 审批两条公告级例外
    for e in client.get("/api/exceptions", headers=auth(admin)).json()["items"]:
        assert client.post(f"/api/exceptions/{e['exception_id']}/approve", headers=auth(approver), json={}).status_code == 200

    # 对已被公告级例外覆盖的发现再申请 finding 级例外（更细粒度），读时叠加优先 finding 级
    r = post_exc(client, admin, exc_body(f0["finding_id"], kind="false_positive", expires_at=BASE_NOW + 86400))
    assert r.status_code == 201
    e_finding = r.json()
    client.post(f"/api/exceptions/{e_finding['exception_id']}/approve", headers=auth(approver), json={})
    d = client.get(f"/api/findings/{f0['finding_id']}", headers=auth(admin)).json()
    assert d["effective_status"] == "false_positive" and d["exception_id"] == e_finding["exception_id"]


def test_exception_expiry_lazy_overlay_sweep_and_overdue(client, admin, ctx, clock):
    f = seed_basic(client, admin)
    fid = f["finding_id"]
    approver = make_key(ctx, "sec-lead", ["exceptions:approve", "read"])
    ctx.config.sweep_interval = 60.0
    assert tick(client, admin).json()["processed"] == 1  # 初始 sweep（下一次 +60s）

    r = post_exc(client, admin, exc_body(fid, expires_at=BASE_NOW + 10 * 3600))
    eid = r.json()["exception_id"]
    assert client.post(f"/api/exceptions/{eid}/approve", headers=auth(approver), json={}).status_code == 200
    assert client.get(f"/api/findings/{fid}", headers=auth(admin)).json()["effective_status"] == "risk_accepted"

    # 到期 11 小时后：即使 sweep 还没跑，读时叠加已立即失效（lazy expiry）
    clock.advance(11 * 3600)
    d = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d["effective_status"] == "open" and d["exception_id"] is None
    assert d["active_exception"] is None
    exc = client.get(f"/api/exceptions/{eid}", headers=auth(admin)).json()
    assert exc["status"] == "approved" and exc["live_status"] == "expired"
    ov = client.get("/api/overview", headers=auth(admin)).json()
    assert ov["exceptions"]["approved_lazy_expired"] == 1 and ov["exceptions"]["approved_active"] == 0

    # sweep 落库：status=expired，发事件与审计
    assert tick(client, admin).json()["processed"] == 1
    exc = client.get(f"/api/exceptions/{eid}", headers=auth(admin)).json()
    assert exc["status"] == "expired" and exc["expired_at"] == clock.now() and exc["live_status"] == "expired"
    evs = client.get("/api/events?subject=" + eid, headers=auth(admin)).json()["items"]
    assert [e["type"] for e in evs] == ["exception.requested", "exception.approved", "exception.expired"]
    audit = client.get("/api/audit?action=exception.expired", headers=auth(admin)).json()
    assert audit["total"] == 1 and audit["items"][0]["target"] == eid

    # 过了 SLA（72h）：有效状态 overdue；sweep 发一次 finding.sla_breached，不重复
    clock.advance(62 * 3600)  # 累计 73h > 72h
    d = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d["effective_status"] == "overdue" and d["overdue"] is True and d["due_in_hours"] < 0
    assert tick(client, admin).json()["processed"] == 1
    clock.advance(61)
    assert tick(client, admin).json()["processed"] == 1
    breaches = client.get("/api/events?type=finding.sla_breached", headers=auth(admin)).json()["items"]
    assert len(breaches) == 1 and breaches[0]["subject"] == fid
    ov = client.get("/api/overview", headers=auth(admin)).json()
    assert ov["findings"]["open_by_effective_status"]["overdue"] == 1
    assert ov["findings"]["sla"]["open_overdue"] == 1
    assert ov["findings"]["sla"]["compliance_rate"] is None
    rep = client.get("/api/reports/sla", headers=auth(admin)).json()
    assert rep["bands"]["P0"]["overdue"] == 1 and rep["bands"]["P1"]["open"] == 0

    # 逾期期间被 approve 的新例外可以覆盖 overdue（有效状态回到例外类型）
    r = post_exc(client, admin, exc_body(fid, kind="mitigated", expires_at=clock.now() + 86400))
    assert r.status_code == 201
    eid2 = r.json()["exception_id"]
    assert client.post(f"/api/exceptions/{eid2}/approve", headers=auth(approver), json={}).status_code == 200
    d2 = client.get(f"/api/findings/{fid}", headers=auth(admin)).json()
    assert d2["effective_status"] == "mitigated" and d2["overdue"] is False


def test_exception_edge_scope_cases(client, admin, ctx):
    f = seed_basic(client, admin)
    # 发现被修复后不能再申请例外
    r = post_scan(client, admin, scan_payload(scan_id="scan-fix", scanned_at=BASE_NOW, components=[
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"}]))
    assert r.status_code == 201 and r.json()["fixed"] == 1
    r = post_exc(client, admin, exc_body(f["finding_id"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "finding_not_open"

    # 撤回公告后，公告级例外申请被拒
    assert post_advisory(client, admin, lodash_advisory(revision=2, withdrawn=True)).status_code == 200
    r = post_exc(client, admin, {"scope_type": "advisory", "advisory_id": "CVE-2021-23337", "kind": "mitigated",
                                 "justification": "withdraw 之后不应再允许申请", "expires_at": BASE_NOW + 86400})
    assert r.status_code == 409 and r.json()["error"]["code"] == "advisory_withdrawn" or r.json()["error"]["code"] == "no_matching_findings"


def test_django_high_priority_exception_ttl(client, admin):
    post_asset(client, admin, criticality="critical", environment="prod", internet_exposed=True)
    post_advisory(client, admin, django_advisory())
    post_scan(client, admin, scan_payload(scanned_at=BASE_NOW - 10, components=[
        {"ecosystem": "pypi", "package": "django", "version": "4.0.2"}]))
    fid = client.get("/api/findings", headers=auth(admin)).json()["items"][0]["finding_id"]
    r = post_exc(client, admin, exc_body(fid, expires_at=BASE_NOW + 14 * 86400 + 10))
    assert r.status_code == 422 and r.json()["error"]["code"] == "exception_ttl_exceeded"
    r = post_exc(client, admin, exc_body(fid, expires_at=BASE_NOW + 14 * 86400))
    assert r.status_code == 201
