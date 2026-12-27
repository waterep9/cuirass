"""测试辅助：构造请求体与常用 API 调用封装。"""

from __future__ import annotations

import json

BASE_NOW = 1_800_000_000.0


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def asset_payload(asset_id: str = "svc:checkout", **over) -> dict:
    base = {
        "asset_id": asset_id, "kind": "service", "name": "Checkout API", "owner_team": "team-pay",
        "criticality": "high", "environment": "prod", "internet_exposed": True,
        "tags": {"tier": "1"},
    }
    base.update(over)
    return base


def lodash_advisory(**over) -> dict:
    base = {
        "advisory_id": "CVE-2021-23337", "revision": 1, "title": "lodash 命令注入",
        "summary": "lodash 模板函数命令注入", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "exploit_status": "poc", "published_at": 1613347200.0,
        "affected": [{
            "ecosystem": "npm", "package": "lodash",
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }],
    }
    base.update(over)
    return base


def semver_advisory(revision: int = 1, with_6x: bool = False, with_7x: bool | None = None, **over) -> dict:
    if with_7x is None:
        with_7x = with_6x
    events = [{"introduced": "0"}, {"fixed": "5.7.2"}]
    if with_6x:
        events += [{"introduced": "6.0.0"}, {"fixed": "6.3.1"}]
    if with_7x:
        events += [{"introduced": "7.0.0"}, {"fixed": "7.5.2"}]
    base = {
        "advisory_id": "CVE-2022-25883", "revision": revision, "title": "semver ReDoS",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "exploit_status": "poc",
        "published_at": 1688000000.0,
        "affected": [{
            "ecosystem": "npm", "package": "semver",
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }],
    }
    base.update(over)
    return base


def django_advisory(**over) -> dict:
    base = {
        "advisory_id": "CVE-2022-28346", "revision": 1, "title": "Django SQL 注入",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "exploit_status": "weaponized",
        "published_at": 1650000000.0,
        "affected": [{
            "ecosystem": "pypi", "package": "Django",
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "2.2"}, {"fixed": "2.2.28"},
                    {"introduced": "3.2"}, {"fixed": "3.2.13"},
                    {"introduced": "4.0"}, {"fixed": "4.0.4"},
                ],
            }],
        }],
    }
    base.update(over)
    return base


def scan_payload(asset_id: str = "svc:checkout", scan_id: str = "scan-1",
                 scanned_at: float = BASE_NOW - 100.0, components=None, **over) -> dict:
    if components is None:
        components = [{"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}]
    base = {"scan_id": scan_id, "asset_id": asset_id, "scanner": "trivy", "scanned_at": scanned_at, "components": components}
    base.update(over)
    return base


def post_asset(client, token: str, asset_id: str = "svc:checkout", **over):
    return client.post("/api/assets", headers=auth(token), json=asset_payload(asset_id, **over))


def post_advisory(client, token: str, payload: dict):
    return client.post("/api/advisories", headers=auth(token), json=payload)


def post_scan(client, token: str, payload: dict):
    return client.post("/api/scans", headers=auth(token), json=payload)


def tick(client, token: str, max_jobs: int = 100):
    return client.post("/api/jobs/tick", headers=auth(token), json={"max_jobs": max_jobs})


def make_key(ctx, name: str, scopes: list[str], now: float | None = None, capacity: float = 100000.0,
             refill: float = 100000.0) -> str:
    from cuirass.auth import create_key

    with ctx.db.write() as conn:
        created = create_key(conn, "test", name, scopes, BASE_NOW if now is None else now, capacity, refill)
    return created["token"]


def seed_basic(client, token: str) -> dict:
    """资产 + lodash 公告 + 扫描：得到一条 P0 发现（checkout / lodash 4.17.15）。"""
    r = post_asset(client, token)
    assert r.status_code == 201, r.text
    r = post_advisory(client, token, lodash_advisory())
    assert r.status_code == 200, r.text
    r = post_scan(client, token, scan_payload())
    assert r.status_code == 201, r.text
    findings = client.get("/api/findings", headers=auth(token)).json()["items"]
    assert len(findings) == 1
    return findings[0]


def dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)
