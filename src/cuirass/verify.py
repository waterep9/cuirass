"""一致性巡检（verify）：审计哈希链 + 领域不变量。fail-closed：任一检查不过即 ok=false。"""

from __future__ import annotations

from .audit import verify_chain
from .overlay import exception_matches_finding


def verify_all(conn, now: float) -> dict:
    checks: list[dict] = []

    def add(name: str, violations, detail: str = "") -> None:
        n = len(violations) if isinstance(violations, list) else int(violations)
        entry = {"name": name, "ok": n == 0, "violations": n}
        if detail:
            entry["detail"] = detail
        if isinstance(violations, list) and violations:
            entry["sample"] = violations[:5]
        checks.append(entry)

    chain = verify_chain(conn)
    checks.append({"name": "audit_chain", "ok": bool(chain["ok"]), "checked": chain["checked"],
                   "broken_at": chain["broken_at"]})

    rows = conn.execute(
        """SELECT f.finding_id FROM findings f JOIN assets a ON a.asset_id = f.asset_id
           WHERE f.state='open' AND a.state != 'active' LIMIT 20"""
    ).fetchall()
    add("open_findings_on_active_assets", [r["finding_id"] for r in rows])

    rows = conn.execute(
        """SELECT f.finding_id FROM findings f
           LEFT JOIN components c ON c.asset_id=f.asset_id AND c.ecosystem=f.ecosystem
                AND c.package=f.package AND c.path=f.path
           WHERE f.state='open' AND c.asset_id IS NULL LIMIT 20"""
    ).fetchall()
    add("open_findings_have_component", [r["finding_id"] for r in rows])

    rows = conn.execute(
        """SELECT f.finding_id FROM findings f JOIN advisories a ON a.advisory_id = f.advisory_id
           WHERE f.state='open' AND a.withdrawn = 1 LIMIT 20"""
    ).fetchall()
    add("open_findings_have_active_advisory", [r["finding_id"] for r in rows])

    rows = conn.execute(
        """SELECT f.finding_id FROM findings f
           LEFT JOIN sla_policies p ON p.version = f.sla_policy_version
           WHERE f.state='open' AND (f.sla_due_at IS NULL OR p.version IS NULL) LIMIT 20"""
    ).fetchall()
    add("open_findings_have_sla", [r["finding_id"] for r in rows])

    rows = conn.execute(
        """SELECT e.exception_id FROM exceptions e LEFT JOIN findings f ON f.finding_id = e.finding_id
           WHERE e.scope_type='finding' AND (f.finding_id IS NULL OR f.advisory_id != e.advisory_id) LIMIT 20"""
    ).fetchall()
    add("finding_exceptions_reference_consistent", [r["exception_id"] for r in rows])

    # 同一条 open 发现不得同时被多条生效例外覆盖
    active = [dict(r) for r in conn.execute(
        "SELECT * FROM exceptions WHERE status='approved' AND expires_at > ?", (float(now),)
    ).fetchall()]
    open_findings = [dict(r) for r in conn.execute(
        "SELECT finding_id, asset_id, advisory_id, state FROM findings WHERE state='open'"
    ).fetchall()]
    assets = {r["asset_id"]: dict(r) for r in conn.execute("SELECT asset_id, owner_team, environment FROM assets").fetchall()}
    overlap: list[str] = []
    for f in open_findings:
        covering = [e["exception_id"] for e in active if exception_matches_finding(e, f, assets.get(f["asset_id"]))]
        if len(covering) > 1:
            overlap.append(f"{f['finding_id']} covered by {sorted(covering)}")
    add("single_active_exception_per_finding", overlap)

    bad_jobs = conn.execute(
        "SELECT job_id, status, attempts, max_attempts FROM jobs WHERE status IN ('queued','leased','dead') AND attempts > max_attempts"
    ).fetchall()
    add("jobs_attempts_within_bounds", [r["job_id"] for r in bad_jobs])

    ok = all(c["ok"] for c in checks)
    summary = {
        "findings": conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"],
        "open_findings": len(open_findings),
        "assets": conn.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"],
        "audit_rows": chain["checked"],
    }
    return {"ok": ok, "generated_at": float(now), "summary": summary, "checks": checks}
