"""进程内指标注册表 + 自实现 Prometheus 文本渲染（不依赖 prometheus_client）。"""

from __future__ import annotations

import threading
from collections import defaultdict

COUNTER_PREFIXES = (
    "cuirass_http_requests_total",
    "cuirass_scans_ingested_total",
    "cuirass_scan_components_total",
    "cuirass_advisories_upserted_total",
    "cuirass_findings_opened_total",
    "cuirass_findings_reopened_total",
    "cuirass_findings_fixed_total",
    "cuirass_findings_closed_total",
    "cuirass_match_evaluations_total",
    "cuirass_exceptions_requested_total",
    "cuirass_exceptions_approved_total",
    "cuirass_exceptions_rejected_total",
    "cuirass_exceptions_revoked_total",
    "cuirass_exceptions_expired_total",
    "cuirass_jobs_processed_total",
    "cuirass_jobs_failed_total",
    "cuirass_jobs_dead_total",
    "cuirass_idempotent_replays_total",
    "cuirass_rate_limited_total",
)


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, float] = defaultdict(float)

    def inc(self, name: str, amount: float = 1.0) -> None:
        with self._lock:
            self._counters[name] += float(amount)

    def get(self, name: str) -> float:
        with self._lock:
            return self._counters.get(name, 0.0)

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return dict(self._counters)

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()


def _fmt(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.6f}".rstrip("0").rstrip(".")


def render(metrics: Metrics, gauges: dict[str, float]) -> str:
    lines: list[str] = []
    snap = metrics.snapshot()
    for name in sorted(snap):
        if not name.startswith("cuirass_"):
            continue
        kind = "counter" if name.endswith("_total") else "gauge"
        lines.append(f"# TYPE {name} {kind}")
        lines.append(f"{name} {_fmt(snap[name])}")
    for name in sorted(gauges):
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name} {_fmt(float(gauges[name]))}")
    return "\n".join(lines) + "\n"
