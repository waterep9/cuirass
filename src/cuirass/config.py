"""运行配置：全部来自环境变量，附默认值（便于本地、容器与测试统一）。"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass
class Config:
    db_path: str = "data/cuirass.db"
    worker_enabled: bool = True
    worker_interval: float = 0.25
    sweep_interval: float = 60.0
    lease_seconds: float = 30.0
    job_backoff: float = 2.0
    job_max_attempts: int = 5
    max_attempts_cap: float = 3600.0
    rate_capacity: float = 1200.0
    rate_refill: float = 600.0
    body_limit: int = 2 * 1024 * 1024
    max_components: int = 5000

    @classmethod
    def from_env(cls, db_path: str | None = None) -> "Config":
        cfg = cls(
            db_path=db_path or os.environ.get("CUIRASS_DB", "data/cuirass.db"),
            worker_enabled=os.environ.get("CUIRASS_WORKER", "1") not in ("0", "false", "False", ""),
            worker_interval=_env_float("CUIRASS_WORKER_INTERVAL", 0.25),
            sweep_interval=_env_float("CUIRASS_SWEEP_INTERVAL", 60.0),
            lease_seconds=_env_float("CUIRASS_LEASE_SECONDS", 30.0),
            job_backoff=_env_float("CUIRASS_JOB_BACKOFF", 2.0),
            job_max_attempts=_env_int("CUIRASS_JOB_MAX_ATTEMPTS", 5),
            rate_capacity=_env_float("CUIRASS_RATE_CAPACITY", 1200.0),
            rate_refill=_env_float("CUIRASS_RATE_REFILL", 600.0),
            body_limit=_env_int("CUIRASS_BODY_LIMIT", 2 * 1024 * 1024),
            max_components=_env_int("CUIRASS_MAX_COMPONENTS", 5000),
        )
        if cfg.worker_interval < 0.02:
            cfg.worker_interval = 0.02
        if cfg.sweep_interval < 1.0:
            cfg.sweep_interval = 1.0
        if cfg.lease_seconds < 1.0:
            cfg.lease_seconds = 1.0
        if cfg.job_backoff < 0.0:
            cfg.job_backoff = 0.0
        if cfg.job_max_attempts < 1:
            cfg.job_max_attempts = 1
        return cfg
