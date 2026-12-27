"""API 请求模型（pydantic v2，extra=forbid 严格拒绝未知字段）。"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator


def _parse_ts(v: Any) -> float:
    if isinstance(v, bool):
        raise ValueError("timestamp 必须是 epoch 秒或 ISO-8601 字符串")
    if isinstance(v, (int, float)):
        ts = float(v)
    elif isinstance(v, str):
        s = v.strip()
        try:
            ts = float(s)
        except ValueError:
            try:
                dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("timestamp 无法解析") from exc
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.timestamp()
    else:
        raise ValueError("timestamp 必须是 epoch 秒或 ISO-8601 字符串")
    if not math.isfinite(ts) or ts < 0 or ts > 4102444800:
        raise ValueError("timestamp 超出合理范围 (1970..2100)")
    return ts


Epoch = Annotated[float, BeforeValidator(_parse_ts)]
AssetId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9:._-]{2,63}$")]
AdvisoryId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9:._-]{3,79}$")]
TeamName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")]
Kind = Literal["service", "repo", "image", "host"]
Criticality = Literal["low", "medium", "high", "critical"]
Environment = Literal["prod", "staging", "dev"]
Severity = Literal["low", "medium", "high", "critical"]
ExploitStatus = Literal["none", "poc", "weaponized", "kev"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _clean_tags(v: dict[str, str]) -> dict[str, str]:
    if len(v) > 32:
        raise ValueError("tags 最多 32 个键")
    for k, val in v.items():
        if not isinstance(k, str) or not k or len(k) > 40:
            raise ValueError("tag 键长度必须为 1..40")
        if not isinstance(val, str) or len(val) > 120:
            raise ValueError("tag 值最长 120 字符")
    return v


class AssetCreate(_Strict):
    asset_id: AssetId
    kind: Kind
    name: Annotated[str, Field(min_length=1, max_length=120)]
    owner_team: TeamName
    criticality: Criticality
    environment: Environment
    internet_exposed: bool = False
    tags: dict[str, str] = Field(default_factory=dict)

    @field_validator("tags")
    @classmethod
    def _tags(cls, v: dict[str, str]) -> dict[str, str]:
        return _clean_tags(v)


class AssetUpdate(_Strict):
    name: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    owner_team: TeamName | None = None
    criticality: Criticality | None = None
    environment: Environment | None = None
    internet_exposed: bool | None = None
    tags: dict[str, str] | None = None
    revision: Annotated[int, Field(ge=1)] | None = None

    @field_validator("tags")
    @classmethod
    def _tags(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        return None if v is None else _clean_tags(v)


class ComponentIn(_Strict):
    ecosystem: Annotated[str, Field(min_length=1, max_length=32)]
    package: Annotated[str, Field(min_length=1, max_length=200)]
    version: Annotated[str, Field(min_length=1, max_length=128)]
    path: Annotated[str, Field(max_length=300)] = ""
    direct: bool = True
    purl: Annotated[str, Field(max_length=300)] | None = None


class ScanCreate(_Strict):
    scan_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9:._-]{1,79}$")]
    asset_id: AssetId
    scanner: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{1,63}$")]
    scanned_at: Epoch
    components: list[ComponentIn] = Field(default_factory=list, max_length=10000)


class RangeIn(_Strict):
    type: Literal["ECOSYSTEM", "SEMVER"] = "ECOSYSTEM"
    events: list[dict[str, str]] = Field(default_factory=list, max_length=128)


class AffectedIn(_Strict):
    ecosystem: Annotated[str, Field(min_length=1, max_length=32)]
    package: Annotated[str, Field(min_length=1, max_length=200)]
    ranges: list[RangeIn] = Field(default_factory=list, max_length=64)
    versions: list[str] = Field(default_factory=list, max_length=500)


class AdvisoryIn(_Strict):
    advisory_id: AdvisoryId
    revision: Annotated[int, Field(ge=1, le=1_000_000)]
    title: Annotated[str, Field(min_length=1, max_length=200)]
    summary: Annotated[str, Field(max_length=2000)] = ""
    severity: Severity | None = None
    cvss_vector: Annotated[str, Field(max_length=200)] | None = None
    exploit_status: ExploitStatus = "none"
    published_at: Epoch
    modified_at: Epoch | None = None
    withdrawn: bool = False
    references: list[Annotated[str, Field(max_length=500)]] = Field(default_factory=list, max_length=20)
    affected: list[AffectedIn] = Field(default_factory=list, max_length=200)


class ExceptionCreate(_Strict):
    scope_type: Literal["finding", "advisory"]
    finding_id: Annotated[str, Field(max_length=64)] | None = None
    advisory_id: Annotated[str, Field(max_length=80)] | None = None
    asset_id: Annotated[str, Field(max_length=64)] | None = None
    owner_team: TeamName | None = None
    environment: Environment | None = None
    kind: Literal["risk_accepted", "false_positive", "mitigated"]
    justification: Annotated[str, Field(min_length=1, max_length=2000)]
    expires_at: Epoch


class DecisionIn(_Strict):
    note: Annotated[str, Field(max_length=500)] = ""


class TickIn(_Strict):
    max_jobs: Annotated[int, Field(ge=1, le=500)] = 50


class KeyCreate(_Strict):
    name: Annotated[str, Field(min_length=1, max_length=64)]
    scopes: list[str] = Field(min_length=1, max_length=16)
    rate_capacity: Annotated[float, Field(ge=1, le=1_000_000)] | None = None
    rate_refill: Annotated[float, Field(ge=0.01, le=1_000_000)] | None = None


class SlaPolicyIn(_Strict):
    bands: dict[str, Any]
    exception_max_days: dict[str, Any]
