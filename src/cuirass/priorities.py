"""风险优先级与 SLA 策略（纯函数）。

优先级不是「CVSS 分数分档」那么简单：同一个 9.8 分的漏洞，在暴露于公网、承载核心交易的生产资产上
和在开发环境低敏感资产上，处置时限完全不同。本模块给出确定性、可解释、可单测的加权公式：

    base   = cvss_score * 10                （无向量时回落到等级中位分）
    risk   = min(100, base × f_exploit × f_criticality × f_exposure × f_env)

  f_exploit:      none 1.00 / poc 1.10 / weaponized 1.25 / kev 1.40
  f_criticality:  low 0.85 / medium 1.00 / high 1.20 / critical 1.40
  f_exposure:     internal 1.00 / internet_exposed 1.15
  f_env:          dev 0.70 / staging 0.85 / prod 1.00

分档：P0 >= 90 / P1 >= 70 / P2 >= 45 / P3 < 45。
SLA 由版本化的策略给出（小时），发现开启/重开时钉住 sla_policy_version；
优先级上升（分档更紧急）时只收紧截止时间：new_due = min(old_due, now + hours(new_band))；
优先级下降时截止时间保持不变（不因降级而放宽，防止通过改资产标签规避 SLA）。
"""

from __future__ import annotations

SEVERITY_SCORE = {"none": 0.0, "low": 3.0, "medium": 5.5, "high": 8.0, "critical": 9.5}
EXPLOIT_FACTORS = {"none": 1.0, "poc": 1.10, "weaponized": 1.25, "kev": 1.40}
CRITICALITY_FACTORS = {"low": 0.85, "medium": 1.0, "high": 1.20, "critical": 1.40}
ENV_FACTORS = {"dev": 0.70, "staging": 0.85, "prod": 1.0}
BANDS = ("P0", "P1", "P2", "P3")
BAND_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
EXPLOIT_LEVELS = ("none", "poc", "weaponized", "kev")
CRITICALITY_LEVELS = ("low", "medium", "high", "critical")
ENVIRONMENTS = ("prod", "staging", "dev")
ASSET_KINDS = ("service", "repo", "image", "host")

DEFAULT_SLA_POLICY = {
    "bands": {
        "P0": {"hours": 72},
        "P1": {"hours": 168},
        "P2": {"hours": 720},
        "P3": {"hours": 2160},
    },
    "exception_max_days": {"P0": 14, "P1": 30, "P2": 90, "P3": 180},
}
MAX_SLA_HOURS = 24 * 365
MAX_EXCEPTION_DAYS = 365


def band_for_score(risk: float) -> str:
    if risk >= 90:
        return "P0"
    if risk >= 70:
        return "P1"
    if risk >= 45:
        return "P2"
    return "P3"


def compute_priority(
    cvss_score: float | None,
    severity: str,
    exploit_status: str,
    criticality: str,
    environment: str,
    internet_exposed: bool,
) -> tuple[float, str]:
    base_score = cvss_score if cvss_score is not None else SEVERITY_SCORE.get(severity, 5.5)
    raw = (
        base_score
        * 10.0
        * EXPLOIT_FACTORS.get(exploit_status, 1.0)
        * CRITICALITY_FACTORS.get(criticality, 1.0)
        * (1.15 if internet_exposed else 1.0)
        * ENV_FACTORS.get(environment, 1.0)
    )
    risk = round(min(100.0, max(0.0, raw)), 2)
    return risk, band_for_score(risk)


def validate_sla_policy(config: object) -> dict:
    """严格校验 SLA 策略配置；失败抛 ValueError（API 层映射 422）。"""
    if not isinstance(config, dict):
        raise ValueError("policy_must_be_object")
    unknown = set(config) - {"bands", "exception_max_days"}
    if unknown:
        raise ValueError(f"unknown_policy_keys:{sorted(unknown)[0]}")
    bands = config.get("bands")
    exception_days = config.get("exception_max_days")
    if not isinstance(bands, dict) or not isinstance(exception_days, dict):
        raise ValueError("bands_and_exception_max_days_required")
    if set(bands) != set(BANDS) or set(exception_days) != set(BANDS):
        raise ValueError("must_define_all_bands_P0_to_P3")
    clean_bands = {}
    for b in BANDS:
        item = bands[b]
        if not isinstance(item, dict) or set(item) != {"hours"}:
            raise ValueError(f"band_{b}_must_have_exactly_hours")
        hours = item["hours"]
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= MAX_SLA_HOURS:
            raise ValueError(f"band_{b}_hours_out_of_range")
        clean_bands[b] = {"hours": hours}
    clean_days = {}
    for b in BANDS:
        days = exception_days[b]
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_EXCEPTION_DAYS:
            raise ValueError(f"exception_max_days_{b}_out_of_range")
        clean_days[b] = days
    # 高优先级时限不得比低优先级更宽松
    order = [clean_bands[b]["hours"] for b in BANDS]
    if order != sorted(order):
        raise ValueError("sla_hours_must_be_non_decreasing_from_P0_to_P3")
    return {"bands": clean_bands, "exception_max_days": clean_days}


def path_invariant_ok(config: dict) -> bool:
    try:
        validate_sla_policy(config)
        return True
    except ValueError:
        return False
