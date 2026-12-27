"""CVSS 3.1 基础评分（纯函数，依据 FIRST CVSS v3.1 规范附录 A 的 Roundup 实现）。

只计算 Base Score（不涉及 Temporal / Environmental）。公告提供 cvss_vector 时由服务端计算，
不接受客户端直接上报分数，避免「分数与向量不一致」的脏数据。
"""

from __future__ import annotations

import math

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    pass


def _roundup(value: float) -> float:
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_from_score(score: float) -> str:
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def parse_vector(vector: str) -> dict[str, str]:
    if not isinstance(vector, str):
        raise CvssError("cvss_vector_must_be_string")
    raw = vector.strip()
    if not raw.startswith("CVSS:3.1/"):
        raise CvssError("cvss_vector_must_start_with_CVSS:3.1/")
    parts = {}
    for seg in raw[len("CVSS:3.1/"):].split("/"):
        if ":" not in seg:
            raise CvssError(f"malformed_metric:{seg}")
        k, v = seg.split(":", 1)
        if k in parts:
            raise CvssError(f"duplicate_metric:{k}")
        parts[k] = v
    for k in REQUIRED:
        if k not in parts:
            raise CvssError(f"missing_metric:{k}")
    for k, v in parts.items():
        if k == "S":
            if v not in ("U", "C"):
                raise CvssError("invalid_S")
            continue
        if k not in WEIGHTS or v not in WEIGHTS[k]:
            raise CvssError(f"invalid_{k}")
    extra = set(parts) - set(REQUIRED)
    if extra:
        raise CvssError(f"unexpected_metric:{sorted(extra)[0]}")
    return parts


def base_score(vector: str) -> float:
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - WEIGHTS["C"][m["C"]]) * (1 - WEIGHTS["I"][m["I"]]) * (1 - WEIGHTS["A"][m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = PR_CHANGED[m["PR"]] if changed else WEIGHTS["PR"][m["PR"]]
    exploitability = 8.22 * WEIGHTS["AV"][m["AV"]] * WEIGHTS["AC"][m["AC"]] * pr * WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def score_and_severity(vector: str) -> tuple[float, str]:
    score = base_score(vector)
    return score, severity_from_score(score)
