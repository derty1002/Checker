"""Scoring: aggregate evidence families into a total score."""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import FAMILIES, FAMILY_WEIGHTS, Evidence


FAMILY_CAPS = {
    "loader_core": 5.0,
    "hotkey_core": 4.0,
    "handoff": 3.0,
    "hidden_island": 2.0,
    "structural": 2.5,
    "imports": 1.0,
    "signature": 1.0,
}


@dataclass
class ScoreResult:
    family_scores: dict[str, float] = field(
        default_factory=lambda: {family: 0.0 for family in FAMILIES}
    )
    weighted_scores: dict[str, float] = field(default_factory=dict)
    total: float = 0.0
    evidence: list[Evidence] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "family_scores": {k: round(v, 2) for k, v in self.family_scores.items()},
            "weighted_scores": {
                k: round(v, 2) for k, v in self.weighted_scores.items()
            },
            "total": round(self.total, 2),
            "evidence": [item.to_dict() for item in self.evidence],
        }


def compute_score(evidence: list[Evidence]) -> ScoreResult:
    result = ScoreResult(evidence=list(evidence))

    raw: dict[str, float] = {family: 0.0 for family in FAMILIES}
    for item in evidence:
        if item.family in raw:
            raw[item.family] += max(0.0, item.points)

    for family in FAMILIES:
        capped = min(FAMILY_CAPS.get(family, 5.0), raw[family])
        result.family_scores[family] = capped
        result.weighted_scores[family] = capped * FAMILY_WEIGHTS.get(family, 1.0)

    result.total = sum(result.weighted_scores.values())
    return result
