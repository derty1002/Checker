"""Detection rules, scoring and verdict layer."""

from .rules import Evidence, FAMILIES, FAMILY_WEIGHTS, collect_evidence
from .scoring import ScoreResult, compute_score
from .verdict import CLEAN, MATCH, SUSPICIOUS, UNKNOWN, decide

__all__ = [
    "Evidence",
    "FAMILIES",
    "FAMILY_WEIGHTS",
    "collect_evidence",
    "ScoreResult",
    "compute_score",
    "CLEAN",
    "MATCH",
    "SUSPICIOUS",
    "UNKNOWN",
    "decide",
]
