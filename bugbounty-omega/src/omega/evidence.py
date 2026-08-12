from __future__ import annotations

from typing import Dict, List, Optional

from .models import Evidence, EvidenceLevel, Hypothesis


def best_level(evidences: List[Evidence]) -> EvidenceLevel:
    levels = [e.level for e in evidences]
    return max(levels) if levels else EvidenceLevel.NONE


def upgrade(level: EvidenceLevel) -> EvidenceLevel:
    return EvidenceLevel(min(int(level) + 1, int(EvidenceLevel.IMPACT)))


def level_from_signal(kind: str) -> EvidenceLevel:
    mapping = {
        "metadata": EvidenceLevel.METADATA,
        "static_indicator": EvidenceLevel.STATIC_INDICATOR,
        "behavioral_signal": EvidenceLevel.BEHAVIORAL_SIGNAL,
        "reproduction": EvidenceLevel.REPRODUCIBLE,
        "impact": EvidenceLevel.IMPACT,
    }
    return mapping.get(kind, EvidenceLevel.NONE)


def grade_hypothesis(h: Hypothesis) -> Dict[str, object]:
    level = h.best_evidence_level()
    status = h.status
    if h.contradicting and int(best_level(h.contradicting)) >= int(level):
        status = "disproven"
    elif int(level) >= int(EvidenceLevel.REPRODUCIBLE):
        status = "verified"
    elif int(level) >= int(EvidenceLevel.BEHAVIORAL_SIGNAL):
        status = "supported"
    elif int(level) >= int(EvidenceLevel.STATIC_INDICATOR) or h.confidence() > 0.2:
        status = "hypothesized"
    elif h.supporting:
        status = "hypothesized"
    return {
        "level": level.to_name(),
        "status": status,
        "confidence": round(h.confidence(), 3),
    }
