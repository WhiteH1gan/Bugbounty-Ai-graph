from __future__ import annotations

import fnmatch
from typing import Any, Dict, List, Optional

import yaml

from .models import DataFlow, EvidenceLevel


class Rule:
    def __init__(self, data: Dict[str, Any]) -> None:
        self.data = data
        self.id: str = data.get("id", "")
        self.family: str = data.get("family", "")
        self.primitive: str = data.get("primitive", "")
        self.when: Dict[str, Any] = data.get("when") or data.get("on") or {}
        self.unknowns: List[str] = data.get("unknowns", [])
        promote = data.get("promote", {})
        self.promote_status: str = promote.get("status", "hypothesized")
        level = promote.get("evidence_level", "E2")
        self.promote_level: EvidenceLevel = _parse_level(level)

    def match(self, flow: DataFlow) -> bool:
        target = {"flow": flow.as_dict()}
        for path, pattern in self.when.items():
            value = _resolve(target, path)
            if not _predicate(value, pattern):
                return False
        return True


def _parse_level(level: str) -> EvidenceLevel:
    mapping = {
        "E0": EvidenceLevel.NONE,
        "E1": EvidenceLevel.METADATA,
        "E2": EvidenceLevel.STATIC_INDICATOR,
        "E3": EvidenceLevel.BEHAVIORAL_SIGNAL,
        "E4": EvidenceLevel.REPRODUCIBLE,
        "E5": EvidenceLevel.IMPACT,
    }
    return mapping.get(str(level).upper(), EvidenceLevel.STATIC_INDICATOR)


def _resolve(target: Dict[str, Any], path: str) -> Any:
    current: Any = target
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


def _predicate(value: Any, pattern: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, list):
        return any(_predicate(item, pattern) for item in value)
    if isinstance(pattern, dict):
        return all(_predicate(value, sub) for sub in pattern.values())
    if isinstance(pattern, (int, float)):
        try:
            return float(value) == float(pattern)
        except (TypeError, ValueError):
            return False
    return _match_string(str(value), str(pattern))


def _match_string(value: str, pattern: str) -> bool:
    pattern = pattern.strip()
    if pattern == "*":
        return bool(value)
    if pattern.startswith(">"):
        return _numeric_compare(value, pattern[1:], "gt")
    if pattern.startswith("<"):
        return _numeric_compare(value, pattern[1:], "lt")
    alternatives = [alt.strip() for alt in pattern.split("|")]
    for alt in alternatives:
        if not alt:
            continue
        if "*" in alt or "?" in alt:
            if fnmatch.fnmatch(value, alt):
                return True
        elif value == alt:
            return True
    return False


def _numeric_compare(value: str, threshold: str, op: str) -> bool:
    try:
        number = float(value)
        bound = float(threshold)
    except (TypeError, ValueError):
        return False
    if op == "gt":
        return number > bound
    return number < bound


def load_rules(source: str) -> List[Rule]:
    if source.endswith(".yaml") or source.endswith(".yml"):
        with open(source, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    else:
        data = yaml.safe_load(source)
    if data is None:
        return []
    items = data if isinstance(data, list) else data.get("rules", [])
    return [Rule(item) for item in items]
