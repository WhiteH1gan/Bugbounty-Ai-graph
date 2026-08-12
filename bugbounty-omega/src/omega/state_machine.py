from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

import yaml


class StateMachine:
    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self._config = config or {}
        self.states = self._config.get("states", {})
        self.allowed = self._config.get("allowed_transitions", {})
        self.unexpected = self._config.get("unexpected_transitions", [])

    @classmethod
    def from_file(cls, path: str) -> "StateMachine":
        with open(path, "r", encoding="utf-8") as fh:
            config = yaml.safe_load(fh) or {}
        return cls(config)

    def is_allowed(self, from_state: str, to_state: str) -> bool:
        return to_state in self.allowed.get(from_state, [])

    def check(
        self, from_state: str, to_state: str, context: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, str]:
        for rule in self.unexpected:
            if rule.get("from") == from_state and rule.get("to") == to_state:
                if _context_applies(rule.get("context"), context):
                    return False, rule.get("label", "unexpected_transition")
        if self.is_allowed(from_state, to_state):
            return True, "allowed"
        return False, "unexpected_transition"

    def unexpected_candidates(self) -> List[Dict[str, Any]]:
        return list(self.unexpected)

    def path_labels(self, path: List[str]) -> List[Tuple[str, str, str]]:
        labels = []
        for current, nxt in zip(path, path[1:]):
            allowed, label = self.check(current, nxt)
            labels.append((current, nxt, label))
        return labels


def _context_applies(
    rule_context: Optional[Dict[str, Any]], context: Optional[Dict[str, Any]]
) -> bool:
    if not rule_context:
        return True
    if context is None:
        return True
    for key, allowed in rule_context.items():
        actual = context.get(key)
        if actual is None:
            continue
        if isinstance(allowed, list):
            if actual not in allowed:
                return False
        elif actual != allowed:
            return False
    return True
