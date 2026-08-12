from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..models import StateNode, TransitionRecord
from ..state_machine import StateMachine
from .base import Graph, Node


class StateGraph(Graph):
    def __init__(self, machine: StateMachine) -> None:
        super().__init__("state")
        self.machine = machine
        self._transitions: List[TransitionRecord] = []

    def set_state(
        self,
        entity: str,
        state: str,
        timestamp: Optional[float] = None,
        **props: Any
    ) -> Node:
        node = self.add_node("state", "%s:%s" % (entity, state), **props)
        self.add_node("asset", entity)
        self.add_edge("has_state", self.get_node("asset", entity), node)
        self.add_node("state", state)
        return node

    def transition(
        self,
        entity: str,
        from_state: str,
        to_state: str,
        timestamp: Optional[float] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> TransitionRecord:
        allowed, label = self.machine.check(from_state, to_state, context)
        record = TransitionRecord(
            entity=entity,
            from_state=from_state,
            to_state=to_state,
            allowed=allowed,
            label=label,
            timestamp=timestamp,
        )
        self._transitions.append(record)
        frm = self.add_node("state", "%s:%s" % (entity, from_state))
        to = self.add_node("state", "%s:%s" % (entity, to_state))
        self.add_edge(
            "transitions_to",
            frm,
            to,
            allowed=allowed,
            label=label,
            timestamp=timestamp,
        )
        return record

    def transitions_for(self, entity: str) -> List[TransitionRecord]:
        return [t for t in self._transitions if t.entity == entity]

    def unexpected_transitions(self) -> List[TransitionRecord]:
        return [t for t in self._transitions if not t.allowed]

    def state_path(self, entity: str) -> List[str]:
        seen = []
        for t in self._transitions:
            if t.entity == entity and t.from_state not in seen:
                seen.append(t.from_state)
            if t.entity == entity:
                seen.append(t.to_state)
        return seen
