from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..evidence import best_level
from ..models import Capability, CapabilityAction, EvidenceLevel, Hypothesis
from .base import Graph, Node
from .knowledge import KnowledgeGraph


@dataclass
class CapabilityChain:
    steps: List[str]
    resulting_capability: Optional[Capability] = None
    valid: Dict[str, bool] = field(default_factory=dict)
    impact: str = ""

    def is_valid(self) -> bool:
        return bool(self.valid.get("value"))

    def as_dict(self) -> Dict[str, Any]:
        return {
            "steps": self.steps,
            "resulting_capability": (
                self.resulting_capability.as_dict()
                if self.resulting_capability
                else None
            ),
            "valid": self.valid,
            "impact": self.impact,
        }


class AttackGraph(Graph):
    def __init__(self, knowledge: KnowledgeGraph) -> None:
        super().__init__("attack")
        self.knowledge = knowledge
        self._hypotheses: Dict[str, Hypothesis] = {}
        self._capabilities: Dict[str, Capability] = {}
        self._chains: List[CapabilityChain] = []
        self.in_scope_targets: set = set()
        self.context: str = "attacker_controlled_flow"

    def add_hypothesis(self, hypothesis: Hypothesis) -> Node:
        node = self.add_node(
            "hypothesis",
            hypothesis.id,
            klass=hypothesis.klass,
            primitive=hypothesis.primitive,
            status=hypothesis.status.value,
            target=hypothesis.provenance[0] if hypothesis.provenance else "",
        )
        self._hypotheses[hypothesis.id] = hypothesis
        return node

    def add_capability(self, capability: Capability) -> Node:
        node = self.add_node("capability", capability.id, **capability.as_dict())
        self._capabilities[capability.id] = capability
        return node

    def add_impact(self, impact_id: str, **props: Any) -> Node:
        return self.add_node("impact", impact_id, **props)

    def _evidence_sufficient(self, hypothesis: Hypothesis) -> bool:
        return int(best_level(hypothesis.supporting)) >= int(
            EvidenceLevel.STATIC_INDICATOR
        )

    def _in_scope(self, hypothesis: Hypothesis) -> bool:
        if not self.in_scope_targets:
            return True
        target = hypothesis.provenance[0] if hypothesis.provenance else ""
        return target in self.in_scope_targets

    def compose(self, left: Hypothesis, right: Hypothesis) -> bool:
        if left.id == right.id:
            return False
        if not self.knowledge.compatible(left.primitive, right.primitive, self.context):
            return False
        return self._evidence_sufficient(left) and self._evidence_sufficient(right)

    def build_chains(self, max_depth: int = 4) -> List[CapabilityChain]:
        self._chains = []
        ids = list(self._hypotheses)
        for start_id in ids:
            start = self._hypotheses[start_id]
            queue: List[List[Hypothesis]] = [[start]]
            while queue:
                chain = queue.pop(0)
                if len(chain) > 1:
                    self._emit_chain(chain)
                if len(chain) >= max_depth:
                    continue
                for candidate_id in ids:
                    candidate = self._hypotheses[candidate_id]
                    if candidate.id in [h.id for h in chain]:
                        continue
                    if self.compose(chain[-1], candidate):
                        queue.append(chain + [candidate])
        return self._chains

    def _emit_chain(self, chain: List[Hypothesis]) -> None:
        primitives = [h.primitive for h in chain]
        capability_data = self.knowledge.capability_for_primitives(
            primitives, self.context
        )
        reachable = True
        compatible = all(
            self.knowledge.compatible(a.primitive, b.primitive, self.context)
            for a, b in zip(chain, chain[1:])
        )
        scope_ok = all(self._in_scope(h) for h in chain)
        evidence_ok = all(self._evidence_sufficient(h) for h in chain)
        valid = (
            reachable
            and compatible
            and scope_ok
            and evidence_ok
            and capability_data is not None
        )
        capability = None
        if capability_data:
            capability = Capability(
                id=capability_data["id"],
                action=CapabilityAction.READ,
                resource=capability_data["resource"],
                conditions=[capability_data["context"]],
                granted_by=",".join(h.id for h in chain),
                authorization="unknown",
            )
            self.add_capability(capability)
            chain_node = self.add_node(
                "capability_chain",
                "chain:" + "->".join(h.id for h in chain),
                steps=[h.id for h in chain],
            )
            self.add_edge(
                "grants_capability", chain_node, self._capabilities[capability.id]
            )
        record = CapabilityChain(
            steps=[h.id for h in chain],
            resulting_capability=capability,
            valid={
                "reachable": reachable,
                "compatible": compatible,
                "authorized_scope": scope_ok,
                "evidence_sufficient": evidence_ok,
                "value": valid,
            },
        )
        self._chains.append(record)

    @property
    def chains(self) -> List[CapabilityChain]:
        return self._chains

    def chain_potential(self, primitive_id: str) -> int:
        count = 0
        for pair in self.knowledge.first_order_chains(self.context):
            if primitive_id in (pair["left"], pair["right"]):
                count += 1
        return count

    def stats(self) -> Dict[str, int]:
        stats = super().stats()
        stats["hypotheses"] = len(self._hypotheses)
        stats["capabilities"] = len(self._capabilities)
        stats["chains"] = len(self._chains)
        return stats
