from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Dict, List, Optional


class HypothesisStatus(str, Enum):
    UNKNOWN = "unknown"
    HYPOTHESIZED = "hypothesized"
    SUPPORTED = "supported"
    VERIFIED = "verified"
    REPORTED = "reported"
    DISPROVEN = "disproven"


class EvidenceLevel(IntEnum):
    NONE = 0
    METADATA = 1
    STATIC_INDICATOR = 2
    BEHAVIORAL_SIGNAL = 3
    REPRODUCIBLE = 4
    IMPACT = 5

    def to_name(self) -> str:
        return "E%d" % int(self)


class CapabilityAction(str, Enum):
    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"
    RECONFIGURE = "reconfigure"
    EXFILTRATE = "exfiltrate"
    DELEGATE = "delegate"
    IMPERSONATE = "impersonate"
    OTHER = "other"


@dataclass
class Evidence:
    id: str
    level: EvidenceLevel
    kind: str
    detail: Dict[str, Any] = field(default_factory=dict)
    provenance: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "level": self.level.to_name(),
            "kind": self.kind,
            "detail": self.detail,
            "provenance": self.provenance,
        }


@dataclass
class Hypothesis:
    id: str
    klass: str
    primitive: str
    status: HypothesisStatus = HypothesisStatus.UNKNOWN
    prior: float = 0.01
    supporting: List[Evidence] = field(default_factory=list)
    contradicting: List[Evidence] = field(default_factory=list)
    unknowns: List[str] = field(default_factory=list)
    provenance: List[str] = field(default_factory=list)
    preconditions: List[str] = field(default_factory=list)
    family: str = ""

    def add_support(self, evidence: Evidence) -> None:
        self.supporting.append(evidence)

    def add_contradiction(self, evidence: Evidence) -> None:
        self.contradicting.append(evidence)

    def best_evidence_level(self) -> EvidenceLevel:
        levels = [e.level for e in self.supporting]
        return max(levels) if levels else EvidenceLevel.NONE

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "class": self.klass,
            "primitive": self.primitive,
            "status": self.status.value,
            "prior": self.prior,
            "confidence": round(self.confidence(), 3),
            "evidence": {
                "supporting": [e.as_dict() for e in self.supporting],
                "contradicting": [e.as_dict() for e in self.contradicting],
            },
            "unknowns": self.unknowns,
            "provenance": self.provenance,
            "family": self.family,
        }

    def confidence(self) -> float:
        support = sum(_evidence_weight(e) for e in self.supporting)
        contra = sum(_evidence_weight(e) for e in self.contradicting)
        unknown_penalty = 0.0
        if self.unknowns:
            unknown_penalty = min(0.15, 0.05 * len(self.unknowns))
        value = self.prior + support - contra - unknown_penalty
        return max(0.0, min(0.95, value))


def _evidence_weight(evidence: Evidence) -> float:
    return (int(evidence.level) / 5) * 0.25


@dataclass
class FlowNode:
    kind: str
    class_name: str = ""
    api: str = ""
    type: str = ""
    controllability: str = "unknown"
    transformations: List[str] = field(default_factory=list)
    params: Dict[str, Any] = field(default_factory=dict)
    state: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "class": self.class_name,
            "api": self.api,
            "type": self.type,
            "controllability": self.controllability,
            "transformations": self.transformations,
            "params": self.params,
            "state": self.state,
        }


@dataclass
class DataFlow:
    id: str
    source: FlowNode
    sink: FlowNode
    parser: Optional[FlowNode] = None
    context: Optional[FlowNode] = None
    security: Dict[str, Any] = field(default_factory=dict)
    boundary: Optional[str] = None
    temporal: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source.as_dict(),
            "parser": self.parser.as_dict() if self.parser else {},
            "context": self.context.as_dict() if self.context else {},
            "sink": self.sink.as_dict(),
            "security": self.security,
            "boundary": self.boundary or "",
            "temporal": self.temporal,
        }


@dataclass
class Capability:
    id: str
    action: CapabilityAction
    resource: str
    conditions: List[str] = field(default_factory=list)
    granted_by: str = ""
    authorization: str = "unknown"
    sensitivity: str = "unknown"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action.value,
            "resource": self.resource,
            "conditions": self.conditions,
            "granted_by": self.granted_by,
            "authorization": self.authorization,
            "sensitivity": self.sensitivity,
        }


@dataclass
class StateNode:
    entity: str
    state: str
    timestamp: Optional[float] = None
    props: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "entity": self.entity,
            "state": self.state,
            "timestamp": self.timestamp,
            "props": self.props,
        }


@dataclass
class TransitionRecord:
    entity: str
    from_state: str
    to_state: str
    allowed: bool
    label: str
    timestamp: Optional[float] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "entity": self.entity,
            "transition": {
                "from": self.from_state,
                "to": self.to_state,
                "allowed": self.allowed,
                "label": self.label,
            },
            "timestamp": self.timestamp,
        }


@dataclass
class Finding:
    id: str
    version: str = "1.0"
    target: Dict[str, Any] = field(default_factory=dict)
    hypothesis: Dict[str, Any] = field(default_factory=dict)
    flow: Dict[str, Any] = field(default_factory=dict)
    security: Dict[str, Any] = field(default_factory=dict)
    temporal: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)
    assessment: Dict[str, Any] = field(default_factory=dict)
    taxonomy: Dict[str, Any] = field(default_factory=dict)
    remediation: Dict[str, Any] = field(default_factory=dict)
    status: str = HypothesisStatus.HYPOTHESIZED.value

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "target": self.target,
            "hypothesis": self.hypothesis,
            "flow": self.flow,
            "security": self.security,
            "temporal": self.temporal,
            "evidence": self.evidence,
            "assessment": self.assessment,
            "taxonomy": self.taxonomy,
            "remediation": self.remediation,
            "status": self.status,
        }
