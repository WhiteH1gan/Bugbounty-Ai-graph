from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from .dsl import Rule, load_rules
from .evidence import EvidenceLevel
from .graphs.attack_graph import AttackGraph
from .graphs.knowledge import KnowledgeGraph
from .graphs.observation import ObservationGraph
from .graphs.state_graph import StateGraph
from .hypothesis import HypothesisEngine
from .models import DataFlow, Evidence, Finding, Hypothesis
from .state_machine import StateMachine

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
_ONTOLOGY_DIR = os.path.join(_ROOT, "ontology")
_RULES_PATH = os.path.join(_ROOT, "dsl", "rules.yaml")

_REMEDIATION: Dict[str, Dict[str, Any]] = {
    "xss": {
        "controls": ["output_encoding", "csp", "sanitizer", "context_aware_escaping"],
        "architectural_fix": "enforce auto-escaping templates",
    },
    "ssrf": {
        "controls": ["allowlist", "egress_filter", "no_raw_url_input"],
        "architectural_fix": "indirect reference to outbound targets",
    },
    "injection": {
        "controls": ["parameterized_queries", "input_validation"],
        "architectural_fix": "interpreters never receive raw input",
    },
    "idor": {
        "controls": ["authorization_check", "indirect_object_reference"],
        "architectural_fix": "capability-based access control",
    },
    "ai_execution": {
        "controls": ["tool_authorization", "prompt_sandboxing", "least_privilege_tools"],
        "architectural_fix": "isolated tool execution context",
    },
}


class Pipeline:
    def __init__(
        self,
        ontology_dir: Optional[str] = None,
        rules_path: Optional[str] = None,
        state_machine_path: Optional[str] = None,
    ) -> None:
        ontology_dir = ontology_dir or _ONTOLOGY_DIR
        rules_path = rules_path or _RULES_PATH
        state_machine_path = state_machine_path or os.path.join(
            ontology_dir, "state_machine.yaml"
        )
        self.knowledge = KnowledgeGraph()
        self.knowledge.load_ontology(ontology_dir)
        self.machine = StateMachine.from_file(state_machine_path)
        self.rules: List[Rule] = load_rules(rules_path)
        self._finding_sequence = 0

    def run(
        self,
        target: str,
        flows: List[DataFlow],
        scope: Optional[List[str]] = None,
        observations: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Finding]:
        scope = scope or [target]
        observation_graph = self._build_observation_graph(flows, observations)
        state_graph = StateGraph(self.machine)
        engine = HypothesisEngine()
        attack = AttackGraph(self.knowledge)
        attack.in_scope_targets = set(scope)

        for flow in flows:
            self._record_temporal(state_graph, flow, target)

        detections = self._detect(flows, engine, attack, target)
        self._collect_evidence(engine, observation_graph, detections)
        engine.evaluate_all()
        chains = attack.build_chains()
        chain_map = self._chain_map(chains)

        findings = []
        for hypothesis, rule, flow in detections:
            chains = [
                c
                for c in chain_map.get(hypothesis.id, [])
                if c.get("steps") and c["steps"][0] == hypothesis.id
            ]
            findings.append(
                self._build_finding(
                    hypothesis=hypothesis,
                    rule=rule,
                    target=target,
                    chains=chains,
                    flow=flow,
                )
            )
        return findings

    def _build_observation_graph(
        self, flows: List[DataFlow], observations: Optional[List[Dict[str, Any]]]
    ) -> ObservationGraph:
        graph = ObservationGraph()
        for flow in flows:
            graph.add_data_flow(flow)
        for obs in observations or []:
            reserved = {"id", "node_type", "signal", "provenance", "detail"}
            detail = dict(obs.get("detail", {}))
            detail.update({k: v for k, v in obs.items() if k not in reserved})
            graph.add_observation(
                obs.get("node_type", "observation"),
                obs.get("id", "obs"),
                obs.get("signal", "metadata"),
                obs.get("provenance", "collector"),
                **detail,
            )
        return graph

    def _record_temporal(
        self, state_graph: StateGraph, flow: DataFlow, target: str
    ) -> None:
        states = flow.temporal.get("states", [])
        if states:
            for current, nxt in zip(states, states[1:]):
                state_graph.transition(
                    target,
                    current,
                    nxt,
                    context=flow.context.as_dict() if flow.context else None,
                )

    def _detect(
        self,
        flows: List[DataFlow],
        engine: HypothesisEngine,
        attack: AttackGraph,
        target: str,
    ) -> List[tuple]:
        detections = []
        for flow in flows:
            for rule in self.rules:
                if not rule.match(flow):
                    continue
                hypothesis = engine.new(
                    klass=rule.family,
                    primitive=rule.primitive,
                    prior=0.1,
                    unknowns=rule.unknowns,
                    provenance=[target, flow.id, rule.id],
                    family=rule.family,
                    preconditions=self.knowledge.primitive(rule.primitive).get(
                        "preconditions", []
                    ),
                )
                static = Evidence(
                    id="E:%s:rule" % hypothesis.id,
                    level=rule.promote_level,
                    kind="static_indicator",
                    detail={"rule": rule.id, "flow": flow.id},
                    provenance=rule.id,
                )
                engine.observe(hypothesis, static)
                attack.add_hypothesis(hypothesis)
                detections.append((hypothesis, rule, flow))
        return detections

    def _collect_evidence(
        self,
        engine: HypothesisEngine,
        observation_graph: ObservationGraph,
        detections: List[tuple],
    ) -> None:
        for hypothesis, rule, flow in detections:
            for node in observation_graph.observations():
                family = node.props.get("family", "")
                if family and family != hypothesis.family:
                    continue
                level = EvidenceLevel(
                    {"behavioral_signal": 3, "reproduction": 4, "impact": 5}.get(
                        node.props.get("signal", ""), 1
                    )
                )
                evidence = Evidence(
                    id="E:%s:%s" % (hypothesis.id, node.node_id),
                    level=level,
                    kind=node.props.get("signal", "metadata"),
                    detail=dict(node.props),
                    provenance=node.props.get("provenance", ""),
                )
                if node.props.get("contradiction"):
                    engine.observe(hypothesis, evidence, supportive=False)
                else:
                    engine.observe(hypothesis, evidence)

    def _chain_map(self, chains) -> Dict[str, List[Any]]:
        mapping: Dict[str, List[Any]] = {}
        for chain in chains:
            for step in chain.steps:
                mapping.setdefault(step, []).append(chain.as_dict())
        return mapping

    def _build_finding(
        self,
        hypothesis: Hypothesis,
        rule: Rule,
        target: str,
        chains: List[Any],
        flow: DataFlow,
    ) -> Finding:
        self._finding_sequence += 1
        taxonomy = self.knowledge.taxonomy_for(hypothesis.family or hypothesis.klass)
        grade = self._assess(hypothesis, chains)
        valid_chains = [c for c in chains if c.get("valid", {}).get("value")]
        impact = "critical" if valid_chains else "potential"
        return Finding(
            id="F-%03d" % self._finding_sequence,
            target={"asset": target, "endpoint": "", "component": ""},
            hypothesis={
                "class": hypothesis.klass,
                "primitive": hypothesis.primitive,
                "preconditions": hypothesis.preconditions,
            },
            flow={
                "source": flow.source.as_dict(),
                "transformations": flow.source.transformations,
                "parser": flow.parser.as_dict() if flow.parser else {},
                "context": flow.context.as_dict() if flow.context else {},
                "sink": flow.sink.as_dict(),
            },
            security={
                "boundary_crossings": [],
                "capability_delta": (
                    valid_chains[0]["resulting_capability"]["id"]
                    if valid_chains
                    else ""
                ),
                "privilege_delta": "escalation" if valid_chains else "none",
                "impact": impact,
                "chains": chains,
            },
            temporal={"states": [], "events": [], "ordering": []},
            evidence={
                "observations": [e.as_dict() for e in hypothesis.supporting],
                "reproductions": [
                    e.as_dict()
                    for e in hypothesis.supporting
                    if e.kind == "reproduction"
                ],
                "contradictions": [
                    e.as_dict() for e in hypothesis.contradicting
                ],
                "provenance": hypothesis.provenance,
            },
            assessment={
                "confidence": round(hypothesis.confidence(), 3),
                "evidence_level": grade["level"],
                "exploitability": "high" if valid_chains else "unknown",
                "impact": impact,
                "severity": self._severity(grade["level"], impact, hypothesis.status.value),
            },
            taxonomy={
                "cwe": taxonomy.get("cwe", []),
                "owasp": taxonomy.get("owasp", []),
                "capec": taxonomy.get("capec", []),
                "cve_examples": taxonomy.get("cve_examples", []),
            },
            remediation=_REMEDIATION.get(hypothesis.family, {}),
            status=hypothesis.status.value,
        )

    def _assess(self, hypothesis: Hypothesis, chains: List[Any]) -> Dict[str, Any]:
        best = max((e.level for e in hypothesis.supporting), default=EvidenceLevel.NONE)
        status = hypothesis.status.value
        if any(e.level >= EvidenceLevel.REPRODUCIBLE for e in hypothesis.supporting):
            status = "verified"
        elif any(e.level >= EvidenceLevel.BEHAVIORAL_SIGNAL for e in hypothesis.supporting):
            status = "supported"
        elif any(c.get("valid", {}).get("value") for c in chains):
            status = "supported"
        return {"level": best.to_name(), "status": status}

    def _severity(self, level: str, impact: str, status: str) -> str:
        if level == "E5":
            return "critical"
        if impact == "critical" and status == "verified":
            return "critical"
        if level == "E4" or impact == "critical":
            return "high"
        if level == "E3":
            return "medium"
        if level == "E2":
            return "low"
        return "info"
