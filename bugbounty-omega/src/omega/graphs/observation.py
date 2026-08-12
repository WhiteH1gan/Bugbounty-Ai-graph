from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..evidence import level_from_signal
from ..models import DataFlow, Evidence, EvidenceLevel, FlowNode
from .base import Graph, Node


class ObservationGraph(Graph):
    def __init__(self) -> None:
        super().__init__("observation")
        self._observations: List[Dict[str, Any]] = []
        self._flows: List[DataFlow] = []

    def add_observation(
        self,
        node_type: str,
        node_id: str,
        signal: str,
        provenance: str,
        **props: Any
    ) -> Node:
        node = self.add_node(
            node_type,
            node_id,
            signal=signal,
            provenance=provenance,
            **props,
        )
        self._observations.append(
            {"node": node, "signal": signal, "provenance": provenance}
        )
        return node

    def add_event(self, event_id: str, entity: str, name: str, **props: Any) -> Node:
        return self.add_node(
            "event",
            event_id,
            entity=entity,
            name=name,
            signal="behavioral_signal",
            provenance="event_log",
            **props,
        )

    def add_data_flow(self, flow: DataFlow) -> None:
        source_node = self.add_node(
            "source", flow.id + ":source", **flow.source.as_dict()
        )
        sink_node = self.add_node("sink", flow.id + ":sink", **flow.sink.as_dict())
        self.add_edge("flows_to", source_node, sink_node, flow_id=flow.id)
        self._flows.append(flow)

    def data_flows(self) -> List[DataFlow]:
        return list(self._flows)

    def evidence_for(self, hypothesis_id: str) -> List[Evidence]:
        result = []
        for entry in self._observations:
            level = level_from_signal(entry["signal"])
            node = entry["node"]
            evidence = Evidence(
                id=node.node_id,
                level=level,
                kind=entry["signal"],
                detail=dict(node.props),
                provenance=entry["provenance"],
            )
            result.append(evidence)
        return result

    def behaviors(self, entity: Optional[str] = None) -> List[Node]:
        nodes = []
        for node in self.nodes:
            if node.node_type == "event":
                if entity is None or node.props.get("entity") == entity:
                    nodes.append(node)
        return nodes

    def observations(self) -> List[Node]:
        return [n for n in self.nodes if n.node_type in ("observation", "event")]

    def reflections(self) -> List[Node]:
        out = []
        for node in self.nodes:
            if node.props.get("signal") == "behavioral_signal":
                if node.props.get("kind") == "reflection":
                    out.append(node)
        return out

    def stats(self) -> Dict[str, int]:
        stats = super().stats()
        stats["observations"] = len(self._observations)
        stats["flows"] = len(self._flows)
        return stats
