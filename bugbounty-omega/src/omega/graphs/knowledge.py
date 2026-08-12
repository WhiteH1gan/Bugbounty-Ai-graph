from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

import yaml

from .base import Graph, Node


class KnowledgeGraph(Graph):
    def __init__(self) -> None:
        super().__init__("knowledge")
        self._taxonomy: Dict[str, Dict[str, Any]] = {}
        self._primitives: Dict[str, Dict[str, Any]] = {}
        self._composable: List[Dict[str, Any]] = []
        self._node_types: Dict[str, Any] = {}
        self._edge_type_defs: Dict[str, Dict[str, Any]] = {}

    def load_ontology(self, ontology_dir: str) -> None:
        nodes = _load_yaml(os.path.join(ontology_dir, "nodes.yaml"))
        edges = _load_yaml(os.path.join(ontology_dir, "edges.yaml"))
        taxonomy = _load_yaml(os.path.join(ontology_dir, "taxonomy.yaml"))
        self._node_types = nodes.get("node_types", {})
        self._edge_type_defs = edges.get("edge_types", {})
        self.edge_types = set(self._edge_type_defs)
        self._load_taxonomy(taxonomy)
        self._build_nodes_and_edges(edges)

    def _load_taxonomy(self, taxonomy: Dict[str, Any]) -> None:
        for node in taxonomy.get("internal_nodes", []):
            self._taxonomy[node["id"]] = node
            mappings = node.get("mappings", {})
            self.add_node(
                "taxonomy_node",
                node["id"],
                family=node.get("family", ""),
                cwe=mappings.get("cwe", []),
                owasp=mappings.get("owasp", []),
                capec=mappings.get("capec", []),
                cve_examples=mappings.get("cve_examples", []),
            )
        for prim in taxonomy.get("primitives", []):
            self._primitives[prim["id"]] = prim
            self.add_node(
                "primitive",
                prim["id"],
                family=prim.get("family", ""),
                preconditions=prim.get("preconditions", []),
            )
        self._composable = taxonomy.get("composable_pairs", [])

    def _build_nodes_and_edges(self, edges: Dict[str, Any]) -> None:
        for edge_type, spec in self._edge_type_defs.items():
            for source in spec.get("source", []):
                for target in spec.get("target", []):
                    if source == "any" or target == "any":
                        continue
                    src = self._ensure_type_node(source)
                    tgt = self._ensure_type_node(target)
                    self.add_edge(edge_type, src, tgt, plane=spec.get("plane", ""))

    def _ensure_type_node(self, node_type: str) -> Node:
        node = self.get_node("type", node_type)
        if node is None:
            node = self.add_node("type", node_type)
        return node

    def taxonomy_for(self, internal_id: str) -> Dict[str, Any]:
        node = self._taxonomy.get(internal_id, {})
        return node.get("mappings", {})

    def taxonomy_node(self, internal_id: str) -> Optional[Node]:
        return self.get_node("taxonomy_node", internal_id)

    def primitive(self, primitive_id: str) -> Dict[str, Any]:
        return self._primitives.get(primitive_id, {})

    def primitive_node(self, primitive_id: str) -> Optional[Node]:
        return self.get_node("primitive", primitive_id)

    @property
    def primitive_ids(self) -> List[str]:
        return list(self._primitives)

    @property
    def taxonomy_ids(self) -> List[str]:
        return list(self._taxonomy)

    def compatible(self, left: str, right: str, context: str) -> bool:
        for pair in self._composable:
            if pair.get("context") != context:
                continue
            ids = {pair["left"], pair["right"]}
            if ids == {left, right}:
                return True
        return False

    def first_order_chains(self, context: str) -> List[Dict[str, str]]:
        result = []
        for pair in self._composable:
            if pair.get("context") == context:
                result.append({"left": pair["left"], "right": pair["right"]})
        return result

    def capability_for_primitives(
        self, primitives: List[str], context: str
    ) -> Optional[Dict[str, str]]:
        for pair in self._composable:
            if pair.get("context") != context:
                continue
            if pair["left"] in primitives and pair["right"] in primitives:
                return {
                    "id": pair.get("id", "%s_%s" % (pair["left"], pair["right"])),
                    "resource": pair["right"] + "_resource",
                    "context": context,
                }
        return None

    def node_type_exists(self, node_type: str) -> bool:
        return node_type in self._node_types

    def can_edge(self, edge_type: str, source_type: str, target_type: str) -> bool:
        spec = self._edge_type_defs.get(edge_type)
        if not spec:
            return False
        sources = spec.get("source", ["any"])
        targets = spec.get("target", ["any"])
        return ("any" in sources or source_type in sources) and (
            "any" in targets or target_type in targets
        )


def _load_yaml(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}
