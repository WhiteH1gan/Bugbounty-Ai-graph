from __future__ import annotations

from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

PLANE_ALL = "any"


class Node:
    def __init__(self, node_type: str, node_id: str, **props: Any) -> None:
        self.node_type = node_type
        self.node_id = node_id
        self.props: Dict[str, Any] = props

    @property
    def key(self) -> Tuple[str, str]:
        return (self.node_type, self.node_id)

    def as_dict(self) -> Dict[str, Any]:
        return {"node_type": self.node_type, "node_id": self.node_id, **self.props}


class Edge:
    def __init__(self, edge_type: str, source: Node, target: Node, **props: Any) -> None:
        self.edge_type = edge_type
        self.source = source
        self.target = target
        self.props: Dict[str, Any] = props

    @property
    def key(self) -> Tuple[str, Tuple[str, str], Tuple[str, str]]:
        return (self.edge_type, self.source.key, self.target.key)


class Graph:
    def __init__(self, name: str, edge_types: Optional[Set[str]] = None) -> None:
        self.name = name
        self.edge_types: Set[str] = edge_types or set()
        self._nodes: Dict[Tuple[str, str], Node] = {}
        self._edges: List[Edge] = []

    def add_node(self, node_type: str, node_id: str, **props: Any) -> Node:
        node = Node(node_type, node_id, **props)
        self._nodes[node.key] = node
        return node

    def get_node(self, node_type: str, node_id: str) -> Optional[Node]:
        return self._nodes.get((node_type, node_id))

    def add_edge(self, edge_type: str, source: Node, target: Node, **props: Any) -> Edge:
        if self.edge_types and edge_type not in self.edge_types:
            raise ValueError(
                "edge type %r not registered in graph %r" % (edge_type, self.name)
            )
        edge = Edge(edge_type, source, target, **props)
        self._edges.append(edge)
        return edge

    @property
    def nodes(self) -> List[Node]:
        return list(self._nodes.values())

    @property
    def edges(self) -> List[Edge]:
        return list(self._edges)

    def edges_of_type(self, edge_type: str) -> Iterator[Edge]:
        for e in self._edges:
            if e.edge_type == edge_type:
                yield e

    def outgoing(self, node: Node, edge_type: Optional[str] = None) -> Iterator[Node]:
        for e in self._edges:
            if e.source.key == node.key:
                if edge_type is None or e.edge_type == edge_type:
                    yield e.target

    def incoming(self, node: Node, edge_type: Optional[str] = None) -> Iterator[Node]:
        for e in self._edges:
            if e.target.key == node.key:
                if edge_type is None or e.edge_type == edge_type:
                    yield e.source

    def neighbors(self, node: Node, edge_type: Optional[str] = None) -> Iterator[Node]:
        for e in self._edges:
            if edge_type is not None and e.edge_type != edge_type:
                continue
            if e.source.key == node.key:
                yield e.target
            elif e.target.key == node.key:
                yield e.source

    def reachable(self, start: Node, target: Node, edge_type: Optional[str] = None) -> bool:
        visited = {start.key}
        stack = [start]
        while stack:
            current = stack.pop()
            for n in self.outgoing(current, edge_type):
                if n.key == target.key:
                    return True
                if n.key not in visited:
                    visited.add(n.key)
                    stack.append(n)
        return False

    def stats(self) -> Dict[str, int]:
        return {"nodes": len(self._nodes), "edges": len(self._edges)}
