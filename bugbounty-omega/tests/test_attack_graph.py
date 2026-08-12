import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from omega import AttackGraph, Evidence, EvidenceLevel, Hypothesis, KnowledgeGraph


def hypothesis(hid, primitive, evidence_level=EvidenceLevel.STATIC_INDICATOR, target="app://x"):
    h = Hypothesis(
        id=hid,
        klass=primitive,
        primitive=primitive,
        provenance=[target],
    )
    h.add_support(
        Evidence(id=hid + ":e", level=evidence_level, kind="static_indicator")
    )
    return h


class AttackGraphTest(unittest.TestCase):
    def setUp(self):
        ontology = os.path.join(os.path.dirname(__file__), "..", "ontology")
        knowledge = KnowledgeGraph()
        knowledge.load_ontology(ontology)
        self.graph = AttackGraph(knowledge)

    def test_compatible_primitives(self):
        self.assertTrue(self.graph.compose(hypothesis("A", "ssrf"), hypothesis("B", "idor")))
        self.assertFalse(self.graph.compose(hypothesis("C", "ssrf"), hypothesis("D", "race")))

    def test_chain_requires_evidence(self):
        weak = hypothesis("W", "ssrf", evidence_level=EvidenceLevel.NONE)
        self.graph.add_hypothesis(weak)
        other = hypothesis("O", "idor")
        self.graph.add_hypothesis(other)
        self.assertFalse(self.graph.compose(weak, other))

    def test_build_valid_chain(self):
        self.graph.add_hypothesis(hypothesis("A", "ssrf"))
        self.graph.add_hypothesis(hypothesis("B", "idor"))
        chains = self.graph.build_chains()
        valid = [c for c in chains if c.is_valid()]
        self.assertTrue(valid)
        self.assertEqual(valid[0].resulting_capability.id, "ssrf_to_idor")

    def test_scope_gate(self):
        self.graph.in_scope_targets = {"app://x/in"}
        self.graph.add_hypothesis(hypothesis("A", "ssrf", target="app://x/out"))
        self.graph.add_hypothesis(hypothesis("B", "idor", target="app://x/out"))
        chains = self.graph.build_chains()
        self.assertFalse([c for c in chains if c.is_valid()])

    def test_chain_potential(self):
        potential = self.graph.chain_potential("ssrf")
        self.assertGreater(potential, 0)

    def test_knowledge_taxonomy_mapping(self):
        taxonomy = self.graph.knowledge.taxonomy_for("xss")
        self.assertIn("CWE-79", taxonomy["cwe"])
        self.assertIn("A03:2025", taxonomy["owasp"])
        self.assertIn("CAPEC-63", taxonomy["capec"])


if __name__ == "__main__":
    unittest.main()
