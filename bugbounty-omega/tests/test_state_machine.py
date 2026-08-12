import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from omega import StateGraph, StateMachine


class StateMachineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(
            os.path.dirname(__file__), "..", "ontology", "state_machine.yaml"
        )
        cls.machine = StateMachine.from_file(path)

    def test_allowed_transition(self):
        allowed, label = self.machine.check("S0", "S1")
        self.assertTrue(allowed)
        self.assertEqual(label, "allowed")

    def test_unexpected_transition(self):
        allowed, label = self.machine.check("S0", "S5")
        self.assertFalse(allowed)
        self.assertEqual(label, "direct_interpretation_of_untrusted")

    def test_unexpected_with_sink_context(self):
        allowed, label = self.machine.check("S6", "S7")
        self.assertFalse(allowed)
        self.assertEqual(label, "boundary_crossing_without_authorization")

    def test_state_graph_records_unexpected(self):
        graph = StateGraph(self.machine)
        graph.transition("app", "S0", "S1")
        graph.transition("app", "S1", "S5")
        unexpected = graph.unexpected_transitions()
        self.assertEqual(len(unexpected), 1)
        self.assertEqual(unexpected[0].label, "unvalidated_interpretation")
        self.assertEqual(graph.state_path("app"), ["S0", "S1", "S5"])

    def test_path_labels(self):
        labels = self.machine.path_labels(["S0", "S1", "S5"])
        self.assertEqual(labels[0], ("S0", "S1", "allowed"))
        self.assertEqual(labels[1], ("S1", "S5", "unvalidated_interpretation"))


if __name__ == "__main__":
    unittest.main()
