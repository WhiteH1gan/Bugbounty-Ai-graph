import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from omega.dsl import load_rules
from omega.models import DataFlow, FlowNode, EvidenceLevel


def flow_with(sink_class="dom", sink_api="innerHTML", controllability="high", ctx_type="attribute"):
    return DataFlow(
        id="f",
        source=FlowNode("source", class_name="query", type="query", controllability=controllability),
        sink=FlowNode("sink", class_name=sink_class, api=sink_api),
        context=FlowNode("context", class_name="browser", type=ctx_type),
    )


class DslTest(unittest.TestCase):
    def test_alternatives(self):
        rule = load_rules(
            """
            - id: r-x
              family: xss
              primitive: injection
              when:
                flow.sink.api: "innerHTML|document.write"
              promote:
                status: hypothesized
                evidence_level: E2
            """
        )[0]
        self.assertTrue(rule.match(flow_with(sink_api="document.write")))
        self.assertTrue(rule.match(flow_with(sink_api="innerHTML")))
        self.assertFalse(rule.match(flow_with(sink_api="querySelector")))

    def test_missing_path_no_match(self):
        rule = load_rules(
            """
            - id: r-y
              family: xss
              primitive: injection
              when:
                flow.parser.type: html
              promote: { status: hypothesized, evidence_level: E2 }
            """
        )[0]
        self.assertFalse(rule.match(flow_with()))

    def test_list_value_matches_any(self):
        rule = load_rules(
            """
            - id: r-z
              family: xss
              primitive: injection
              when:
                flow.source.transformations: decode
              promote: { status: hypothesized, evidence_level: E2 }
            """
        )[0]
        flow = flow_with()
        flow.source.transformations = ["normalize", "decode"]
        self.assertTrue(rule.match(flow))

    def test_numeric_comparison(self):
        rule = load_rules(
            """
            - id: r-n
              family: xss
              primitive: injection
              when:
                flow.source.params.count: ">1"
              promote: { status: hypothesized, evidence_level: E2 }
            """
        )[0]
        flow = flow_with()
        self.assertFalse(rule.match(flow))
        flow.source.params["count"] = 5
        self.assertTrue(rule.match(flow))

    def test_glob(self):
        rule = load_rules(
            """
            - id: r-g
              family: xss
              primitive: injection
              when:
                flow.sink.api: "insert*"
              promote: { status: hypothesized, evidence_level: E2 }
            """
        )[0]
        self.assertTrue(rule.match(flow_with(sink_api="insertAdjacentHTML")))

    def test_level_parse(self):
        rule = load_rules(
            """
            - id: r-l
              family: xss
              primitive: injection
              when:
                flow.sink.class: dom
              promote: { status: hypothesized, evidence_level: E3 }
            """
        )[0]
        self.assertEqual(rule.promote_level, EvidenceLevel.BEHAVIORAL_SIGNAL)


if __name__ == "__main__":
    unittest.main()
