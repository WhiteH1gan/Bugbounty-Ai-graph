import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from omega import Pipeline, render, render_all
from omega.models import DataFlow, FlowNode


def dom_xss_flow(flow_id="f1"):
    return DataFlow(
        id=flow_id,
        source=FlowNode("source", class_name="query", type="query", controllability="high"),
        sink=FlowNode("sink", class_name="dom", api="innerHTML"),
        context=FlowNode("context", class_name="browser", type="attribute"),
    )


def ssrf_flow(flow_id="f2"):
    return DataFlow(
        id=flow_id,
        source=FlowNode("source", class_name="url", type="query", controllability="high"),
        sink=FlowNode("sink", class_name="http_client", api="requests.get"),
        context=FlowNode("context", class_name="server", type="outbound"),
    )


def idor_flow(flow_id="f3"):
    return DataFlow(
        id=flow_id,
        source=FlowNode("source", class_name="id", type="path", controllability="high"),
        sink=FlowNode("sink", class_name="data_access", api="get_by_id"),
        context=FlowNode("context", class_name="server", type="authorization"),
        security={"authorization": "weak"},
    )


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.pipeline = Pipeline()

    def test_dom_xss_detection(self):
        findings = self.pipeline.run("app://x", flows=[dom_xss_flow()])
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.status, "hypothesized")
        self.assertEqual(finding.assessment["evidence_level"], "E2")
        self.assertEqual(finding.taxonomy["cwe"][0], "CWE-79")
        self.assertIn("A03:2025", finding.taxonomy["owasp"])

    def test_verified_with_reproduction(self):
        observations = [
            {
                "id": "obs-1",
                "signal": "reproduction",
                "provenance": "replayer",
                "family": "xss",
                "kind": "reflection",
            }
        ]
        findings = self.pipeline.run(
            "app://x", flows=[dom_xss_flow()], observations=observations
        )
        finding = findings[0]
        self.assertEqual(finding.status, "verified")
        self.assertEqual(finding.assessment["evidence_level"], "E4")
        self.assertTrue(finding.evidence["reproductions"])

    def test_counter_evidence_disproves(self):
        observations = [
            {
                "id": "obs-x",
                "signal": "behavioral_signal",
                "provenance": "probe",
                "family": "xss",
                "kind": "sanitizer",
                "contradiction": True,
            }
        ]
        findings = self.pipeline.run(
            "app://x", flows=[dom_xss_flow()], observations=observations
        )
        self.assertEqual(findings[0].status, "disproven")

    def test_capability_chain_valid(self):
        flows = [ssrf_flow(), idor_flow()]
        findings = self.pipeline.run("app://x", flows=flows)
        self.assertEqual(len(findings), 2)
        chains = findings[0].security["chains"]
        valid = [c for c in chains if c["valid"]["value"]]
        self.assertTrue(valid, "expected a valid SSRF->IDOR chain")
        self.assertEqual(valid[0]["resulting_capability"]["id"], "ssrf_to_idor")
        self.assertEqual(findings[0].security["impact"], "critical")
        self.assertEqual(findings[0].assessment["severity"], "high")

    def test_scope_gate_blocks_chain(self):
        flows = [ssrf_flow(), idor_flow()]
        findings = self.pipeline.run(
            "app://x", flows=flows, scope=["app://x/scope"]
        )
        valid = [c for c in findings[0].security["chains"] if c["valid"]["value"]]
        self.assertFalse(valid)

    def test_report_distinguishes_levels(self):
        verified = self.pipeline.run(
            "app://x",
            flows=[dom_xss_flow()],
            observations=[
                {
                    "id": "o",
                    "signal": "reproduction",
                    "provenance": "replayer",
                    "family": "xss",
                }
            ],
        )[0]
        potential = self.pipeline.run("app://x", flows=[dom_xss_flow("f9")])[0]
        self.assertIn("Verified", render(verified))
        self.assertIn("Potential", render(potential))
        self.assertTrue(render_all([verified, potential]))

    def test_canonical_finding_fields(self):
        finding = self.pipeline.run("app://x", flows=[dom_xss_flow()])[0]
        data = finding.as_dict()
        for section in (
            "target",
            "hypothesis",
            "flow",
            "security",
            "temporal",
            "evidence",
            "assessment",
            "taxonomy",
            "remediation",
            "status",
        ):
            self.assertIn(section, data)
        self.assertEqual(data["version"], "1.0")


if __name__ == "__main__":
    unittest.main()
