from __future__ import annotations

from typing import Any, Dict, List

from .models import Finding


def _severity(finding: Finding) -> str:
    assessment = finding.assessment
    level = assessment.get("evidence_level", "E0")
    impact = finding.security.get("impact")
    if level == "E5":
        return "critical"
    if impact == "critical" and finding.status == "verified":
        return "critical"
    if level == "E4" or impact == "critical":
        return "high"
    if level == "E3":
        return "medium"
    if level == "E2":
        return "low"
    return "info"


def _verb(finding: Finding) -> str:
    status = finding.status
    if status == "verified":
        return "Verified"
    if status == "supported":
        return "Supported"
    if status == "disproven":
        return "Disproven"
    return "Potential"


def headline(finding: Finding) -> str:
    klass = finding.hypothesis.get("class", "issue")
    verb = _verb(finding)
    impact = finding.security.get("impact")
    if impact and finding.status == "verified":
        return "%s %s with demonstrated impact (%s)" % (verb, klass, impact)
    if impact:
        return "%s %s (%s)" % (verb, klass, impact)
    return "%s %s" % (verb, klass)


def render(finding: Finding) -> str:
    lines = [
        "[%s] %s" % (_severity(finding).upper(), headline(finding)),
        "  id:       %s" % finding.id,
        "  target:   %s" % finding.target.get("asset", ""),
        "  status:   %s" % finding.status,
        "  evidence: %s  (confidence %s)"
        % (
            finding.assessment.get("evidence_level", "E0"),
            finding.assessment.get("confidence", 0),
        ),
        "  taxonomy: cwe=%s owasp=%s"
        % (
            ",".join(finding.taxonomy.get("cwe", [])),
            ",".join(finding.taxonomy.get("owasp", [])),
        ),
    ]
    flow = finding.flow
    source = flow.get("source", {}).get("type", "?")
    sink = flow.get("sink", {}).get("api", "?")
    lines.append("  flow:     %s -> %s" % (source, sink))
    chains = finding.security.get("chains", [])
    for chain in chains:
        if chain.get("valid", {}).get("value"):
            lines.append(
                "  chain:    %s => %s"
                % (
                    " -> ".join(chain.get("steps", [])),
                    chain.get("resulting_capability", {}).get("id", "?"),
                )
            )
    return "\n".join(lines)


def render_all(findings: List[Finding]) -> str:
    return "\n".join(render(f) for f in findings)
