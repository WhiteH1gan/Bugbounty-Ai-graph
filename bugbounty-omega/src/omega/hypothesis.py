from __future__ import annotations

from typing import Dict, List, Optional

from .evidence import grade_hypothesis
from .models import Evidence, EvidenceLevel, Hypothesis, HypothesisStatus


class HypothesisEngine:
    def __init__(self) -> None:
        self._hypotheses: Dict[str, Hypothesis] = {}
        self._sequence = 0

    def new(
        self,
        klass: str,
        primitive: str,
        *,
        prior: float = 0.01,
        unknowns: Optional[List[str]] = None,
        provenance: Optional[List[str]] = None,
        preconditions: Optional[List[str]] = None,
        family: str = "",
    ) -> Hypothesis:
        self._sequence += 1
        hypothesis = Hypothesis(
            id="H-%03d" % self._sequence,
            klass=klass,
            primitive=primitive,
            status=HypothesisStatus.UNKNOWN,
            prior=prior,
            unknowns=unknowns or [],
            provenance=provenance or [],
            preconditions=preconditions or [],
            family=family,
        )
        self._hypotheses[hypothesis.id] = hypothesis
        return hypothesis

    def observe(
        self, hypothesis: Hypothesis, evidence: Evidence, supportive: bool = True
    ) -> None:
        if supportive:
            hypothesis.add_support(evidence)
        else:
            hypothesis.add_contradiction(evidence)

    def add_unknown(self, hypothesis: Hypothesis, note: str) -> None:
        if note not in hypothesis.unknowns:
            hypothesis.unknowns.append(note)

    def evaluate(self, hypothesis: Hypothesis) -> Dict[str, object]:
        grade = grade_hypothesis(hypothesis)
        hypothesis.status = HypothesisStatus(grade["status"])
        return grade

    def evaluate_all(self) -> Dict[str, Dict[str, object]]:
        results = {}
        for hypothesis in self._hypotheses.values():
            results[hypothesis.id] = self.evaluate(hypothesis)
        return results

    def hypotheses(self) -> List[Hypothesis]:
        return list(self._hypotheses.values())

    def confirmed(self) -> List[Hypothesis]:
        return [
            h
            for h in self._hypotheses.values()
            if h.status in (HypothesisStatus.SUPPORTED, HypothesisStatus.VERIFIED)
        ]
