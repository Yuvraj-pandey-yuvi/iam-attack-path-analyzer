"""What a rule finds: one line on the map (Phase 2 step 4, D64)."""

from dataclasses import dataclass

from iampath.evaluator import EvaluationResult


@dataclass(frozen=True)
class Edge:
    source: str  # ARN of who can act (D55)
    target: str  # ARN of who/what it acts on
    rule: int  # key of RULE_KINDS; kind is RULE_KINDS[rule], never stored
    evidence: tuple[EvaluationResult, ...]  # one result per question asked
