"""What a rule finds: one line on the map (step 4 D64, step 6 D85)."""

from dataclasses import dataclass

from iampath.evaluator import EvaluationResult
from iampath.trust import TrustResult


@dataclass(frozen=True)
class Edge:
    source: str  # ARN of who can act (D55)
    target: str  # ARN of who/what it acts on
    rule: int  # key of RULE_KINDS; kind is RULE_KINDS[rule], never stored
    # D85: one answer per question asked, in the order asked - a permission
    # answer (can) or a trust-policy answer (evaluate_trust).
    evidence: tuple[EvaluationResult | TrustResult, ...]
    # D85/D30: facts about the target we could not read (e.g. key count);
    # the edge is kept but unconfirmed. Not the same as conditional.
    unknown_facts: tuple[str, ...] = ()
