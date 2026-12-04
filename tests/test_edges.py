"""Edge: the shape every rule's findings share (Phase 2 step 4, D64)."""

import dataclasses

import pytest

from iampath.edges import Edge
from iampath.evaluator import Decision, EvaluationResult
from iampath.trust import TrustResult, TrustRoute

EDGE = Edge(
    source="arn:aws:iam::111122223333:user/erin",
    target="arn:aws:iam::111122223333:user/frank",
    rule=3,
    evidence=(EvaluationResult(Decision.ALLOW),),
)


def test_edge_fields_cannot_be_reassigned():
    with pytest.raises(dataclasses.FrozenInstanceError):
        EDGE.rule = 4  # type: ignore[misc]


def test_edge_fields_are_exactly_the_d64_set():
    # D64: no stored kind - RULE_KINDS[edge.rule] is the only copy.
    # D85: unknown_facts added on purpose (step 6).
    names = tuple(field.name for field in dataclasses.fields(Edge))
    assert names == ("source", "target", "rule", "evidence", "unknown_facts")


def test_unknown_facts_default_to_empty():
    # D85: rules 1-9 never pass it, so their edges are exactly as before.
    assert EDGE.unknown_facts == ()


def test_evidence_holds_trust_and_permission_answers_read_the_same_way():
    # D85: rule 14 asks the trust policy first, then the asker's own policies.
    # Both answers sit in one tuple and expose decision + conditional.
    trust_answer = TrustResult(Decision.ALLOW, TrustRoute.DIRECT, conditional=True)
    permission_answer = EvaluationResult(Decision.ALLOW)
    edge = Edge(
        source="arn:aws:iam::111122223333:user/erin",
        target="arn:aws:iam::111122223333:role/RoleA",
        rule=14,
        evidence=(trust_answer, permission_answer),
    )
    assert [answer.decision for answer in edge.evidence] == [
        Decision.ALLOW,
        Decision.ALLOW,
    ]
    assert any(answer.conditional for answer in edge.evidence)
