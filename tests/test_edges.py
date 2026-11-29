"""Edge: the shape every rule's findings share (Phase 2 step 4, D64)."""

import dataclasses

import pytest

from iampath.edges import Edge
from iampath.evaluator import Decision, EvaluationResult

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
    names = tuple(field.name for field in dataclasses.fields(Edge))
    assert names == ("source", "target", "rule", "evidence")
