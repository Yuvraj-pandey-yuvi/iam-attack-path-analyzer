from iampath.account import AccountPermissions
from iampath.edges import Edge
from iampath.rules import RULE_KINDS, RULES, find_edges
from iampath.snapshot import Snapshot, User
from iampath.trust import RoleTrust


def test_rule_kinds_match_the_design():
    expected = {number: "grant" for number in range(1, 10)}
    expected.update({number: "reach" for number in range(10, 22)})
    assert RULE_KINDS == expected


def test_every_built_rule_is_in_the_rule_table():
    unknown = sorted(set(RULES) - set(RULE_KINDS))
    assert unknown == []


ACCOUNT = "111122223333"
ERIN_ARN = f"arn:aws:iam::{ACCOUNT}:user/erin"
FRANK_ARN = f"arn:aws:iam::{ACCOUNT}:user/frank"
BROKEN_ARN = f"arn:aws:iam::{ACCOUNT}:user/broken"
TARGET_ARN = f"arn:aws:iam::{ACCOUNT}:role/Target"
ERIN_AND_FRANK = Snapshot(
    account_id=ACCOUNT,
    users=(User(name="erin", arn=ERIN_ARN), User(name="frank", arn=FRANK_ARN)),
)
NO_ROLE_TRUST = RoleTrust(statements_by_role_arn={}, could_not_read={})
TWO_ANALYSED = AccountPermissions(
    statements_by_arn={ERIN_ARN: (), FRANK_ARN: ()},
    could_not_analyse={},
    role_trust=NO_ROLE_TRUST,
)


def fake_rule(number):
    """A stand-in rule: one edge from whoever asks, tagged with its number."""

    def rule(account, snapshot, asker_arn):
        return [Edge(asker_arn, TARGET_ARN, number, ())]

    return rule


def test_find_edges_runs_every_rule_for_every_asker():
    rules = {1: fake_rule(1), 2: fake_rule(2)}
    assert find_edges(TWO_ANALYSED, ERIN_AND_FRANK, rules) == [
        Edge(ERIN_ARN, TARGET_ARN, 1, ()),
        Edge(ERIN_ARN, TARGET_ARN, 2, ()),
        Edge(FRANK_ARN, TARGET_ARN, 1, ()),
        Edge(FRANK_ARN, TARGET_ARN, 2, ()),
    ]


def test_find_edges_with_no_rules_finds_nothing():
    assert find_edges(TWO_ANALYSED, ERIN_AND_FRANK, {}) == []


def test_find_edges_never_asks_a_principal_that_could_not_be_analysed():
    # D56/D69: the snapshot lists "broken", but only erin was analysed.
    snapshot = Snapshot(
        account_id=ACCOUNT,
        users=(User(name="erin", arn=ERIN_ARN), User(name="broken", arn=BROKEN_ARN)),
    )
    account = AccountPermissions(
        statements_by_arn={ERIN_ARN: ()},
        could_not_analyse={BROKEN_ARN: "user/broken: group X not found in snapshot"},
        role_trust=NO_ROLE_TRUST,
    )
    assert find_edges(account, snapshot, {1: fake_rule(1)}) == [
        Edge(ERIN_ARN, TARGET_ARN, 1, ())
    ]
