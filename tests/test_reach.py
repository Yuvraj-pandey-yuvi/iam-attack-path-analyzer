"""Reach rules 10-14 (Phase 2 step 6, D69, D87, D88)."""

import pytest

from iampath.account import build_account_permissions, can
from iampath.edges import Edge
from iampath.rules.reach import create_access_key
from iampath.snapshot import InlinePolicy, Role, Snapshot, User

ACCOUNT = "111122223333"
ERIN_ARN = f"arn:aws:iam::{ACCOUNT}:user/erin"
FRANK_ARN = f"arn:aws:iam::{ACCOUNT}:user/frank"
CREATE_KEY = "iam:CreateAccessKey"
DELETE_KEY = "iam:DeleteAccessKey"


def allow(action, resource):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def user(name, *statements, access_key_count=None):
    """A user whose one inline policy holds the given statements (if any)."""
    inline = ()
    if statements:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
        inline = (InlinePolicy(name="test", document=document),)
    return User(
        name=name,
        arn=f"arn:aws:iam::{ACCOUNT}:user/{name}",
        inline_policies=inline,
        access_key_count=access_key_count,
    )


def run_rule10(asker_arn, users, roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, create_access_key(account, snapshot, asker_arn)


@pytest.mark.parametrize("key_count", [0, 1])
def test_rule10_reaches_a_user_with_room_for_a_key(key_count):
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=key_count)
    account, edges = run_rule10(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_KEY, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 10, (create,))]


def test_rule10_unknown_key_count_keeps_the_line_unconfirmed():
    # D30/D85: an unknown fact can only block a path -> keep it, say so.
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    account, edges = run_rule10(ERIN_ARN, (erin, user("frank")))
    create = can(account, ERIN_ARN, CREATE_KEY, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 10, (create,), ("access_key_count",))]


def test_rule10_full_slots_and_delete_allowed_is_a_line_with_both_answers():
    # D87: delete one of frank's keys, then create one (in the order asked).
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN), allow(DELETE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=2)
    account, edges = run_rule10(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_KEY, FRANK_ARN)
    delete = can(account, ERIN_ARN, DELETE_KEY, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 10, (create, delete))]


def test_rule10_full_slots_without_delete_is_no_line():
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=2)
    _, edges = run_rule10(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule10_delete_alone_is_not_enough():
    # Copy-paste guard: the second question never replaces the first.
    erin = user("erin", allow(DELETE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=0)
    _, edges = run_rule10(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule10_never_draws_a_line_to_yourself():
    # D88: erin may make keys for every user, herself included.
    erin = user("erin", allow(CREATE_KEY, f"arn:aws:iam::{ACCOUNT}:user/*"))
    frank = user("frank", access_key_count=0)
    _, edges = run_rule10(ERIN_ARN, (erin, frank))
    assert [(edge.source, edge.target) for edge in edges] == [(ERIN_ARN, FRANK_ARN)]


def test_rule10_targets_users_only_never_roles():
    # Roles have no access keys.
    erin = user("erin", allow(CREATE_KEY, "*"))
    frank = user("frank", access_key_count=0)
    deploy = Role(
        name="DeployRole",
        arn=f"arn:aws:iam::{ACCOUNT}:role/DeployRole",
        trust_document={},
    )
    _, edges = run_rule10(ERIN_ARN, (erin, frank), roles=(deploy,))
    assert [edge.target for edge in edges] == [FRANK_ARN]
