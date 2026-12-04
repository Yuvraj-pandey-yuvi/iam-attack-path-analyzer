"""Reach rules 10-14 (Phase 2 step 6, D69, D87, D88)."""

import pytest

from iampath.account import build_account_permissions, can
from iampath.edges import Edge
from iampath.rules.reach import (
    create_access_key,
    create_login_profile,
    update_login_profile,
)
from iampath.snapshot import InlinePolicy, Role, Snapshot, User

ACCOUNT = "111122223333"
ERIN_ARN = f"arn:aws:iam::{ACCOUNT}:user/erin"
FRANK_ARN = f"arn:aws:iam::{ACCOUNT}:user/frank"
CREATE_KEY = "iam:CreateAccessKey"
DELETE_KEY = "iam:DeleteAccessKey"


def allow(action, resource):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def user(name, *statements, access_key_count=None, has_console_password=None):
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
        has_console_password=has_console_password,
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


CREATE_LOGIN = "iam:CreateLoginProfile"
DELETE_LOGIN = "iam:DeleteLoginProfile"


def run_rule11(asker_arn, users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users)
    account = build_account_permissions(snapshot)
    return account, create_login_profile(account, snapshot, asker_arn)


def test_rule11_reaches_a_user_without_a_password():
    # Full Edge: also proves the helper passes rule=11, not a hard-coded 10.
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=False)
    account, edges = run_rule11(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_LOGIN, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 11, (create,))]


def test_rule11_unknown_password_keeps_the_line_unconfirmed():
    # D30/D85: the label is rule 11's own fact, not rule 10's.
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    account, edges = run_rule11(ERIN_ARN, (erin, user("frank")))
    create = can(account, ERIN_ARN, CREATE_LOGIN, FRANK_ARN)
    assert edges == [
        Edge(ERIN_ARN, FRANK_ARN, 11, (create,), ("has_console_password",))
    ]


def test_rule11_existing_password_and_delete_allowed_is_a_line_with_both():
    # D89: delete frank's password, then create a new one (order asked).
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN), allow(DELETE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    account, edges = run_rule11(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_LOGIN, FRANK_ARN)
    delete = can(account, ERIN_ARN, DELETE_LOGIN, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 11, (create, delete))]


def test_rule11_existing_password_without_delete_is_no_line():
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    _, edges = run_rule11(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule11_is_not_fooled_by_rule10s_action():
    # Copy-paste guard: CreateAccessKey is rule 10's permission, not rule 11's.
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    frank = user("frank", has_console_password=False)
    _, edges = run_rule11(ERIN_ARN, (erin, frank))
    assert edges == []


UPDATE_LOGIN = "iam:UpdateLoginProfile"


def run_rule12(asker_arn, users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users)
    account = build_account_permissions(snapshot)
    return account, update_login_profile(account, snapshot, asker_arn)


def test_rule12_reaches_a_user_who_has_a_password():
    erin = user("erin", allow(UPDATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    account, edges = run_rule12(ERIN_ARN, (erin, frank))
    update = can(account, ERIN_ARN, UPDATE_LOGIN, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 12, (update,))]


def test_rule12_unknown_password_keeps_the_line_unconfirmed():
    erin = user("erin", allow(UPDATE_LOGIN, FRANK_ARN))
    account, edges = run_rule12(ERIN_ARN, (erin, user("frank")))
    update = can(account, ERIN_ARN, UPDATE_LOGIN, FRANK_ARN)
    assert edges == [
        Edge(ERIN_ARN, FRANK_ARN, 12, (update,), ("has_console_password",))
    ]


def test_rule12_no_password_is_no_line_and_nothing_unblocks_it():
    # D91: nothing to change. Even CreateLoginProfile doesn't help HERE -
    # that is rule 11's own line, never rule 12's.
    erin = user("erin", allow(UPDATE_LOGIN, FRANK_ARN), allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=False)
    _, edges = run_rule12(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule12_is_not_fooled_by_rule11s_action():
    # Copy-paste guard: CreateLoginProfile is rule 11's permission.
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    _, edges = run_rule12(ERIN_ARN, (erin, frank))
    assert edges == []
