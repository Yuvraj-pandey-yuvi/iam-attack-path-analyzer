import dataclasses
import json
import re
from pathlib import Path

import pytest

from iampath.account import (
    AccountPermissions,
    _reject_duplicate_arns,
    build_account_permissions,
    can,
)
from iampath.evaluator import Decision, normalize_policy_document
from iampath.snapshot import (
    Group,
    InlinePolicy,
    ManagedPolicy,
    Role,
    Snapshot,
    User,
    load_snapshot,
)

ACCOUNT = "111122223333"
ERIN = User(name="erin", arn=f"arn:aws:iam::{ACCOUNT}:user/erin")
FRANK = User(name="frank", arn=f"arn:aws:iam::{ACCOUNT}:user/frank")
ROLE_A = Role(name="RoleA", arn=f"arn:aws:iam::{ACCOUNT}:role/RoleA", trust_document={})
ROLE_B = Role(name="RoleB", arn=f"arn:aws:iam::{ACCOUNT}:role/RoleB", trust_document={})
USER_DEPLOY = User(name="deploy", arn=f"arn:aws:iam::{ACCOUNT}:user/deploy")
ROLE_DEPLOY = Role(
    name="deploy", arn=f"arn:aws:iam::{ACCOUNT}:role/deploy", trust_document={}
)


def test_account_permissions_fields_cannot_be_reassigned():
    account = AccountPermissions(statements_by_arn={}, could_not_analyse={})
    with pytest.raises(dataclasses.FrozenInstanceError):
        account.statements_by_arn = {}  # type: ignore[misc]


@pytest.mark.parametrize(
    "snapshot",
    [
        pytest.param(Snapshot(account_id=ACCOUNT), id="empty-account"),
        pytest.param(
            Snapshot(
                account_id=ACCOUNT,
                users=(ERIN, FRANK, USER_DEPLOY),
                roles=(ROLE_A, ROLE_DEPLOY),
            ),
            id="user-and-role-with-same-name-are-fine",
        ),
    ],
)
def test_unique_arns_are_accepted(snapshot):
    assert _reject_duplicate_arns(snapshot) is None


@pytest.mark.parametrize(
    ("snapshot", "message"),
    [
        pytest.param(
            Snapshot(
                account_id=ACCOUNT,
                users=(ERIN, dataclasses.replace(FRANK, arn=ERIN.arn)),
            ),
            f"duplicate ARN {ERIN.arn}: user/erin and user/frank",
            id="two-users",
        ),
        pytest.param(
            Snapshot(
                account_id=ACCOUNT,
                users=(ERIN,),
                roles=(dataclasses.replace(ROLE_A, arn=ERIN.arn),),
            ),
            f"duplicate ARN {ERIN.arn}: user/erin and role/RoleA",
            id="user-and-role",
        ),
        pytest.param(
            Snapshot(
                account_id=ACCOUNT,
                roles=(ROLE_A, dataclasses.replace(ROLE_B, arn=ROLE_A.arn)),
            ),
            f"duplicate ARN {ROLE_A.arn}: role/RoleA and role/RoleB",
            id="two-roles",
        ),
    ],
)
def test_duplicate_arns_are_rejected(snapshot, message):
    with pytest.raises(ValueError, match="^" + re.escape(message) + "$"):
        _reject_duplicate_arns(snapshot)


ALLOW_IAM = {"Statement": {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}}
ALLOW_LOGS = {"Statement": {"Effect": "Allow", "Action": "logs:*", "Resource": "*"}}
ALLOW_S3 = {"Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}
READ_LOGS = ManagedPolicy(
    arn=f"arn:aws:iam::{ACCOUNT}:policy/ReadLogs", default_document=ALLOW_LOGS
)
DEVELOPERS = Group(
    name="Developers",
    arn=f"arn:aws:iam::{ACCOUNT}:group/Developers",
    managed_arns=(READ_LOGS.arn,),
)
ERIN_WITH_POLICIES = dataclasses.replace(
    ERIN,
    inline_policies=(InlinePolicy(name="Iam", document=ALLOW_IAM),),
    group_names=("Developers",),
)
ROLE_A_WITH_POLICY = dataclasses.replace(
    ROLE_A, inline_policies=(InlinePolicy(name="S3", document=ALLOW_S3),)
)
FRANK_TYPO = dataclasses.replace(FRANK, group_names=("Develpers",))
MISSING_POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/Missing"
ROLE_B_MISSING_POLICY = dataclasses.replace(ROLE_B, managed_arns=(MISSING_POLICY_ARN,))


def account_with(users=(), roles=()):
    return Snapshot(
        account_id=ACCOUNT,
        users=users,
        roles=roles,
        groups=(DEVELOPERS,),
        managed_policies=(READ_LOGS,),
    )


def test_healthy_account_gives_every_principal_its_pile():
    account = build_account_permissions(
        account_with(users=(ERIN_WITH_POLICIES,), roles=(ROLE_A_WITH_POLICY,))
    )
    assert account.statements_by_arn == {
        ERIN.arn: normalize_policy_document(ALLOW_IAM)
        + normalize_policy_document(ALLOW_LOGS),
        ROLE_A.arn: normalize_policy_document(ALLOW_S3),
    }
    assert account.could_not_analyse == {}


def test_principal_without_policies_gets_an_empty_pile():
    account = build_account_permissions(account_with(users=(FRANK,)))
    assert account.statements_by_arn == {FRANK.arn: ()}
    assert account.could_not_analyse == {}


def test_broken_user_is_recorded_and_the_scan_continues():
    account = build_account_permissions(
        account_with(users=(FRANK_TYPO, ERIN_WITH_POLICIES))
    )
    assert account.could_not_analyse == {
        FRANK.arn: "user/frank: group Develpers not found in snapshot"
    }
    assert list(account.statements_by_arn) == [ERIN.arn]


def test_broken_role_is_recorded():
    account = build_account_permissions(
        account_with(roles=(ROLE_B_MISSING_POLICY, ROLE_A_WITH_POLICY))
    )
    assert account.could_not_analyse == {
        ROLE_B.arn: f"role/RoleB: managed policy {MISSING_POLICY_ARN} "
        "not found in snapshot"
    }
    assert list(account.statements_by_arn) == [ROLE_A.arn]


def test_duplicate_arn_is_caught_even_when_one_principal_is_broken():
    # Without the upfront check (D58) erin would land in statements_by_arn and the
    # broken copy in could_not_analyse: no key written twice, so no clash noticed.
    broken_copy = dataclasses.replace(FRANK_TYPO, arn=ERIN.arn)
    with pytest.raises(
        ValueError,
        match="^"
        + re.escape(f"duplicate ARN {ERIN.arn}: user/erin and user/frank")
        + "$",
    ):
        build_account_permissions(account_with(users=(ERIN, broken_copy)))


def test_our_own_bugs_are_not_recorded_as_could_not_analyse():
    # D19: only ValueError (bad data) is caught. A non-InlinePolicy in the tuple is
    # a programming mistake -> AttributeError must crash loudly.
    not_a_policy = dataclasses.replace(ERIN, inline_policies=("oops",))
    with pytest.raises(AttributeError):
        build_account_permissions(account_with(users=(not_a_policy,)))


def three_principal_account():
    # erin: iam:* (+ logs:* via Developers); frank: no policies at all;
    # RoleB: points at a managed policy that is missing -> could not analyse.
    return build_account_permissions(
        account_with(users=(ERIN_WITH_POLICIES, FRANK), roles=(ROLE_B_MISSING_POLICY,))
    )


@pytest.mark.parametrize(
    ("principal_arn", "action", "expected"),
    [
        pytest.param(ERIN.arn, "iam:CreateUser", Decision.ALLOW, id="allowed"),
        pytest.param(
            ERIN.arn, "s3:GetObject", Decision.IMPLICIT_DENY, id="not-allowed"
        ),
        pytest.param(
            FRANK.arn,
            "iam:CreateUser",
            Decision.IMPLICIT_DENY,
            id="empty-pile-is-a-real-answer",
        ),
    ],
)
def test_can_answers_from_the_principal_statements(principal_arn, action, expected):
    result = can(three_principal_account(), principal_arn, action, "*")
    assert result.decision is expected


def test_can_returns_the_evidence():
    result = can(three_principal_account(), ERIN.arn, "iam:CreateUser", "*")
    assert result.matched_statements == normalize_policy_document(ALLOW_IAM)
    assert result.conditional is False


@pytest.mark.parametrize(
    ("principal_arn", "message"),
    [
        pytest.param(
            ROLE_B.arn,
            f"no statements for {ROLE_B.arn}: it could not be analysed "
            "(rules must only ask about principals in statements_by_arn)",
            id="could-not-analyse",
        ),
        pytest.param(
            f"arn:aws:iam::{ACCOUNT}:user/ernn",
            f"no statements for arn:aws:iam::{ACCOUNT}:user/ernn: "
            "not a user or role in this snapshot",
            id="not-in-snapshot",
        ),
    ],
)
def test_can_refuses_principals_without_statements(principal_arn, message):
    # str(KeyError("text")) is "'text'" (quoted), so match the quoted form.
    with pytest.raises(KeyError, match="^" + re.escape(repr(message)) + "$"):
        can(three_principal_account(), principal_arn, "iam:CreateUser", "*")


# --- D60: end to end on real snapshot files (file -> loader -> builder -> can) ---
FIXTURES = Path(__file__).parent / "fixtures"
RULE03 = "rule03_grant_to_other_user_only"
RULE14 = "rule14_assume_role_chain"
ADMIN_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/AdminRole"


def fixture_account(fixture_name):
    text = (FIXTURES / fixture_name / "snapshot.json").read_text(encoding="utf-8")
    return build_account_permissions(load_snapshot(json.loads(text)))


@pytest.mark.parametrize(
    ("fixture_name", "principals"),
    [
        pytest.param(RULE03, {ERIN.arn, FRANK.arn}, id="rule03"),
        pytest.param(RULE14, {ERIN.arn, ROLE_A.arn, ADMIN_ROLE_ARN}, id="rule14"),
    ],
)
def test_fixture_snapshot_every_principal_is_analysed(fixture_name, principals):
    account = fixture_account(fixture_name)
    assert set(account.statements_by_arn) == principals
    assert account.could_not_analyse == {}


def test_fixture_user_without_policies_has_empty_pile():
    assert fixture_account(RULE03).statements_by_arn[FRANK.arn] == ()


@pytest.mark.parametrize(
    ("fixture_name", "principal_arn", "action", "target_arn", "expected"),
    [
        pytest.param(
            RULE03,
            ERIN.arn,
            "iam:AttachUserPolicy",
            FRANK.arn,
            Decision.ALLOW,
            id="rule03-erin-attach-to-frank",
        ),
        pytest.param(
            RULE03,
            ERIN.arn,
            "iam:AttachUserPolicy",
            ERIN.arn,
            Decision.IMPLICIT_DENY,
            id="rule03-erin-not-to-herself",
        ),
        pytest.param(
            RULE14,
            ERIN.arn,
            "sts:AssumeRole",
            ROLE_A.arn,
            Decision.ALLOW,
            id="rule14-erin-assume-role-a",
        ),
        pytest.param(
            RULE14,
            ERIN.arn,
            "sts:AssumeRole",
            ADMIN_ROLE_ARN,
            Decision.IMPLICIT_DENY,
            id="rule14-erin-no-shortcut-to-admin",
        ),
        pytest.param(
            RULE14,
            ROLE_A.arn,
            "sts:AssumeRole",
            ADMIN_ROLE_ARN,
            Decision.ALLOW,
            id="rule14-role-a-assume-admin",
        ),
        pytest.param(
            RULE14,
            ADMIN_ROLE_ARN,
            "iam:CreateUser",
            "*",
            Decision.ALLOW,
            id="rule14-admin-can-do-anything",
        ),
        pytest.param(
            RULE14,
            ROLE_A.arn,
            "iam:CreateUser",
            "*",
            Decision.IMPLICIT_DENY,
            id="rule14-role-a-is-not-admin",
        ),
    ],
)
def test_fixture_snapshot_questions(
    fixture_name, principal_arn, action, target_arn, expected
):
    result = can(fixture_account(fixture_name), principal_arn, action, target_arn)
    assert result.decision is expected
