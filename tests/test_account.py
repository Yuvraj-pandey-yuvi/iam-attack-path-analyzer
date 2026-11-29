import dataclasses
import re

import pytest

from iampath.account import AccountPermissions, _reject_duplicate_arns
from iampath.snapshot import Role, Snapshot, User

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
