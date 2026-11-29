"""ARN -> label table (Phase 2 step 4, D55, D65-D68)."""

import dataclasses
import re

import pytest

from iampath.labels import build_label_by_arn
from iampath.snapshot import Group, Role, Snapshot, User

ACCOUNT = "111122223333"
ERIN = User(name="erin", arn=f"arn:aws:iam::{ACCOUNT}:user/dev/team1/erin")
FRANK = User(name="frank", arn=f"arn:aws:iam::{ACCOUNT}:user/frank")
DEVELOPERS = Group(name="Developers", arn=f"arn:aws:iam::{ACCOUNT}:group/Developers")
ADMINS = Group(name="Admins", arn=f"arn:aws:iam::{ACCOUNT}:group/Admins")
ROLE_A = Role(name="RoleA", arn=f"arn:aws:iam::{ACCOUNT}:role/RoleA", trust_document={})
ROLE_B = Role(name="RoleB", arn=f"arn:aws:iam::{ACCOUNT}:role/RoleB", trust_document={})
USER_DEPLOY = User(name="deploy", arn=f"arn:aws:iam::{ACCOUNT}:user/deploy")
ROLE_DEPLOY = Role(
    name="deploy", arn=f"arn:aws:iam::{ACCOUNT}:role/deploy", trust_document={}
)


def test_labels_are_type_and_name_never_cut_from_the_arn():
    snapshot = Snapshot(
        account_id=ACCOUNT, users=(ERIN,), groups=(DEVELOPERS,), roles=(ROLE_A,)
    )
    assert build_label_by_arn(snapshot) == {
        ERIN.arn: "user/erin",
        DEVELOPERS.arn: "group/Developers",
        ROLE_A.arn: "role/RoleA",
    }


def test_empty_snapshot_gives_an_empty_table():
    assert build_label_by_arn(Snapshot(account_id=ACCOUNT)) == {}


def test_a_user_and_a_role_may_share_a_name():
    snapshot = Snapshot(account_id=ACCOUNT, users=(USER_DEPLOY,), roles=(ROLE_DEPLOY,))
    assert build_label_by_arn(snapshot) == {
        USER_DEPLOY.arn: "user/deploy",
        ROLE_DEPLOY.arn: "role/deploy",
    }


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
                groups=(dataclasses.replace(DEVELOPERS, arn=ERIN.arn),),
            ),
            f"duplicate ARN {ERIN.arn}: user/erin and group/Developers",
            id="user-and-group",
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
                groups=(DEVELOPERS, dataclasses.replace(ADMINS, arn=DEVELOPERS.arn)),
            ),
            f"duplicate ARN {DEVELOPERS.arn}: group/Developers and group/Admins",
            id="two-groups",
        ),
        pytest.param(
            Snapshot(
                account_id=ACCOUNT,
                groups=(DEVELOPERS,),
                roles=(dataclasses.replace(ROLE_A, arn=DEVELOPERS.arn),),
            ),
            f"duplicate ARN {DEVELOPERS.arn}: group/Developers and role/RoleA",
            id="group-and-role",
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
        build_label_by_arn(snapshot)
