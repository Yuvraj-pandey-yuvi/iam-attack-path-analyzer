"""Grant rules 1-9: who can give whom more permissions (D27, D64, D69).

Rules 3-9 share one shape - one action on each target of one kind - so the
loop lives once, in _grant_to_each (D72); each rule picks its targets.
"""

from iampath.account import AccountPermissions, can
from iampath.edges import Edge
from iampath.evaluator import Decision
from iampath.snapshot import Snapshot


def _grant_to_each(
    account: AccountPermissions,
    asker_arn: str,
    action: str,
    target_arns: list[str],
    rule: int,
) -> list[Edge]:
    """D72: the shared shape of rules 3-9 - one action on each target."""
    edges: list[Edge] = []
    for target_arn in target_arns:
        result = can(account, asker_arn, action, target_arn)
        if result.decision == Decision.ALLOW:
            edges.append(Edge(asker_arn, target_arn, rule, (result,)))
    return edges


def attach_user_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 3: iam:AttachUserPolicy on a user -> grant line to that user.

    D71: the asker is a target like any other (dave -> dave = self-escalation).
    """
    user_arns = [user.arn for user in snapshot.users]
    return _grant_to_each(account, asker_arn, "iam:AttachUserPolicy", user_arns, 3)


def attach_group_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 4: iam:AttachGroupPolicy on a group -> grant line to that group."""
    group_arns = [group.arn for group in snapshot.groups]
    return _grant_to_each(account, asker_arn, "iam:AttachGroupPolicy", group_arns, 4)


def attach_role_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 5: iam:AttachRolePolicy on a role -> grant line to that role."""
    role_arns = [role.arn for role in snapshot.roles]
    return _grant_to_each(account, asker_arn, "iam:AttachRolePolicy", role_arns, 5)


def put_user_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 6: iam:PutUserPolicy on a user -> grant line to that user."""
    user_arns = [user.arn for user in snapshot.users]
    return _grant_to_each(account, asker_arn, "iam:PutUserPolicy", user_arns, 6)


def put_group_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 7: iam:PutGroupPolicy on a group -> grant line to that group."""
    group_arns = [group.arn for group in snapshot.groups]
    return _grant_to_each(account, asker_arn, "iam:PutGroupPolicy", group_arns, 7)


def put_role_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 8: iam:PutRolePolicy on a role -> grant line to that role."""
    role_arns = [role.arn for role in snapshot.roles]
    return _grant_to_each(account, asker_arn, "iam:PutRolePolicy", role_arns, 8)


def add_user_to_group(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 9: iam:AddUserToGroup on a group -> grant line to that group.

    AWS checks only the group, so the asker can add anyone - herself
    included (D74: admin marking reads this line as "can join").
    """
    group_arns = [group.arn for group in snapshot.groups]
    return _grant_to_each(account, asker_arn, "iam:AddUserToGroup", group_arns, 9)
