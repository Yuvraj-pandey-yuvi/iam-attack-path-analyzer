"""Grant rules 1-9: who can give whom more permissions (D27, D64, D69).

Rules 3-9 share one shape - one action on each target of one kind - so the
loop lives once, in _grant_to_each (D72); each rule picks its targets.
Rules 1-2 ask about a managed policy and draw a line to every user, group
and role holding it, via _grant_through_policies (D75).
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


def _holders_of(snapshot: Snapshot, policy_arn: str) -> list[str]:
    """ARNs of every user, group and role the managed policy is attached to."""
    holders = [user.arn for user in snapshot.users if policy_arn in user.managed_arns]
    holders += [g.arn for g in snapshot.groups if policy_arn in g.managed_arns]
    holders += [role.arn for role in snapshot.roles if policy_arn in role.managed_arns]
    return holders


def _grant_through_policies(
    account: AccountPermissions,
    snapshot: Snapshot,
    asker_arn: str,
    action: str,
    policy_arns: list[str],
    rule: int,
) -> list[Edge]:
    """D75: rules 1-2 - one action on each policy, a line to each holder."""
    edges: list[Edge] = []
    for policy_arn in policy_arns:
        result = can(account, asker_arn, action, policy_arn)
        if result.decision == Decision.ALLOW:
            for holder_arn in _holders_of(snapshot, policy_arn):
                edges.append(Edge(asker_arn, holder_arn, rule, (result,)))
    return edges


def create_policy_version(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 1: iam:CreatePolicyVersion on a managed policy -> line to each holder.

    A new default version can say anything, so every holder can be empowered.
    """
    policy_arns = [policy.arn for policy in snapshot.managed_policies]
    return _grant_through_policies(
        account, snapshot, asker_arn, "iam:CreatePolicyVersion", policy_arns, 1
    )


def set_default_policy_version(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 2: iam:SetDefaultPolicyVersion -> line to each holder.

    D76: only policies WITH old versions count - the asker can only switch to
    a version that exists; admin marking checks those versions.
    """
    policy_arns = [
        policy.arn
        for policy in snapshot.managed_policies
        if policy.arn in snapshot.inactive_versions_by_arn
    ]
    return _grant_through_policies(
        account, snapshot, asker_arn, "iam:SetDefaultPolicyVersion", policy_arns, 2
    )
