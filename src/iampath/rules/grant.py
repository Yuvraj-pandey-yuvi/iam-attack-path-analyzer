"""Grant rules 1-9: who can give whom more permissions (D27, D64, D69)."""

from iampath.account import AccountPermissions, can
from iampath.edges import Edge
from iampath.evaluator import Decision
from iampath.snapshot import Snapshot


def attach_user_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 3: iam:AttachUserPolicy on a user -> grant line to that user.

    D71: the asker is a target like any other (dave -> dave = self-escalation).
    """
    edges: list[Edge] = []
    for user in snapshot.users:
        result = can(account, asker_arn, "iam:AttachUserPolicy", user.arn)
        if result.decision == Decision.ALLOW:
            edges.append(Edge(asker_arn, user.arn, 3, (result,)))
    return edges
