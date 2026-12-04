"""Reach rules 10-14: who can become whom (D27, D64, D69).

A reach line means the asker can act AS the target. A line to yourself
changes nothing - you are already yourself - so reach rules never draw one
(D88), unlike grant rules (D71).
"""

from iampath.account import AccountPermissions, can
from iampath.edges import Edge
from iampath.evaluator import Decision
from iampath.snapshot import MAX_ACCESS_KEYS, Snapshot


def create_access_key(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 10: iam:CreateAccessKey on a user -> reach line to that user.

    D87: the target's key count decides what else is needed. Room for a key
    -> line. Unknown (None) -> line, marked unconfirmed (D30, D85). Full
    (MAX_ACCESS_KEYS) -> line only if the asker may also delete one of them.
    """
    edges: list[Edge] = []
    for user in snapshot.users:
        if user.arn == asker_arn:
            continue  # D88: a reach line to yourself changes nothing
        create = can(account, asker_arn, "iam:CreateAccessKey", user.arn)
        if create.decision != Decision.ALLOW:
            continue
        # None must be checked first: `None < 2` raises TypeError.
        if user.access_key_count is None:
            edges.append(
                Edge(asker_arn, user.arn, 10, (create,), ("access_key_count",))
            )
        elif user.access_key_count < MAX_ACCESS_KEYS:
            edges.append(Edge(asker_arn, user.arn, 10, (create,)))
        else:
            delete = can(account, asker_arn, "iam:DeleteAccessKey", user.arn)
            if delete.decision == Decision.ALLOW:
                edges.append(Edge(asker_arn, user.arn, 10, (create, delete)))
    return edges
