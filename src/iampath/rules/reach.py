"""Reach rules 10-14: who can become whom (D27, D64, D69).

A reach line means the asker can act AS the target. A line to yourself
changes nothing - you are already yourself - so reach rules never draw one
(D88), unlike grant rules (D71).
Rules 10-12 share one loop, _reach_each_user (D90).
"""

from collections.abc import Callable
from typing import Any

from iampath.account import AccountPermissions, can
from iampath.edges import Edge
from iampath.evaluator import Decision
from iampath.snapshot import MAX_ACCESS_KEYS, Snapshot


def _reach_each_user(
    account: AccountPermissions,
    snapshot: Snapshot,
    asker_arn: str,
    *,
    action: str,
    rule: int,
    fact: str,
    blocked: Callable[[Any], bool],
    unblock_action: str | None,
) -> list[Edge]:
    """D90: the shared shape of rules 10-12 - one action on each other user.

    A fact about the user (named by `fact`) may block the action (D87, D89).
    Unknown -> line, marked unconfirmed (D30, D85). Not blocked -> line.
    Blocked -> line only if `unblock_action` is allowed too, with both
    answers as evidence, in the order asked. No unblock_action (None)
    -> a blocked user gets no line (rule 12, D91).
    """
    edges: list[Edge] = []
    for user in snapshot.users:
        if user.arn == asker_arn:
            continue  # D88: a reach line to yourself changes nothing
        first = can(account, asker_arn, action, user.arn)
        if first.decision != Decision.ALLOW:
            continue
        value = getattr(user, fact)  # a typo in `fact` -> AttributeError (loud)
        # None must be checked first: blocked(None) could crash (`None >= 2`).
        if value is None:
            edges.append(Edge(asker_arn, user.arn, rule, (first,), (fact,)))
        elif not blocked(value):
            edges.append(Edge(asker_arn, user.arn, rule, (first,)))
        elif unblock_action is not None:
            second = can(account, asker_arn, unblock_action, user.arn)
            if second.decision == Decision.ALLOW:
                edges.append(Edge(asker_arn, user.arn, rule, (first, second)))
    return edges


def create_access_key(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 10: iam:CreateAccessKey on a user -> reach line to that user.

    D87: blocked when the user already has MAX_ACCESS_KEYS keys; deleting
    one of them (iam:DeleteAccessKey) unblocks it.
    """
    return _reach_each_user(
        account,
        snapshot,
        asker_arn,
        action="iam:CreateAccessKey",
        rule=10,
        fact="access_key_count",
        blocked=lambda count: count >= MAX_ACCESS_KEYS,
        unblock_action="iam:DeleteAccessKey",
    )


def create_login_profile(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 11: iam:CreateLoginProfile on a user -> reach line to that user.

    D89: the creator chooses the console password. Blocked when the user
    already has one; deleting it (iam:DeleteLoginProfile) unblocks it.
    """
    return _reach_each_user(
        account,
        snapshot,
        asker_arn,
        action="iam:CreateLoginProfile",
        rule=11,
        fact="has_console_password",
        blocked=lambda has_password: has_password,
        unblock_action="iam:DeleteLoginProfile",
    )


def update_login_profile(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 12: iam:UpdateLoginProfile on a user -> reach line to that user.

    D91: the asker sets a new console password. Blocked when the user has no
    password (nothing to change); nothing unblocks it - creating the first
    password is rule 11's own line.
    """
    return _reach_each_user(
        account,
        snapshot,
        asker_arn,
        action="iam:UpdateLoginProfile",
        rule=12,
        fact="has_console_password",
        blocked=lambda has_password: not has_password,
        unblock_action=None,
    )
