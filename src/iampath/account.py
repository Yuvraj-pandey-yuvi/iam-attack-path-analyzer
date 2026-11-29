"""Account-level layer (Phase 2 step 3): every principal's statements, gathered once.

D54: everything is gathered up front, before any rule runs.
D55: principals are keyed by ARN.
D58: duplicate ARNs across users and roles reject the whole account.
"""

from dataclasses import dataclass

from iampath.evaluator import Statement
from iampath.snapshot import Snapshot


@dataclass(frozen=True)
class AccountPermissions:
    # D59: plain dicts. frozen only stops a field being pointed at another
    # object; nothing may modify these dicts after the builder returns them.
    statements_by_arn: dict[str, tuple[Statement, ...]]
    could_not_analyse: dict[str, str]


def _reject_duplicate_arns(snapshot: Snapshot) -> None:
    """D58: every user and role ARN must be unique (checked before gathering)."""
    principals = [(f"user/{user.name}", user.arn) for user in snapshot.users]
    principals += [(f"role/{role.name}", role.arn) for role in snapshot.roles]
    first_owner_by_arn: dict[str, str] = {}
    for label, arn in principals:
        first_owner = first_owner_by_arn.get(arn)
        if first_owner is not None:
            raise ValueError(f"duplicate ARN {arn}: {first_owner} and {label}")
        first_owner_by_arn[arn] = label
