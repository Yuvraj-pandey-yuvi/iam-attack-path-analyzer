"""Account-level layer (Phase 2 step 3): every principal's statements, gathered once.

D54: everything is gathered up front, before any rule runs.
D55: principals are keyed by ARN.
D58: duplicate ARNs across users and roles reject the whole account.
"""

from dataclasses import dataclass

from iampath.evaluator import (
    EvaluationResult,
    Statement,
    evaluate_statements,
    gather_role_statements,
    gather_user_statements,
)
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


def build_account_permissions(snapshot: Snapshot) -> AccountPermissions:
    """D54: gather every principal once, before any rule runs.

    A principal whose policies can't be read (D19/D24) is recorded in
    could_not_analyse with the exact error; the scan carries on with the rest.
    """
    _reject_duplicate_arns(snapshot)
    groups_by_name = {group.name: group for group in snapshot.groups}
    policies_by_arn = {policy.arn: policy for policy in snapshot.managed_policies}
    statements_by_arn: dict[str, tuple[Statement, ...]] = {}
    could_not_analyse: dict[str, str] = {}
    for user in snapshot.users:
        try:
            statements_by_arn[user.arn] = gather_user_statements(
                user, groups_by_name, policies_by_arn
            )
        except ValueError as error:
            could_not_analyse[user.arn] = str(error)
    for role in snapshot.roles:
        try:
            statements_by_arn[role.arn] = gather_role_statements(role, policies_by_arn)
        except ValueError as error:
            could_not_analyse[role.arn] = str(error)
    return AccountPermissions(
        statements_by_arn=statements_by_arn, could_not_analyse=could_not_analyse
    )


def can(
    account: AccountPermissions, principal_arn: str, action: str, arn: str
) -> EvaluationResult:
    """Ask one question: may this principal do `action` on `arn`?

    D56: only principals in statements_by_arn may be asked. Anything else is a
    bug in the calling rule, so it raises KeyError - never a guessed answer.
    """
    statements = account.statements_by_arn.get(principal_arn)
    if statements is None:
        if principal_arn in account.could_not_analyse:
            reason = (
                "it could not be analysed (rules must only ask about "
                "principals in statements_by_arn)"
            )
        else:
            reason = "not a user or role in this snapshot"
        raise KeyError(f"no statements for {principal_arn}: {reason}")
    return evaluate_statements(statements, action, arn)
