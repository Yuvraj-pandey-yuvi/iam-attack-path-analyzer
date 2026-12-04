"""Account-level layer (Phase 2 step 3): every principal's statements, gathered once.

D54: everything is gathered up front, before any rule runs.
D55: principals are keyed by ARN.
D58/D68: duplicate ARNs across users, groups and roles reject the whole
account (checked by build_label_by_arn).
D86: every role's trust policy is read here too, once (role_trust).
"""

from dataclasses import dataclass

from iampath.evaluator import (
    EvaluationResult,
    Statement,
    evaluate_statements,
    gather_role_statements,
    gather_user_statements,
)
from iampath.labels import build_label_by_arn
from iampath.snapshot import Snapshot
from iampath.trust import RoleTrust, build_role_trust


@dataclass(frozen=True)
class AccountPermissions:
    # D59: plain dicts. frozen only stops a field being pointed at another
    # object; nothing may modify these dicts after the builder returns them.
    statements_by_arn: dict[str, tuple[Statement, ...]]
    could_not_analyse: dict[str, str]
    # D86: who may become each role, read once up front. Required (no
    # default): a forgotten trust read is a TypeError, never 'nobody'.
    role_trust: RoleTrust


def build_account_permissions(snapshot: Snapshot) -> AccountPermissions:
    """D54: gather every principal once, before any rule runs.

    A principal whose policies can't be read (D19/D24) is recorded in
    could_not_analyse with the exact error; the scan carries on with the rest.
    D86: every role's trust policy is read once too; an unreadable one goes
    on role_trust.could_not_read (D84), never on could_not_analyse.
    """
    build_label_by_arn(snapshot)  # D58/D68: rejects duplicate ARNs; table unused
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
    role_trust = build_role_trust(snapshot)  # D86
    return AccountPermissions(
        statements_by_arn=statements_by_arn,
        could_not_analyse=could_not_analyse,
        role_trust=role_trust,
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
