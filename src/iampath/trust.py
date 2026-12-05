"""Trust policies (Phase 2 step 5): who may become a role.

D77: inside one account, a trust policy that names a principal directly is
enough on its own; one that names only the account also needs the asker's
own policies to allow sts:AssumeRole. A Deny in either place blocks.
D78: every Principal entry is sorted into a kind when the trust policy is
read, then matched by kind - a Principal is not an ARN pattern.
D79: this module reads trust policies only; evaluator.py never imports it.
"""

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from iampath.evaluator import Decision, action_matches
from iampath.snapshot import Snapshot


class PrincipalKind(StrEnum):
    PRINCIPAL = "principal"  # a user or role in this account, named directly
    ACCOUNT = "account"  # this whole account (two ways to write it)
    EVERYONE = "everyone"  # "*"
    SERVICE = "service"  # an AWS service, e.g. ec2.amazonaws.com (step 7)
    OTHER = "other"  # federated, other accounts, deleted principals: never match


@dataclass(frozen=True)
class TrustedPrincipal:
    kind: PrincipalKind
    value: str


def classify_aws_principal(value: str, account_id: str) -> TrustedPrincipal:
    """Sort one string found under a trust policy's "AWS" key into its kind.

    Whole-string checks first, so "111122223333:x" is never the account.
    split(":", 5) because IAM paths may contain ":". The partition (parts[1])
    is not checked, so aws-cn / aws-us-gov accounts still match their own users.
    """
    if value == "*":
        return TrustedPrincipal(PrincipalKind.EVERYONE, value)
    if value == account_id:
        return TrustedPrincipal(PrincipalKind.ACCOUNT, account_id)
    parts = value.split(":", 5)
    if (
        len(parts) == 6
        and parts[0] == "arn"
        and parts[2] == "iam"
        and parts[4] == account_id
    ):
        if parts[5] == "root":
            return TrustedPrincipal(PrincipalKind.ACCOUNT, account_id)
        return TrustedPrincipal(PrincipalKind.PRINCIPAL, value)
    return TrustedPrincipal(PrincipalKind.OTHER, value)


PRINCIPAL_KEYS = ("AWS", "Service", "Federated", "CanonicalUser")


def _string_list(value: Any, where: str) -> tuple[str, ...]:
    """One string or a non-empty list of non-empty strings (D80)."""
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list) and value:
        values = value
    else:
        raise ValueError(
            f"{where}: must be a string or a non-empty list, got {json.dumps(value)}"
        )
    for item in values:
        if not isinstance(item, str) or not item:
            raise ValueError(
                f"{where}: every entry must be a non-empty string, "
                f"got {json.dumps(item)}"
            )
    return tuple(values)


def read_principal(raw: Any, account_id: str) -> tuple[TrustedPrincipal, ...]:
    """Sort every entry of a trust statement's Principal into its kind (D78).

    D80: a shape AWS would reject raises ValueError; the caller adds which
    role it was reading. Keys are read in PRINCIPAL_KEYS order, not file order.
    """
    if raw == "*":
        return (TrustedPrincipal(PrincipalKind.EVERYONE, "*"),)
    if not isinstance(raw, dict) or not raw:
        raise ValueError(
            f'Principal must be "*" or a non-empty object, got {json.dumps(raw)}'
        )
    unknown = sorted(set(raw) - set(PRINCIPAL_KEYS))
    if unknown:
        raise ValueError(f"Principal: unknown key(s) {json.dumps(unknown)}")
    found = []
    for key in PRINCIPAL_KEYS:
        if key not in raw:
            continue
        for value in _string_list(raw[key], f'Principal "{key}"'):
            if key == "AWS":
                found.append(classify_aws_principal(value, account_id))
            elif key == "Service":
                found.append(TrustedPrincipal(PrincipalKind.SERVICE, value))
            else:
                found.append(TrustedPrincipal(PrincipalKind.OTHER, value))
    return tuple(found)


# D81: a trust statement holds exactly what AWS allows in one - no Resource.
TRUST_STATEMENT_KEYS = frozenset(
    {"Sid", "Effect", "Principal", "Action", "NotAction", "Condition"}
)
# Known policy elements that AWS refuses in a trust policy: own messages below.
NOT_ALLOWED_IN_TRUST = frozenset({"NotPrincipal", "Resource", "NotResource"})


@dataclass(frozen=True)
class TrustStatement:
    effect: str
    principals: tuple[TrustedPrincipal, ...]
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    condition: dict[str, Any] | None = None
    sid: str | None = None


def read_trust_statement(raw: Any, account_id: str) -> TrustStatement:
    """Turn one raw trust-policy statement into a TrustStatement (D81).

    D80: every shape AWS would reject raises ValueError. The most specific
    problem is reported first (NotPrincipal before "Principal missing").
    """
    if not isinstance(raw, dict):
        raise ValueError(f"trust statement must be an object, got {json.dumps(raw)}")
    unknown = sorted(set(raw) - TRUST_STATEMENT_KEYS - NOT_ALLOWED_IN_TRUST)
    if unknown:
        raise ValueError(f"trust statement: unknown key(s) {json.dumps(unknown)}")
    effect = raw.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise ValueError(f'Effect must be "Allow" or "Deny", got {json.dumps(effect)}')
    not_allowed = sorted(set(raw) & NOT_ALLOWED_IN_TRUST)
    if not_allowed:
        raise ValueError(
            f"{json.dumps(not_allowed)} not allowed in a trust policy statement"
        )
    if "Principal" not in raw:
        raise ValueError("trust statement needs a Principal")
    has_action = "Action" in raw
    has_not_action = "NotAction" in raw
    if has_action == has_not_action:
        raise ValueError("trust statement needs exactly one of Action / NotAction")
    return TrustStatement(
        effect=effect,
        principals=read_principal(raw["Principal"], account_id),
        actions=_string_list(raw["Action"], "Action") if has_action else (),
        not_actions=(
            _string_list(raw["NotAction"], "NotAction") if has_not_action else ()
        ),
        condition=raw.get("Condition") or None,
        sid=raw.get("Sid"),
    )


class TrustRoute(StrEnum):
    """HOW a trust statement lets an asker in (D77, D82)."""

    DIRECT = "direct"  # named by ARN: the trust policy alone is enough
    EVERYONE = "everyone"  # "*": treated like DIRECT, labelled (prove in a lab)
    ACCOUNT = "account"  # the whole account: asker's own policies must allow too
    SERVICE = "service"  # an AWS service named in Principal.Service (D96, D97)


def _trust_action_matches(statement: TrustStatement, action: str) -> bool:
    """Action = 'only these'; NotAction = 'everything except these' (D21 shape).

    Raises on neither/both: `not any(())` is True, so a statement with no
    actions would silently cover every action (the D21 empty-tuple trap).
    """
    has_actions = bool(statement.actions)
    has_not_actions = bool(statement.not_actions)
    if has_actions == has_not_actions:
        raise ValueError("trust statement needs exactly one of Action / NotAction")
    if has_actions:
        return any(action_matches(pattern, action) for pattern in statement.actions)
    return not any(action_matches(pattern, action) for pattern in statement.not_actions)


def _route_for(
    principals: tuple[TrustedPrincipal, ...], asker_arn: str
) -> TrustRoute | None:
    """The strongest way this Principal list names the asker, or None.

    DIRECT beats EVERYONE beats ACCOUNT, wherever they sit in the list.
    Service / other entries never name a user or role.
    """
    if any(
        principal.kind is PrincipalKind.PRINCIPAL and principal.value == asker_arn
        for principal in principals
    ):
        return TrustRoute.DIRECT
    if any(principal.kind is PrincipalKind.EVERYONE for principal in principals):
        return TrustRoute.EVERYONE
    if any(principal.kind is PrincipalKind.ACCOUNT for principal in principals):
        return TrustRoute.ACCOUNT
    return None


def trust_statement_route(
    statement: TrustStatement, asker_arn: str, action: str
) -> TrustRoute | None:
    """Is this trust statement ABOUT this asker doing this action, and how?

    Effect is ignored here (combining decides Allow vs Deny, like D21/D22).
    Both halves are always evaluated, so a broken statement raises whichever
    asker is asked (D21: no short-circuit).
    """
    action_ok = _trust_action_matches(statement, action)
    route = _route_for(statement.principals, asker_arn)
    return route if action_ok else None


# D82: the order IS the ranking - the strongest way in comes first.
ROUTE_RANK = (
    TrustRoute.DIRECT,
    TrustRoute.EVERYONE,
    TrustRoute.ACCOUNT,
    TrustRoute.SERVICE,
)


@dataclass(frozen=True)
class TrustResult:
    """The trust policy's answer for one asker (D17 shape + the route, D83)."""

    decision: Decision
    route: TrustRoute | None = None
    matched_statements: tuple[TrustStatement, ...] = ()
    conditional: bool = False


def evaluate_trust(
    statements: tuple[TrustStatement, ...], asker_arn: str, action: str
) -> TrustResult:
    """Combine every trust statement about this asker (D22's three boxes).

    D83: only the STRONGEST route is reported; `conditional` and the evidence
    describe that route's own Allow lines (plus any conditional Deny, D18).
    Every statement is read before deciding, so a broken one always raises.
    """
    found: list[tuple[TrustRoute, TrustStatement]] = []
    for statement in statements:
        route = trust_statement_route(statement, asker_arn, action)
        if route is not None:
            found.append((route, statement))
    return _combine_trust(found)


def _combine_trust(found: list[tuple[TrustRoute, TrustStatement]]) -> TrustResult:
    """D96: decide from the statements already found to be ABOUT the asker.

    Shared by evaluate_trust (users/roles) and evaluate_service_trust (AWS
    services), so the three boxes - hard Deny, Allow, soft Deny - live once.
    """
    allows: list[tuple[TrustRoute, TrustStatement]] = []
    hard_denies: list[TrustStatement] = []
    soft_denies: list[TrustStatement] = []
    for route, statement in found:
        if statement.effect == "Allow":
            allows.append((route, statement))
        elif statement.condition:
            soft_denies.append(statement)
        else:
            hard_denies.append(statement)

    if hard_denies:
        return TrustResult(
            Decision.EXPLICIT_DENY, matched_statements=tuple(hard_denies)
        )
    if not allows:
        return TrustResult(Decision.IMPLICIT_DENY)
    best = next(rank for rank in ROUTE_RANK if any(r is rank for r, _ in allows))
    best_lines = tuple(statement for r, statement in allows if r is best)
    has_unconditional_line = any(not line.condition for line in best_lines)
    return TrustResult(
        Decision.ALLOW,
        route=best,
        matched_statements=best_lines + tuple(soft_denies),
        conditional=(not has_unconditional_line) or bool(soft_denies),
    )


ASSUME_ROLE = "sts:AssumeRole"


def _names_service(statement: TrustStatement, service: str) -> bool:
    """D97: is this line about this AWS service?

    An explicit Service entry counts for Allow and Deny. "*" counts only on a
    Deny: unsure whether "*" lets a service in, so it may only keep one out
    (an unknown may hide a path, never invent one - D30's idea).
    """
    for principal in statement.principals:
        if principal.kind is PrincipalKind.SERVICE and principal.value == service:
            return True
        if principal.kind is PrincipalKind.EVERYONE and statement.effect == "Deny":
            return True
    return False


def evaluate_service_trust(
    statements: tuple[TrustStatement, ...], service: str
) -> TrustResult:
    """D96: may this AWS service (e.g. ec2.amazonaws.com) become the role?

    Checker S: keeps the lines about the service and sts:AssumeRole, then the
    shared _combine_trust decides. The account and a named user never name a
    service. Every line's action part is read, so a broken one always raises.
    """
    found: list[tuple[TrustRoute, TrustStatement]] = []
    for statement in statements:
        action_ok = _trust_action_matches(statement, ASSUME_ROLE)
        if action_ok and _names_service(statement, service):
            found.append((TrustRoute.SERVICE, statement))
    return _combine_trust(found)


TRUST_DOCUMENT_KEYS = frozenset({"Version", "Id", "Statement"})


def read_trust_document(document: Any, account_id: str) -> tuple[TrustStatement, ...]:
    """A role's whole trust policy -> its statements, in order (D80).

    Every error starts "trust policy: " (the caller adds the role, D24).
    """
    try:
        return _read_trust_statements(document, account_id)
    except ValueError as error:
        raise ValueError(f"trust policy: {error}") from error


def _read_trust_statements(
    document: Any, account_id: str
) -> tuple[TrustStatement, ...]:
    """The statements of a trust policy; messages without the prefix.

    "Statement" may be one object or a non-empty list. A broken statement's
    error names its position: "Statement[1]: ...".
    """
    if not isinstance(document, dict):
        raise ValueError(f"must be an object, got {json.dumps(document)}")
    unknown = sorted(set(document) - TRUST_DOCUMENT_KEYS)
    if unknown:
        raise ValueError(f"unknown key(s) {json.dumps(unknown)}")
    if "Statement" not in document:
        raise ValueError("needs a Statement")
    raw_statements = document["Statement"]
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    elif not isinstance(raw_statements, list) or not raw_statements:
        raise ValueError(
            "Statement must be an object or a non-empty list, "
            f"got {json.dumps(raw_statements)}"
        )
    statements = []
    for position, raw in enumerate(raw_statements):
        try:
            statements.append(read_trust_statement(raw, account_id))
        except ValueError as error:
            raise ValueError(f"Statement[{position}]: {error}") from error
    return tuple(statements)


@dataclass(frozen=True)
class RoleTrust:
    # D84: a role whose trust policy can't be read is still an asker (its
    # own permissions live in AccountPermissions); only "who can become it?"
    # is unknown. Same rule as D59: nothing modifies these dicts afterwards.
    statements_by_role_arn: dict[str, tuple[TrustStatement, ...]]
    could_not_read: dict[str, str]


def build_role_trust(snapshot: Snapshot) -> RoleTrust:
    """Read every role's trust policy once (D54 style), recording broken ones."""
    statements_by_role_arn: dict[str, tuple[TrustStatement, ...]] = {}
    could_not_read: dict[str, str] = {}
    for role in snapshot.roles:
        try:
            statements_by_role_arn[role.arn] = read_trust_document(
                role.trust_document, snapshot.account_id
            )
        except ValueError as error:
            could_not_read[role.arn] = f"role/{role.name}: {error}"
    return RoleTrust(
        statements_by_role_arn=statements_by_role_arn, could_not_read=could_not_read
    )
