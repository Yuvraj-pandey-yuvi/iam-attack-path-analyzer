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


def _principal_strings(value: Any, key: str) -> tuple[str, ...]:
    """The strings under one Principal key: one string or a non-empty list (D80)."""
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list) and value:
        values = value
    else:
        raise ValueError(
            f'Principal "{key}": must be a string or a non-empty list, '
            f"got {json.dumps(value)}"
        )
    for item in values:
        if not isinstance(item, str) or not item:
            raise ValueError(
                f'Principal "{key}": every entry must be a non-empty string, '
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
        for value in _principal_strings(raw[key], key):
            if key == "AWS":
                found.append(classify_aws_principal(value, account_id))
            elif key == "Service":
                found.append(TrustedPrincipal(PrincipalKind.SERVICE, value))
            else:
                found.append(TrustedPrincipal(PrincipalKind.OTHER, value))
    return tuple(found)
