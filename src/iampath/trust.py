"""Trust policies (Phase 2 step 5): who may become a role.

D77: inside one account, a trust policy that names a principal directly is
enough on its own; one that names only the account also needs the asker's
own policies to allow sts:AssumeRole. A Deny in either place blocks.
D78: every Principal entry is sorted into a kind when the trust policy is
read, then matched by kind - a Principal is not an ARN pattern.
D79: this module reads trust policies only; evaluator.py never imports it.
"""

from dataclasses import dataclass
from enum import StrEnum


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
