"""Trust policies (Phase 2 step 5, D77-D79)."""

import dataclasses
import re

import pytest

from iampath.trust import (
    PrincipalKind,
    TrustedPrincipal,
    classify_aws_principal,
    read_principal,
)

ACCOUNT_ID = "111122223333"

CLASSIFY_CASES = [
    pytest.param(
        "arn:aws:iam::111122223333:user/erin",
        PrincipalKind.PRINCIPAL,
        "arn:aws:iam::111122223333:user/erin",
        id="1-user-named-directly",
    ),
    pytest.param(
        "arn:aws:iam::111122223333:role/dev/RoleA",
        PrincipalKind.PRINCIPAL,
        "arn:aws:iam::111122223333:role/dev/RoleA",
        id="2-role-with-path",
    ),
    pytest.param(
        "arn:aws:iam::111122223333:root",
        PrincipalKind.ACCOUNT,
        ACCOUNT_ID,
        id="3-root-arn-is-the-account",
    ),
    pytest.param(
        "111122223333", PrincipalKind.ACCOUNT, ACCOUNT_ID, id="4-bare-account-id"
    ),
    pytest.param("*", PrincipalKind.EVERYONE, "*", id="5-everyone"),
    pytest.param(
        "222233334444", PrincipalKind.OTHER, "222233334444", id="6-other-account-id"
    ),
    pytest.param(
        "arn:aws:iam::222233334444:user/bob",
        PrincipalKind.OTHER,
        "arn:aws:iam::222233334444:user/bob",
        id="7-other-accounts-user",
    ),
    pytest.param(
        "AROAEXAMPLEID123",
        PrincipalKind.OTHER,
        "AROAEXAMPLEID123",
        id="8-deleted-role-unique-id",
    ),
    pytest.param("arn:aws", PrincipalKind.OTHER, "arn:aws", id="9-too-short"),
    pytest.param(
        "111122223333:x",
        PrincipalKind.OTHER,
        "111122223333:x",
        id="10-starts-with-account-id",
    ),
    pytest.param(
        "arn:aws:iam::111122223333:role/a:b/RoleX",
        PrincipalKind.PRINCIPAL,
        "arn:aws:iam::111122223333:role/a:b/RoleX",
        id="11-colon-in-path",
    ),
    pytest.param(
        "arn:aws:sts::111122223333:assumed-role/RoleA/s",
        PrincipalKind.OTHER,
        "arn:aws:sts::111122223333:assumed-role/RoleA/s",
        id="12-sts-session-not-iam",
    ),
    pytest.param(
        "arn:aws-cn:iam::111122223333:user/erin",
        PrincipalKind.PRINCIPAL,
        "arn:aws-cn:iam::111122223333:user/erin",
        id="13-china-partition",
    ),
]


@pytest.mark.parametrize(("value", "kind", "expected_value"), CLASSIFY_CASES)
def test_classify_aws_principal(value, kind, expected_value):
    assert classify_aws_principal(value, ACCOUNT_ID) == TrustedPrincipal(
        kind, expected_value
    )


def test_trusted_principal_cannot_be_changed():
    principal = TrustedPrincipal(PrincipalKind.EVERYONE, "*")
    with pytest.raises(dataclasses.FrozenInstanceError):
        principal.kind = PrincipalKind.OTHER  # type: ignore[misc]


ERIN = "arn:aws:iam::111122223333:user/erin"
EC2 = "ec2.amazonaws.com"
LAMBDA = "lambda.amazonaws.com"
SAML = "arn:aws:iam::111122223333:saml-provider/Corp"
CANONICAL = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"

EVERYONE = TrustedPrincipal(PrincipalKind.EVERYONE, "*")
ERIN_BY_NAME = TrustedPrincipal(PrincipalKind.PRINCIPAL, ERIN)

READ_CASES = [
    pytest.param("*", (EVERYONE,), id="1-bare-star"),
    pytest.param({"AWS": ERIN}, (ERIN_BY_NAME,), id="2-one-aws-string"),
    pytest.param(
        {"AWS": [ERIN, ACCOUNT_ID]},
        (ERIN_BY_NAME, TrustedPrincipal(PrincipalKind.ACCOUNT, ACCOUNT_ID)),
        id="3-aws-list",
    ),
    pytest.param(
        {"Service": EC2},
        (TrustedPrincipal(PrincipalKind.SERVICE, EC2),),
        id="4-one-service",
    ),
    pytest.param(
        {"Service": [EC2, LAMBDA]},
        (
            TrustedPrincipal(PrincipalKind.SERVICE, EC2),
            TrustedPrincipal(PrincipalKind.SERVICE, LAMBDA),
        ),
        id="5-service-list",
    ),
    pytest.param(
        {"Service": LAMBDA, "AWS": ERIN},
        (ERIN_BY_NAME, TrustedPrincipal(PrincipalKind.SERVICE, LAMBDA)),
        id="6-fixed-key-order-not-file-order",
    ),
    pytest.param(
        {"Federated": SAML},
        (TrustedPrincipal(PrincipalKind.OTHER, SAML),),
        id="7-federated-is-other",
    ),
    pytest.param(
        {"CanonicalUser": CANONICAL},
        (TrustedPrincipal(PrincipalKind.OTHER, CANONICAL),),
        id="8-canonical-user-is-other",
    ),
    pytest.param({"AWS": "*"}, (EVERYONE,), id="9-star-under-aws"),
]


@pytest.mark.parametrize(("raw", "expected"), READ_CASES)
def test_read_principal(raw, expected):
    assert read_principal(raw, ACCOUNT_ID) == expected


BROKEN_PRINCIPALS = [
    pytest.param(
        ERIN,
        'Principal must be "*" or a non-empty object, got "' + ERIN + '"',
        id="10-bare-string-not-star",
    ),
    pytest.param(
        ["*"],
        'Principal must be "*" or a non-empty object, got ["*"]',
        id="11-list-holding-star",
    ),
    pytest.param(
        {}, 'Principal must be "*" or a non-empty object, got {}', id="12-empty"
    ),
    pytest.param(
        {"Aws": ERIN}, 'Principal: unknown key(s) ["Aws"]', id="13-unknown-key"
    ),
    pytest.param(
        {"AWS": 123},
        'Principal "AWS": must be a string or a non-empty list, got 123',
        id="14-number",
    ),
    pytest.param(
        {"AWS": []},
        'Principal "AWS": must be a string or a non-empty list, got []',
        id="15-empty-list",
    ),
    pytest.param(
        {"AWS": [ERIN, 7]},
        'Principal "AWS": every entry must be a non-empty string, got 7',
        id="16-number-in-list",
    ),
    pytest.param(
        {"AWS": ""},
        'Principal "AWS": every entry must be a non-empty string, got ""',
        id="17-empty-string",
    ),
    pytest.param(
        None,
        'Principal must be "*" or a non-empty object, got null',
        id="18-null",
    ),
]


@pytest.mark.parametrize(("raw", "message"), BROKEN_PRINCIPALS)
def test_read_principal_rejects_broken_shapes(raw, message):
    with pytest.raises(ValueError, match="^" + re.escape(message) + "$"):
        read_principal(raw, ACCOUNT_ID)
