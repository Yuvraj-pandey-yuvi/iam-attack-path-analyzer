"""Trust policies (Phase 2 step 5, D77-D79)."""

import dataclasses

import pytest

from iampath.trust import PrincipalKind, TrustedPrincipal, classify_aws_principal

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
