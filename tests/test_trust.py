"""Trust policies (Phase 2 step 5, D77-D79)."""

import dataclasses
import json
import re
from pathlib import Path

import pytest

from iampath.evaluator import Decision
from iampath.snapshot import Role, Snapshot, load_snapshot
from iampath.trust import (
    PrincipalKind,
    RoleTrust,
    TrustedPrincipal,
    TrustResult,
    TrustRoute,
    TrustStatement,
    build_role_trust,
    classify_aws_principal,
    evaluate_service_trust,
    evaluate_trust,
    read_principal,
    read_trust_document,
    read_trust_statement,
    trust_statement_route,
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


ASSUME = "sts:AssumeRole"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def allow_erin(**extra):
    """A healthy trust statement (erin may AssumeRole) with keys changed/added."""
    return {
        "Effect": "Allow",
        "Principal": {"AWS": ERIN},
        "Action": ASSUME,
        **extra,
    }


def without(raw, key):
    """A copy of a raw statement with one key removed."""
    return {name: value for name, value in raw.items() if name != key}


TRUST_STATEMENT_CASES = [
    pytest.param(
        allow_erin(),
        TrustStatement("Allow", (ERIN_BY_NAME,), actions=(ASSUME,)),
        id="1-allow-erin",
    ),
    pytest.param(
        allow_erin(Condition=MFA, Sid="NeedsMfa"),
        TrustStatement(
            "Allow", (ERIN_BY_NAME,), actions=(ASSUME,), condition=MFA, sid="NeedsMfa"
        ),
        id="2-condition-and-sid-kept",
    ),
    pytest.param(
        {"Effect": "Deny", "Principal": "*", "Action": [ASSUME, "sts:TagSession"]},
        TrustStatement("Deny", (EVERYONE,), actions=(ASSUME, "sts:TagSession")),
        id="3-deny-everyone-two-actions",
    ),
    pytest.param(
        allow_erin(Condition={}),
        TrustStatement("Allow", (ERIN_BY_NAME,), actions=(ASSUME,)),
        id="4-empty-condition-is-none",
    ),
    pytest.param(
        without(allow_erin(NotAction="sts:TagSession"), "Action"),
        TrustStatement("Allow", (ERIN_BY_NAME,), not_actions=("sts:TagSession",)),
        id="5-not-action",
    ),
]


@pytest.mark.parametrize(("raw", "expected"), TRUST_STATEMENT_CASES)
def test_read_trust_statement(raw, expected):
    assert read_trust_statement(raw, ACCOUNT_ID) == expected


BROKEN_TRUST_STATEMENTS = [
    pytest.param(
        [allow_erin()],
        "trust statement must be an object, got " + json.dumps([allow_erin()]),
        id="6-not-an-object",
    ),
    pytest.param(
        without(allow_erin(Principle={"AWS": ERIN}), "Principal"),
        'trust statement: unknown key(s) ["Principle"]',
        id="7-typo-key-named-before-missing-principal",
    ),
    pytest.param(
        allow_erin(Effect="allow"),
        'Effect must be "Allow" or "Deny", got "allow"',
        id="8-lowercase-effect",
    ),
    pytest.param(
        without(allow_erin(), "Effect"),
        'Effect must be "Allow" or "Deny", got null',
        id="9-missing-effect",
    ),
    pytest.param(
        without(allow_erin(NotPrincipal={"AWS": ERIN}), "Principal"),
        '["NotPrincipal"] not allowed in a trust policy statement',
        id="10-not-principal-named-before-missing-principal",
    ),
    pytest.param(
        allow_erin(Resource="*"),
        '["Resource"] not allowed in a trust policy statement',
        id="11-resource",
    ),
    pytest.param(
        without(allow_erin(), "Principal"),
        "trust statement needs a Principal",
        id="12-no-principal",
    ),
    pytest.param(
        allow_erin(NotAction="sts:TagSession"),
        "trust statement needs exactly one of Action / NotAction",
        id="13-both-action-and-not-action",
    ),
    pytest.param(
        without(allow_erin(), "Action"),
        "trust statement needs exactly one of Action / NotAction",
        id="14-neither-action-nor-not-action",
    ),
    pytest.param(
        allow_erin(Action=[]),
        "Action: must be a string or a non-empty list, got []",
        id="15-empty-action-list",
    ),
    pytest.param(
        allow_erin(Principal={"Aws": ERIN}),
        'Principal: unknown key(s) ["Aws"]',
        id="16-principal-error-passes-through",
    ),
]


@pytest.mark.parametrize(("raw", "message"), BROKEN_TRUST_STATEMENTS)
def test_read_trust_statement_rejects_broken_shapes(raw, message):
    with pytest.raises(ValueError, match="^" + re.escape(message) + "$"):
        read_trust_statement(raw, ACCOUNT_ID)


FRANK = "arn:aws:iam::111122223333:user/frank"
BOB_ELSEWHERE = "arn:aws:iam::222233334444:user/bob"


def trust(principal, action=ASSUME, effect="Allow", key="Action", condition=None):
    """A trust statement read the real way (read_trust_statement)."""
    raw = {"Effect": effect, "Principal": principal, key: action}
    if condition is not None:
        raw["Condition"] = condition
    return read_trust_statement(raw, ACCOUNT_ID)


ROUTE_CASES = [
    pytest.param(trust({"AWS": ERIN}), TrustRoute.DIRECT, id="1-named"),
    pytest.param(trust({"AWS": FRANK}), None, id="2-someone-else-named"),
    pytest.param(
        trust({"AWS": "arn:aws:iam::111122223333:root"}),
        TrustRoute.ACCOUNT,
        id="3-account-root",
    ),
    pytest.param(trust("*"), TrustRoute.EVERYONE, id="4-everyone"),
    pytest.param(trust({"Service": EC2}), None, id="5-service-never-a-user"),
    pytest.param(trust({"Federated": SAML}), None, id="6-federated-never-a-user"),
    pytest.param(trust({"AWS": BOB_ELSEWHERE}), None, id="7-other-account"),
    pytest.param(
        trust({"AWS": [FRANK, ACCOUNT_ID]}), TrustRoute.ACCOUNT, id="8-frank-or-account"
    ),
    pytest.param(
        trust({"AWS": [ACCOUNT_ID, ERIN]}),
        TrustRoute.DIRECT,
        id="9-direct-beats-account",
    ),
    pytest.param(
        trust({"AWS": [ACCOUNT_ID, "*", ERIN]}),
        TrustRoute.DIRECT,
        id="10-direct-beats-everyone",
    ),
    pytest.param(
        trust({"AWS": [ACCOUNT_ID, "*"]}),
        TrustRoute.EVERYONE,
        id="11-everyone-beats-account",
    ),
    pytest.param(
        trust({"AWS": ERIN}, action="sts:TagSession"), None, id="12-other-action"
    ),
    pytest.param(
        trust({"AWS": ERIN}, action="sts:*"), TrustRoute.DIRECT, id="13-action-wildcard"
    ),
    pytest.param(
        trust({"AWS": ERIN}, action="STS:assumerole"),
        TrustRoute.DIRECT,
        id="14-action-ignores-case",
    ),
    pytest.param(
        trust({"AWS": ERIN}, action="sts:TagSession", key="NotAction"),
        TrustRoute.DIRECT,
        id="15-not-action-excludes-something-else",
    ),
    pytest.param(
        trust({"AWS": ERIN}, action=ASSUME, key="NotAction"),
        None,
        id="16-not-action-excludes-assume-role",
    ),
    pytest.param(
        trust({"AWS": ERIN}, effect="Deny"),
        TrustRoute.DIRECT,
        id="17-effect-ignored-here",
    ),
]


@pytest.mark.parametrize(("statement", "expected"), ROUTE_CASES)
def test_trust_statement_route(statement, expected):
    assert trust_statement_route(statement, ERIN, ASSUME) is expected


@pytest.mark.parametrize(
    ("actions", "not_actions"),
    [
        pytest.param((), (), id="neither"),
        pytest.param((ASSUME,), ("sts:TagSession",), id="both"),
    ],
)
def test_trust_statement_route_rejects_broken_action_part(actions, not_actions):
    # Built directly, skipping read_trust_statement (like D21's broken cases).
    statement = TrustStatement(
        "Allow", (ERIN_BY_NAME,), actions=actions, not_actions=not_actions
    )
    with pytest.raises(
        ValueError,
        match="^trust statement needs exactly one of Action / NotAction$",
    ):
        trust_statement_route(statement, ERIN, ASSUME)


ALLOW_ERIN = trust({"AWS": ERIN})
ALLOW_ERIN_WITH_MFA = trust({"AWS": ERIN}, condition=MFA)
ALLOW_ACCOUNT = trust({"AWS": ACCOUNT_ID})
ALLOW_EVERYONE = trust("*")
ALLOW_FRANK = trust({"AWS": FRANK})
DENY_EVERYONE = trust("*", effect="Deny")
DENY_ERIN = trust({"AWS": ERIN}, effect="Deny")
NO_MFA = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}
DENY_WITHOUT_MFA = trust("*", effect="Deny", condition=NO_MFA)
DENY_TAG_SESSION = trust("*", action="sts:TagSession", effect="Deny")

EVALUATE_TRUST_CASES = [
    pytest.param((), TrustResult(Decision.IMPLICIT_DENY), id="1-no-statements"),
    pytest.param(
        (ALLOW_ERIN,),
        TrustResult(Decision.ALLOW, TrustRoute.DIRECT, (ALLOW_ERIN,)),
        id="2-named",
    ),
    pytest.param(
        (ALLOW_ACCOUNT,),
        TrustResult(Decision.ALLOW, TrustRoute.ACCOUNT, (ALLOW_ACCOUNT,)),
        id="3-account",
    ),
    pytest.param(
        (ALLOW_EVERYONE,),
        TrustResult(Decision.ALLOW, TrustRoute.EVERYONE, (ALLOW_EVERYONE,)),
        id="4-everyone",
    ),
    pytest.param(
        (ALLOW_FRANK,), TrustResult(Decision.IMPLICIT_DENY), id="5-only-frank"
    ),
    pytest.param(
        (ALLOW_ERIN, DENY_EVERYONE),
        TrustResult(Decision.EXPLICIT_DENY, matched_statements=(DENY_EVERYONE,)),
        id="6-ban-beats-pass",
    ),
    pytest.param(
        (ALLOW_ERIN, DENY_WITHOUT_MFA),
        TrustResult(
            Decision.ALLOW,
            TrustRoute.DIRECT,
            (ALLOW_ERIN, DENY_WITHOUT_MFA),
            conditional=True,
        ),
        id="7-soft-ban-flags",
    ),
    pytest.param(
        (DENY_WITHOUT_MFA,),
        TrustResult(Decision.IMPLICIT_DENY),
        id="8-soft-ban-alone-grants-nothing",
    ),
    pytest.param(
        (ALLOW_ERIN_WITH_MFA, ALLOW_ACCOUNT),
        TrustResult(
            Decision.ALLOW,
            TrustRoute.DIRECT,
            (ALLOW_ERIN_WITH_MFA,),
            conditional=True,
        ),
        id="9-hostel-case-strongest-route-own-condition",
    ),
    pytest.param(
        (ALLOW_ERIN_WITH_MFA, ALLOW_ERIN),
        TrustResult(
            Decision.ALLOW, TrustRoute.DIRECT, (ALLOW_ERIN_WITH_MFA, ALLOW_ERIN)
        ),
        id="10-one-unconditional-line-is-enough",
    ),
    pytest.param(
        (ALLOW_ACCOUNT, ALLOW_EVERYONE, ALLOW_ERIN),
        TrustResult(Decision.ALLOW, TrustRoute.DIRECT, (ALLOW_ERIN,)),
        id="11-strongest-wins-whatever-the-order",
    ),
    pytest.param(
        (DENY_TAG_SESSION, ALLOW_ERIN),
        TrustResult(Decision.ALLOW, TrustRoute.DIRECT, (ALLOW_ERIN,)),
        id="12-ban-on-another-action-ignored",
    ),
    pytest.param(
        (DENY_EVERYONE, ALLOW_ERIN, DENY_ERIN),
        TrustResult(
            Decision.EXPLICIT_DENY, matched_statements=(DENY_EVERYONE, DENY_ERIN)
        ),
        id="13-every-hard-ban-is-evidence",
    ),
]


@pytest.mark.parametrize(("statements", "expected"), EVALUATE_TRUST_CASES)
def test_evaluate_trust(statements, expected):
    assert evaluate_trust(statements, ERIN, ASSUME) == expected


def test_broken_statement_after_a_ban_still_raises():
    # D22 Option A mirrored: every line is read before deciding.
    broken = TrustStatement("Allow", (ERIN_BY_NAME,))  # neither Action list
    with pytest.raises(
        ValueError,
        match="^trust statement needs exactly one of Action / NotAction$",
    ):
        evaluate_trust((DENY_EVERYONE, broken), ERIN, ASSUME)


RAW_ALLOW_ERIN = {"Effect": "Allow", "Principal": {"AWS": ERIN}, "Action": ASSUME}
RAW_ALLOW_EC2 = {"Effect": "Allow", "Principal": {"Service": EC2}, "Action": ASSUME}
RAW_TYPO = {"Effect": "Allow", "Principal": {"Aws": ERIN}, "Action": ASSUME}
EC2_TRUST = TrustStatement(
    "Allow", (TrustedPrincipal(PrincipalKind.SERVICE, EC2),), actions=(ASSUME,)
)

TRUST_DOCUMENT_CASES = [
    pytest.param(
        {"Version": "2012-10-17", "Statement": [RAW_ALLOW_ERIN, RAW_ALLOW_EC2]},
        (ALLOW_ERIN, EC2_TRUST),
        id="1-list-in-order",
    ),
    pytest.param({"Statement": RAW_ALLOW_ERIN}, (ALLOW_ERIN,), id="2-single-object"),
    pytest.param(
        {"Version": "2012-10-17", "Id": "trust-1", "Statement": [RAW_ALLOW_ERIN]},
        (ALLOW_ERIN,),
        id="3-id-allowed",
    ),
]


@pytest.mark.parametrize(("document", "expected"), TRUST_DOCUMENT_CASES)
def test_read_trust_document(document, expected):
    assert read_trust_document(document, ACCOUNT_ID) == expected


BROKEN_TRUST_DOCUMENTS = [
    pytest.param(
        [RAW_ALLOW_ERIN],
        "trust policy: must be an object, got " + json.dumps([RAW_ALLOW_ERIN]),
        id="4-not-an-object",
    ),
    pytest.param(
        {"Statment": [RAW_ALLOW_ERIN]},
        'trust policy: unknown key(s) ["Statment"]',
        id="5-typo-named-before-missing-statement",
    ),
    pytest.param(
        {"Version": "2012-10-17"},
        "trust policy: needs a Statement",
        id="6-no-statement",
    ),
    pytest.param(
        {"Statement": []},
        "trust policy: Statement must be an object or a non-empty list, got []",
        id="7-empty-list",
    ),
    pytest.param(
        {"Statement": "Allow"},
        'trust policy: Statement must be an object or a non-empty list, got "Allow"',
        id="8-string",
    ),
    pytest.param(
        {"Statement": [RAW_ALLOW_ERIN, RAW_TYPO]},
        'trust policy: Statement[1]: Principal: unknown key(s) ["Aws"]',
        id="9-position-of-broken-statement",
    ),
]


@pytest.mark.parametrize(("document", "message"), BROKEN_TRUST_DOCUMENTS)
def test_read_trust_document_rejects_broken_shapes(document, message):
    with pytest.raises(ValueError, match="^" + re.escape(message) + "$"):
        read_trust_document(document, ACCOUNT_ID)


ROLE_A = Role(
    name="RoleA",
    arn="arn:aws:iam::111122223333:role/RoleA",
    trust_document={"Statement": RAW_ALLOW_ERIN},
)
ROLE_B = Role(
    name="RoleB",
    arn="arn:aws:iam::111122223333:role/RoleB",
    trust_document={"Statement": [RAW_ALLOW_EC2]},
)
ROLE_B_TYPO = dataclasses.replace(ROLE_B, trust_document={"Statement": [RAW_TYPO]})


def test_build_role_trust_reads_every_role_in_order():
    trust_by_role = build_role_trust(
        Snapshot(account_id=ACCOUNT_ID, roles=(ROLE_A, ROLE_B))
    )
    assert trust_by_role == RoleTrust(
        statements_by_role_arn={ROLE_A.arn: (ALLOW_ERIN,), ROLE_B.arn: (EC2_TRUST,)},
        could_not_read={},
    )
    assert list(trust_by_role.statements_by_role_arn) == [ROLE_A.arn, ROLE_B.arn]


def test_build_role_trust_records_a_broken_role_and_keeps_going():
    trust_by_role = build_role_trust(
        Snapshot(account_id=ACCOUNT_ID, roles=(ROLE_B_TYPO, ROLE_A))
    )
    assert trust_by_role == RoleTrust(
        statements_by_role_arn={ROLE_A.arn: (ALLOW_ERIN,)},
        could_not_read={
            ROLE_B.arn: "role/RoleB: trust policy: Statement[0]: Principal: "
            'unknown key(s) ["Aws"]'
        },
    )


def test_build_role_trust_with_no_roles():
    assert build_role_trust(Snapshot(account_id=ACCOUNT_ID)) == RoleTrust({}, {})


CHAIN_SNAPSHOT = (
    Path(__file__).parent / "fixtures/rule14_assume_role_chain/snapshot.json"
)
CHAIN_ACCOUNT = "arn:aws:iam::111122223333"


@pytest.mark.parametrize(
    ("asker", "role", "decision", "route"),
    [
        pytest.param("user/erin", "role/RoleA", Decision.ALLOW, TrustRoute.DIRECT),
        pytest.param("role/RoleA", "role/AdminRole", Decision.ALLOW, TrustRoute.DIRECT),
        pytest.param("user/erin", "role/AdminRole", Decision.IMPLICIT_DENY, None),
    ],
)
def test_chain_fixture_trust_end_to_end(asker, role, decision, route):
    # The real fixture file, through loader -> build_role_trust -> evaluate_trust.
    snapshot = load_snapshot(json.loads(CHAIN_SNAPSHOT.read_text(encoding="utf-8")))
    trust_by_role = build_role_trust(snapshot)
    assert trust_by_role.could_not_read == {}
    result = evaluate_trust(
        trust_by_role.statements_by_role_arn[f"{CHAIN_ACCOUNT}:{role}"],
        f"{CHAIN_ACCOUNT}:{asker}",
        ASSUME,
    )
    assert (result.decision, result.route) == (decision, route)


# --- 7a-ii: evaluate_service_trust (D96, D97) ---
EC2 = "ec2.amazonaws.com"
LAMBDA = "lambda.amazonaws.com"
SOURCE_ACCOUNT = {"StringEquals": {"aws:SourceAccount": ACCOUNT_ID}}
ALLOW_EC2 = trust({"Service": EC2})
ALLOW_EC2_IF_SOURCE = trust({"Service": EC2}, condition=SOURCE_ACCOUNT)
ALLOW_LAMBDA = trust({"Service": LAMBDA})
ALLOW_EC2_IN_LIST = trust({"Service": [LAMBDA, EC2]})
ALLOW_EC2_TAG_SESSION = trust({"Service": EC2}, action="sts:TagSession")
DENY_EC2 = trust({"Service": EC2}, effect="Deny")
DENY_EC2_SOFT = trust({"Service": EC2}, effect="Deny", condition=SOURCE_ACCOUNT)
DENY_AWS_EVERYONE = trust({"AWS": "*"}, effect="Deny")

EVALUATE_SERVICE_TRUST_CASES = [
    pytest.param((), TrustResult(Decision.IMPLICIT_DENY), id="1-no-statements"),
    pytest.param(
        (ALLOW_EC2,),
        TrustResult(Decision.ALLOW, TrustRoute.SERVICE, (ALLOW_EC2,)),
        id="2-service-named",
    ),
    pytest.param(
        (ALLOW_EC2_IN_LIST,),
        TrustResult(Decision.ALLOW, TrustRoute.SERVICE, (ALLOW_EC2_IN_LIST,)),
        id="3-service-in-a-list",
    ),
    pytest.param(
        (ALLOW_LAMBDA,), TrustResult(Decision.IMPLICIT_DENY), id="4-other-service"
    ),
    pytest.param(
        (ALLOW_ACCOUNT,),
        TrustResult(Decision.IMPLICIT_DENY),
        id="5-account-never-names-a-service",
    ),
    pytest.param(
        (ALLOW_EVERYONE,),
        TrustResult(Decision.IMPLICIT_DENY),
        id="6-allow-star-does-not-let-a-service-in",
    ),
    pytest.param(
        (ALLOW_ERIN,), TrustResult(Decision.IMPLICIT_DENY), id="7-a-user-is-not-ec2"
    ),
    pytest.param(
        (ALLOW_EC2, DENY_EC2),
        TrustResult(Decision.EXPLICIT_DENY, matched_statements=(DENY_EC2,)),
        id="8-ban-beats-pass",
    ),
    pytest.param(
        (ALLOW_EC2, DENY_EVERYONE),
        TrustResult(Decision.EXPLICIT_DENY, matched_statements=(DENY_EVERYONE,)),
        id="9-deny-star-keeps-a-service-out",
    ),
    pytest.param(
        (ALLOW_EC2, DENY_AWS_EVERYONE),
        TrustResult(Decision.EXPLICIT_DENY, matched_statements=(DENY_AWS_EVERYONE,)),
        id="10-deny-aws-star-keeps-a-service-out",
    ),
    pytest.param(
        (ALLOW_EC2, DENY_EC2_SOFT),
        TrustResult(
            Decision.ALLOW,
            TrustRoute.SERVICE,
            (ALLOW_EC2, DENY_EC2_SOFT),
            conditional=True,
        ),
        id="11-soft-ban-flags",
    ),
    pytest.param(
        (ALLOW_EC2_IF_SOURCE,),
        TrustResult(
            Decision.ALLOW,
            TrustRoute.SERVICE,
            (ALLOW_EC2_IF_SOURCE,),
            conditional=True,
        ),
        id="12-conditional-pass",
    ),
    pytest.param(
        (ALLOW_EC2_TAG_SESSION,),
        TrustResult(Decision.IMPLICIT_DENY),
        id="13-other-action-ignored",
    ),
]


@pytest.mark.parametrize(("statements", "expected"), EVALUATE_SERVICE_TRUST_CASES)
def test_evaluate_service_trust(statements, expected):
    assert evaluate_service_trust(statements, EC2) == expected


def test_evaluate_service_trust_broken_statement_still_raises():
    # D21: every line's action part is read, even after a ban.
    broken = TrustStatement("Allow", (TrustedPrincipal(PrincipalKind.SERVICE, EC2),))
    with pytest.raises(
        ValueError,
        match="^trust statement needs exactly one of Action / NotAction$",
    ):
        evaluate_service_trust((DENY_EC2, broken), EC2)
