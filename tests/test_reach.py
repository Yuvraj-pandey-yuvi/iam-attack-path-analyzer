"""Reach rules 10-14 (Phase 2 step 6, D69, D87, D88)."""

import pytest

from iampath.account import build_account_permissions, can
from iampath.edges import Edge
from iampath.evaluator import Decision
from iampath.rules.reach import (
    _pass_role_to_service,
    assume_role,
    create_access_key,
    create_login_profile,
    pass_role_to_cloudformation,
    pass_role_to_ec2,
    pass_role_to_ecs,
    pass_role_to_lambda_event_source,
    pass_role_to_lambda_invoke,
    run_command_on_instance,
    update_assume_role_policy,
    update_function_code,
    update_login_profile,
)
from iampath.snapshot import (
    Ec2Instance,
    EventSource,
    InlinePolicy,
    InstanceProfile,
    LambdaFunction,
    Role,
    Snapshot,
    User,
)
from iampath.trust import TrustRoute, evaluate_service_trust, evaluate_trust

ACCOUNT = "111122223333"
ERIN_ARN = f"arn:aws:iam::{ACCOUNT}:user/erin"
FRANK_ARN = f"arn:aws:iam::{ACCOUNT}:user/frank"
CREATE_KEY = "iam:CreateAccessKey"
DELETE_KEY = "iam:DeleteAccessKey"


def allow(action, resource):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def user(name, *statements, access_key_count=None, has_console_password=None):
    """A user whose one inline policy holds the given statements (if any)."""
    inline = ()
    if statements:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
        inline = (InlinePolicy(name="test", document=document),)
    return User(
        name=name,
        arn=f"arn:aws:iam::{ACCOUNT}:user/{name}",
        inline_policies=inline,
        access_key_count=access_key_count,
        has_console_password=has_console_password,
    )


def run_rule10(asker_arn, users, roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, create_access_key(account, snapshot, asker_arn)


@pytest.mark.parametrize("key_count", [0, 1])
def test_rule10_reaches_a_user_with_room_for_a_key(key_count):
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=key_count)
    account, edges = run_rule10(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_KEY, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 10, (create,))]


def test_rule10_unknown_key_count_keeps_the_line_unconfirmed():
    # D30/D85: an unknown fact can only block a path -> keep it, say so.
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    account, edges = run_rule10(ERIN_ARN, (erin, user("frank")))
    create = can(account, ERIN_ARN, CREATE_KEY, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 10, (create,), ("access_key_count",))]


def test_rule10_full_slots_and_delete_allowed_is_a_line_with_both_answers():
    # D87: delete one of frank's keys, then create one (in the order asked).
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN), allow(DELETE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=2)
    account, edges = run_rule10(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_KEY, FRANK_ARN)
    delete = can(account, ERIN_ARN, DELETE_KEY, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 10, (create, delete))]


def test_rule10_full_slots_without_delete_is_no_line():
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=2)
    _, edges = run_rule10(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule10_delete_alone_is_not_enough():
    # Copy-paste guard: the second question never replaces the first.
    erin = user("erin", allow(DELETE_KEY, FRANK_ARN))
    frank = user("frank", access_key_count=0)
    _, edges = run_rule10(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule10_never_draws_a_line_to_yourself():
    # D88: erin may make keys for every user, herself included.
    erin = user("erin", allow(CREATE_KEY, f"arn:aws:iam::{ACCOUNT}:user/*"))
    frank = user("frank", access_key_count=0)
    _, edges = run_rule10(ERIN_ARN, (erin, frank))
    assert [(edge.source, edge.target) for edge in edges] == [(ERIN_ARN, FRANK_ARN)]


def test_rule10_targets_users_only_never_roles():
    # Roles have no access keys.
    erin = user("erin", allow(CREATE_KEY, "*"))
    frank = user("frank", access_key_count=0)
    deploy = Role(
        name="DeployRole",
        arn=f"arn:aws:iam::{ACCOUNT}:role/DeployRole",
        trust_document={},
    )
    _, edges = run_rule10(ERIN_ARN, (erin, frank), roles=(deploy,))
    assert [edge.target for edge in edges] == [FRANK_ARN]


CREATE_LOGIN = "iam:CreateLoginProfile"
DELETE_LOGIN = "iam:DeleteLoginProfile"


def run_rule11(asker_arn, users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users)
    account = build_account_permissions(snapshot)
    return account, create_login_profile(account, snapshot, asker_arn)


def test_rule11_reaches_a_user_without_a_password():
    # Full Edge: also proves the helper passes rule=11, not a hard-coded 10.
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=False)
    account, edges = run_rule11(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_LOGIN, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 11, (create,))]


def test_rule11_unknown_password_keeps_the_line_unconfirmed():
    # D30/D85: the label is rule 11's own fact, not rule 10's.
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    account, edges = run_rule11(ERIN_ARN, (erin, user("frank")))
    create = can(account, ERIN_ARN, CREATE_LOGIN, FRANK_ARN)
    assert edges == [
        Edge(ERIN_ARN, FRANK_ARN, 11, (create,), ("has_console_password",))
    ]


def test_rule11_existing_password_and_delete_allowed_is_a_line_with_both():
    # D89: delete frank's password, then create a new one (order asked).
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN), allow(DELETE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    account, edges = run_rule11(ERIN_ARN, (erin, frank))
    create = can(account, ERIN_ARN, CREATE_LOGIN, FRANK_ARN)
    delete = can(account, ERIN_ARN, DELETE_LOGIN, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 11, (create, delete))]


def test_rule11_existing_password_without_delete_is_no_line():
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    _, edges = run_rule11(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule11_is_not_fooled_by_rule10s_action():
    # Copy-paste guard: CreateAccessKey is rule 10's permission, not rule 11's.
    erin = user("erin", allow(CREATE_KEY, FRANK_ARN))
    frank = user("frank", has_console_password=False)
    _, edges = run_rule11(ERIN_ARN, (erin, frank))
    assert edges == []


UPDATE_LOGIN = "iam:UpdateLoginProfile"


def run_rule12(asker_arn, users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users)
    account = build_account_permissions(snapshot)
    return account, update_login_profile(account, snapshot, asker_arn)


def test_rule12_reaches_a_user_who_has_a_password():
    erin = user("erin", allow(UPDATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    account, edges = run_rule12(ERIN_ARN, (erin, frank))
    update = can(account, ERIN_ARN, UPDATE_LOGIN, FRANK_ARN)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 12, (update,))]


def test_rule12_unknown_password_keeps_the_line_unconfirmed():
    erin = user("erin", allow(UPDATE_LOGIN, FRANK_ARN))
    account, edges = run_rule12(ERIN_ARN, (erin, user("frank")))
    update = can(account, ERIN_ARN, UPDATE_LOGIN, FRANK_ARN)
    assert edges == [
        Edge(ERIN_ARN, FRANK_ARN, 12, (update,), ("has_console_password",))
    ]


def test_rule12_no_password_is_no_line_and_nothing_unblocks_it():
    # D91: nothing to change. Even CreateLoginProfile doesn't help HERE -
    # that is rule 11's own line, never rule 12's.
    erin = user("erin", allow(UPDATE_LOGIN, FRANK_ARN), allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=False)
    _, edges = run_rule12(ERIN_ARN, (erin, frank))
    assert edges == []


def test_rule12_is_not_fooled_by_rule11s_action():
    # Copy-paste guard: CreateLoginProfile is rule 11's permission.
    erin = user("erin", allow(CREATE_LOGIN, FRANK_ARN))
    frank = user("frank", has_console_password=True)
    _, edges = run_rule12(ERIN_ARN, (erin, frank))
    assert edges == []


ASSUME = "sts:AssumeRole"
ROLE_A_ARN = f"arn:aws:iam::{ACCOUNT}:role/RoleA"
ADMIN_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/AdminRole"
NO_MFA = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}


def trusts(principal):
    """A trust policy letting `principal` (an ARN, account id or "*") in."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": ASSUME}
        ],
    }


def role(name, trust_document, *statements):
    inline = ()
    if statements:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
        inline = (InlinePolicy(name="test", document=document),)
    return Role(
        name=name,
        arn=f"arn:aws:iam::{ACCOUNT}:role/{name}",
        trust_document=trust_document,
        inline_policies=inline,
    )


def run_rule14(asker_arn, users=(), roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, assume_role(account, snapshot, asker_arn)


def evidence_for(account, asker_arn, role_arn):
    """The two answers rule 14 must carry, in the order asked (D92)."""
    statements = account.role_trust.statements_by_role_arn[role_arn]
    return (
        evaluate_trust(statements, asker_arn, ASSUME),
        can(account, asker_arn, ASSUME, role_arn),
    )


def test_rule14_trust_naming_you_is_enough_on_its_own():
    # D77 case 1: erin has NO policies; the trust policy names her directly.
    account, edges = run_rule14(
        ERIN_ARN, users=(user("erin"),), roles=(role("RoleA", trusts(ERIN_ARN)),)
    )
    evidence = evidence_for(account, ERIN_ARN, ROLE_A_ARN)
    assert evidence[1].decision == Decision.IMPLICIT_DENY  # D92: kept anyway
    assert edges == [Edge(ERIN_ARN, ROLE_A_ARN, 14, evidence)]


def test_rule14_your_own_explicit_deny_still_blocks_a_direct_trust():
    # D77 case 3: a ban anywhere wins.
    erin = user("erin", {"Effect": "Deny", "Action": ASSUME, "Resource": "*"})
    _, edges = run_rule14(
        ERIN_ARN, users=(erin,), roles=(role("RoleA", trusts(ERIN_ARN)),)
    )
    assert edges == []


def test_rule14_trusting_the_account_needs_your_own_allow():
    # D77 case 2: the account is trusted, erin's own policies say nothing.
    _, edges = run_rule14(
        ERIN_ARN, users=(user("erin"),), roles=(role("RoleA", trusts(ACCOUNT)),)
    )
    assert edges == []


def test_rule14_trusting_the_account_plus_your_own_allow_is_a_line():
    erin = user("erin", allow(ASSUME, ROLE_A_ARN))
    account, edges = run_rule14(
        ERIN_ARN, users=(erin,), roles=(role("RoleA", trusts(ACCOUNT)),)
    )
    evidence = evidence_for(account, ERIN_ARN, ROLE_A_ARN)
    assert evidence[0].route == TrustRoute.ACCOUNT
    assert edges == [Edge(ERIN_ARN, ROLE_A_ARN, 14, evidence)]


def test_rule14_trusting_everyone_is_a_line_labelled_everyone():
    # D82: "*" is treated like naming the asker, but keeps its own label.
    _, edges = run_rule14(
        ERIN_ARN, users=(user("erin"),), roles=(role("RoleA", trusts("*")),)
    )
    assert [edge.evidence[0].route for edge in edges] == [TrustRoute.EVERYONE]


def test_rule14_trust_naming_someone_else_is_no_line():
    _, edges = run_rule14(
        ERIN_ARN,
        users=(user("erin", allow(ASSUME, "*")), user("frank")),
        roles=(role("RoleA", trusts(FRANK_ARN)),),
    )
    assert edges == []


def test_rule14_a_role_can_assume_another_role():
    # Chains: roles are askers too (the analysed principals include roles).
    role_a = role("RoleA", trusts(ERIN_ARN))
    admin = role("AdminRole", trusts(ROLE_A_ARN))
    _, edges = run_rule14(ROLE_A_ARN, roles=(role_a, admin))
    assert [(edge.source, edge.target) for edge in edges] == [
        (ROLE_A_ARN, ADMIN_ROLE_ARN)
    ]


def test_rule14_never_draws_a_line_from_a_role_to_itself():
    # D88: RoleA trusts the whole account, and may assume anything.
    role_a = role("RoleA", trusts(ACCOUNT), allow(ASSUME, "*"))
    _, edges = run_rule14(ROLE_A_ARN, roles=(role_a,))
    assert edges == []


def test_rule14_no_line_into_a_role_whose_trust_policy_is_unreadable():
    # D84: RoleB's trust policy is {} (no Statement) - only RoleA is a target.
    erin = user("erin", allow(ASSUME, "*"))
    roles = (role("RoleA", trusts(ACCOUNT)), role("RoleB", {}))
    _, edges = run_rule14(ERIN_ARN, users=(erin,), roles=roles)
    assert [edge.target for edge in edges] == [ROLE_A_ARN]


def test_rule14_your_own_conditional_deny_makes_the_line_conditional():
    # D93 end to end: "Deny AssumeRole unless MFA" on erin, direct trust.
    deny_without_mfa = {
        "Effect": "Deny",
        "Action": ASSUME,
        "Resource": "*",
        "Condition": NO_MFA,
    }
    _, edges = run_rule14(
        ERIN_ARN,
        users=(user("erin", deny_without_mfa),),
        roles=(role("RoleA", trusts(ERIN_ARN)),),
    )
    assert len(edges) == 1
    assert any(answer.conditional for answer in edges[0].evidence)


UPDATE_TRUST = "iam:UpdateAssumeRolePolicy"
EC2_ONLY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": ASSUME,
        }
    ],
}


def run_rule13(asker_arn, users=(), roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, update_assume_role_policy(account, snapshot, asker_arn)


def test_rule13_rewriting_the_trust_policy_reaches_the_role():
    # RoleA trusts only EC2 today; erin rewrites it to name herself.
    erin = user("erin", allow(UPDATE_TRUST, ROLE_A_ARN))
    account, edges = run_rule13(
        ERIN_ARN, users=(erin,), roles=(role("RoleA", EC2_ONLY),)
    )
    update = can(account, ERIN_ARN, UPDATE_TRUST, ROLE_A_ARN)
    own = can(account, ERIN_ARN, ASSUME, ROLE_A_ARN)
    assert own.decision == Decision.IMPLICIT_DENY  # fine: she'll be named (D77)
    assert edges == [Edge(ERIN_ARN, ROLE_A_ARN, 13, (update, own))]


def test_rule13_your_own_deny_on_assume_role_still_blocks():
    erin = user(
        "erin",
        allow(UPDATE_TRUST, ROLE_A_ARN),
        {"Effect": "Deny", "Action": ASSUME, "Resource": "*"},
    )
    _, edges = run_rule13(ERIN_ARN, users=(erin,), roles=(role("RoleA", EC2_ONLY),))
    assert edges == []


def test_rule13_needs_its_own_permission_not_rule14s():
    # The trust policy already names erin - that is rule 14's line, not 13's.
    _, edges = run_rule13(
        ERIN_ARN, users=(user("erin"),), roles=(role("RoleA", trusts(ERIN_ARN)),)
    )
    assert edges == []


def test_rule13_targets_a_role_whose_trust_policy_is_unreadable():
    # D94: the smudged sign gets replaced, so its content doesn't matter.
    erin = user("erin", allow(UPDATE_TRUST, "*"))
    _, edges = run_rule13(ERIN_ARN, users=(erin,), roles=(role("RoleB", {}),))
    assert [edge.target for edge in edges] == [f"arn:aws:iam::{ACCOUNT}:role/RoleB"]


def test_rule13_never_draws_a_line_from_a_role_to_itself():
    # D88: RoleA may rewrite its own trust policy - that changes nothing.
    role_a = role("RoleA", EC2_ONLY, allow(UPDATE_TRUST, "*"))
    _, edges = run_rule13(ROLE_A_ARN, roles=(role_a,))
    assert edges == []


# --- 7b: the shared PassRole helper (D98) ---
PASS_ROLE = "iam:PassRole"
LAMBDA = "lambda.amazonaws.com"
CREATE_FUNCTION = "lambda:CreateFunction"
INVOKE_FUNCTION = "lambda:InvokeFunction"
# D98: the function doesn't exist yet - ask about a probe ARN in its shape.
FUNCTION_PROBE = f"arn:aws:lambda:*:{ACCOUNT}:function:*"
LAMBDA_ASKS = ((CREATE_FUNCTION, FUNCTION_PROBE), (INVOKE_FUNCTION, FUNCTION_PROBE))
LAMBDA_CAN_ENTER = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": LAMBDA}, "Action": ASSUME}
    ],
}
ALL_LAMBDA_STEPS = (
    allow(PASS_ROLE, ADMIN_ROLE_ARN),
    allow(CREATE_FUNCTION, "*"),
    allow(INVOKE_FUNCTION, "*"),
)


def run_pass_role(asker_arn, users=(), roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    edges = _pass_role_to_service(
        account, snapshot, asker_arn, service=LAMBDA, asks=LAMBDA_ASKS, rule=16
    )
    return account, edges


def test_pass_role_every_answer_yes_is_a_line_with_every_answer_in_order():
    erin = user("erin", *ALL_LAMBDA_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=(admin,))
    statements = account.role_trust.statements_by_role_arn[ADMIN_ROLE_ARN]
    evidence = (
        can(account, ERIN_ARN, PASS_ROLE, ADMIN_ROLE_ARN),
        evaluate_service_trust(statements, LAMBDA),
        can(account, ERIN_ARN, CREATE_FUNCTION, FUNCTION_PROBE),
        can(account, ERIN_ARN, INVOKE_FUNCTION, FUNCTION_PROBE),
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 16, evidence)]


def test_pass_role_without_pass_role_is_no_line():
    erin = user("erin", allow(CREATE_FUNCTION, "*"), allow(INVOKE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_pass_role_role_that_does_not_trust_the_service_is_no_line():
    # AdminRole trusts the whole account, not Lambda (D96: no fake path).
    erin = user("erin", *ALL_LAMBDA_STEPS)
    admin = role("AdminRole", trusts(ACCOUNT))
    _, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_pass_role_one_missing_service_action_is_no_line():
    erin = user("erin", allow(PASS_ROLE, ADMIN_ROLE_ARN), allow(CREATE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_pass_role_never_draws_a_line_from_a_role_to_itself():
    # D88: AdminRole may pass itself to Lambda - that changes nothing.
    admin = role("AdminRole", LAMBDA_CAN_ENTER, *ALL_LAMBDA_STEPS)
    _, edges = run_pass_role(ADMIN_ROLE_ARN, roles=(admin,))
    assert edges == []


def test_pass_role_no_line_into_a_role_whose_trust_policy_is_unreadable():
    # D84: RoleB's trust policy is {} - only AdminRole is a target.
    erin = user("erin", allow(PASS_ROLE, "*"), *ALL_LAMBDA_STEPS[1:])
    roles = (role("AdminRole", LAMBDA_CAN_ENTER), role("RoleB", {}))
    _, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=roles)
    assert [edge.target for edge in edges] == [ADMIN_ROLE_ARN]


PROBE_CASES = [
    pytest.param("*", True, id="P1-everything"),
    pytest.param(f"arn:aws:lambda:*:{ACCOUNT}:function:*", True, id="P2-whole-account"),
    pytest.param(
        f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:dev-*",
        False,
        id="P3-region-and-prefix-known-miss",
    ),
]


@pytest.mark.parametrize(("resource", "line_expected"), PROBE_CASES)
def test_pass_role_probe_arn_catches_account_wide_grants(resource, line_expected):
    # D98 option B: P3 is a real path the probe misses (parked, never fake).
    erin = user(
        "erin",
        allow(PASS_ROLE, ADMIN_ROLE_ARN),
        allow(CREATE_FUNCTION, resource),
        allow(INVOKE_FUNCTION, resource),
    )
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=(admin,))
    assert (len(edges) == 1) is line_expected


def test_pass_role_passed_to_service_condition_makes_the_line_conditional():
    # The usual guard: PassRole only "if iam:PassedToService = lambda" -> the
    # evaluator can't check conditions, so the line stays, marked conditional.
    guarded = allow(PASS_ROLE, ADMIN_ROLE_ARN)
    guarded["Condition"] = {"StringEquals": {"iam:PassedToService": LAMBDA}}
    erin = user("erin", guarded, *ALL_LAMBDA_STEPS[1:])
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_pass_role(ERIN_ARN, users=(erin,), roles=(admin,))
    assert [answer.conditional for answer in edges[0].evidence] == [
        True,
        False,
        False,
        False,
    ]


# --- 7c: rule 15, PassRole + ec2:RunInstances (D99) ---
EC2 = "ec2.amazonaws.com"
RUN_INSTANCES = "ec2:RunInstances"
CREATE_PROFILE = "iam:CreateInstanceProfile"
ADD_ROLE = "iam:AddRoleToInstanceProfile"
INSTANCE_PROBE = f"arn:aws:ec2:*:{ACCOUNT}:instance/*"
PROFILE_PROBE = f"arn:aws:iam::{ACCOUNT}:instance-profile/*"
EC2_CAN_ENTER = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": EC2}, "Action": ASSUME}],
}
EC2_STEPS = (allow(PASS_ROLE, ADMIN_ROLE_ARN), allow(RUN_INSTANCES, "*"))
MAKE_A_PROFILE = (allow(CREATE_PROFILE, "*"), allow(ADD_ROLE, "*"))


def profile(name, *role_names):
    return InstanceProfile(
        name=name,
        arn=f"arn:aws:iam::{ACCOUNT}:instance-profile/{name}",
        role_names=role_names,
    )


def run_rule15(asker_arn, users=(), roles=(), profiles=()):
    snapshot = Snapshot(
        account_id=ACCOUNT, users=users, roles=roles, instance_profiles=profiles
    )
    account = build_account_permissions(snapshot)
    return account, pass_role_to_ec2(account, snapshot, asker_arn)


def ec2_evidence(account, *more):
    """The answers rule 15 carries, in the order asked (D85, D98)."""
    statements = account.role_trust.statements_by_role_arn[ADMIN_ROLE_ARN]
    return (
        can(account, ERIN_ARN, PASS_ROLE, ADMIN_ROLE_ARN),
        evaluate_service_trust(statements, EC2),
        can(account, ERIN_ARN, RUN_INSTANCES, INSTANCE_PROBE),
        *(can(account, ERIN_ARN, action, PROFILE_PROBE) for action in more),
    )


def test_rule15_role_already_in_a_profile_is_a_line_with_three_answers():
    erin = user("erin", *EC2_STEPS)
    admin = role("AdminRole", EC2_CAN_ENTER)
    account, edges = run_rule15(
        ERIN_ARN,
        users=(erin,),
        roles=(admin,),
        profiles=(profile("AdminProfile", "AdminRole"),),
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 15, ec2_evidence(account))]


def test_rule15_no_profile_but_can_make_one_is_a_line_with_five_answers():
    # D99 (like D87/D89): the missing profile blocks; making one unblocks.
    erin = user("erin", *EC2_STEPS, *MAKE_A_PROFILE)
    admin = role("AdminRole", EC2_CAN_ENTER)
    account, edges = run_rule15(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = ec2_evidence(account, CREATE_PROFILE, ADD_ROLE)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 15, evidence)]


def test_rule15_no_profile_and_cannot_make_one_is_no_line():
    erin = user("erin", *EC2_STEPS)
    admin = role("AdminRole", EC2_CAN_ENTER)
    _, edges = run_rule15(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule15_making_a_profile_needs_both_create_and_add():
    erin = user("erin", *EC2_STEPS, allow(CREATE_PROFILE, "*"))
    admin = role("AdminRole", EC2_CAN_ENTER)
    _, edges = run_rule15(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule15_a_profile_holding_another_role_does_not_count():
    erin = user("erin", *EC2_STEPS)
    roles = (role("AdminRole", EC2_CAN_ENTER), role("RoleA", EC2_CAN_ENTER))
    _, edges = run_rule15(
        ERIN_ARN, users=(erin,), roles=roles, profiles=(profile("P", "RoleA"),)
    )
    assert edges == []


def test_rule15_role_that_trusts_lambda_not_ec2_is_no_line():
    erin = user("erin", *EC2_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule15(
        ERIN_ARN,
        users=(erin,),
        roles=(admin,),
        profiles=(profile("AdminProfile", "AdminRole"),),
    )
    assert edges == []


def test_rule15_needs_run_instances():
    erin = user("erin", allow(PASS_ROLE, ADMIN_ROLE_ARN))
    admin = role("AdminRole", EC2_CAN_ENTER)
    _, edges = run_rule15(
        ERIN_ARN,
        users=(erin,),
        roles=(admin,),
        profiles=(profile("AdminProfile", "AdminRole"),),
    )
    assert edges == []


# --- 7d: rule 16, PassRole + lambda:CreateFunction + InvokeFunction ---
def run_rule16(asker_arn, users=(), roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, pass_role_to_lambda_invoke(account, snapshot, asker_arn)


def test_rule16_create_and_invoke_is_a_line_with_four_answers_in_order():
    erin = user("erin", *ALL_LAMBDA_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule16(ERIN_ARN, users=(erin,), roles=(admin,))
    statements = account.role_trust.statements_by_role_arn[ADMIN_ROLE_ARN]
    evidence = (
        can(account, ERIN_ARN, PASS_ROLE, ADMIN_ROLE_ARN),
        evaluate_service_trust(statements, LAMBDA),
        can(account, ERIN_ARN, CREATE_FUNCTION, FUNCTION_PROBE),
        can(account, ERIN_ARN, INVOKE_FUNCTION, FUNCTION_PROBE),
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 16, evidence)]


def test_rule16_creating_without_invoking_is_no_line():
    # Running the code is rule 16's last step; another trigger is rule 17's.
    erin = user("erin", allow(PASS_ROLE, ADMIN_ROLE_ARN), allow(CREATE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule16(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule16_role_that_trusts_ec2_not_lambda_is_no_line():
    erin = user("erin", *ALL_LAMBDA_STEPS)
    admin = role("AdminRole", EC2_CAN_ENTER)
    _, edges = run_rule16(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule16_is_not_fooled_by_rule15s_actions():
    erin = user("erin", *EC2_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule16(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


# --- 7e: rule 17, PassRole + CreateFunction + CreateEventSourceMapping (D100) ---
CREATE_MAPPING = "lambda:CreateEventSourceMapping"
MAPPING_PROBE = f"arn:aws:lambda:*:{ACCOUNT}:event-source-mapping:*"
QUEUE_PROBE = f"arn:aws:sqs:*:{ACCOUNT}:*"
QUEUE_ARN = f"arn:aws:sqs:us-east-1:{ACCOUNT}:jobs"
MAPPING_STEPS = (
    allow(PASS_ROLE, ADMIN_ROLE_ARN),
    allow(CREATE_FUNCTION, "*"),
    allow(CREATE_MAPPING, "*"),
)
OWN_QUEUE = (allow("sqs:CreateQueue", "*"), allow("sqs:SendMessage", "*"))


def run_rule17(asker_arn, users=(), roles=(), event_sources=None):
    snapshot = Snapshot(
        account_id=ACCOUNT, users=users, roles=roles, event_sources=event_sources
    )
    account = build_account_permissions(snapshot)
    return account, pass_role_to_lambda_event_source(account, snapshot, asker_arn)


def mapping_evidence(account, *fire):
    """Rule 17's answers in the order asked: 4 base + how it fires (D85)."""
    statements = account.role_trust.statements_by_role_arn[ADMIN_ROLE_ARN]
    return (
        can(account, ERIN_ARN, PASS_ROLE, ADMIN_ROLE_ARN),
        evaluate_service_trust(statements, LAMBDA),
        can(account, ERIN_ARN, CREATE_FUNCTION, FUNCTION_PROBE),
        can(account, ERIN_ARN, CREATE_MAPPING, MAPPING_PROBE),
        *(can(account, ERIN_ARN, action, arn) for action, arn in fire),
    )


def test_rule17_own_new_queue_is_a_confirmed_line_with_six_answers():
    erin = user("erin", *MAPPING_STEPS, *OWN_QUEUE)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule17(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = mapping_evidence(
        account, ("sqs:CreateQueue", QUEUE_PROBE), ("sqs:SendMessage", QUEUE_PROBE)
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 17, evidence)]


def test_rule17_uncollected_sources_keep_the_line_marked_unknown():
    # D100 + D30: nobody looked for sources -> assume one, say so.
    erin = user("erin", *MAPPING_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule17(ERIN_ARN, users=(erin,), roles=(admin,))
    expected = Edge(
        ERIN_ARN, ADMIN_ROLE_ARN, 17, mapping_evidence(account), ("event_sources",)
    )
    assert edges == [expected]


def test_rule17_looked_and_found_no_sources_is_no_line():
    erin = user("erin", *MAPPING_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule17(ERIN_ARN, users=(erin,), roles=(admin,), event_sources=())
    assert edges == []


@pytest.mark.parametrize(
    ("kind", "arn", "write_action"),
    [
        pytest.param("sqs", QUEUE_ARN, "sqs:SendMessage", id="sqs"),
        pytest.param(
            "dynamodb",
            f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/orders",
            "dynamodb:PutItem",
            id="dynamodb",
        ),
        pytest.param(
            "kinesis",
            f"arn:aws:kinesis:us-east-1:{ACCOUNT}:stream/clicks",
            "kinesis:PutRecord",
            id="kinesis",
        ),
    ],
)
def test_rule17_existing_source_the_asker_can_write_to(kind, arn, write_action):
    erin = user("erin", *MAPPING_STEPS, allow(write_action, arn))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule17(
        ERIN_ARN,
        users=(erin,),
        roles=(admin,),
        event_sources=(EventSource(kind, arn),),
    )
    evidence = mapping_evidence(account, (write_action, arn))
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 17, evidence)]


def test_rule17_existing_source_the_asker_cannot_write_to_is_no_line():
    erin = user("erin", *MAPPING_STEPS)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule17(
        ERIN_ARN,
        users=(erin,),
        roles=(admin,),
        event_sources=(EventSource("sqs", QUEUE_ARN),),
    )
    assert edges == []


def test_rule17_own_queue_beats_unknown_sources():
    # Her own queue proves the path, so nothing is left unknown.
    erin = user("erin", *MAPPING_STEPS, *OWN_QUEUE)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule17(ERIN_ARN, users=(erin,), roles=(admin,))
    assert [edge.unknown_facts for edge in edges] == [()]


def test_rule17_needs_create_event_source_mapping():
    # Rule 16's steps (create + invoke) are not rule 17's.
    erin = user("erin", *ALL_LAMBDA_STEPS, *OWN_QUEUE)
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule17(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule17_uses_a_source_the_asker_can_write_not_just_the_first():
    # The jobs queue is closed to erin; the orders table is open.
    table_arn = f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/orders"
    erin = user("erin", *MAPPING_STEPS, allow("dynamodb:PutItem", table_arn))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule17(
        ERIN_ARN,
        users=(erin,),
        roles=(admin,),
        event_sources=(
            EventSource("sqs", QUEUE_ARN),
            EventSource("dynamodb", table_arn),
        ),
    )
    evidence = mapping_evidence(account, ("dynamodb:PutItem", table_arn))
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 17, evidence)]


# --- 7f: rule 18, lambda:UpdateFunctionCode on an existing function (D101) ---
UPDATE_CODE = "lambda:UpdateFunctionCode"
DEPLOYER_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:Deployer"
NIGHTLY_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:Nightly"


def function(name, arn, role_arn=ADMIN_ROLE_ARN):
    return LambdaFunction(name=name, arn=arn, role_arn=role_arn)


DEPLOYER = function("Deployer", DEPLOYER_ARN)


def run_rule18(asker_arn, users=(), roles=(), functions=(DEPLOYER,)):
    snapshot = Snapshot(
        account_id=ACCOUNT, users=users, roles=roles, lambda_functions=functions
    )
    account = build_account_permissions(snapshot)
    return account, update_function_code(account, snapshot, asker_arn)


def update_evidence(account, function_arn=DEPLOYER_ARN):
    """Rule 18 always carries (update, invoke), in that order (D101)."""
    return (
        can(account, ERIN_ARN, UPDATE_CODE, function_arn),
        can(account, ERIN_ARN, INVOKE_FUNCTION, function_arn),
    )


def test_rule18_update_and_invoke_is_a_proven_line():
    erin = user("erin", allow(UPDATE_CODE, "*"), allow(INVOKE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule18(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 18, update_evidence(account))]


def test_rule18_update_without_invoke_keeps_the_line_marked_unknown():
    # D101 + D30: it may still run on its own triggers - say so.
    erin = user("erin", allow(UPDATE_CODE, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    account, edges = run_rule18(ERIN_ARN, users=(erin,), roles=(admin,))
    expected = Edge(
        ERIN_ARN, ADMIN_ROLE_ARN, 18, update_evidence(account), ("function_triggers",)
    )
    assert edges == [expected]


def test_rule18_invoke_without_update_is_no_line():
    erin = user("erin", allow(INVOKE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule18(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule18_update_is_checked_on_each_function_arn():
    # Erin may only update Deployer -> one line, through Deployer.
    erin = user("erin", allow(UPDATE_CODE, DEPLOYER_ARN), allow(INVOKE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    functions = (DEPLOYER, function("Nightly", NIGHTLY_ARN))
    account, edges = run_rule18(
        ERIN_ARN, users=(erin,), roles=(admin,), functions=functions
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 18, update_evidence(account))]


def test_rule18_two_functions_with_one_role_are_two_lines():
    erin = user("erin", allow(UPDATE_CODE, "*"), allow(INVOKE_FUNCTION, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    functions = (DEPLOYER, function("Nightly", NIGHTLY_ARN))
    account, edges = run_rule18(
        ERIN_ARN, users=(erin,), roles=(admin,), functions=functions
    )
    assert edges == [
        Edge(ERIN_ARN, ADMIN_ROLE_ARN, 18, update_evidence(account, DEPLOYER_ARN)),
        Edge(ERIN_ARN, ADMIN_ROLE_ARN, 18, update_evidence(account, NIGHTLY_ARN)),
    ]


def test_rule18_no_line_to_a_role_missing_from_the_snapshot():
    erin = user("erin", allow(UPDATE_CODE, "*"), allow(INVOKE_FUNCTION, "*"))
    ghost = function("Old", NIGHTLY_ARN, f"arn:aws:iam::{ACCOUNT}:role/Deleted")
    _, edges = run_rule18(ERIN_ARN, users=(erin,), functions=(ghost,))
    assert edges == []


def test_rule18_never_draws_a_line_from_a_role_to_itself():
    # D88: AdminRole rewriting its own function changes nothing.
    admin = role("AdminRole", LAMBDA_CAN_ENTER, allow("*", "*"))
    _, edges = run_rule18(ADMIN_ROLE_ARN, roles=(admin,))
    assert edges == []


# --- 7g: rule 19, PassRole + CloudFormation (D102) ---
CLOUDFORMATION = "cloudformation.amazonaws.com"
CREATE_STACK = "cloudformation:CreateStack"
CREATE_CHANGE_SET = "cloudformation:CreateChangeSet"
EXECUTE_CHANGE_SET = "cloudformation:ExecuteChangeSet"
STACK_PROBE = f"arn:aws:cloudformation:*:{ACCOUNT}:stack/*/*"
CLOUDFORMATION_CAN_ENTER = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": CLOUDFORMATION}, "Action": ASSUME}
    ],
}
PASS_ADMIN = allow(PASS_ROLE, ADMIN_ROLE_ARN)
CHANGE_SET_STEPS = (allow(CREATE_CHANGE_SET, "*"), allow(EXECUTE_CHANGE_SET, "*"))


def run_rule19(asker_arn, users=(), roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, pass_role_to_cloudformation(account, snapshot, asker_arn)


def stack_evidence(account, *build_actions):
    """Rule 19's answers: PassRole, trust, then the build way used (D102)."""
    statements = account.role_trust.statements_by_role_arn[ADMIN_ROLE_ARN]
    return (
        can(account, ERIN_ARN, PASS_ROLE, ADMIN_ROLE_ARN),
        evaluate_service_trust(statements, CLOUDFORMATION),
        *(can(account, ERIN_ARN, action, STACK_PROBE) for action in build_actions),
    )


def test_rule19_create_stack_is_a_line():
    erin = user("erin", PASS_ADMIN, allow(CREATE_STACK, "*"))
    admin = role("AdminRole", CLOUDFORMATION_CAN_ENTER)
    account, edges = run_rule19(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = stack_evidence(account, CREATE_STACK)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 19, evidence)]


def test_rule19_change_sets_work_when_create_stack_is_blocked():
    # D102: "blocked CreateStack, forgot change sets" still lets erin in.
    erin = user("erin", PASS_ADMIN, *CHANGE_SET_STEPS)
    admin = role("AdminRole", CLOUDFORMATION_CAN_ENTER)
    account, edges = run_rule19(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = stack_evidence(account, CREATE_CHANGE_SET, EXECUTE_CHANGE_SET)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 19, evidence)]


def test_rule19_a_change_set_that_cannot_be_executed_is_no_line():
    erin = user("erin", PASS_ADMIN, allow(CREATE_CHANGE_SET, "*"))
    admin = role("AdminRole", CLOUDFORMATION_CAN_ENTER)
    _, edges = run_rule19(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule19_both_ways_allowed_records_create_stack():
    erin = user("erin", PASS_ADMIN, allow(CREATE_STACK, "*"), *CHANGE_SET_STEPS)
    admin = role("AdminRole", CLOUDFORMATION_CAN_ENTER)
    account, edges = run_rule19(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = stack_evidence(account, CREATE_STACK)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 19, evidence)]


def test_rule19_role_that_trusts_lambda_not_cloudformation_is_no_line():
    erin = user("erin", PASS_ADMIN, allow(CREATE_STACK, "*"))
    admin = role("AdminRole", LAMBDA_CAN_ENTER)
    _, edges = run_rule19(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


# --- 7h: rule 20, Systems Manager on an existing instance (D103) ---
SEND_COMMAND = "ssm:SendCommand"
START_SESSION = "ssm:StartSession"
COMMAND_DOCUMENT = "arn:aws:ssm:*::document/AWS-RunShellScript"
SESSION_DOCUMENT = f"arn:aws:ssm:*:{ACCOUNT}:document/SSM-SessionManagerRunShell"
WEB_ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0abc123"
ADMIN_PROFILE = profile("AdminProfile", "AdminRole")


def instance(profile_arn=ADMIN_PROFILE.arn, ssm_managed=True):
    return Ec2Instance(
        instance_id="i-0abc123",
        arn=WEB_ARN,
        instance_profile_arn=profile_arn,
        ssm_managed=ssm_managed,
    )


def run_rule20(asker_arn, users=(), instances=(), profiles=(ADMIN_PROFILE,)):
    admin = role("AdminRole", EC2_CAN_ENTER, allow("*", "*"))
    snapshot = Snapshot(
        account_id=ACCOUNT,
        users=users,
        roles=(admin,),
        instance_profiles=profiles,
        ec2_instances=instances,
    )
    account = build_account_permissions(snapshot)
    return account, run_command_on_instance(account, snapshot, asker_arn)


def ssm_evidence(account, action, document):
    return (
        can(account, ERIN_ARN, action, WEB_ARN),
        can(account, ERIN_ARN, action, document),
    )


SEND_ANYWHERE = allow(SEND_COMMAND, "*")


def test_rule20_send_command_is_a_line_to_the_instance_role():
    erin = user("erin", SEND_ANYWHERE)
    account, edges = run_rule20(ERIN_ARN, users=(erin,), instances=(instance(),))
    evidence = ssm_evidence(account, SEND_COMMAND, COMMAND_DOCUMENT)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 20, evidence)]


def test_rule20_send_command_needs_the_document_too():
    # D103: AWS checks the instance AND the document - instance alone is not enough.
    erin = user("erin", allow(SEND_COMMAND, WEB_ARN))
    _, edges = run_rule20(ERIN_ARN, users=(erin,), instances=(instance(),))
    assert edges == []


def test_rule20_start_session_is_the_second_way():
    erin = user("erin", allow(START_SESSION, "*"))
    account, edges = run_rule20(ERIN_ARN, users=(erin,), instances=(instance(),))
    evidence = ssm_evidence(account, START_SESSION, SESSION_DOCUMENT)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 20, evidence)]


def test_rule20_unknown_ssm_managed_keeps_the_line_marked():
    erin = user("erin", SEND_ANYWHERE)
    account, edges = run_rule20(
        ERIN_ARN, users=(erin,), instances=(instance(ssm_managed=None),)
    )
    evidence = ssm_evidence(account, SEND_COMMAND, COMMAND_DOCUMENT)
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 20, evidence, ("ssm_managed",))]


def test_rule20_instance_not_ssm_managed_is_no_line():
    erin = user("erin", SEND_ANYWHERE)
    _, edges = run_rule20(
        ERIN_ARN, users=(erin,), instances=(instance(ssm_managed=False),)
    )
    assert edges == []


def test_rule20_instance_without_a_profile_is_no_line():
    erin = user("erin", SEND_ANYWHERE)
    _, edges = run_rule20(
        ERIN_ARN, users=(erin,), instances=(instance(profile_arn=None),)
    )
    assert edges == []


def test_rule20_profile_missing_from_the_snapshot_is_no_line():
    erin = user("erin", SEND_ANYWHERE)
    _, edges = run_rule20(ERIN_ARN, users=(erin,), instances=(instance(),), profiles=())
    assert edges == []


def test_rule20_never_draws_a_line_from_a_role_to_itself():
    _, edges = run_rule20(ADMIN_ROLE_ARN, instances=(instance(),))
    assert edges == []


# --- 7i: rule 21, PassRole + ECS (D104) ---
ECS_TASKS = "ecs-tasks.amazonaws.com"
REGISTER = "ecs:RegisterTaskDefinition"
RUN_TASK = "ecs:RunTask"
CREATE_SERVICE = "ecs:CreateService"
CREATE_CLUSTER = "ecs:CreateCluster"
TASK_DEFINITION_PROBE = f"arn:aws:ecs:*:{ACCOUNT}:task-definition/*:*"
SERVICE_PROBE = f"arn:aws:ecs:*:{ACCOUNT}:service/*/*"
CLUSTER_PROBE = f"arn:aws:ecs:*:{ACCOUNT}:cluster/*"
ECS_CAN_ENTER = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": ECS_TASKS}, "Action": ASSUME}
    ],
}
REGISTER_STEPS = (allow(PASS_ROLE, ADMIN_ROLE_ARN), allow(REGISTER, "*"))


def run_rule21(asker_arn, users=(), roles=()):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, pass_role_to_ecs(account, snapshot, asker_arn)


def ecs_evidence(account, *asks):
    """Rule 21's answers: PassRole, trust, register, then start (+ cluster)."""
    statements = account.role_trust.statements_by_role_arn[ADMIN_ROLE_ARN]
    return (
        can(account, ERIN_ARN, PASS_ROLE, ADMIN_ROLE_ARN),
        evaluate_service_trust(statements, ECS_TASKS),
        can(account, ERIN_ARN, REGISTER, TASK_DEFINITION_PROBE),
        *(can(account, ERIN_ARN, action, arn) for action, arn in asks),
    )


def test_rule21_run_task_in_her_own_cluster_is_a_confirmed_line():
    erin = user(
        "erin", *REGISTER_STEPS, allow(RUN_TASK, "*"), allow(CREATE_CLUSTER, "*")
    )
    admin = role("AdminRole", ECS_CAN_ENTER)
    account, edges = run_rule21(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = ecs_evidence(
        account, (RUN_TASK, TASK_DEFINITION_PROBE), (CREATE_CLUSTER, CLUSTER_PROBE)
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 21, evidence)]


def test_rule21_without_create_cluster_keeps_the_line_marked_unknown():
    # D104 + D30: a cluster may already exist - we don't collect clusters yet.
    erin = user("erin", *REGISTER_STEPS, allow(RUN_TASK, "*"))
    admin = role("AdminRole", ECS_CAN_ENTER)
    account, edges = run_rule21(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = ecs_evidence(account, (RUN_TASK, TASK_DEFINITION_PROBE))
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 21, evidence, ("ecs_clusters",))]


def test_rule21_create_service_is_the_second_way():
    erin = user(
        "erin", *REGISTER_STEPS, allow(CREATE_SERVICE, "*"), allow(CREATE_CLUSTER, "*")
    )
    admin = role("AdminRole", ECS_CAN_ENTER)
    account, edges = run_rule21(ERIN_ARN, users=(erin,), roles=(admin,))
    evidence = ecs_evidence(
        account, (CREATE_SERVICE, SERVICE_PROBE), (CREATE_CLUSTER, CLUSTER_PROBE)
    )
    assert edges == [Edge(ERIN_ARN, ADMIN_ROLE_ARN, 21, evidence)]


def test_rule21_no_way_to_start_a_task_is_no_line():
    erin = user("erin", *REGISTER_STEPS, allow(CREATE_CLUSTER, "*"))
    admin = role("AdminRole", ECS_CAN_ENTER)
    _, edges = run_rule21(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule21_needs_register_task_definition():
    erin = user("erin", allow(PASS_ROLE, ADMIN_ROLE_ARN), allow(RUN_TASK, "*"))
    admin = role("AdminRole", ECS_CAN_ENTER)
    _, edges = run_rule21(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []


def test_rule21_role_that_trusts_ec2_not_ecs_tasks_is_no_line():
    erin = user("erin", *REGISTER_STEPS, allow(RUN_TASK, "*"))
    admin = role("AdminRole", EC2_CAN_ENTER)
    _, edges = run_rule21(ERIN_ARN, users=(erin,), roles=(admin,))
    assert edges == []
