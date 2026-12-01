"""Grant rules 1-9 (Phase 2 step 4, D69, D71)."""

from iampath.account import build_account_permissions, can
from iampath.edges import Edge
from iampath.rules.grant import (
    add_user_to_group,
    attach_group_policy,
    attach_role_policy,
    attach_user_policy,
    create_policy_version,
    put_group_policy,
    put_role_policy,
    put_user_policy,
    set_default_policy_version,
)
from iampath.snapshot import (
    Group,
    InlinePolicy,
    ManagedPolicy,
    PolicyVersion,
    Role,
    Snapshot,
    User,
)

ACCOUNT = "111122223333"
ERIN_ARN = f"arn:aws:iam::{ACCOUNT}:user/erin"
FRANK_ARN = f"arn:aws:iam::{ACCOUNT}:user/frank"
DAVE_ARN = f"arn:aws:iam::{ACCOUNT}:user/dave"
ATTACH = "iam:AttachUserPolicy"


def statement(effect, action, resource, condition=None):
    result = {"Effect": effect, "Action": action, "Resource": resource}
    if condition is not None:
        result["Condition"] = condition
    return result


def user(name, *statements, group_names=(), managed_arns=()):
    """A user whose one inline policy holds the given statements (if any)."""
    inline = ()
    if statements:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
        inline = (InlinePolicy(name="test", document=document),)
    return User(
        name=name,
        arn=f"arn:aws:iam::{ACCOUNT}:user/{name}",
        inline_policies=inline,
        group_names=group_names,
        managed_arns=managed_arns,
    )


def run_rule3(asker_arn, *users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users)
    account = build_account_permissions(snapshot)
    return account, attach_user_policy(account, snapshot, asker_arn)


def ends(edges):
    return [(edge.source, edge.target, edge.rule) for edge in edges]


def test_rule3_grants_only_to_the_user_the_policy_names():
    erin = user("erin", statement("Allow", ATTACH, FRANK_ARN))
    account, edges = run_rule3(ERIN_ARN, erin, user("frank"))
    evidence = (can(account, ERIN_ARN, ATTACH, FRANK_ARN),)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 3, evidence)]


def test_rule3_keeps_a_grant_to_yourself():
    # D71 / design test #2: dave can attach policies to himself.
    dave = user("dave", statement("Allow", ATTACH, DAVE_ARN))
    _, edges = run_rule3(DAVE_ARN, dave, user("frank"))
    assert ends(edges) == [(DAVE_ARN, DAVE_ARN, 3)]


def test_rule3_finds_nothing_without_the_permission():
    _, edges = run_rule3(ERIN_ARN, user("erin"), user("frank"))
    assert edges == []


def test_rule3_keeps_a_conditional_allow_and_flags_it():
    # D18: show the possible path, flagged as conditional.
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    erin = user("erin", statement("Allow", ATTACH, FRANK_ARN, condition=mfa))
    _, edges = run_rule3(ERIN_ARN, erin, user("frank"))
    assert ends(edges) == [(ERIN_ARN, FRANK_ARN, 3)]
    assert edges[0].evidence[0].conditional is True


def test_rule3_explicit_deny_wins():
    erin = user(
        "erin",
        statement("Allow", "iam:*", "*"),
        statement("Deny", ATTACH, "*"),
    )
    _, edges = run_rule3(ERIN_ARN, erin, user("frank"))
    assert edges == []


def test_rule3_targets_a_user_that_could_not_be_analysed():
    # Only the ASKER's permissions matter; frank's broken group doesn't.
    erin = user("erin", statement("Allow", ATTACH, FRANK_ARN))
    frank = user("frank", group_names=("Develpers",))
    account, edges = run_rule3(ERIN_ARN, erin, frank)
    assert FRANK_ARN in account.could_not_analyse
    assert ends(edges) == [(ERIN_ARN, FRANK_ARN, 3)]


def test_rule3_wildcard_resource_reaches_every_user_in_snapshot_order():
    erin = user("erin", statement("Allow", ATTACH, f"arn:aws:iam::{ACCOUNT}:user/*"))
    _, edges = run_rule3(ERIN_ARN, erin, user("frank"))
    assert ends(edges) == [(ERIN_ARN, ERIN_ARN, 3), (ERIN_ARN, FRANK_ARN, 3)]


DEVELOPERS_ARN = f"arn:aws:iam::{ACCOUNT}:group/Developers"
ADMINS_ARN = f"arn:aws:iam::{ACCOUNT}:group/Admins"
TWO_GROUPS = (
    Group(name="Developers", arn=DEVELOPERS_ARN),
    Group(name="Admins", arn=ADMINS_ARN),
)
ATTACH_GROUP = "iam:AttachGroupPolicy"


def run_rule4(asker_arn, *users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, groups=TWO_GROUPS)
    account = build_account_permissions(snapshot)
    return account, attach_group_policy(account, snapshot, asker_arn)


def test_rule4_grants_only_to_the_group_the_policy_names():
    # Full Edge equality: rule=4 closes the "helper hard-codes 3" gap (4f-i).
    erin = user("erin", statement("Allow", ATTACH_GROUP, DEVELOPERS_ARN))
    account, edges = run_rule4(ERIN_ARN, erin, user("frank"))
    evidence = (can(account, ERIN_ARN, ATTACH_GROUP, DEVELOPERS_ARN),)
    assert edges == [Edge(ERIN_ARN, DEVELOPERS_ARN, 4, evidence)]


def test_rule4_finds_nothing_without_the_permission():
    _, edges = run_rule4(ERIN_ARN, user("erin"), user("frank"))
    assert edges == []


def test_rule4_targets_groups_only_never_users():
    # Resource "*" matches users too - only groups may appear.
    erin = user("erin", statement("Allow", ATTACH_GROUP, "*"))
    _, edges = run_rule4(ERIN_ARN, erin, user("frank"))
    assert ends(edges) == [(ERIN_ARN, DEVELOPERS_ARN, 4), (ERIN_ARN, ADMINS_ARN, 4)]


DEPLOY_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/DeployRole"
AUDIT_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/AuditRole"
ATTACH_ROLE = "iam:AttachRolePolicy"


def role(name, *statements, managed_arns=()):
    """A role whose one inline policy holds the given statements (if any)."""
    inline = ()
    if statements:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
        inline = (InlinePolicy(name="test", document=document),)
    return Role(
        name=name,
        arn=f"arn:aws:iam::{ACCOUNT}:role/{name}",
        trust_document={},
        inline_policies=inline,
        managed_arns=managed_arns,
    )


def run_rule5(asker_arn, users, roles):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, attach_role_policy(account, snapshot, asker_arn)


def test_rule5_grants_only_to_the_role_the_policy_names():
    erin = user("erin", statement("Allow", ATTACH_ROLE, DEPLOY_ROLE_ARN))
    roles = (role("DeployRole"), role("AuditRole"))
    account, edges = run_rule5(ERIN_ARN, (erin,), roles)
    evidence = (can(account, ERIN_ARN, ATTACH_ROLE, DEPLOY_ROLE_ARN),)
    assert edges == [Edge(ERIN_ARN, DEPLOY_ROLE_ARN, 5, evidence)]


def test_rule5_finds_nothing_without_the_permission():
    _, edges = run_rule5(ERIN_ARN, (user("erin"),), (role("DeployRole"),))
    assert edges == []


def test_rule5_targets_roles_only_never_users():
    erin = user("erin", statement("Allow", ATTACH_ROLE, "*"))
    roles = (role("DeployRole"), role("AuditRole"))
    _, edges = run_rule5(ERIN_ARN, (erin,), roles)
    assert ends(edges) == [
        (ERIN_ARN, DEPLOY_ROLE_ARN, 5),
        (ERIN_ARN, AUDIT_ROLE_ARN, 5),
    ]


def test_rule5_a_role_can_be_the_asker_and_grant_to_itself():
    # D71 for roles: DeployRole may attach policies to itself.
    deploy = role("DeployRole", statement("Allow", ATTACH_ROLE, DEPLOY_ROLE_ARN))
    _, edges = run_rule5(DEPLOY_ROLE_ARN, (user("erin"),), (deploy,))
    assert ends(edges) == [(DEPLOY_ROLE_ARN, DEPLOY_ROLE_ARN, 5)]


PUT_USER = "iam:PutUserPolicy"


def run_rule6(asker_arn, *users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, groups=TWO_GROUPS)
    account = build_account_permissions(snapshot)
    return account, put_user_policy(account, snapshot, asker_arn)


def test_rule6_grants_only_to_the_user_the_policy_names():
    erin = user("erin", statement("Allow", PUT_USER, FRANK_ARN))
    account, edges = run_rule6(ERIN_ARN, erin, user("frank"))
    evidence = (can(account, ERIN_ARN, PUT_USER, FRANK_ARN),)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 6, evidence)]


def test_rule6_finds_nothing_without_the_permission():
    _, edges = run_rule6(ERIN_ARN, user("erin"), user("frank"))
    assert edges == []


def test_rule6_is_not_fooled_by_rule3s_action():
    # Copy-paste trap: AttachUserPolicy (rule 3) must not count for rule 6.
    erin = user("erin", statement("Allow", ATTACH, FRANK_ARN))
    _, edges = run_rule6(ERIN_ARN, erin, user("frank"))
    assert edges == []


def test_rule6_targets_users_only_including_yourself():
    erin = user("erin", statement("Allow", PUT_USER, "*"))
    _, edges = run_rule6(ERIN_ARN, erin, user("frank"))
    assert ends(edges) == [(ERIN_ARN, ERIN_ARN, 6), (ERIN_ARN, FRANK_ARN, 6)]


PUT_GROUP = "iam:PutGroupPolicy"


def run_rule7(asker_arn, *users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, groups=TWO_GROUPS)
    account = build_account_permissions(snapshot)
    return account, put_group_policy(account, snapshot, asker_arn)


def test_rule7_grants_only_to_the_group_the_policy_names():
    erin = user("erin", statement("Allow", PUT_GROUP, DEVELOPERS_ARN))
    account, edges = run_rule7(ERIN_ARN, erin, user("frank"))
    evidence = (can(account, ERIN_ARN, PUT_GROUP, DEVELOPERS_ARN),)
    assert edges == [Edge(ERIN_ARN, DEVELOPERS_ARN, 7, evidence)]


def test_rule7_finds_nothing_without_the_permission():
    _, edges = run_rule7(ERIN_ARN, user("erin"), user("frank"))
    assert edges == []


def test_rule7_is_not_fooled_by_rule4s_action():
    # Copy-paste trap: AttachGroupPolicy (rule 4) must not count for rule 7.
    erin = user("erin", statement("Allow", ATTACH_GROUP, DEVELOPERS_ARN))
    _, edges = run_rule7(ERIN_ARN, erin, user("frank"))
    assert edges == []


def test_rule7_targets_groups_only_never_users():
    erin = user("erin", statement("Allow", PUT_GROUP, "*"))
    _, edges = run_rule7(ERIN_ARN, erin, user("frank"))
    assert ends(edges) == [(ERIN_ARN, DEVELOPERS_ARN, 7), (ERIN_ARN, ADMINS_ARN, 7)]


PUT_ROLE = "iam:PutRolePolicy"


def run_rule8(asker_arn, users, roles):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, roles=roles)
    account = build_account_permissions(snapshot)
    return account, put_role_policy(account, snapshot, asker_arn)


def test_rule8_grants_only_to_the_role_the_policy_names():
    erin = user("erin", statement("Allow", PUT_ROLE, DEPLOY_ROLE_ARN))
    roles = (role("DeployRole"), role("AuditRole"))
    account, edges = run_rule8(ERIN_ARN, (erin,), roles)
    evidence = (can(account, ERIN_ARN, PUT_ROLE, DEPLOY_ROLE_ARN),)
    assert edges == [Edge(ERIN_ARN, DEPLOY_ROLE_ARN, 8, evidence)]


def test_rule8_finds_nothing_without_the_permission():
    _, edges = run_rule8(ERIN_ARN, (user("erin"),), (role("DeployRole"),))
    assert edges == []


def test_rule8_is_not_fooled_by_rule5s_action():
    # Copy-paste trap: AttachRolePolicy (rule 5) must not count for rule 8.
    erin = user("erin", statement("Allow", ATTACH_ROLE, DEPLOY_ROLE_ARN))
    _, edges = run_rule8(ERIN_ARN, (erin,), (role("DeployRole"),))
    assert edges == []


def test_rule8_targets_roles_only_never_users():
    erin = user("erin", statement("Allow", PUT_ROLE, "*"))
    roles = (role("DeployRole"), role("AuditRole"))
    _, edges = run_rule8(ERIN_ARN, (erin,), roles)
    assert ends(edges) == [
        (ERIN_ARN, DEPLOY_ROLE_ARN, 8),
        (ERIN_ARN, AUDIT_ROLE_ARN, 8),
    ]


ADD_TO_GROUP = "iam:AddUserToGroup"


def run_rule9(asker_arn, *users):
    snapshot = Snapshot(account_id=ACCOUNT, users=users, groups=TWO_GROUPS)
    account = build_account_permissions(snapshot)
    return account, add_user_to_group(account, snapshot, asker_arn)


def test_rule9_grants_only_to_the_group_the_policy_names():
    erin = user("erin", statement("Allow", ADD_TO_GROUP, ADMINS_ARN))
    account, edges = run_rule9(ERIN_ARN, erin, user("frank"))
    evidence = (can(account, ERIN_ARN, ADD_TO_GROUP, ADMINS_ARN),)
    assert edges == [Edge(ERIN_ARN, ADMINS_ARN, 9, evidence)]


def test_rule9_finds_nothing_without_the_permission():
    _, edges = run_rule9(ERIN_ARN, user("erin"), user("frank"))
    assert edges == []


def test_rule9_is_not_fooled_by_rule4s_action():
    # Copy-paste trap: AttachGroupPolicy (rule 4) must not count for rule 9.
    erin = user("erin", statement("Allow", ATTACH_GROUP, ADMINS_ARN))
    _, edges = run_rule9(ERIN_ARN, erin, user("frank"))
    assert edges == []


def test_rule9_targets_groups_only_never_users():
    erin = user("erin", statement("Allow", ADD_TO_GROUP, "*"))
    _, edges = run_rule9(ERIN_ARN, erin, user("frank"))
    assert ends(edges) == [(ERIN_ARN, DEVELOPERS_ARN, 9), (ERIN_ARN, ADMINS_ARN, 9)]


CREATE_VERSION = "iam:CreatePolicyVersion"
DEVTOOLS_ARN = f"arn:aws:iam::{ACCOUNT}:policy/DevTools"
OTHER_ARN = f"arn:aws:iam::{ACCOUNT}:policy/Other"
UNUSED_ARN = f"arn:aws:iam::{ACCOUNT}:policy/Unused"
READ_LOGS_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [statement("Allow", "logs:Get*", "*")],
}


def managed(policy_arn):
    return ManagedPolicy(arn=policy_arn, default_document=READ_LOGS_DOCUMENT)


def run_rule1(asker_arn, users, groups=(), roles=(), policy_arns=(DEVTOOLS_ARN,)):
    snapshot = Snapshot(
        account_id=ACCOUNT,
        users=users,
        groups=groups,
        roles=roles,
        managed_policies=tuple(managed(arn) for arn in policy_arns),
    )
    account = build_account_permissions(snapshot)
    return account, create_policy_version(account, snapshot, asker_arn)


def test_rule1_draws_a_line_to_every_holder_of_the_policy():
    # D75: users, then groups, then roles - all with the same evidence.
    erin = user("erin", statement("Allow", CREATE_VERSION, DEVTOOLS_ARN))
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    developers = Group(
        name="Developers", arn=DEVELOPERS_ARN, managed_arns=(DEVTOOLS_ARN,)
    )
    deploy = role("DeployRole", managed_arns=(DEVTOOLS_ARN,))
    account, edges = run_rule1(ERIN_ARN, (erin, frank), (developers,), (deploy,))
    evidence = (can(account, ERIN_ARN, CREATE_VERSION, DEVTOOLS_ARN),)
    assert edges == [
        Edge(ERIN_ARN, FRANK_ARN, 1, evidence),
        Edge(ERIN_ARN, DEVELOPERS_ARN, 1, evidence),
        Edge(ERIN_ARN, DEPLOY_ROLE_ARN, 1, evidence),
    ]


def test_rule1_finds_nothing_without_the_permission():
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    _, edges = run_rule1(ERIN_ARN, (user("erin"), frank))
    assert edges == []


def test_rule1_a_policy_attached_to_nobody_gives_no_line():
    erin = user("erin", statement("Allow", CREATE_VERSION, UNUSED_ARN))
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    _, edges = run_rule1(
        ERIN_ARN, (erin, frank), policy_arns=(DEVTOOLS_ARN, UNUSED_ARN)
    )
    assert edges == []


def test_rule1_rewriting_your_own_policy_is_a_grant_to_yourself():
    # D71: erin holds DevTools and may rewrite it.
    erin = user(
        "erin",
        statement("Allow", CREATE_VERSION, DEVTOOLS_ARN),
        managed_arns=(DEVTOOLS_ARN,),
    )
    _, edges = run_rule1(ERIN_ARN, (erin,))
    assert ends(edges) == [(ERIN_ARN, ERIN_ARN, 1)]


def test_rule1_only_the_holders_of_the_policy_erin_may_rewrite():
    erin = user("erin", statement("Allow", CREATE_VERSION, DEVTOOLS_ARN))
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    developers = Group(name="Developers", arn=DEVELOPERS_ARN, managed_arns=(OTHER_ARN,))
    _, edges = run_rule1(
        ERIN_ARN, (erin, frank), (developers,), policy_arns=(DEVTOOLS_ARN, OTHER_ARN)
    )
    assert ends(edges) == [(ERIN_ARN, FRANK_ARN, 1)]


SET_DEFAULT = "iam:SetDefaultPolicyVersion"
OLD_ADMIN_VERSION = PolicyVersion(
    version_id="v1",
    document={"Version": "2012-10-17", "Statement": [statement("Allow", "*", "*")]},
)


def run_rule2(asker_arn, users, old_versions):
    snapshot = Snapshot(
        account_id=ACCOUNT,
        users=users,
        managed_policies=(managed(DEVTOOLS_ARN),),
        inactive_versions_by_arn=old_versions,
    )
    account = build_account_permissions(snapshot)
    return account, set_default_policy_version(account, snapshot, asker_arn)


def test_rule2_draws_a_line_to_holders_of_a_policy_with_old_versions():
    erin = user("erin", statement("Allow", SET_DEFAULT, DEVTOOLS_ARN))
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    old_versions = {DEVTOOLS_ARN: (OLD_ADMIN_VERSION,)}
    account, edges = run_rule2(ERIN_ARN, (erin, frank), old_versions)
    evidence = (can(account, ERIN_ARN, SET_DEFAULT, DEVTOOLS_ARN),)
    assert edges == [Edge(ERIN_ARN, FRANK_ARN, 2, evidence)]


def test_rule2_finds_nothing_without_the_permission():
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    old_versions = {DEVTOOLS_ARN: (OLD_ADMIN_VERSION,)}
    _, edges = run_rule2(ERIN_ARN, (user("erin"), frank), old_versions)
    assert edges == []


def test_rule2_a_policy_without_old_versions_gives_no_line():
    # D76: nothing to switch to, even though erin has the permission.
    erin = user("erin", statement("Allow", SET_DEFAULT, DEVTOOLS_ARN))
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    _, edges = run_rule2(ERIN_ARN, (erin, frank), {})
    assert edges == []


def test_rule2_is_not_fooled_by_rule1s_action():
    # Copy-paste trap: CreatePolicyVersion (rule 1) must not count for rule 2.
    erin = user("erin", statement("Allow", CREATE_VERSION, DEVTOOLS_ARN))
    frank = user("frank", managed_arns=(DEVTOOLS_ARN,))
    old_versions = {DEVTOOLS_ARN: (OLD_ADMIN_VERSION,)}
    _, edges = run_rule2(ERIN_ARN, (erin, frank), old_versions)
    assert edges == []
