"""Escalation rules (Phase 2).

RULE_KINDS is the single list of rule numbers (D46).
RULES maps each BUILT rule number to its function (D62).
find_edges runs rules for every analysed principal (D69).
"""

from collections.abc import Callable, Mapping

from iampath.account import AccountPermissions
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
from iampath.rules.reach import (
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
from iampath.snapshot import Snapshot

RULE_KINDS = {
    1: "grant",  # iam:CreatePolicyVersion
    2: "grant",  # iam:SetDefaultPolicyVersion
    3: "grant",  # iam:AttachUserPolicy
    4: "grant",  # iam:AttachGroupPolicy
    5: "grant",  # iam:AttachRolePolicy
    6: "grant",  # iam:PutUserPolicy
    7: "grant",  # iam:PutGroupPolicy
    8: "grant",  # iam:PutRolePolicy
    9: "grant",  # iam:AddUserToGroup
    10: "reach",  # iam:CreateAccessKey
    11: "reach",  # iam:CreateLoginProfile
    12: "reach",  # iam:UpdateLoginProfile
    13: "reach",  # iam:UpdateAssumeRolePolicy (+ sts:AssumeRole)
    14: "reach",  # sts:AssumeRole
    15: "reach",  # iam:PassRole + ec2:RunInstances
    16: "reach",  # iam:PassRole + lambda:CreateFunction + InvokeFunction
    17: "reach",  # iam:PassRole + lambda:CreateFunction + CreateEventSourceMapping
    18: "reach",  # lambda:UpdateFunctionCode
    19: "reach",  # iam:PassRole + cloudformation:CreateStack
    20: "reach",  # ssm:SendCommand
    21: "reach",  # iam:PassRole + ecs:RegisterTaskDefinition + RunTask
}

# D69: every rule has this shape - one asker in, that asker's edges out.
Rule = Callable[[AccountPermissions, Snapshot, str], list[Edge]]

# D62: rule number -> rule function, for BUILT rules only.
# The set of built rules is RULES.keys(); each new rule adds one line here.
RULES: dict[int, Rule] = {
    1: create_policy_version,
    2: set_default_policy_version,
    3: attach_user_policy,
    4: attach_group_policy,
    5: attach_role_policy,
    6: put_user_policy,
    7: put_group_policy,
    8: put_role_policy,
    9: add_user_to_group,
    10: create_access_key,
    11: create_login_profile,
    12: update_login_profile,
    13: update_assume_role_policy,
    14: assume_role,
    15: pass_role_to_ec2,
    16: pass_role_to_lambda_invoke,
    17: pass_role_to_lambda_event_source,
    18: update_function_code,
    19: pass_role_to_cloudformation,
    20: run_command_on_instance,
    21: pass_role_to_ecs,
}


def find_edges(
    account: AccountPermissions, snapshot: Snapshot, rules: Mapping[int, Rule]
) -> list[Edge]:
    """D69: the ONLY loop over askers - analysed principals only (D56)."""
    edges: list[Edge] = []
    for asker_arn in account.statements_by_arn:
        for rule in rules.values():
            edges.extend(rule(account, snapshot, asker_arn))
    return edges
