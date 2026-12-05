"""Reach rules 10-21: who can become whom (D27, D64, D69).

A reach line means the asker can act AS the target. A line to yourself
changes nothing - you are already yourself - so reach rules never draw one
(D88), unlike grant rules (D71).
Rules 10-12 share one loop, _reach_each_user (D90).
The PassRole rules (15, 16, 17, 19, 21) share _pass_role_to_service (D98).
"""

from collections.abc import Callable
from typing import Any

from iampath.account import AccountPermissions, can
from iampath.edges import Edge
from iampath.evaluator import Decision, EvaluationResult
from iampath.snapshot import MAX_ACCESS_KEYS, Snapshot
from iampath.trust import (
    ASSUME_ROLE,
    TrustRoute,
    evaluate_service_trust,
    evaluate_trust,
)


def _reach_each_user(
    account: AccountPermissions,
    snapshot: Snapshot,
    asker_arn: str,
    *,
    action: str,
    rule: int,
    fact: str,
    blocked: Callable[[Any], bool],
    unblock_action: str | None,
) -> list[Edge]:
    """D90: the shared shape of rules 10-12 - one action on each other user.

    A fact about the user (named by `fact`) may block the action (D87, D89).
    Unknown -> line, marked unconfirmed (D30, D85). Not blocked -> line.
    Blocked -> line only if `unblock_action` is allowed too, with both
    answers as evidence, in the order asked. No unblock_action (None)
    -> a blocked user gets no line (rule 12, D91).
    """
    edges: list[Edge] = []
    for user in snapshot.users:
        if user.arn == asker_arn:
            continue  # D88: a reach line to yourself changes nothing
        first = can(account, asker_arn, action, user.arn)
        if first.decision != Decision.ALLOW:
            continue
        value = getattr(user, fact)  # a typo in `fact` -> AttributeError (loud)
        # None must be checked first: blocked(None) could crash (`None >= 2`).
        if value is None:
            edges.append(Edge(asker_arn, user.arn, rule, (first,), (fact,)))
        elif not blocked(value):
            edges.append(Edge(asker_arn, user.arn, rule, (first,)))
        elif unblock_action is not None:
            second = can(account, asker_arn, unblock_action, user.arn)
            if second.decision == Decision.ALLOW:
                edges.append(Edge(asker_arn, user.arn, rule, (first, second)))
    return edges


def create_access_key(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 10: iam:CreateAccessKey on a user -> reach line to that user.

    D87: blocked when the user already has MAX_ACCESS_KEYS keys; deleting
    one of them (iam:DeleteAccessKey) unblocks it.
    """
    return _reach_each_user(
        account,
        snapshot,
        asker_arn,
        action="iam:CreateAccessKey",
        rule=10,
        fact="access_key_count",
        blocked=lambda count: count >= MAX_ACCESS_KEYS,
        unblock_action="iam:DeleteAccessKey",
    )


def create_login_profile(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 11: iam:CreateLoginProfile on a user -> reach line to that user.

    D89: the creator chooses the console password. Blocked when the user
    already has one; deleting it (iam:DeleteLoginProfile) unblocks it.
    """
    return _reach_each_user(
        account,
        snapshot,
        asker_arn,
        action="iam:CreateLoginProfile",
        rule=11,
        fact="has_console_password",
        blocked=lambda has_password: has_password,
        unblock_action="iam:DeleteLoginProfile",
    )


def update_login_profile(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 12: iam:UpdateLoginProfile on a user -> reach line to that user.

    D91: the asker sets a new console password. Blocked when the user has no
    password (nothing to change); nothing unblocks it - creating the first
    password is rule 11's own line.
    """
    return _reach_each_user(
        account,
        snapshot,
        asker_arn,
        action="iam:UpdateLoginProfile",
        rule=12,
        fact="has_console_password",
        blocked=lambda has_password: not has_password,
        unblock_action=None,
    )


def _own_policies_let_in(route: TrustRoute, own: EvaluationResult) -> bool:
    """D77: does the asker's own answer let them through this trust route?

    Named directly or "*" (D82) -> yes unless an EXPLICIT Deny (a ban anywhere
    wins; saying nothing is fine). Only the account trusted -> the asker's own
    policies must ALLOW it. Shared by rules 13 and 14 (D95).
    """
    if route is TrustRoute.ACCOUNT:
        return own.decision == Decision.ALLOW
    return own.decision != Decision.EXPLICIT_DENY


def assume_role(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 14: sts:AssumeRole on a role -> reach line to that role.

    D77: two questions, ALWAYS both, in this order (D92) - the role's trust
    policy (evaluate_trust) and the asker's own policies (can):
    - trust does not let the asker in -> no line;
    - trust names the asker directly, or trusts "*" (D82) -> line unless the
      asker's own policies EXPLICITLY deny it (IMPLICIT_DENY is fine here);
    - trust names only the account -> line only if the asker's own policies
      ALLOW it.
    Roles whose trust policy could not be read get no line in (D84); a role
    never gets a line to itself (D88). `snapshot` is unused: the account
    layer already holds every role's trust policy (D86).
    """
    edges: list[Edge] = []
    for role_arn, statements in account.role_trust.statements_by_role_arn.items():
        if role_arn == asker_arn:
            continue  # D88: a reach line to yourself changes nothing
        trust = evaluate_trust(statements, asker_arn, ASSUME_ROLE)
        if trust.decision != Decision.ALLOW:
            continue
        own = can(account, asker_arn, ASSUME_ROLE, role_arn)
        if _own_policies_let_in(trust.route, own):
            edges.append(Edge(asker_arn, role_arn, 14, (trust, own)))
    return edges


def update_assume_role_policy(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 13: iam:UpdateAssumeRolePolicy on a role -> reach line to it.

    The asker rewrites the role's trust policy to name itself, then assumes
    the role. A trust policy naming you is enough on its own (D77), so the
    only other question is the asker's own sts:AssumeRole answer (D95).
    The CURRENT trust policy doesn't matter - it gets replaced - so a role
    whose trust policy could not be read is a target too (D94). Evidence:
    (update_answer, own_assume_answer), in the order asked (D92).
    """
    edges: list[Edge] = []
    for role in snapshot.roles:
        if role.arn == asker_arn:
            continue  # D88: a reach line to yourself changes nothing
        update = can(account, asker_arn, "iam:UpdateAssumeRolePolicy", role.arn)
        if update.decision != Decision.ALLOW:
            continue
        own = can(account, asker_arn, ASSUME_ROLE, role.arn)
        if _own_policies_let_in(TrustRoute.DIRECT, own):
            edges.append(Edge(asker_arn, role.arn, 13, (update, own)))
    return edges


PASS_ROLE = "iam:PassRole"


def _pass_role_to_service(
    account: AccountPermissions,
    snapshot: Snapshot,
    asker_arn: str,
    *,
    service: str,
    asks: tuple[tuple[str, str], ...],
    rule: int,
    more_asks: Callable[[str], tuple[tuple[str, str], ...]] = lambda _: (),
    unknown_facts: tuple[str, ...] = (),
) -> list[Edge]:
    """D98: the shared shape of the PassRole rules (15, 16, 17, 19, 21).

    For each role: may the asker hand it over (iam:PassRole on the role),
    does the role's trust policy let `service` in (D96/D97), and may the
    asker do every (action, arn) in `asks`? All ALLOW -> a line to the role,
    every answer as evidence in the order asked (D85). `asks` names a probe
    ARN for things that don't exist yet (D98). `more_asks(role_arn)` adds
    questions for one role only - e.g. rule 15's missing instance profile
    (D99); default: none. `unknown_facts` is copied onto every line drawn
    (rule 17's uncollected event sources, D100, D30). Roles with unreadable
    trust policies get no line (D84); never a line to yourself (D88).
    `snapshot` is unused here: rules use it to build their probe ARNs.
    """
    edges: list[Edge] = []
    for role_arn, statements in account.role_trust.statements_by_role_arn.items():
        if role_arn == asker_arn:
            continue  # D88: a reach line to yourself changes nothing
        pass_role = can(account, asker_arn, PASS_ROLE, role_arn)
        if pass_role.decision != Decision.ALLOW:
            continue
        trust = evaluate_service_trust(statements, service)
        if trust.decision != Decision.ALLOW:
            continue
        role_asks = asks + more_asks(role_arn)
        answers = tuple(
            can(account, asker_arn, action, arn) for action, arn in role_asks
        )
        if all(answer.decision == Decision.ALLOW for answer in answers):
            evidence = (pass_role, trust, *answers)
            edges.append(Edge(asker_arn, role_arn, rule, evidence, unknown_facts))
    return edges


EC2 = "ec2.amazonaws.com"
RUN_INSTANCES = "ec2:RunInstances"
CREATE_INSTANCE_PROFILE = "iam:CreateInstanceProfile"
ADD_ROLE_TO_INSTANCE_PROFILE = "iam:AddRoleToInstanceProfile"


def pass_role_to_ec2(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 15: iam:PassRole + ec2:RunInstances -> reach line to the role.

    The asker launches an instance carrying the role and reads its
    credentials from inside. EC2 only takes a role inside an instance
    profile (D99): a role already in one -> 3 questions; a role in none ->
    the asker must also create a profile and add the role (5 questions,
    same block-and-unblock idea as D87/D89). Probe ARNs per D98.
    """
    account_id = snapshot.account_id
    instance_probe = f"arn:aws:ec2:*:{account_id}:instance/*"
    profile_probe = f"arn:aws:iam::{account_id}:instance-profile/*"
    names_in_a_profile = {
        name for profile in snapshot.instance_profiles for name in profile.role_names
    }
    arns_in_a_profile = {
        role.arn for role in snapshot.roles if role.name in names_in_a_profile
    }

    def make_a_profile(role_arn: str) -> tuple[tuple[str, str], ...]:
        if role_arn in arns_in_a_profile:
            return ()  # already in a profile: nothing more to ask
        return (
            (CREATE_INSTANCE_PROFILE, profile_probe),
            (ADD_ROLE_TO_INSTANCE_PROFILE, profile_probe),
        )

    return _pass_role_to_service(
        account,
        snapshot,
        asker_arn,
        service=EC2,
        asks=((RUN_INSTANCES, instance_probe),),
        rule=15,
        more_asks=make_a_profile,
    )


LAMBDA = "lambda.amazonaws.com"
CREATE_FUNCTION = "lambda:CreateFunction"
INVOKE_FUNCTION = "lambda:InvokeFunction"


def _function_probe(account_id: str) -> str:
    """D98: a new Lambda function's ARN - region and name chosen by the asker."""
    return f"arn:aws:lambda:*:{account_id}:function:*"


def pass_role_to_lambda_invoke(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 16: iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction.

    The asker creates a function that runs as the role, puts their own code
    in it, and runs it - the code acts as the role. Lambda takes a role
    directly (no wrapper, unlike EC2's instance profile, D99).
    """
    probe = _function_probe(snapshot.account_id)
    return _pass_role_to_service(
        account,
        snapshot,
        asker_arn,
        service=LAMBDA,
        asks=((CREATE_FUNCTION, probe), (INVOKE_FUNCTION, probe)),
        rule=16,
    )


CREATE_EVENT_SOURCE_MAPPING = "lambda:CreateEventSourceMapping"
CREATE_QUEUE = "sqs:CreateQueue"
SEND_MESSAGE = "sqs:SendMessage"
# D100: how the asker makes each kind of existing source fire.
WRITE_ACTION_BY_KIND = {
    "dynamodb": "dynamodb:PutItem",
    "kinesis": "kinesis:PutRecord",
    "sqs": SEND_MESSAGE,
}
EVENT_SOURCES_FACT = "event_sources"

Asks = tuple[tuple[str, str], ...]


def _all_allowed(account: AccountPermissions, asker_arn: str, asks: Asks) -> bool:
    return all(
        can(account, asker_arn, action, arn).decision == Decision.ALLOW
        for action, arn in asks
    )


def _how_to_fire(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> tuple[Asks, tuple[str, ...]] | None:
    """D100: how can the asker make an event reach the function?

    Returns (the questions that prove it, unknown facts), or None = no way.
    1. Their own new queue (CreateQueue + SendMessage on a probe, D98).
    2. Nobody collected event sources -> assume one, mark unknown (D30).
    3. An existing source they can write to (first one found).
    """
    queue_probe = f"arn:aws:sqs:*:{snapshot.account_id}:*"
    own_queue = ((CREATE_QUEUE, queue_probe), (SEND_MESSAGE, queue_probe))
    if _all_allowed(account, asker_arn, own_queue):
        return own_queue, ()
    if snapshot.event_sources is None:
        return (), (EVENT_SOURCES_FACT,)
    for source in snapshot.event_sources:
        write = ((WRITE_ACTION_BY_KIND[source.kind], source.arn),)
        if _all_allowed(account, asker_arn, write):
            return write, ()
    return None


def pass_role_to_lambda_event_source(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 17: iam:PassRole + lambda:CreateFunction + CreateEventSourceMapping.

    Like rule 16, but instead of invoking the function the asker plugs it
    into an event source; AWS runs it as the role when an event arrives
    (D100). The asker must be able to make an event happen (_how_to_fire);
    if nobody collected event sources the line is kept, marked unknown.
    """
    fire = _how_to_fire(account, snapshot, asker_arn)
    if fire is None:
        return []
    fire_asks, unknown_facts = fire
    account_id = snapshot.account_id
    function_probe = _function_probe(account_id)
    mapping_probe = f"arn:aws:lambda:*:{account_id}:event-source-mapping:*"
    return _pass_role_to_service(
        account,
        snapshot,
        asker_arn,
        service=LAMBDA,
        asks=(
            (CREATE_FUNCTION, function_probe),
            (CREATE_EVENT_SOURCE_MAPPING, mapping_probe),
            *fire_asks,
        ),
        rule=17,
        unknown_facts=unknown_facts,
    )


UPDATE_FUNCTION_CODE = "lambda:UpdateFunctionCode"
FUNCTION_TRIGGERS_FACT = "function_triggers"


def update_function_code(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 18: lambda:UpdateFunctionCode on an EXISTING function -> its role.

    No PassRole: the function already runs as the role; the asker swaps in
    their own code. One line per function (several may share a role, like
    rule 1). D101: may the asker also invoke it? Yes -> proven. No -> the
    function may still run on its own triggers, which the snapshot doesn't
    hold -> line kept, marked unknown (D30). Evidence is always
    (update, invoke), even when invoke is a no (same shape, like D92).
    No line to a role missing from the snapshot, none to yourself (D88).
    """
    role_arns = {role.arn for role in snapshot.roles}
    edges: list[Edge] = []
    for function in snapshot.lambda_functions:
        target = function.role_arn
        if target == asker_arn or target not in role_arns:
            continue
        update = can(account, asker_arn, UPDATE_FUNCTION_CODE, function.arn)
        if update.decision != Decision.ALLOW:
            continue
        invoke = can(account, asker_arn, INVOKE_FUNCTION, function.arn)
        proven = invoke.decision == Decision.ALLOW
        unknown_facts = () if proven else (FUNCTION_TRIGGERS_FACT,)
        edges.append(Edge(asker_arn, target, 18, (update, invoke), unknown_facts))
    return edges


CLOUDFORMATION = "cloudformation.amazonaws.com"
CREATE_STACK = "cloudformation:CreateStack"
CREATE_CHANGE_SET = "cloudformation:CreateChangeSet"
EXECUTE_CHANGE_SET = "cloudformation:ExecuteChangeSet"


def pass_role_to_cloudformation(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 19: iam:PassRole + CloudFormation builds a template as the role.

    The asker's template can say anything ("make erin admin"), and
    CloudFormation builds it with the passed service role. D102: two ways
    to start a build - CreateStack, or CreateChangeSet + ExecuteChangeSet;
    blocking one doesn't block the attack, so the first way that works is
    used and recorded in the evidence. Stack probe ARN per D98.
    """
    stack_probe = f"arn:aws:cloudformation:*:{snapshot.account_id}:stack/*/*"
    direct = ((CREATE_STACK, stack_probe),)
    change_set = (
        (CREATE_CHANGE_SET, stack_probe),
        (EXECUTE_CHANGE_SET, stack_probe),
    )
    if _all_allowed(account, asker_arn, direct):
        build = direct
    elif _all_allowed(account, asker_arn, change_set):
        build = change_set
    else:
        return []
    return _pass_role_to_service(
        account, snapshot, asker_arn, service=CLOUDFORMATION, asks=build, rule=19
    )


SEND_COMMAND = "ssm:SendCommand"
START_SESSION = "ssm:StartSession"
SSM_MANAGED_FACT = "ssm_managed"


def run_command_on_instance(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 20: Systems Manager on an EXISTING instance -> the instance's role.

    Target = the role in the instance's profile (D29: no profile -> no line).
    ssm_managed True -> line; None -> line marked unknown (D30); False -> none.
    D103: two ways count, first that works is recorded - SendCommand on the
    instance AND the AWS-RunShellScript document, else StartSession on the
    instance AND the SSM-SessionManagerRunShell document. One line per
    instance; none to yourself (D88) or to a role missing from the snapshot.
    """
    account_id = snapshot.account_id
    command_document = "arn:aws:ssm:*::document/AWS-RunShellScript"
    session_document = f"arn:aws:ssm:*:{account_id}:document/SSM-SessionManagerRunShell"
    role_arn_by_name = {role.name: role.arn for role in snapshot.roles}
    role_arn_by_profile = {
        profile.arn: role_arn_by_name[name]
        for profile in snapshot.instance_profiles
        for name in profile.role_names
        if name in role_arn_by_name
    }
    edges: list[Edge] = []
    for instance in snapshot.ec2_instances:
        target = role_arn_by_profile.get(instance.instance_profile_arn)
        if target is None or target == asker_arn or instance.ssm_managed is False:
            continue
        command = ((SEND_COMMAND, instance.arn), (SEND_COMMAND, command_document))
        session = ((START_SESSION, instance.arn), (START_SESSION, session_document))
        if _all_allowed(account, asker_arn, command):
            asks = command
        elif _all_allowed(account, asker_arn, session):
            asks = session
        else:
            continue
        evidence = tuple(can(account, asker_arn, action, arn) for action, arn in asks)
        unknown_facts = (SSM_MANAGED_FACT,) if instance.ssm_managed is None else ()
        edges.append(Edge(asker_arn, target, 20, evidence, unknown_facts))
    return edges


ECS_TASKS = "ecs-tasks.amazonaws.com"
REGISTER_TASK_DEFINITION = "ecs:RegisterTaskDefinition"
RUN_TASK = "ecs:RunTask"
CREATE_SERVICE = "ecs:CreateService"
CREATE_CLUSTER = "ecs:CreateCluster"
ECS_CLUSTERS_FACT = "ecs_clusters"


def pass_role_to_ecs(
    account: AccountPermissions, snapshot: Snapshot, asker_arn: str
) -> list[Edge]:
    """Rule 21: iam:PassRole + ECS task definition with the role as task role.

    D104: register a task definition (probe, D98), then start it - RunTask,
    else CreateService (first way that works, recorded, like D102/D103).
    Tasks need a cluster, which the snapshot doesn't hold: CreateCluster ->
    confirmed; otherwise the line is kept, marked "ecs_clusters" (D30, D101).
    """
    account_id = snapshot.account_id
    task_definition_probe = f"arn:aws:ecs:*:{account_id}:task-definition/*:*"
    run_task = ((RUN_TASK, task_definition_probe),)
    create_service = ((CREATE_SERVICE, f"arn:aws:ecs:*:{account_id}:service/*/*"),)
    if _all_allowed(account, asker_arn, run_task):
        start = run_task
    elif _all_allowed(account, asker_arn, create_service):
        start = create_service
    else:
        return []
    own_cluster = ((CREATE_CLUSTER, f"arn:aws:ecs:*:{account_id}:cluster/*"),)
    if _all_allowed(account, asker_arn, own_cluster):
        cluster, unknown_facts = own_cluster, ()
    else:
        cluster, unknown_facts = (), (ECS_CLUSTERS_FACT,)
    return _pass_role_to_service(
        account,
        snapshot,
        asker_arn,
        service=ECS_TASKS,
        asks=((REGISTER_TASK_DEFINITION, task_definition_probe), *start, *cluster),
        rule=21,
        unknown_facts=unknown_facts,
    )
