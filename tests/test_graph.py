import dataclasses
from collections import Counter

import networkx as nx
import pytest

from iampath.account import build_account_permissions
from iampath.edges import Edge
from iampath.graph import _add_nodes, build_graph, line_type
from iampath.labels import build_label_by_arn
from iampath.rules import RULES, find_edges
from iampath.snapshot import (
    Group,
    InlinePolicy,
    LambdaFunction,
    Role,
    Snapshot,
    User,
)

ACCOUNT = "111122223333"
ERIN = User(name="erin", arn=f"arn:aws:iam::{ACCOUNT}:user/erin")
DEVELOPERS = Group(name="Developers", arn=f"arn:aws:iam::{ACCOUNT}:group/Developers")
ADMIN_ROLE = Role(
    name="AdminRole", arn=f"arn:aws:iam::{ACCOUNT}:role/AdminRole", trust_document={}
)
# carol's managed policy is not in the snapshot -> could not analyse (D56)
CAROL_BROKEN = User(
    name="carol",
    arn=f"arn:aws:iam::{ACCOUNT}:user/carol",
    managed_arns=(f"arn:aws:iam::{ACCOUNT}:policy/Missing",),
)


def nodes_of(snapshot):
    graph = nx.MultiDiGraph()
    _add_nodes(graph, snapshot, build_account_permissions(snapshot))
    return graph


def test_every_user_group_and_role_becomes_one_dot_keyed_by_arn():
    snapshot = Snapshot(
        account_id=ACCOUNT, users=(ERIN,), groups=(DEVELOPERS,), roles=(ADMIN_ROLE,)
    )
    assert dict(nodes_of(snapshot).nodes(data=True)) == {
        ERIN.arn: {
            "label": "user/erin",
            "node_type": "user",
            "could_not_analyse": None,
        },
        DEVELOPERS.arn: {
            "label": "group/Developers",
            "node_type": "group",
            "could_not_analyse": None,
        },
        ADMIN_ROLE.arn: {
            "label": "role/AdminRole",
            "node_type": "role",
            "could_not_analyse": None,
        },
    }


def test_a_principal_that_could_not_be_analysed_carries_the_error_text():
    snapshot = Snapshot(account_id=ACCOUNT, users=(ERIN, CAROL_BROKEN))
    error = build_account_permissions(snapshot).could_not_analyse[CAROL_BROKEN.arn]
    graph = nodes_of(snapshot)
    assert "Missing" in error  # the real reason, not an empty marker
    assert graph.nodes[CAROL_BROKEN.arn]["could_not_analyse"] == error
    assert graph.nodes[ERIN.arn]["could_not_analyse"] is None


FRANK_TYPO = User(
    name="frank",
    arn=f"arn:aws:iam::{ACCOUNT}:user/frank",
    group_names=("Develpers",),
)
ERIN_IN_DEVELOPERS = dataclasses.replace(ERIN, group_names=("Developers",))
FUNCTION_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:fn-a"


def graph_of(snapshot, edges=()):
    return build_graph(snapshot, build_account_permissions(snapshot), edges)


def arrows(graph):
    return [(source, target, data) for source, target, data in graph.edges(data=True)]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        pytest.param({"edge": None}, "member_of", id="membership"),
        pytest.param({"edge": Edge(ERIN.arn, ERIN.arn, 3, ())}, "grant", id="rule3"),
        pytest.param(
            {"edge": Edge(ERIN.arn, ADMIN_ROLE.arn, 14, ())}, "reach", id="rule14"
        ),
    ],
)
def test_line_type_is_worked_out_never_stored(data, expected):
    assert line_type(data) == expected


def test_every_edge_gets_its_own_arrow_even_between_the_same_pair():
    proven = Edge(ERIN.arn, ADMIN_ROLE.arn, 18, ())
    unconfirmed = Edge(ERIN.arn, ADMIN_ROLE.arn, 18, (), ("function_triggers",))
    assume = Edge(ERIN.arn, ADMIN_ROLE.arn, 14, ())
    snapshot = Snapshot(account_id=ACCOUNT, users=(ERIN,), roles=(ADMIN_ROLE,))
    graph = graph_of(snapshot, [proven, unconfirmed, assume])
    assert arrows(graph) == [
        (ERIN.arn, ADMIN_ROLE.arn, {"edge": proven}),
        (ERIN.arn, ADMIN_ROLE.arn, {"edge": unconfirmed}),
        (ERIN.arn, ADMIN_ROLE.arn, {"edge": assume}),
    ]


def test_a_user_gets_a_membership_arrow_to_each_of_their_groups():
    snapshot = Snapshot(
        account_id=ACCOUNT, users=(ERIN_IN_DEVELOPERS,), groups=(DEVELOPERS,)
    )
    assert arrows(graph_of(snapshot)) == [(ERIN.arn, DEVELOPERS.arn, {"edge": None})]


def test_a_group_name_that_matches_no_group_draws_no_arrow_and_no_new_dot():
    snapshot = Snapshot(account_id=ACCOUNT, users=(FRANK_TYPO,), groups=(DEVELOPERS,))
    graph = graph_of(snapshot)
    assert arrows(graph) == []
    assert list(graph.nodes) == [FRANK_TYPO.arn, DEVELOPERS.arn]
    assert "Develpers" in graph.nodes[FRANK_TYPO.arn]["could_not_analyse"]


@pytest.mark.parametrize(
    "edge",
    [
        pytest.param(Edge(ERIN.arn, FUNCTION_ARN, 18, ()), id="unknown-target"),
        pytest.param(Edge(FUNCTION_ARN, ERIN.arn, 18, ()), id="unknown-source"),
    ],
)
def test_an_edge_end_that_is_not_a_dot_is_our_bug(edge):
    snapshot = Snapshot(account_id=ACCOUNT, users=(ERIN,))
    with pytest.raises(KeyError, match=f"{FUNCTION_ARN} is not a user, group or role"):
        graph_of(snapshot, [edge])


# D109: one small account, its map worked out BY HAND (not by the tool).
DEPLOY_ROLE = Role(
    name="DeployRole",
    arn=f"arn:aws:iam::{ACCOUNT}:role/DeployRole",
    trust_document={
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": ERIN.arn},
            "Action": "sts:AssumeRole",
        }
    },
)
FN_A = LambdaFunction(name="fn-a", arn=FUNCTION_ARN, role_arn=DEPLOY_ROLE.arn)
FN_B = LambdaFunction(
    name="fn-b",
    arn=f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:fn-b",
    role_arn=DEPLOY_ROLE.arn,
)
ERIN_AT_WORK = dataclasses.replace(
    ERIN_IN_DEVELOPERS,
    inline_policies=(
        InlinePolicy(
            name="Work",
            document={
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": DEPLOY_ROLE.arn,
                    },
                    {
                        "Effect": "Allow",
                        "Action": "iam:AttachUserPolicy",
                        "Resource": FRANK_TYPO.arn,
                    },
                    {
                        "Effect": "Allow",
                        "Action": "lambda:UpdateFunctionCode",
                        "Resource": "*",
                    },
                    {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": FN_A.arn,
                    },
                ]
            },
        ),
    ),
)
EXPECTED_ARROWS = [
    ("user/erin", "user/frank", "grant", 3, ()),
    ("user/erin", "role/DeployRole", "reach", 14, ()),
    ("user/erin", "role/DeployRole", "reach", 18, ()),  # fn-a: Invoke proves it
    ("user/erin", "role/DeployRole", "reach", 18, ("function_triggers",)),  # fn-b
    ("user/erin", "group/Developers", "member_of", None, ()),
]


def describe_arrow(label_by_arn, source, target, data):
    edge = data["edge"]
    return (
        label_by_arn[source],
        label_by_arn[target],
        line_type(data),
        None if edge is None else edge.rule,
        () if edge is None else edge.unknown_facts,
    )


def test_hand_computed_account_through_the_real_chain():
    snapshot = Snapshot(
        account_id=ACCOUNT,
        users=(ERIN_AT_WORK, FRANK_TYPO),
        groups=(DEVELOPERS,),
        roles=(DEPLOY_ROLE,),
        lambda_functions=(FN_A, FN_B),
    )
    account = build_account_permissions(snapshot)
    graph = build_graph(snapshot, account, find_edges(account, snapshot, RULES))
    label_by_arn = build_label_by_arn(snapshot)
    found = Counter(
        describe_arrow(label_by_arn, *arrow) for arrow in graph.edges(data=True)
    )
    assert found == Counter(EXPECTED_ARROWS)
    has_error = {
        data["label"]: data["could_not_analyse"] is not None
        for _, data in graph.nodes(data=True)
    }
    assert has_error == {
        "user/erin": False,
        "user/frank": True,
        "group/Developers": False,
        "role/DeployRole": False,
    }
