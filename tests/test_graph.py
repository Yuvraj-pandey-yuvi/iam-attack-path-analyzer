import dataclasses

import networkx as nx
import pytest

from iampath.account import build_account_permissions
from iampath.edges import Edge
from iampath.graph import _add_nodes, build_graph, line_type
from iampath.snapshot import Group, Role, Snapshot, User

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
