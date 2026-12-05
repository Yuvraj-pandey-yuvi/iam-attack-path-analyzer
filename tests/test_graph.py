import networkx as nx

from iampath.account import build_account_permissions
from iampath.graph import _add_nodes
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
