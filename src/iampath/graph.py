"""The map: dots = principals, arrows = rule findings (Phase 2 step 8).

D105: a MultiDiGraph - one arrow per Edge, so parallel findings between the
same pair are never merged or overwritten.
"""

from collections.abc import Iterable

import networkx as nx

from iampath.account import AccountPermissions
from iampath.edges import Edge
from iampath.labels import build_label_by_arn
from iampath.rules import RULE_KINDS
from iampath.snapshot import Snapshot


def _add_nodes(
    graph: nx.MultiDiGraph, snapshot: Snapshot, account: AccountPermissions
) -> None:
    """D106: one dot per user, group and role, keyed by ARN (D55).

    Each dot carries its label, its type and could_not_analyse: the error
    text when its policies could not be read (D56: no rule ran for it, so
    "no arrows" means unknown, not safe), otherwise None.
    """
    for arn, label in build_label_by_arn(snapshot).items():
        node_type, _, _ = label.partition("/")
        graph.add_node(
            arn,
            label=label,
            node_type=node_type,
            could_not_analyse=account.could_not_analyse.get(arn),
        )


def line_type(data: dict) -> str:
    """D107: an arrow's kind is never stored - worked out from its rule.

    Membership arrows hold edge=None; rule arrows hold their Edge, whose
    kind comes from RULE_KINDS (one table, D46/D64).
    """
    edge = data["edge"]
    return "member_of" if edge is None else RULE_KINDS[edge.rule]


def build_graph(
    snapshot: Snapshot, account: AccountPermissions, edges: Iterable[Edge]
) -> nx.MultiDiGraph:
    """The full map (D27): dots, one arrow per Edge (D105), membership arrows.

    D108: an Edge whose end is not a dot is OUR bug (rules only target
    principals in the snapshot) -> KeyError, loud, like D65. A group name
    that matches no group is bad DATA: no arrow, and the user's dot already
    carries the reason (D24, D106).
    """
    graph = nx.MultiDiGraph()
    _add_nodes(graph, snapshot, account)
    for edge in edges:
        for end in (edge.source, edge.target):
            if end not in graph:
                raise KeyError(
                    f"rule {edge.rule} edge {edge.source} -> {edge.target}: "
                    f"{end} is not a user, group or role"
                )
        graph.add_edge(edge.source, edge.target, edge=edge)
    group_arn_by_name = {group.name: group.arn for group in snapshot.groups}
    for user in snapshot.users:
        for group_name in user.group_names:
            group_arn = group_arn_by_name.get(group_name)
            if group_arn is not None:
                graph.add_edge(user.arn, group_arn, edge=None)
    return graph
