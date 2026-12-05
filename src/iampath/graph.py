"""The map: dots = principals, arrows = rule findings (Phase 2 step 8).

D105: a MultiDiGraph - one arrow per Edge, so parallel findings between the
same pair are never merged or overwritten.
"""

import networkx as nx

from iampath.account import AccountPermissions
from iampath.labels import build_label_by_arn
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
