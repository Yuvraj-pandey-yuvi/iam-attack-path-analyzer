"""Display labels for principals and groups (D55, D65, D66, D68)."""

from iampath.snapshot import Snapshot


def build_label_by_arn(snapshot: Snapshot) -> dict[str, str]:
    """ARN -> "user/erin" / "group/Developers" / "role/RoleA".

    Labels are type + name, never cut from the ARN (paths: user/dev/erin).
    D68: a repeated ARN would silently overwrite a label, so it is refused.
    """
    named = [(f"user/{user.name}", user.arn) for user in snapshot.users]
    named += [(f"group/{group.name}", group.arn) for group in snapshot.groups]
    named += [(f"role/{role.name}", role.arn) for role in snapshot.roles]
    label_by_arn: dict[str, str] = {}
    for label, arn in named:
        first = label_by_arn.get(arn)
        if first is not None:
            raise ValueError(f"duplicate ARN {arn}: {first} and {label}")
        label_by_arn[arn] = label
    return label_by_arn
