"""ID.7: "Você não vai passar!". Garante o boundary do módulo e anexa na role.

O boundary (lib/policies.boundary_document) é criado uma vez, com a tag ManagedBy.
Se já existir uma policy com o mesmo nome SEM essa tag, o módulo recusa: não é dele.
"""

import json

from botocore.exceptions import ClientError

from lib import policies
from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE


def boundary_arn(ctx, name):
    return f"arn:{ctx.get('partition', 'aws')}:iam::{ctx['account']}:policy/{name}"


def ensure_boundary(iam, ctx, name, dry_run):
    """Devolve (arn, criada_agora, erro)."""
    arn = boundary_arn(ctx, name)
    sim = ctx.setdefault("sim", {})
    if arn in sim.get("boundaries", ()):
        return arn, False, None
    try:
        iam.get_policy(PolicyArn=arn)
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise
        if not dry_run:
            iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(policies.boundary_document(ctx.get("partition", "aws"))),
                              Description="Permissions boundary do AWS IAM & Identity as Control Plane (ID.7)",
                              Tags=[{"Key": MANAGED_TAG_KEY, "Value": MANAGED_TAG_VALUE}])
        sim.setdefault("boundaries", set()).add(arn)
        return arn, True, None
    tags = {t["Key"]: t["Value"] for t in iam.list_policy_tags(PolicyArn=arn).get("Tags", [])}
    if tags.get(MANAGED_TAG_KEY) != MANAGED_TAG_VALUE:
        return arn, False, f"REFUSED: já existe a policy {name} sem a tag {MANAGED_TAG_KEY}={MANAGED_TAG_VALUE}; ela não é do módulo"
    sim.setdefault("boundaries", set()).add(arn)
    return arn, False, None


def run(clients, res, params, ctx, dry_run):
    iam = clients["iam"]
    name = params.get("boundary_policy_name") or "id-control-plane-boundary"
    arn, created, error = ensure_boundary(iam, ctx, name, dry_run)
    if error:
        return {"ok": False, "message": error, "changes": []}
    role = res["locator"]
    if dry_run:
        extra = f" (criaria antes a policy {name})" if created else ""
        return {"ok": True, "message": f"DRY_RUN: anexaria o boundary {name} em {role}{extra}", "changes": []}
    iam.put_role_permissions_boundary(RoleName=role, PermissionsBoundary=arn)
    changes = [{"boundary": arn}]
    if created:
        changes.insert(0, {"createdPolicy": arn})
    return {"ok": True, "message": f"APPLIED: boundary {name} anexado em {role}", "changes": changes}
