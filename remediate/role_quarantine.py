"""ID.6: quarentena reversível. Anexa a AWSDenyAll e marca a role. Nunca apaga a role.

Para desfazer: o 99 --destroy faz isso no lab. Numa role real:
  aws iam detach-role-policy --role-name <role> --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
  aws iam untag-role --role-name <role> --tag-keys quarantined-by quarantined-at
"""

from datetime import datetime, timezone

from scanner.checks import MANAGED_TAG_VALUE, QUARANTINE_TAG_KEY, deny_all_arn


def run(clients, res, params, ctx, dry_run):
    name = res["locator"]
    arn = deny_all_arn(ctx)
    if dry_run:
        return {"ok": True, "message": f"DRY_RUN: colocaria {name} em quarentena (AWSDenyAll + tag {QUARANTINE_TAG_KEY})",
                "changes": []}
    iam = clients["iam"]
    iam.attach_role_policy(RoleName=name, PolicyArn=arn)
    iam.tag_role(RoleName=name, Tags=[{"Key": QUARANTINE_TAG_KEY, "Value": MANAGED_TAG_VALUE},
                                      {"Key": "quarantined-at", "Value": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}])
    return {"ok": True, "message": f"APPLIED: {name} em quarentena (AWSDenyAll)",
            "changes": [{"attachedPolicy": arn, "tag": QUARANTINE_TAG_KEY}]}
