from typing import Dict, Any, List
from lib.cli import build_parser_remediate
from lib.io import read_json, write_versioned, utc_now_iso
from lib.aws import client, account_id_from_sts

def resolve_access_key_id(iam, user_name: str, key_index: int) -> str:
    keys = iam.list_access_keys(UserName=user_name).get("AccessKeyMetadata", [])
    keys = sorted(keys, key=lambda k: k["CreateDate"])
    if key_index <= 0 or key_index > len(keys):
        raise ValueError(f"User {user_name} does not have key index {key_index}")
    return keys[key_index - 1]["AccessKeyId"]

def apply_actions(profile, region, actions: List[Dict[str, Any]], dry_run: bool, max_actions: int,
                  boundary_policy_arn: str = None, allow_create_analyzer: bool = False):
    iam = client("iam", profile, region)
    results = []
    count = 0

    aa = None
    if region:
        try:
            aa = client("accessanalyzer", profile, region)
        except Exception:
            aa = None

    for a in actions:
        if count >= max_actions:
            results.append({"status": "skipped", "reason": "max_actions_reached"})
            break

        act = a.get("action")

        # === Access keys ===
        if act == "iam.deactivate_access_key":
            user = a.get("user_name")
            key_index = int(a.get("key_index", 0))
            try:
                key_id = resolve_access_key_id(iam, user, key_index)
                if dry_run:
                    results.append({"status": "dry_run", "action": act, "user": user, "access_key_id": key_id})
                else:
                    iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
                    results.append({"status": "applied", "action": act, "user": user, "access_key_id": key_id})
                count += 1
            except Exception as e:
                results.append({"status": "error", "action": act, "user": user, "error": str(e)})

        # === Console access ===
        elif act == "iam.delete_login_profile":
            user = a.get("user_name")
            try:
                if dry_run:
                    results.append({"status": "dry_run", "action": act, "user": user})
                else:
                    iam.delete_login_profile(UserName=user)
                    results.append({"status": "applied", "action": act, "user": user})
                count += 1
            except Exception as e:
                results.append({"status": "error", "action": act, "user": user, "error": str(e)})

        # === Permissions boundary (only if boundary_policy_arn is provided) ===
        elif act == "iam.attach_permissions_boundary_if_configured":
            user = a.get("user_name")
            if not boundary_policy_arn:
                results.append({
                    "status": "no_op",
                    "action": act,
                    "user": user,
                    "reason": "boundary_policy_arn_not_provided"
                })
                continue
            try:
                if dry_run:
                    results.append({"status": "dry_run", "action": "iam.put_user_permissions_boundary",
                                   "user": user, "boundary_policy_arn": boundary_policy_arn})
                else:
                    iam.put_user_permissions_boundary(UserName=user, PermissionsBoundary=boundary_policy_arn)
                    results.append({"status": "applied", "action": "iam.put_user_permissions_boundary",
                                   "user": user, "boundary_policy_arn": boundary_policy_arn})
                count += 1
            except Exception as e:
                results.append({"status": "error", "action": act, "user": user, "error": str(e)})

        # === Access Analyzer create (safe, but opt-in) ===
        elif act == "accessanalyzer.create_analyzer":
            if not allow_create_analyzer:
                results.append({"status": "no_op", "action": act, "reason": "allow_create_analyzer_false"})
                continue
            if not aa:
                results.append({"status": "error", "action": act, "reason": "accessanalyzer_client_unavailable"})
                continue
            try:
                name = a.get("analyzer_name", "account-analyzer")
                typ = a.get("type", "ACCOUNT")
                if dry_run:
                    results.append({"status": "dry_run", "action": act, "analyzer_name": name, "type": typ})
                else:
                    aa.create_analyzer(analyzerName=name, type=typ)
                    results.append({"status": "applied", "action": act, "analyzer_name": name, "type": typ})
                count += 1
            except Exception as e:
                results.append({"status": "error", "action": act, "error": str(e)})

        else:
            results.append({"status": "no_op", "action": act, "reason": a.get("reason") or "manual_or_informational"})

    return results

def main():
    args = build_parser_remediate().parse_args()
    plan = read_json(args.plan_file)

    profile = args.profile
    region = args.region

    acct = args.account_id or account_id_from_sts(profile, region)

    actions = plan.get("proposed_actions", [])
    results = apply_actions(
        profile, region, actions,
        dry_run=bool(args.dry_run),
        max_actions=int(args.max_actions),
        boundary_policy_arn=args.boundary_policy_arn,
        allow_create_analyzer=bool(args.allow_create_analyzer)
    )

    payload = {
        "meta": {
            "project": "IAM & Identity as Control Plane",
            "generated_at": utc_now_iso(),
            "account_id": acct,
            "region": region,
            "dry_run": bool(args.dry_run),
            "source_plan_generated_at": plan.get("meta", {}).get("generated_at"),
            "boundary_policy_arn": args.boundary_policy_arn,
            "allow_create_analyzer": bool(args.allow_create_analyzer)
        },
        "applied_results": results
    }

    out_file = write_versioned(args.out, "identity_remediate", payload)
    print(out_file)

if __name__ == "__main__":
    main()
