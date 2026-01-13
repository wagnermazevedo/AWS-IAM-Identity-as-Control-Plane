from typing import Dict, Any, List
from lib.cli import build_parser_plan
from lib.io import read_json, write_versioned, utc_now_iso

def plan_from_findings(scan: Dict[str, Any]) -> Dict[str, Any]:
    actions: List[Dict[str, Any]] = []
    findings = scan.get("findings", [])
    thresholds = scan.get("thresholds", {})
    inv_users = {u["user_name"]: u for u in scan.get("inventory", {}).get("iam_users", [])}

    # Access Analyzer state (for create analyzer suggestion)
    aa_inv = scan.get("inventory", {}).get("access_analyzer")

    for f in findings:
        rid = f["resource_id"]
        rule = f["rule_id"]

        u = inv_users.get(rid)

        # === SAFE / AUTOMATABLE ===
        if u:
            if rule in ("IAM.USER.KEY1_INACTIVE", "IAM.USER.KEY1_ROTATION") and u.get("access_key_1_active"):
                actions.append({
                    "action": "iam.deactivate_access_key",
                    "user_name": rid,
                    "key_index": 1,
                    "reason": rule,
                    "details": f.get("details", {})
                })

            if rule in ("IAM.USER.KEY2_INACTIVE", "IAM.USER.KEY2_ROTATION") and u.get("access_key_2_active"):
                actions.append({
                    "action": "iam.deactivate_access_key",
                    "user_name": rid,
                    "key_index": 2,
                    "reason": rule,
                    "details": f.get("details", {})
                })

            if rule == "IAM.USER.CONSOLE_INACTIVE" and u.get("password_enabled"):
                actions.append({
                    "action": "iam.delete_login_profile",
                    "user_name": rid,
                    "reason": rule,
                    "details": f.get("details", {})
                })

        # === ACCESS ANALYZER: safe to create analyzer (opt-in at remediation) ===
        if rule == "ACCESS_ANALYZER.MISSING":
            actions.append({
                "action": "accessanalyzer.create_analyzer",
                "analyzer_name": "account-analyzer",
                "type": "ACCOUNT",
                "reason": rule,
                "details": f.get("details", {})
            })

        # === HIGH IMPACT / REVIEW REQUIRED (still included in plan) ===
        if rule in (
            "IAM.ROOT.MFA_DISABLED",
            "IAM.USER.MFA_MISSING",
            "IAM.USER.ADMIN_LIKE",
            "IAM.USER.PERMISSION_CHANGE",
            "IAM.USER.PASSROLE",
            "IAM.USER.CREATE_DELETE",
            "IAM.USER.BOUNDARY_MISSING",
            "IAM.ROLE.BOUNDARY_MISSING",
            "IAM.BREAKGLASS.MISSING",
            "IAM.BREAKGLASS.MFA_MISSING",
            "IAM.BREAKGLASS.ACCESS_KEYS_PRESENT",
            "IAM.BREAKGLASS.BOUNDARY_MISSING",
            "IDC.PERMISSION_SET.ADMIN_LIKE",
            "IDC.PERMISSION_SET.BLAST_RADIUS",
            "ACCESS_ANALYZER.EXTERNAL_FINDINGS",
        ):
            # For boundary missing, we *can* propose auto-attach if boundary arn is later provided.
            if rule in ("IAM.USER.BOUNDARY_MISSING", "IAM.BREAKGLASS.BOUNDARY_MISSING"):
                actions.append({
                    "action": "iam.attach_permissions_boundary_if_configured",
                    "user_name": rid,
                    "reason": rule,
                    "details": f.get("details", {}),
                    "recommendation": f.get("recommendation")
                })
            else:
                actions.append({
                    "action": "manual.review_required",
                    "resource_id": rid,
                    "reason": rule,
                    "details": f.get("details", {}),
                    "recommendation": f.get("recommendation")
                })

    return {
        "meta": {
            "project": "IAM & Identity as Control Plane",
            "generated_at": utc_now_iso(),
            "source_scan_generated_at": scan.get("meta", {}).get("generated_at")
        },
        "thresholds": thresholds,
        "proposed_actions": actions
    }

def main():
    args = build_parser_plan().parse_args()
    scan = read_json(args.scan_file)
    plan = plan_from_findings(scan)
    out_file = write_versioned(args.out, "identity_plan", plan)
    print(out_file)

if __name__ == "__main__":
    main()
