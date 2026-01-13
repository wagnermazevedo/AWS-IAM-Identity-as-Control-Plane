import datetime
import re
import json
from typing import Dict, Any, List, Optional, Tuple

from lib.cli import build_parser_scan
from lib.io import write_versioned, utc_now_iso
from lib.aws import client, account_id_from_sts
from lib.policy_eval import high_risk_flags, SENSITIVE_ACTIONS, summarize_simulation, is_wildcard_admin_from_policy_doc
from lib.rules import make_hit, hits_to_dict
from lib.identity_center import (
    list_sso_instances, list_permission_sets, describe_permission_set,
    list_managed_policies, get_inline_policy, list_accounts_for_ps
)

def days_ago(dt: datetime.datetime) -> int:
    return int((datetime.datetime.utcnow().replace(tzinfo=None) - dt.replace(tzinfo=None)).days)

def parse_iso_or_na(v: str) -> Optional[datetime.datetime]:
    if not v or v in ("N/A", "no_information", "not_supported"):
        return None
    try:
        return datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except Exception:
        return None

def get_credential_report(iam) -> List[Dict[str, Any]]:
    try:
        iam.generate_credential_report()
    except Exception:
        pass
    resp = iam.get_credential_report()
    content = resp["Content"].decode("utf-8").splitlines()
    header = content[0].split(",")
    rows = []
    for line in content[1:]:
        cols = line.split(",")
        rows.append(dict(zip(header, cols)))
    return rows

def account_baseline(iam) -> Dict[str, Any]:
    # Root MFA signal
    summ = iam.get_account_summary().get("SummaryMap", {})
    return {
        "account_mfa_enabled": bool(summ.get("AccountMFAEnabled", 0)),
        "users": int(summ.get("Users", 0)),
        "roles": int(summ.get("Roles", 0)),
    }

def list_users(iam) -> List[Dict[str, Any]]:
    out, marker = [], None
    while True:
        kwargs = {"MaxItems": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = iam.list_users(**kwargs)
        out.extend(resp.get("Users", []))
        if resp.get("IsTruncated"):
            marker = resp.get("Marker")
        else:
            break
    return out

def list_roles(iam) -> List[Dict[str, Any]]:
    out, marker = [], None
    while True:
        kwargs = {"MaxItems": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = iam.list_roles(**kwargs)
        out.extend(resp.get("Roles", []))
        if resp.get("IsTruncated"):
            marker = resp.get("Marker")
        else:
            break
    return out

def user_mfa_status(iam, user_name: str) -> Dict[str, Any]:
    # Virtual + hardware MFA devices are both returned
    try:
        mfas = iam.list_mfa_devices(UserName=user_name).get("MFADevices", [])
        return {"has_mfa": len(mfas) > 0, "mfa_devices": mfas}
    except Exception as e:
        return {"has_mfa": False, "_error": str(e)}

def get_user_boundary(iam, user_name: str) -> Optional[str]:
    try:
        u = iam.get_user(UserName=user_name)["User"]
        pb = u.get("PermissionsBoundary")
        return pb.get("PermissionsBoundaryArn") if pb else None
    except Exception:
        return None

def get_role_boundary(iam, role_name: str) -> Optional[str]:
    try:
        r = iam.get_role(RoleName=role_name)["Role"]
        pb = r.get("PermissionsBoundary")
        return pb.get("PermissionsBoundaryArn") if pb else None
    except Exception:
        return None

def access_analyzer_inventory(profile: Optional[str], region: str) -> Dict[str, Any]:
    aa = client("accessanalyzer", profile, region)
    inv = {"region": region, "analyzers": [], "findings": []}

    analyzers = aa.list_analyzers(maxResults=50).get("analyzers", [])
    inv["analyzers"] = analyzers

    # list ACTIVE findings (best-effort, cap)
    for a in analyzers:
        arn = a.get("arn")
        token = None
        fetched = 0
        while True:
            kwargs = {"analyzerArn": arn, "maxResults": 50, "filter": {"status": {"eq": ["ACTIVE"]}}}
            if token: kwargs["nextToken"] = token
            resp = aa.list_findings(**kwargs)
            for f in resp.get("findings", []):
                inv["findings"].append(f)
                fetched += 1
                if fetched >= 200:
                    break
            if fetched >= 200:
                break
            token = resp.get("nextToken")
            if not token:
                break

    return inv

def identity_center_inventory(profile: Optional[str], region: str) -> Dict[str, Any]:
    out = {"instances": []}
    instances = list_sso_instances(profile, region)
    for inst in instances:
        instance_arn = inst["InstanceArn"]
        ps_list = list_permission_sets(profile, region, instance_arn)

        ps_data = []
        for ps_arn in ps_list:
            ps = describe_permission_set(profile, region, instance_arn, ps_arn)
            managed = list_managed_policies(profile, region, instance_arn, ps_arn)
            inline = get_inline_policy(profile, region, instance_arn, ps_arn)
            accounts = []
            try:
                accounts = list_accounts_for_ps(profile, region, instance_arn, ps_arn)
            except Exception as e:
                accounts = [{"_error": str(e)}]

            ps_data.append({
                "permission_set": ps,
                "managed_policies": managed,
                "inline_policy": inline,
                "provisioned_accounts": accounts
            })

        out["instances"].append({
            "instance_arn": instance_arn,
            "identity_store_id": inst.get("IdentityStoreId"),
            "permission_sets": ps_data
        })
    return out

def iam_user_inventory(profile: Optional[str], region: Optional[str],
                       min_age_days: int, pwd_max_age_days: int,
                       key_max_age_days: int, inactive_days: int,
                       breakglass_pattern: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:

    iam = client("iam", profile, region)
    users = list_users(iam)
    cred_rows = {r["user"]: r for r in get_credential_report(iam)}

    findings = []
    inventory = []

    # Root MFA baseline
    base = account_baseline(iam)
    if not base["account_mfa_enabled"]:
        findings.append(make_hit(
            "IAM.ROOT.MFA_DISABLED",
            "CRITICAL",
            "Root account MFA is not enabled",
            "root", "iam:root",
            {"AccountMFAEnabled": base["account_mfa_enabled"]},
            "Enable MFA on the AWS root account immediately and lock down root usage."
        ))

    # break-glass discovery
    bg_matches = []

    for u in users:
        uname = u["UserName"]
        arn = u["Arn"]
        created = u["CreateDate"]
        age_days = days_ago(created)

        # credential report fields
        row = cred_rows.get(uname, {})
        pwd_last_changed = parse_iso_or_na(row.get("password_last_changed", "N/A"))
        pwd_enabled = row.get("password_enabled", "false").lower() == "true"
        pwd_age = days_ago(pwd_last_changed) if pwd_last_changed else None

        last_console_login = parse_iso_or_na(row.get("password_last_used", "N/A"))
        console_inactive_days = days_ago(last_console_login) if last_console_login else None

        k1_active = row.get("access_key_1_active", "false").lower() == "true"
        k1_rotated = parse_iso_or_na(row.get("access_key_1_last_rotated", "N/A"))
        k1_last_used = parse_iso_or_na(row.get("access_key_1_last_used_date", "N/A"))
        k1_age = days_ago(k1_rotated) if k1_rotated else None
        k1_inactive = days_ago(k1_last_used) if k1_last_used else None

        k2_active = row.get("access_key_2_active", "false").lower() == "true"
        k2_rotated = parse_iso_or_na(row.get("access_key_2_last_rotated", "N/A"))
        k2_last_used = parse_iso_or_na(row.get("access_key_2_last_used_date", "N/A"))
        k2_age = days_ago(k2_rotated) if k2_rotated else None
        k2_inactive = days_ago(k2_last_used) if k2_last_used else None

        # policies
        attached_names = [p["PolicyName"] for p in iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])]
        inline_docs = []
        for pn in iam.list_user_policies(UserName=uname).get("PolicyNames", []):
            doc = iam.get_user_policy(UserName=uname, PolicyName=pn)["PolicyDocument"]
            inline_docs.append(doc)

        flags = high_risk_flags(attached_names, inline_docs)

        # MFA & boundary
        mfa = user_mfa_status(iam, uname)
        boundary_arn = get_user_boundary(iam, uname)

        # simulation (best-effort)
        sim_actions = SENSITIVE_ACTIONS["create_delete"] + SENSITIVE_ACTIONS["permission_change"] + SENSITIVE_ACTIONS["passrole"]
        sim_map = {}
        try:
            sim = iam.simulate_principal_policy(
                PolicySourceArn=arn,
                ActionNames=sim_actions,
                MaxItems=100
            )
            sim_map = summarize_simulation(sim.get("EvaluationResults", []))
        except Exception as e:
            sim_map = {"_error": str(e)}

        is_breakglass = bool(re.search(breakglass_pattern, uname, flags=re.IGNORECASE))

        if is_breakglass:
            bg_matches.append(uname)

        inventory.append({
            "user_name": uname,
            "arn": arn,
            "create_date": created.isoformat(),
            "age_days": age_days,
            "model": "iam_user",
            "password_enabled": pwd_enabled,
            "password_last_changed": pwd_last_changed.isoformat() if pwd_last_changed else None,
            "password_age_days": pwd_age,
            "password_last_used": last_console_login.isoformat() if last_console_login else None,
            "console_inactive_days": console_inactive_days,
            "access_key_1_active": k1_active,
            "access_key_1_age_days": k1_age,
            "access_key_1_inactive_days": k1_inactive,
            "access_key_2_active": k2_active,
            "access_key_2_age_days": k2_age,
            "access_key_2_inactive_days": k2_inactive,
            "attached_policy_names": attached_names,
            "risk_flags": flags,
            "simulation": sim_map,
            "mfa": mfa,
            "permissions_boundary_arn": boundary_arn,
            "is_breakglass_candidate": is_breakglass
        })

        # RULES — lifecycle / hygiene
        if age_days >= min_age_days:
            findings.append(make_hit(
                "IAM.USER.AGE",
                "LOW",
                "IAM user older than threshold",
                uname, "iam:user",
                {"age_days": age_days, "threshold_days": min_age_days},
                "Review if this IAM user is still required; prefer Identity Center and roles."
            ))

        if pwd_enabled and pwd_age is not None and pwd_age > pwd_max_age_days:
            findings.append(make_hit(
                "IAM.USER.PASSWORD_ROTATION",
                "MEDIUM",
                "Console password not rotated recently",
                uname, "iam:user",
                {"password_age_days": pwd_age, "threshold_days": pwd_max_age_days},
                "Enforce password rotation policy or migrate to Identity Center with MFA."
            ))

        if pwd_enabled and console_inactive_days is not None and console_inactive_days > inactive_days:
            findings.append(make_hit(
                "IAM.USER.CONSOLE_INACTIVE",
                "MEDIUM",
                "User has not logged in recently (console)",
                uname, "iam:user",
                {"inactive_days": console_inactive_days, "threshold_days": inactive_days},
                "Disable console access if unused; review ownership."
            ))

        for idx, (active, age, inactive) in enumerate([(k1_active, k1_age, k1_inactive), (k2_active, k2_age, k2_inactive)], start=1):
            if active and age is not None and age > key_max_age_days:
                findings.append(make_hit(
                    f"IAM.USER.KEY{idx}_ROTATION",
                    "HIGH",
                    f"Access key {idx} not rotated recently",
                    uname, "iam:user",
                    {"key_index": idx, "key_age_days": age, "threshold_days": key_max_age_days},
                    "Rotate or deactivate unused keys; prefer short-lived credentials and roles."
                ))
            if active and inactive is not None and inactive > inactive_days:
                findings.append(make_hit(
                    f"IAM.USER.KEY{idx}_INACTIVE",
                    "HIGH",
                    f"Access key {idx} unused for long time",
                    uname, "iam:user",
                    {"key_index": idx, "inactive_days": inactive, "threshold_days": inactive_days},
                    "Deactivate unused keys; rotate if still needed."
                ))

        # RULES — MFA
        # Heurística: se usuário tem password_enabled (console) e não tem MFA -> humano sem MFA
        if pwd_enabled and not mfa.get("has_mfa", False) and not is_breakglass:
            findings.append(make_hit(
                "IAM.USER.MFA_MISSING",
                "CRITICAL",
                "Console-enabled IAM user without MFA",
                uname, "iam:user",
                {"password_enabled": True, "has_mfa": False},
                "Require MFA (prefer Identity Center + MFA). If IAM user is unavoidable, enforce MFA controls."
            ))

        # RULES — boundaries (alto impacto quando high-priv)
        if (flags.get("is_high_priv_like") or flags.get("is_admin_like")) and not boundary_arn:
            findings.append(make_hit(
                "IAM.USER.BOUNDARY_MISSING",
                "HIGH",
                "High-priv IAM user missing permissions boundary",
                uname, "iam:user",
                {"is_high_priv_like": True, "permissions_boundary_arn": None, "attached_policy_names": attached_names},
                "Apply a permissions boundary to limit privilege escalation and enforce guardrails."
            ))

        # RULES — admin-like indicators
        if flags.get("is_admin_like"):
            findings.append(make_hit(
                "IAM.USER.ADMIN_LIKE",
                "CRITICAL",
                "User appears to have admin-like permissions",
                uname, "iam:user",
                {"attached_policy_names": attached_names, "risk_flags": flags},
                "Remove admin-like permissions from IAM users; use roles + break-glass pattern."
            ))

        # RULES — simulation-based escalation checks
        if isinstance(sim_map, dict) and "_error" not in sim_map:
            if any(sim_map.get(a) for a in SENSITIVE_ACTIONS["permission_change"]):
                findings.append(make_hit(
                    "IAM.USER.PERMISSION_CHANGE",
                    "CRITICAL",
                    "User can change IAM permissions (escalation risk)",
                    uname, "iam:user",
                    {"allowed_actions": [a for a in SENSITIVE_ACTIONS["permission_change"] if sim_map.get(a)]},
                    "Restrict IAM permission management to controlled admin roles; apply boundaries."
                ))
            if any(sim_map.get(a) for a in SENSITIVE_ACTIONS["create_delete"]):
                findings.append(make_hit(
                    "IAM.USER.CREATE_DELETE",
                    "HIGH",
                    "User can create/delete IAM identities or credentials",
                    uname, "iam:user",
                    {"allowed_actions": [a for a in SENSITIVE_ACTIONS["create_delete"] if sim_map.get(a)]},
                    "Restrict identity lifecycle permissions to a small admin group."
                ))
            if any(sim_map.get(a) for a in SENSITIVE_ACTIONS["passrole"]):
                findings.append(make_hit(
                    "IAM.USER.PASSROLE",
                    "CRITICAL",
                    "User can PassRole (common privilege escalation path)",
                    uname, "iam:user",
                    {"allowed_actions": [a for a in SENSITIVE_ACTIONS["passrole"] if sim_map.get(a)]},
                    "Constrain PassRole to specific roles and services; use conditions and boundaries."
                ))

    # BREAK-GLASS RULES (account-level)
    if len(bg_matches) == 0:
        findings.append(make_hit(
            "IAM.BREAKGLASS.MISSING",
            "HIGH",
            "No break-glass user detected",
            "account", "iam:account",
            {"pattern": breakglass_pattern},
            "Create a break-glass identity with MFA, strict boundary, no access keys, and audited usage."
        ))
    else:
        # validate isolation best-effort
        for bg in bg_matches[:5]:
            # look up inventory entry
            u = next((x for x in inventory if x["user_name"] == bg), None)
            if not u:
                continue
            if not u.get("mfa", {}).get("has_mfa", False):
                findings.append(make_hit(
                    "IAM.BREAKGLASS.MFA_MISSING",
                    "CRITICAL",
                    "Break-glass user without MFA",
                    bg, "iam:user",
                    {"has_mfa": False},
                    "Break-glass must have MFA (hardware or virtual) and strongly controlled access."
                ))
            if u.get("access_key_1_active") or u.get("access_key_2_active"):
                findings.append(make_hit(
                    "IAM.BREAKGLASS.ACCESS_KEYS_PRESENT",
                    "CRITICAL",
                    "Break-glass user has active access keys",
                    bg, "iam:user",
                    {"access_keys_active": True},
                    "Break-glass should avoid long-lived access keys; prefer console + MFA and audited sessions."
                ))
            if not u.get("permissions_boundary_arn"):
                findings.append(make_hit(
                    "IAM.BREAKGLASS.BOUNDARY_MISSING",
                    "HIGH",
                    "Break-glass user missing permissions boundary",
                    bg, "iam:user",
                    {"permissions_boundary_arn": None},
                    "Apply a strict boundary to break-glass to prevent uncontrolled privilege expansion."
                ))

    return inventory, hits_to_dict(findings)

def iam_role_boundary_scan(iam) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    roles = list_roles(iam)
    inv = []
    findings = []
    for r in roles:
        name = r["RoleName"]
        arn = r["Arn"]
        created = r["CreateDate"]
        boundary = r.get("PermissionsBoundary", {})
        boundary_arn = boundary.get("PermissionsBoundaryArn") if boundary else None

        inv.append({
            "role_name": name,
            "arn": arn,
            "create_date": created.isoformat(),
            "age_days": days_ago(created),
            "model": "iam_role",
            "permissions_boundary_arn": boundary_arn
        })

        # If role is boundary-less and looks sensitive by name (best-effort)
        if boundary_arn is None and re.search(r"admin|breakglass|power|security", name, flags=re.IGNORECASE):
            findings.append(make_hit(
                "IAM.ROLE.BOUNDARY_MISSING",
                "MEDIUM",
                "Potentially sensitive role missing permissions boundary",
                name, "iam:role",
                {"role_name": name, "permissions_boundary_arn": None},
                "Consider applying a permissions boundary to privileged roles."
            ))
    return inv, hits_to_dict(findings)

def identity_center_findings(idc: Dict[str, Any]) -> List[Dict[str, Any]]:
    hits = []
    if not idc:
        return hits

    for inst in idc.get("instances", []):
        for ps in inst.get("permission_sets", []):
            ps_obj = ps.get("permission_set", {})
            name = ps_obj.get("Name", "unknown")
            ps_arn = ps_obj.get("PermissionSetArn", "unknown")
            managed = ps.get("managed_policies", [])
            inline = ps.get("inline_policy")

            managed_names = [m.get("Name") for m in managed if m.get("Name")]
            admin_like = any(n == "AdministratorAccess" for n in managed_names)

            inline_admin = False
            if inline:
                try:
                    inline_doc = json.loads(inline)
                    inline_admin = is_wildcard_admin_from_policy_doc(inline_doc)
                except Exception:
                    inline_admin = False

            accounts = ps.get("provisioned_accounts", [])
            blast_radius = len(accounts) if isinstance(accounts, list) else 0

            if admin_like or inline_admin:
                hits.append(make_hit(
                    "IDC.PERMISSION_SET.ADMIN_LIKE",
                    "CRITICAL",
                    "Identity Center permission set appears admin-like",
                    ps_arn, "identitycenter:permission_set",
                    {"name": name, "managed_policies": managed_names, "inline_admin_like": inline_admin, "provisioned_accounts": accounts},
                    "Restrict admin-like permission sets; use least privilege + separate break-glass permission set."
                ))

            if blast_radius >= 10 and (admin_like or inline_admin):
                hits.append(make_hit(
                    "IDC.PERMISSION_SET.BLAST_RADIUS",
                    "CRITICAL",
                    "Admin-like permission set provisioned to many accounts",
                    ps_arn, "identitycenter:permission_set",
                    {"name": name, "blast_radius_accounts": blast_radius},
                    "Reduce blast radius: scope permission sets per environment and tighten assignments."
                ))

    return hits_to_dict(hits)

def access_analyzer_findings(aa_inv: Dict[str, Any]) -> List[Dict[str, Any]]:
    hits = []
    if not aa_inv:
        return hits

    analyzers = aa_inv.get("analyzers", [])
    if not analyzers:
        hits.append(make_hit(
            "ACCESS_ANALYZER.MISSING",
            "MEDIUM",
            "No Access Analyzer found in region",
            aa_inv.get("region", "unknown"), "accessanalyzer:region",
            {"region": aa_inv.get("region")},
            "Create an account-level Access Analyzer to detect unintended external access."
        ))
        return hits_to_dict(hits)

    # summarize external access findings (best-effort)
    findings = aa_inv.get("findings", [])
    if findings:
        hits.append(make_hit(
            "ACCESS_ANALYZER.EXTERNAL_FINDINGS",
            "HIGH",
            "Access Analyzer has active findings",
            analyzers[0].get("arn", "unknown"), "accessanalyzer:analyzer",
            {"active_findings_count": len(findings), "sample": findings[:5]},
            "Review findings and remove unintended public/cross-account access."
        ))

    return hits_to_dict(hits)

def main():
    args = build_parser_scan().parse_args()
    profile = args.profile
    region = args.region

    acct = args.account_id or account_id_from_sts(profile, region)

    inv_users, user_findings = iam_user_inventory(
        profile, region,
        args.min_age_days, args.pwd_max_age_days, args.key_max_age_days, args.inactive_days,
        args.breakglass_user_pattern
    )

    iam = client("iam", profile, region)
    inv_roles, role_findings = iam_role_boundary_scan(iam)

    aa_inv = None
    aa_findings = []
    if args.include_access_analyzer:
        if not region:
            raise SystemExit("--include-access-analyzer requires --region")
        aa_inv = access_analyzer_inventory(profile, region)
        aa_findings = access_analyzer_findings(aa_inv)

    idc = None
    idc_findings = []
    if args.include_identity_center:
        if not region:
            raise SystemExit("--include-identity-center requires --region")
        idc = identity_center_inventory(profile, region)
        idc_findings = identity_center_findings(idc)

    findings = user_findings + role_findings + aa_findings + idc_findings

    payload = {
        "meta": {
            "project": "IAM & Identity as Control Plane",
            "generated_at": utc_now_iso(),
            "account_id": acct,
            "region": region,
        },
        "thresholds": {
            "min_age_days": args.min_age_days,
            "pwd_max_age_days": args.pwd_max_age_days,
            "key_max_age_days": args.key_max_age_days,
            "inactive_days": args.inactive_days,
            "breakglass_user_pattern": args.breakglass_user_pattern,
        },
        "inventory": {
            "iam_users": inv_users,
            "iam_roles": inv_roles,
            "access_analyzer": aa_inv,
            "identity_center": idc
        },
        "findings": findings
    }

    out_file = write_versioned(args.out, "identity_scan", payload)
    print(out_file)

if __name__ == "__main__":
    main()
