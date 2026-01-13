from typing import Dict, List

ADMIN_POLICY_NAMES = {
    "AdministratorAccess",
}

HIGH_PRIV_MANAGED_HINTS = {
    "PowerUserAccess",
    "IAMFullAccess",
    "SecurityAudit",  # audit only, but still relevant
}

SENSITIVE_ACTIONS = {
    "create_delete": [
        "iam:CreateUser", "iam:DeleteUser", "iam:CreateRole", "iam:DeleteRole",
        "iam:CreatePolicy", "iam:DeletePolicy", "iam:CreateAccessKey", "iam:DeleteAccessKey",
        "iam:CreateLoginProfile", "iam:DeleteLoginProfile",
    ],
    "permission_change": [
        "iam:AttachUserPolicy", "iam:DetachUserPolicy",
        "iam:PutUserPolicy", "iam:DeleteUserPolicy",
        "iam:AttachRolePolicy", "iam:DetachRolePolicy",
        "iam:PutRolePolicy", "iam:DeleteRolePolicy",
        "iam:PutGroupPolicy", "iam:AttachGroupPolicy", "iam:DetachGroupPolicy",
        "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
        "iam:UpdateAssumeRolePolicy",
        "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
        "iam:PutUserPermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
    ],
    "passrole": ["iam:PassRole"],
}

def _stmt_list(policy_doc: Dict):
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        return [stmts]
    return stmts

def is_wildcard_admin_from_policy_doc(policy_doc: Dict) -> bool:
    for s in _stmt_list(policy_doc):
        if s.get("Effect") != "Allow":
            continue
        act = s.get("Action")
        res = s.get("Resource")
        if act == "*" and res == "*":
            return True
        if isinstance(act, list) and "*" in act and (res == "*" or (isinstance(res, list) and "*" in res)):
            return True
    return False

def summarize_simulation(sim_results: List[Dict]) -> Dict[str, bool]:
    out = {}
    for r in sim_results:
        act = r.get("EvalActionName")
        decision = r.get("EvalDecision", "")
        out[act] = (decision.lower() == "allowed")
    return out

def high_risk_flags(attached_policy_names: List[str], inline_policy_docs: List[Dict]) -> Dict[str, bool]:
    has_admin_name = any(n in ADMIN_POLICY_NAMES for n in attached_policy_names)
    has_high_priv_hint = any(n in HIGH_PRIV_MANAGED_HINTS for n in attached_policy_names)
    has_wildcard_inline = any(is_wildcard_admin_from_policy_doc(d) for d in inline_policy_docs)

    flags = {
        "has_admin_policy_name": has_admin_name,
        "has_high_priv_managed_hint": has_high_priv_hint,
        "has_wildcard_admin_inline": has_wildcard_inline,
    }
    flags["is_admin_like"] = has_admin_name or has_wildcard_inline
    flags["is_high_priv_like"] = flags["is_admin_like"] or has_high_priv_hint
    return flags
