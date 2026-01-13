from typing import Dict, List, Optional
from .aws import client

def list_sso_instances(profile: Optional[str], region: str) -> List[Dict]:
    sso_admin = client("sso-admin", profile, region)
    out, token = [], None
    while True:
        kwargs = {"MaxResults": 50}
        if token: kwargs["NextToken"] = token
        resp = sso_admin.list_instances(**kwargs)
        out.extend(resp.get("Instances", []))
        token = resp.get("NextToken")
        if not token:
            break
    return out

def list_permission_sets(profile: Optional[str], region: str, instance_arn: str) -> List[str]:
    sso_admin = client("sso-admin", profile, region)
    out, token = [], None
    while True:
        kwargs = {"InstanceArn": instance_arn, "MaxResults": 100}
        if token: kwargs["NextToken"] = token
        resp = sso_admin.list_permission_sets(**kwargs)
        out.extend(resp.get("PermissionSets", []))
        token = resp.get("NextToken")
        if not token:
            break
    return out

def describe_permission_set(profile: Optional[str], region: str, instance_arn: str, ps_arn: str) -> Dict:
    sso_admin = client("sso-admin", profile, region)
    return sso_admin.describe_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn)["PermissionSet"]

def get_inline_policy(profile: Optional[str], region: str, instance_arn: str, ps_arn: str) -> Optional[Dict]:
    sso_admin = client("sso-admin", profile, region)
    try:
        resp = sso_admin.get_inline_policy_for_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=ps_arn
        )
        pol = resp.get("InlinePolicy")
        return pol
    except Exception:
        return None

def list_managed_policies(profile: Optional[str], region: str, instance_arn: str, ps_arn: str) -> List[Dict]:
    sso_admin = client("sso-admin", profile, region)
    out, token = [], None
    while True:
        kwargs = {"InstanceArn": instance_arn, "PermissionSetArn": ps_arn, "MaxResults": 100}
        if token: kwargs["NextToken"] = token
        resp = sso_admin.list_managed_policies_in_permission_set(**kwargs)
        out.extend(resp.get("AttachedManagedPolicies", []))
        token = resp.get("NextToken")
        if not token:
            break
    return out

def list_accounts_for_ps(profile: Optional[str], region: str, instance_arn: str, ps_arn: str) -> List[str]:
    sso_admin = client("sso-admin", profile, region)
    out, token = [], None
    while True:
        kwargs = {"InstanceArn": instance_arn, "PermissionSetArn": ps_arn, "MaxResults": 100}
        if token: kwargs["NextToken"] = token
        resp = sso_admin.list_accounts_for_provisioned_permission_set(**kwargs)
        out.extend(resp.get("AccountIds", []))
        token = resp.get("NextToken")
        if not token:
            break
    return out
