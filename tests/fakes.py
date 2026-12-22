"""Conta AWS em memória para testes offline: IAM, IAM Access Analyzer, IAM Identity Center (sso-admin) e STS.

Cada chamada é validada contra o modelo oficial do botocore (nome da operação,
parâmetros obrigatórios e tipos), então um parâmetro errado no código quebra
o teste do mesmo jeito que quebraria na AWS.

World() monta o mesmo cenário do lab_insecure/identity-lab.yaml, mais identidades
"de produção" sem a tag id-lab, que o módulo nunca pode tocar, e os casos que o lab
não cria de propósito: usuário com senha de console sem MFA (ID.4) e trust policy
para uma conta de fora da organização (ID.9).
"""

import copy
import json
from datetime import datetime, timedelta, timezone

import botocore.session
from botocore.exceptions import ClientError
from botocore.validate import validate_parameters

ACCOUNT = "210987654321"
OUTSIDER = "999988887777"          # não é da organização
PARTNER = "444455556666"           # outra conta da MESMA organização
MANAGEMENT, ORG_ID, LAB_OU = "111111111111", "o-abcd123456", "ou-ab12-cdef3456"
REGION = "us-east-1"
_BOTO = botocore.session.get_session()
_REAL = {}

LAB = {"id-lab": "true", "Environment": "lab"}
ARAGORN, GOLLUM, PIPPIN, GANDALF = "id-lab-aragorn", "id-lab-gollum", "id-lab-pippin", "id-lab-gandalf"
ISILDUR, DENETHOR, GALADRIEL = "id-lab-isildur", "id-lab-denethor", "id-lab-galadriel"
SHELOB, RADAGAST = "id-lab-shelob", "id-lab-radagast"
SARUMAN, GRIMA, THEODEN = "id-lab-saruman", "id-lab-grima", "id-lab-theoden"   # a cadeia de trust, até o Denethor
GIMLI, EOWYN = "id-lab-gimli", "id-lab-eowyn"
SAURON = "id-lab-sauron"          # só nos testes: trust para conta fora da org sem ExternalId (ID.8 e ID.9)
ELROND = "id-lab-elrond"          # só nos testes: trust para conta da organização, com ExternalId (passa no ID.8 e no ID.9)
EAGLES = "id-lab-eagles"          # só nos testes: trust do GitHub Actions sem "sub" (POL.4)
FRODO, BILBO = "id-lab-frodo", "id-lab-bilbo"   # Bilbo só nos testes: senha de console sem MFA (ID.4)
PROD_ROLE, PROD_USER = "prod-app-role", "prod-admin-alice"
CT_ROLE = "AWSControlTowerExecution"
SSO_INSTANCE = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
PS_ADMIN = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-aaaaaaaaaaaaaaaa"
PS_CT = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-bbbbbbbbbbbbbbbb"
PS_READ = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-cccccccccccccccc"
NOW = datetime.now(timezone.utc)


def _err(code, msg="fake"):
    return ClientError({"Error": {"Code": code, "Message": msg}}, "op")


def aws_policy(name):
    return f"arn:aws:iam::aws:policy/{name}"


def trust(principal=None, condition=None):
    stmt = {"Effect": "Allow", "Principal": {"AWS": principal or f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


def _next_link(role):
    """Política de um elo da cadeia de trust: só assume o próximo."""
    return {"Version": "2012-10-17", "Statement": [{"Sid": "NextLink", "Effect": "Allow", "Action": "sts:AssumeRole",
                                                    "Resource": f"arn:aws:iam::{ACCOUNT}:role/{role}"}]}


class _Paginator:
    def __init__(self, fn):
        self.fn = fn

    def paginate(self, PaginationConfig=None, **kwargs):  # noqa: N803
        yield self.fn(**kwargs)


class FakeService:
    service = ""

    def __init__(self, world):
        self.world = world
        if self.service not in _REAL:
            _REAL[self.service] = _BOTO.create_client(self.service, region_name=REGION,
                                                      aws_access_key_id="x", aws_secret_access_key="x")
        self._real = _REAL[self.service]
        self._model = _BOTO.get_service_model(self.service)

    def _check(self, name, params):
        op = self._model.operation_model(self._real.meta.method_to_api_mapping[name])
        if op.input_shape is not None:
            validate_parameters(params, op.input_shape)
        elif params:
            raise AssertionError(f"{name} não aceita parâmetros")
        self.world.calls.append((self.service, name, params))

    def get_paginator(self, name):
        assert self._real.can_paginate(name), f"{name} não é paginável"
        return _Paginator(getattr(self, name))

    def __getattribute__(self, name):
        attr = object.__getattribute__(self, name)
        if name.startswith("_") or name in ("world", "service", "get_paginator") or not callable(attr):
            return attr
        real = object.__getattribute__(self, "_real")
        if name not in real.meta.method_to_api_mapping:
            raise AttributeError(f"{name} não existe no boto3")

        def wrapped(**kwargs):
            object.__getattribute__(self, "_check")(name, kwargs)
            return attr(**kwargs)
        return wrapped


WRITE_PREFIXES = ("create_", "put_", "attach_", "detach_", "delete_", "update_", "tag_", "untag_",
                  "add_", "remove_", "set_", "enable_", "disable_")


# Documentos (resumidos) das policies gerenciadas pela AWS usadas no mundo de teste.
_READ = ["*:Get*", "*:List*", "*:Describe*"]
AWS_MANAGED = {
    "AdministratorAccess": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    "ReadOnlyAccess": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _READ, "Resource": "*"}]},
    "ViewOnlyAccess": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _READ, "Resource": "*"}]},
    "AWSDenyAll": {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]},
}


class FakeIAM(FakeService):
    service = "iam"

    def _user(self, name):
        if name not in self.world.users:
            raise _err("NoSuchEntity", f"user {name}")
        return self.world.users[name]

    def _role(self, name):
        if name not in self.world.roles:
            raise _err("NoSuchEntity", f"role {name}")
        return self.world.roles[name]

    def _policy(self, arn):
        if arn in self.world.policies:
            return self.world.policies[arn]
        name = arn.rsplit("/", 1)[-1]
        if arn.startswith("arn:aws:iam::aws:policy/") and name in AWS_MANAGED:
            return {"doc": AWS_MANAGED[name], "tags": {}}
        raise _err("NoSuchEntity", f"policy {arn}")

    # usuários
    def list_users(self, **kw):
        return {"Users": [{"UserName": n, "Path": "/", "UserId": "AIDA" + n.upper()[:16].ljust(16, "X"),
                           "Arn": f"arn:aws:iam::{ACCOUNT}:user/{n}", "CreateDate": u["created"]}
                          for n, u in self.world.users.items()], "IsTruncated": False}

    def list_user_tags(self, **kw):
        return {"Tags": [{"Key": k, "Value": v} for k, v in self._user(kw["UserName"])["tags"].items()], "IsTruncated": False}

    def list_attached_user_policies(self, **kw):
        return {"AttachedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a}
                                     for a in self._user(kw["UserName"])["attached"]], "IsTruncated": False}

    def list_user_policies(self, **kw):
        return {"PolicyNames": list(self._user(kw["UserName"])["inline"]), "IsTruncated": False}

    def get_user_policy(self, **kw):
        return {"UserName": kw["UserName"], "PolicyName": kw["PolicyName"],
                "PolicyDocument": json.dumps(self._user(kw["UserName"])["inline"][kw["PolicyName"]])}

    def list_groups_for_user(self, **kw):
        return {"Groups": [{"GroupName": g, "Path": "/", "GroupId": "AGPA" + g.upper()[:16].ljust(16, "X"),
                            "Arn": f"arn:aws:iam::{ACCOUNT}:group/{g}", "CreateDate": NOW}
                           for g in self._user(kw["UserName"])["groups"]], "IsTruncated": False}

    def list_attached_group_policies(self, **kw):
        return {"AttachedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a}
                                     for a in self.world.groups[kw["GroupName"]]["attached"]], "IsTruncated": False}

    def list_group_policies(self, **kw):
        return {"PolicyNames": list(self.world.groups[kw["GroupName"]]["inline"]), "IsTruncated": False}

    def get_group_policy(self, **kw):
        return {"GroupName": kw["GroupName"], "PolicyName": kw["PolicyName"],
                "PolicyDocument": json.dumps(self.world.groups[kw["GroupName"]]["inline"][kw["PolicyName"]])}

    def get_login_profile(self, **kw):
        if not self._user(kw["UserName"])["console"]:
            raise _err("NoSuchEntity", "login profile")
        return {"LoginProfile": {"UserName": kw["UserName"], "CreateDate": NOW}}

    def list_mfa_devices(self, **kw):
        return {"MFADevices": [{"UserName": kw["UserName"], "SerialNumber": s, "EnableDate": NOW}
                               for s in self._user(kw["UserName"])["mfa"]], "IsTruncated": False}

    # roles
    def list_roles(self, **kw):
        return {"Roles": [{"RoleName": n, "Path": r["path"], "RoleId": "AROA" + n.upper()[:16].ljust(16, "X"),
                           "Arn": f"arn:aws:iam::{ACCOUNT}:role{r['path']}{n}", "CreateDate": r["created"]}
                          for n, r in self.world.roles.items()], "IsTruncated": False}

    def list_role_tags(self, **kw):
        return {"Tags": [{"Key": k, "Value": v} for k, v in self._role(kw["RoleName"])["tags"].items()], "IsTruncated": False}

    def get_role(self, **kw):
        n = kw["RoleName"]
        r = self._role(n)
        role = {"RoleName": n, "Path": r["path"], "RoleId": "AROA" + n.upper()[:16].ljust(16, "X"),
                "Arn": f"arn:aws:iam::{ACCOUNT}:role{r['path']}{n}", "CreateDate": r["created"],
                "AssumeRolePolicyDocument": json.dumps(r["trust"]),
                "Tags": [{"Key": k, "Value": v} for k, v in r["tags"].items()], "RoleLastUsed": {}}
        if r["last_used"]:
            role["RoleLastUsed"] = {"LastUsedDate": r["last_used"], "Region": REGION}
        if r["boundary"]:
            role["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": r["boundary"]}
        return {"Role": role}

    def list_attached_role_policies(self, **kw):
        return {"AttachedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a}
                                     for a in self._role(kw["RoleName"])["attached"]], "IsTruncated": False}

    def list_role_policies(self, **kw):
        return {"PolicyNames": list(self._role(kw["RoleName"])["inline"]), "IsTruncated": False}

    def get_role_policy(self, **kw):
        return {"RoleName": kw["RoleName"], "PolicyName": kw["PolicyName"],
                "PolicyDocument": json.dumps(self._role(kw["RoleName"])["inline"][kw["PolicyName"]])}

    def attach_role_policy(self, **kw):
        r = self._role(kw["RoleName"])
        if kw["PolicyArn"] not in r["attached"]:
            r["attached"].append(kw["PolicyArn"])
        return {}

    def detach_role_policy(self, **kw):
        r = self._role(kw["RoleName"])
        if kw["PolicyArn"] not in r["attached"]:
            raise _err("NoSuchEntity", "not attached")
        r["attached"].remove(kw["PolicyArn"])
        return {}

    def tag_role(self, **kw):
        self._role(kw["RoleName"])["tags"].update({t["Key"]: t["Value"] for t in kw["Tags"]})
        return {}

    def untag_role(self, **kw):
        for k in kw["TagKeys"]:
            self._role(kw["RoleName"])["tags"].pop(k, None)
        return {}

    def put_role_permissions_boundary(self, **kw):
        self._policy(kw["PermissionsBoundary"])
        self._role(kw["RoleName"])["boundary"] = kw["PermissionsBoundary"]
        return {}

    def delete_role_permissions_boundary(self, **kw):
        self._role(kw["RoleName"])["boundary"] = None
        return {}

    # policies gerenciadas
    def get_policy(self, **kw):
        p = self._policy(kw["PolicyArn"])
        usage = sum(1 for r in self.world.roles.values() if r["boundary"] == kw["PolicyArn"])
        attached = sum(1 for r in self.world.roles.values() if kw["PolicyArn"] in r["attached"])
        return {"Policy": {"PolicyName": kw["PolicyArn"].rsplit("/", 1)[-1], "Arn": kw["PolicyArn"], "DefaultVersionId": "v1",
                           "PermissionsBoundaryUsageCount": usage, "AttachmentCount": attached,
                           "Tags": [{"Key": k, "Value": v} for k, v in p["tags"].items()]}}

    def get_policy_version(self, **kw):
        return {"PolicyVersion": {"Document": json.dumps(self._policy(kw["PolicyArn"])["doc"]), "VersionId": kw["VersionId"],
                                  "IsDefaultVersion": True}}

    def list_policy_tags(self, **kw):
        return {"Tags": [{"Key": k, "Value": v} for k, v in self._policy(kw["PolicyArn"])["tags"].items()], "IsTruncated": False}

    def list_policy_versions(self, **kw):
        self._policy(kw["PolicyArn"])
        return {"Versions": [{"VersionId": "v1", "IsDefaultVersion": True}], "IsTruncated": False}

    def create_policy(self, **kw):
        arn = f"arn:aws:iam::{ACCOUNT}:policy/{kw['PolicyName']}"
        if arn in self.world.policies:
            raise _err("EntityAlreadyExists")
        self.world.policies[arn] = {"doc": json.loads(kw["PolicyDocument"]), "tags": {t["Key"]: t["Value"] for t in kw.get("Tags", [])}}
        return {"Policy": {"PolicyName": kw["PolicyName"], "Arn": arn}}

    def delete_policy(self, **kw):
        self._policy(kw["PolicyArn"])
        del self.world.policies[kw["PolicyArn"]]
        return {}

    def delete_policy_version(self, **kw):
        return {}

    # conta
    def get_account_password_policy(self, **kw):
        if self.world.password_policy is None:
            raise _err("NoSuchEntity", "password policy")
        return {"PasswordPolicy": dict(self.world.password_policy)}

    def update_account_password_policy(self, **kw):
        self.world.password_policy = dict(kw)
        return {}

    def delete_account_password_policy(self, **kw):
        if self.world.password_policy is None:
            raise _err("NoSuchEntity")
        self.world.password_policy = None
        return {}

    def list_account_aliases(self, **kw):
        return {"AccountAliases": [], "IsTruncated": False}

    def simulate_principal_policy(self, **kw):
        from lib.policies import denied_by_boundary
        role = self._role(kw["PolicySourceArn"].rsplit("/", 1)[-1])
        out = []
        for action in kw["ActionNames"]:
            allowed = any(action in ((d.get("Statement") or [{}])[0].get("Action") or []) for d in role["inline"].values()) \
                or action.startswith("s3:List")
            if role["boundary"] and role["boundary"].endswith("/id-control-plane-boundary") and denied_by_boundary([action]):
                allowed = False
            out.append({"EvalActionName": action, "EvalDecision": "allowed" if allowed else "implicitDeny"})
        return {"EvaluationResults": out, "IsTruncated": False}


class FakeAnalyzer(FakeService):
    service = "accessanalyzer"

    def list_analyzers(self, **kw):
        return {"analyzers": [{"arn": f"arn:aws:access-analyzer:{REGION}:{ACCOUNT}:analyzer/{a['name']}", "name": a["name"],
                               "type": a["type"], "createdAt": NOW, "status": a["status"], "tags": a["tags"]}
                              for a in self.world.analyzers]}

    def create_analyzer(self, **kw):
        if any(a["name"] == kw["analyzerName"] for a in self.world.analyzers):
            raise _err("ConflictException")
        self.world.analyzers.append({"name": kw["analyzerName"], "type": kw["type"], "status": "ACTIVE", "tags": kw.get("tags", {})})
        return {"arn": f"arn:aws:access-analyzer:{REGION}:{ACCOUNT}:analyzer/{kw['analyzerName']}"}


    def list_findings(self, **kw):
        return {"findings": copy.deepcopy(self.world.findings)}


class FakeOrg(FakeService):
    service = "organizations"

    def list_accounts(self, **kw):
        if not self.world.org_visible:
            raise _err("AccessDeniedException")
        return {"Accounts": [{"Id": a, "Name": a, "Status": "ACTIVE"} for a in (ACCOUNT, PARTNER, MANAGEMENT)]}

    def describe_organization(self, **kw):
        return {"Organization": {"Id": ORG_ID, "MasterAccountId": MANAGEMENT, "Arn": f"arn:aws:organizations::{MANAGEMENT}:organization/{ORG_ID}"}}

    def list_parents(self, **kw):
        return {"Parents": [{"Id": LAB_OU, "Type": "ORGANIZATIONAL_UNIT"}]}


class FakeConfig(FakeService):
    service = "config"

    def describe_configuration_recorders(self, **kw):
        return {"ConfigurationRecorders": [{"name": "default"}] if self.world.config_recorder else []}

    def describe_config_rules(self, **kw):
        return {"ConfigRules": [{"ConfigRuleName": n, "ConfigRuleArn": f"arn:aws:config:{REGION}:{ACCOUNT}:config-rule/{n}",
                                 "Source": {"Owner": "AWS", "SourceIdentifier": r["identifier"]}}
                                for n, r in self.world.config_rules.items()]}

    def put_config_rule(self, **kw):
        rule = kw["ConfigRule"]
        self.world.config_rules[rule["ConfigRuleName"]] = {"identifier": rule["Source"]["SourceIdentifier"], "rule": rule,
                                                           "tags": {t["Key"]: t["Value"] for t in kw.get("Tags", [])}}
        return {}

    def list_tags_for_resource(self, **kw):
        name = kw["ResourceArn"].rsplit("/", 1)[-1]
        return {"Tags": [{"Key": k, "Value": v} for k, v in self.world.config_rules[name]["tags"].items()]}

    def delete_config_rule(self, **kw):
        del self.world.config_rules[kw["ConfigRuleName"]]
        return {}


class FakeControlTower(FakeService):
    service = "controltower"

    def list_landing_zones(self, **kw):
        return {"landingZones": [{"arn": f"arn:aws:controltower:{REGION}:{MANAGEMENT}:landingzone/LZ"}] if self.world.control_tower else []}

    def list_enabled_controls(self, **kw):
        assert kw["targetIdentifier"].endswith(f"/{ORG_ID}/{LAB_OU}"), kw
        return {"enabledControls": [{"controlIdentifier": f"arn:aws:controltower:{REGION}::control/{c}"} for c in self.world.ct_controls]}


class FakeSSO(FakeService):
    service = "sso-admin"

    def list_instances(self, **kw):
        if self.world.sso is None:
            return {"Instances": []}
        if self.world.sso == "denied":
            raise _err("AccessDeniedException")
        return {"Instances": [{"InstanceArn": SSO_INSTANCE, "IdentityStoreId": "d-1234567890"}]}

    def list_permission_sets(self, **kw):
        return {"PermissionSets": list(self.world.sso)}

    def describe_permission_set(self, **kw):
        ps = self.world.sso[kw["PermissionSetArn"]]
        return {"PermissionSet": {"Name": ps["name"], "PermissionSetArn": kw["PermissionSetArn"], "SessionDuration": ps["session"]}}

    def list_tags_for_resource(self, **kw):
        return {"Tags": []}

    def list_managed_policies_in_permission_set(self, **kw):
        return {"AttachedManagedPolicies": [{"Name": a.rsplit("/", 1)[-1], "Arn": a} for a in self.world.sso[kw["PermissionSetArn"]]["managed"]]}

    def get_inline_policy_for_permission_set(self, **kw):
        inline = self.world.sso[kw["PermissionSetArn"]]["inline"]
        return {"InlinePolicy": json.dumps(inline) if inline else ""}


class FakeSTS(FakeService):
    service = "sts"

    def get_caller_identity(self, **kw):
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/someone", "UserId": "AIDAEXAMPLE"}

    def assume_role(self, **kw):
        return {"Credentials": {"AccessKeyId": "ASIAEXAMPLE000000000", "SecretAccessKey": "x", "SessionToken": "x",
                                "Expiration": NOW + timedelta(minutes=15)}}


def _role(created_days=10, last_used_days=None, tags=None, attached=None, inline=None, boundary=None,
          trust_doc=None, path="/"):
    return {"created": NOW - timedelta(days=created_days),
            "last_used": NOW - timedelta(days=last_used_days) if last_used_days is not None else None,
            "tags": dict(tags or {}), "attached": list(attached or []), "inline": dict(inline or {}),
            "boundary": boundary, "trust": trust_doc or trust(), "path": path}


def _user(tags=None, attached=None, inline=None, groups=None, console=False, mfa=None):
    return {"created": NOW - timedelta(days=30), "tags": dict(tags or {}), "attached": list(attached or []),
            "inline": dict(inline or {}), "groups": list(groups or []), "console": console, "mfa": list(mfa or [])}


class World:
    def __init__(self):
        self.calls = []
        lab_boundary = f"arn:aws:iam::{ACCOUNT}:policy/id-lab-boundary"
        self.policies = {
            lab_boundary: {"doc": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["iam:Get*"], "Resource": "*"}]},
                           "tags": {}},
            f"arn:aws:iam::{ACCOUNT}:policy/prod-star-policy": {
                "doc": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, "tags": {}},
        }
        # Cenário do laboratório: Gollum, Shelob e Radagast nunca foram usados (os outros o 99 "aquece").
        self.roles = {
            ARAGORN: _role(last_used_days=0, tags=LAB, attached=[aws_policy("AdministratorAccess")], boundary=lab_boundary),
            ISILDUR: _role(last_used_days=0, tags=LAB, attached=[aws_policy("AdministratorAccess")], boundary=lab_boundary),
            DENETHOR: _role(last_used_days=0, tags=LAB, attached=[aws_policy("AdministratorAccess")], boundary=lab_boundary,
                            trust_doc=trust(f"arn:aws:iam::{ACCOUNT}:role/{THEODEN}")),
            SARUMAN: _role(last_used_days=0, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")],
                           inline={"id-lab-saruman-whispers": _next_link(GRIMA)},
                           trust_doc=trust([f"arn:aws:iam::{ACCOUNT}:root", f"arn:aws:iam::{MANAGEMENT}:root"])),
            GRIMA: _role(last_used_days=0, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")],
                         inline={"id-lab-grima-whispers": _next_link(THEODEN)}),
            THEODEN: _role(last_used_days=0, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")],
                           inline={"id-lab-theoden-bewitched": _next_link(DENETHOR)},
                           trust_doc=trust(f"arn:aws:iam::{ACCOUNT}:role/{GRIMA}")),
            GOLLUM: _role(created_days=200, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")], boundary=lab_boundary),
            SHELOB: _role(created_days=200, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")], boundary=lab_boundary),
            RADAGAST: _role(created_days=200, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")], boundary=lab_boundary),
            PIPPIN: _role(last_used_days=0, tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")],
                          inline={"id-lab-pippin-curious": {"Version": "2012-10-17", "Statement": [
                              {"Effect": "Allow", "Action": ["iam:CreateUser", "iam:CreateAccessKey"],
                               "Resource": f"arn:aws:iam::{ACCOUNT}:user/id-lab-*"},
                              {"Sid": "AssumeAnything", "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]}}),
            GANDALF: _role(last_used_days=0, tags={**LAB, "id-exception": "Break-glass revisado trimestralmente",
                                                   "exception-owner": "identity-team"},
                           attached=[aws_policy("AdministratorAccess")], boundary=lab_boundary),
            GALADRIEL: _role(last_used_days=0, tags={**LAB, "id-exception": "Auditoria anual com janela aprovada",
                                                     "exception-owner": "audit-team"},
                             attached=[aws_policy("AdministratorAccess")], boundary=lab_boundary),
            SAURON: _role(last_used_days=1, tags=LAB, boundary=lab_boundary, trust_doc=trust(f"arn:aws:iam::{OUTSIDER}:root")),
            ELROND: _role(last_used_days=1, tags=LAB, boundary=lab_boundary,
                          trust_doc=trust(f"arn:aws:iam::{PARTNER}:root", {"StringEquals": {"sts:ExternalId": "rivendell"}})),
            EAGLES: _role(last_used_days=1, tags=LAB, boundary=lab_boundary, trust_doc={"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"},
                "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]}),
            # Produção: fora do escopo, nunca tocada (admin, sem uso e sem boundary de propósito).
            PROD_ROLE: _role(created_days=400, attached=[aws_policy("AdministratorAccess")]),
            CT_ROLE: _role(created_days=400, attached=[aws_policy("AdministratorAccess")]),
            "AWSServiceRoleForSupport": _role(created_days=400, path="/aws-service-role/support.amazonaws.com/"),
        }
        self.users = {
            FRODO: _user(tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")]),
            GIMLI: _user(tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")]),
            EOWYN: _user(tags=LAB, attached=[aws_policy("job-function/ViewOnlyAccess")]),
            BILBO: _user(tags=LAB, console=True, groups=["id-lab-fellowship"]),
            PROD_USER: _user(attached=[aws_policy("AdministratorAccess")], console=True),
        }
        self.groups = {"id-lab-fellowship": {"attached": [aws_policy("ReadOnlyAccess")], "inline": {}}}
        self.password_policy = {"MinimumPasswordLength": 8, "RequireSymbols": False, "RequireNumbers": True,
                                "RequireUppercaseCharacters": False, "RequireLowercaseCharacters": True,
                                "AllowUsersToChangePassword": True, "ExpirePasswords": False}
        self.analyzers = [{"name": "unused-access", "type": "ACCOUNT_UNUSED_ACCESS", "status": "ACTIVE", "tags": {}}]
        self.findings = [{"id": "f-1", "resource": "arn:aws:s3:::prod-shared-reports", "resourceType": "AWS::S3::Bucket",
                          "status": "ACTIVE", "isPublic": False, "principal": {"AWS": OUTSIDER}, "action": ["s3:GetObject"],
                          "condition": {}, "createdAt": NOW, "analyzedAt": NOW, "updatedAt": NOW}]
        self.org_visible = True
        self.config_recorder = True
        self.config_rules = {"AWSControlTower_AWS-GR_IAM_USER_MFA_ENABLED": {"identifier": "IAM_USER_MFA_ENABLED", "tags": {}},
                             "securityhub-iam-root-access-key-check": {"identifier": "IAM_ROOT_ACCESS_KEY_CHECK", "tags": {}}}
        self.control_tower = True
        self.ct_controls = ["AWS-GR_RESTRICT_ROOT_USER_ACCESS_KEYS", "AWS-GR_IAM_USER_MFA_ENABLED"]
        self.sso = {
            PS_ADMIN: {"name": "PlatformAdmins", "session": "PT12H", "managed": [aws_policy("AdministratorAccess")], "inline": None},
            PS_CT: {"name": "AWSAdministratorAccess", "session": "PT1H", "managed": [aws_policy("AdministratorAccess")], "inline": None},
            PS_READ: {"name": "ReadOnly", "session": "PT1H", "managed": [aws_policy("ReadOnlyAccess")], "inline": None},
        }

    def snapshot(self):
        return copy.deepcopy((self.roles, self.users, self.policies, self.password_policy, self.analyzers, self.config_rules))

    def writes(self):
        return [(s, n, p) for s, n, p in self.calls if n.startswith(WRITE_PREFIXES)]

    def client(self, sess, service):
        return {"iam": FakeIAM, "accessanalyzer": FakeAnalyzer, "sso-admin": FakeSSO, "sts": FakeSTS, "organizations": FakeOrg,
                "config": FakeConfig, "controltower": FakeControlTower}[service](self)
