"""Inventário das identidades (somente APIs de leitura).

Cada tipo de recurso tem duas funções:
  list_<tipo>(clients, region)       -> todos os recursos, com as tags
  load_<tipo>(clients, locator, ...) -> um recurso pelo locator, ao vivo (usado pelo remediate)

A listagem só traz nome e tags. Os detalhes (políticas, MFA, último uso) são lidos
pelos verificadores e só para quem está no escopo: identidade de produção nem é aberta.

O locator nunca leva o número da conta (nome do usuário, nome da role, ARN do
permission set): o test-control-plane.sh anonimiza números de conta no YAML.
"""

from typing import Any, Dict, List

from botocore.exceptions import ClientError


class NotFound(Exception):
    pass


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _paginate(c, operation: str, key: str, **kwargs) -> List[Any]:
    items: List[Any] = []
    for page in c.get_paginator(operation).paginate(**kwargs):
        items.extend(page.get(key, []) or [])
    return items


def _tags(raw) -> Dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in raw or []}


# Roles que a própria AWS cria e gerencia. Não entram nem com targets.mode=all:
# service-linked roles e as roles que o IAM Identity Center cria para cada permission set
# (quem cuida delas é o permission set, que o ID.3 lê).
AWS_MANAGED_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")


# ---- Usuários IAM -------------------------------------------------------------

def _user(iam, name: str) -> Dict[str, Any]:
    try:
        tags = _tags(_paginate(iam, "list_user_tags", "Tags", UserName=name))
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            raise NotFound(name)
        raise
    return {"locator": name, "name": name, "tags": tags}


def list_users(clients, region: str) -> List[Dict[str, Any]]:
    return [_user(clients["iam"], u["UserName"]) for u in _paginate(clients["iam"], "list_users", "Users")]


def load_user(clients, locator: str, region: str) -> Dict[str, Any]:
    return _user(clients["iam"], locator)


# ---- Roles IAM ----------------------------------------------------------------

def _role(iam, name: str) -> Dict[str, Any]:
    try:
        meta = iam.get_role(RoleName=name)["Role"]
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            raise NotFound(name)
        raise
    return {"locator": name, "name": name, "meta": meta, "tags": _tags(meta.get("Tags"))}


def list_roles(clients, region: str) -> List[Dict[str, Any]]:
    iam = clients["iam"]
    result = []
    for r in _paginate(iam, "list_roles", "Roles"):
        if (r.get("Path") or "/").startswith(AWS_MANAGED_ROLE_PATHS):
            continue
        # Só as tags na listagem (list_role_tags); o get_role completo fica para quem está no escopo.
        tags = _tags(_paginate(iam, "list_role_tags", "Tags", RoleName=r["RoleName"]))
        result.append({"locator": r["RoleName"], "name": r["RoleName"], "tags": tags, "lazy": True})
    return result


def load_role(clients, locator: str, region: str) -> Dict[str, Any]:
    return _role(clients["iam"], locator)


def role_meta(clients, res: Dict[str, Any]) -> Dict[str, Any]:
    """get_role sob demanda: RoleLastUsed, PermissionsBoundary e trust policy."""
    if res.get("lazy") or "meta" not in res:
        res.update(_role(clients["iam"], res["locator"]))
        res.pop("lazy", None)
    return res["meta"]


# ---- Permission sets do IAM Identity Center (somente leitura) --------------------

def _instance_arn(ps_arn: str) -> str:
    # arn:aws:sso:::permissionSet/ssoins-1234/ps-5678 -> arn:aws:sso:::instance/ssoins-1234
    prefix, rest = ps_arn.split(":permissionSet/", 1)
    return f"{prefix}:instance/{rest.split('/')[0]}"


def _permission_set(sso, ps_arn: str) -> Dict[str, Any]:
    instance = _instance_arn(ps_arn)
    meta = sso.describe_permission_set(InstanceArn=instance, PermissionSetArn=ps_arn)["PermissionSet"]
    tags = _tags(_paginate(sso, "list_tags_for_resource", "Tags", InstanceArn=instance, ResourceArn=ps_arn))
    return {"locator": ps_arn, "name": meta.get("Name") or ps_arn, "meta": meta, "instance": instance, "tags": tags}


def list_permission_sets(clients, region: str) -> List[Dict[str, Any]]:
    """Só existe na conta de gerenciamento (ou na administradora delegada) e na região do Identity Center.
    Fora delas, a lista volta vazia: não é erro, só não há o que ler."""
    sso = clients["sso-admin"]
    try:
        instances = _paginate(sso, "list_instances", "Instances")
    except ClientError as err:
        if _code(err) in ("AccessDeniedException", "ValidationException", "UnrecognizedClientException"):
            return []
        raise
    result = []
    for inst in instances:
        for ps_arn in _paginate(sso, "list_permission_sets", "PermissionSets", InstanceArn=inst["InstanceArn"]):
            result.append(_permission_set(sso, ps_arn))
    return result


def load_permission_set(clients, locator: str, region: str) -> Dict[str, Any]:
    try:
        return _permission_set(clients["sso-admin"], locator)
    except ClientError as err:
        if _code(err) == "ResourceNotFoundException":
            raise NotFound(locator)
        raise


# ---- Conta (controles de conta, sem recurso nem tags) -----------------------------

def list_account(clients, region: str) -> List[Dict[str, Any]]:
    return [{"locator": None, "name": f"conta · {region}", "tags": {}}]


def load_account(clients, locator, region: str) -> Dict[str, Any]:
    return list_account(clients, region)[0]


# scoped=False: o tipo não passa pela trava de tags. Vale para a conta (ID.1 e ID.2, como o S3.1
# do ep. 2) e para os permission sets, que são só lidos e reportados: o ID.3 é MANUAL.
KINDS = {
    "user": {"type": "AWS::IAM::User", "list": list_users, "load": load_user, "scoped": True},
    "role": {"type": "AWS::IAM::Role", "list": list_roles, "load": load_role, "scoped": True},
    "permissionset": {"type": "AWS::SSO::PermissionSet", "list": list_permission_sets, "load": load_permission_set,
                      "scoped": False},
    "account": {"type": "AWS::::Account", "list": list_account, "load": load_account, "scoped": False},
}
