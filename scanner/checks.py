"""Avaliação dos controles de identidade (ID.1 a ID.8).

Cada verificador recebe (clients, resource, ctx) e devolve (status, verified_state).
Os mesmos verificadores são usados pelo scan e pelo remediate, que confere o
estado ao vivo antes e depois de cada mudança.

As três perguntas do episódio:
  Quem tem o anel?  ID.3 (admin) e ID.5 (política direto no usuário)
  Quem ainda usa?   ID.6 (role esquecida)
  Quem vigia?       ID.1 (Access Analyzer), ID.2 (senha), ID.4 (MFA), ID.7 (boundary), ID.8 (trust policy)

Controle novo? Escreva o verificador aqui e registre em CHECKS com o tipo de
recurso (user, role, permissionset ou account).
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from botocore.exceptions import ClientError

from lib import policies
from lib.scope import exception_of, in_scope
from scanner.inventory import KINDS, _paginate, role_meta

PASS, FAIL, ERROR, NOT_APPLICABLE = "PASS", "FAIL", "ERROR", "NOT_APPLICABLE"

# Tudo que o próprio módulo cria (analyzer e boundary) e toda quarentena levam esta marca.
# O remediate só reaproveita, e o 99 --destroy só desfaz, o que tiver essa tag.
MANAGED_TAG_KEY = "ManagedBy"
MANAGED_TAG_VALUE = "aws-iam-identity-control-plane"
QUARANTINE_TAG_KEY = "quarantined-by"
DENY_ALL_POLICY = "AWSDenyAll"

# Roles que nem com targets.mode=all o módulo coloca em quarentena ou com boundary:
# quem cuida delas é o Control Tower, o Organizations ou o CloudFormation StackSets.
# Elas continuam sendo reportadas no ID.3 e no ID.8.
PROTECTED_ROLE_PREFIXES = ("AWSControlTower", "aws-controltower-", "OrganizationAccountAccessRole",
                           "stacksets-exec-", "AWSCloudFormationStackSetExecutionRole")

# Permission sets que o Control Tower cria. Regra da série (igual às SCPs dele no ep. 3): só reportar, nunca alterar.
CONTROL_TOWER_PERMISSION_SETS = ("AWSAdministratorAccess", "AWSPowerUserAccess", "AWSReadOnlyAccess",
                                 "AWSOrganizationsFullAccess", "AWSServiceCatalogAdminFullAccess",
                                 "AWSServiceCatalogEndUserAccess")

Result = Tuple[str, Dict[str, Any]]


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _error_detail(err: Exception) -> str:
    if isinstance(err, ClientError):
        return f"{_code(err)}: {err.response['Error'].get('Message')}"
    return str(err)


def params_of(ctx: Dict[str, Any], control: str) -> Dict[str, Any]:
    return (ctx.get("params") or {}).get(control) or {}


def _now(ctx: Dict[str, Any]) -> datetime:
    return ctx.get("now") or datetime.now(timezone.utc)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def deny_all_arn(ctx: Dict[str, Any]) -> str:
    return f"arn:{ctx.get('partition', 'aws')}:iam::aws:policy/{DENY_ALL_POLICY}"


# ---- ID.1 · IAM Access Analyzer ---------------------------------------------------

EXTERNAL_ACCESS_TYPES = ("ACCOUNT", "ORGANIZATION")


def check_access_analyzer(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.1: o Olho que vigia (do lado do bem). Analyzer de acesso externo ativo na região.
    O de acesso não utilizado (ACCOUNT_UNUSED_ACCESS) é pago e não conta aqui."""
    analyzers = _paginate(clients["accessanalyzer"], "list_analyzers", "analyzers")
    active = [a["name"] for a in analyzers
              if a.get("type") in EXTERNAL_ACCESS_TYPES and a.get("status") in ("ACTIVE", "CREATING")]
    state = {"analyzers": active, "totalAnalyzers": len(analyzers)}
    state["reason"] = "OK" if active else "NO_EXTERNAL_ACCESS_ANALYZER"
    return (PASS if active else FAIL), state


# ---- ID.2 · Política de senha -------------------------------------------------------

PASSWORD_DEFAULTS = {
    "minimum_length": 14,
    "require_symbols": True,
    "require_numbers": True,
    "require_uppercase": True,
    "require_lowercase": True,
    "max_age_days": 90,
    "reuse_prevention": 24,
}


def password_target(params: Dict[str, Any]) -> Dict[str, Any]:
    return {**PASSWORD_DEFAULTS, **{k: v for k, v in (params or {}).items() if k in PASSWORD_DEFAULTS}}


def current_password_policy(iam) -> Dict[str, Any]:
    try:
        return iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            return {}
        raise


def password_gaps(policy: Dict[str, Any], target: Dict[str, Any]) -> List[str]:
    gaps = []
    if (policy.get("MinimumPasswordLength") or 0) < target["minimum_length"]:
        gaps.append(f"tamanho mínimo {policy.get('MinimumPasswordLength', 0)} < {target['minimum_length']}")
    for key, api in (("require_symbols", "RequireSymbols"), ("require_numbers", "RequireNumbers"),
                     ("require_uppercase", "RequireUppercaseCharacters"), ("require_lowercase", "RequireLowercaseCharacters")):
        if target[key] and not policy.get(api):
            gaps.append(api)
    max_age = policy.get("MaxPasswordAge")
    if target["max_age_days"] and (not max_age or max_age > target["max_age_days"]):
        gaps.append(f"validade {max_age or 'sem limite'} > {target['max_age_days']} dias")
    reuse = policy.get("PasswordReusePrevention") or 0
    if target["reuse_prevention"] and reuse < target["reuse_prevention"]:
        gaps.append(f"histórico {reuse} < {target['reuse_prevention']}")
    return gaps


def check_password_policy(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.2: política de senha forte na conta (IAM.7 do Security Hub, com régua um pouco mais alta)."""
    policy = current_password_policy(clients["iam"])
    if not policy:
        return FAIL, {"hasPolicy": False, "reason": "NO_PASSWORD_POLICY"}
    gaps = password_gaps(policy, password_target(params_of(ctx, "ID.2")))
    state = {"hasPolicy": True, "minimumLength": policy.get("MinimumPasswordLength"), "gaps": gaps}
    state["reason"] = "WEAK_PASSWORD_POLICY" if gaps else "OK"
    return (FAIL if gaps else PASS), state


# ---- Políticas de usuários, roles e grupos ------------------------------------------

def _customer_policy_is_admin(iam, arn: str, ctx: Dict[str, Any]) -> bool:
    cache = ctx.setdefault("policy_cache", {})
    if arn not in cache:
        meta = iam.get_policy(PolicyArn=arn)["Policy"]
        doc = iam.get_policy_version(PolicyArn=arn, VersionId=meta["DefaultVersionId"])["PolicyVersion"]["Document"]
        cache[arn] = policies.is_admin_document(doc)
    return cache[arn]


def _admin_in_attached(iam, attached: List[Dict[str, Any]], ctx: Dict[str, Any], via: str) -> List[str]:
    found = []
    for p in attached:
        arn = p["PolicyArn"]
        if policies.is_admin_policy_arn(arn):
            found.append(f"{via}:{p['PolicyName']}")
        elif ":aws:policy/" not in arn and _customer_policy_is_admin(iam, arn, ctx):
            found.append(f"{via}:{p['PolicyName']} (*:*)")
    return found


def _admin_in_inline(iam, kind: str, name: str, via: str) -> List[str]:
    found = []
    if kind == "user":
        names = _paginate(iam, "list_user_policies", "PolicyNames", UserName=name)
        get = lambda p: iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"]  # noqa: E731
    elif kind == "role":
        names = _paginate(iam, "list_role_policies", "PolicyNames", RoleName=name)
        get = lambda p: iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"]  # noqa: E731
    else:
        names = _paginate(iam, "list_group_policies", "PolicyNames", GroupName=name)
        get = lambda p: iam.get_group_policy(GroupName=name, PolicyName=p)["PolicyDocument"]  # noqa: E731
    for p in names:
        if policies.is_admin_document(get(p)):
            found.append(f"{via}:inline:{p} (*:*)")
    return found


def attached_policies(iam, kind: str, name: str) -> List[Dict[str, Any]]:
    if kind == "user":
        return _paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=name)
    if kind == "role":
        return _paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
    return _paginate(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=name)


def _permission_set_admin(clients, res: Dict[str, Any]) -> List[str]:
    sso = clients["sso-admin"]
    inst, arn = res["instance"], res["locator"]
    found = [f"managed:{p['Name']}" for p in _paginate(sso, "list_managed_policies_in_permission_set", "AttachedManagedPolicies",
                                                       InstanceArn=inst, PermissionSetArn=arn)
             if policies.is_admin_policy_arn(p.get("Arn", ""))]
    inline = sso.get_inline_policy_for_permission_set(InstanceArn=inst, PermissionSetArn=arn).get("InlinePolicy")
    if inline and policies.is_admin_document(inline):
        found.append("inline (*:*)")
    return found


def check_admin(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.3: quem tem o Um Anel. AdministratorAccess ou Allow *:* em Resource *.
    Usuário: direto, inline e pelos grupos. Role: anexada e inline. Permission set: gerenciada e inline."""
    iam = clients["iam"]
    kind = res["kind"]
    state: Dict[str, Any] = {}
    if kind == "permissionset":
        via = _permission_set_admin(clients, res)
        state["controlTowerDefault"] = res["name"] in CONTROL_TOWER_PERMISSION_SETS
        state["sessionDuration"] = (res.get("meta") or {}).get("SessionDuration")
    else:
        name = res["locator"]
        via = _admin_in_attached(iam, attached_policies(iam, kind, name), ctx, "direct")
        via += _admin_in_inline(iam, kind, name, "direct")
        if kind == "user":
            for g in _paginate(iam, "list_groups_for_user", "Groups", UserName=name):
                via += _admin_in_attached(iam, attached_policies(iam, "group", g["GroupName"]), ctx, f"group/{g['GroupName']}")
                via += _admin_in_inline(iam, "group", g["GroupName"], f"group/{g['GroupName']}")
    state["adminVia"] = via
    state["reason"] = "ADMIN_ACCESS" if via else "OK"
    return (FAIL if via else PASS), state


# ---- ID.4 · Console sem MFA ------------------------------------------------------------

def check_console_mfa(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.4: o Sam. Usuário com senha de console precisa de um segundo fator."""
    iam = clients["iam"]
    try:
        iam.get_login_profile(UserName=res["locator"])
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            return PASS, {"consolePassword": False, "reason": "NO_CONSOLE_PASSWORD"}
        raise
    devices = _paginate(iam, "list_mfa_devices", "MFADevices", UserName=res["locator"])
    state = {"consolePassword": True, "mfaDevices": len(devices)}
    state["reason"] = "OK" if devices else "CONSOLE_WITHOUT_MFA"
    return (PASS if devices else FAIL), state


# ---- ID.5 · Política direto no usuário ---------------------------------------------------

def check_direct_policies(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.5: a Sociedade do Anel. Permissão vai para o grupo (ou permission set), não para a pessoa."""
    iam = clients["iam"]
    name = res["locator"]
    attached = [p["PolicyName"] for p in attached_policies(iam, "user", name)]
    inline = _paginate(iam, "list_user_policies", "PolicyNames", UserName=name)
    state = {"attached": attached, "inline": inline}
    direct = bool(attached or inline)
    state["reason"] = "DIRECT_POLICIES" if direct else "OK"
    return (FAIL if direct else PASS), state


# ---- Roles: ID.6, ID.7 e ID.8 ---------------------------------------------------------------

def protected_role(name: str) -> bool:
    return name.startswith(PROTECTED_ROLE_PREFIXES)


def is_quarantined(iam, meta: Dict[str, Any], ctx: Dict[str, Any]) -> bool:
    tags = {t["Key"]: t.get("Value") for t in meta.get("Tags") or []}
    if tags.get(QUARANTINE_TAG_KEY) != MANAGED_TAG_VALUE:
        return False
    return any(p["PolicyArn"] == deny_all_arn(ctx) for p in attached_policies(iam, "role", meta["RoleName"]))


def check_unused_role(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.6: o Gollum. Role sem uso há mais de unused_days continua agarrada ao acesso.

    Role nunca usada conta a partir da criação. Com unused_days: 0 (só para a gravação),
    toda role do lab que nunca foi usada aparece aqui. Role usada precisa de pelo menos 1 dia
    parada para contar, senão a do próprio laboratório que acabou de ser usada cairia junto."""
    meta = role_meta(clients, res)
    if protected_role(res["name"]):
        return NOT_APPLICABLE, {"reason": "PROTECTED_ROLE"}
    if is_quarantined(clients["iam"], meta, ctx):
        return PASS, {"reason": "QUARANTINED", "quarantined": True}
    limit = int(params_of(ctx, "ID.6").get("unused_days", 90))
    now = _now(ctx)
    last = (meta.get("RoleLastUsed") or {}).get("LastUsedDate")
    if last:
        days = (now - _aware(last)).days
        unused = days >= max(limit, 1)
        state = {"lastUsed": str(last), "daysUnused": days, "unusedDays": limit}
    else:
        days = (now - _aware(meta["CreateDate"])).days
        unused = days >= limit
        state = {"lastUsed": None, "daysSinceCreation": days, "unusedDays": limit}
    state["reason"] = ("NEVER_USED" if not last else "UNUSED") if unused else "OK"
    return (FAIL if unused else PASS), state


def check_boundary(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.7: Gandalf na ponte. Role sem permissions boundary pode crescer até onde a política deixar."""
    meta = role_meta(clients, res)
    if protected_role(res["name"]):
        return NOT_APPLICABLE, {"reason": "PROTECTED_ROLE"}
    boundary = (meta.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
    if boundary:
        return PASS, {"boundary": boundary.rsplit("/", 1)[-1], "reason": "OK"}
    return FAIL, {"boundary": None, "reason": "NO_BOUNDARY"}


def check_trust(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """ID.8: o Saruman. Trust policy que confia em quem não devia."""
    meta = role_meta(clients, res)
    risky = policies.risky_trust(meta.get("AssumeRolePolicyDocument"), ctx.get("account", ""))
    state: Dict[str, Any] = {"riskyPrincipals": risky}
    state["reason"] = risky[0]["reason"] if risky else "OK"
    return (FAIL if risky else PASS), state


CHECKS = {
    "ID.1": ("account", check_access_analyzer),
    "ID.2": ("account", check_password_policy),
    "ID.3": ("principal", check_admin),
    "ID.4": ("user", check_console_mfa),
    "ID.5": ("user", check_direct_policies),
    "ID.6": ("role", check_unused_role),
    "ID.7": ("role", check_boundary),
    "ID.8": ("role", check_trust),
}

# "principal" = usuários, roles e permission sets, nessa ordem.
PRINCIPAL_KINDS = ("user", "role", "permissionset")


# Estado esperado depois do apply, mostrado no preview do plan. Controle novo? Descreva aqui também.
EXPECTED = {
    "ID.1": "analyzer de acesso externo id-control-plane-analyzer ativo",
    "ID.2": "política de senha forte (14+, complexidade, 90 dias, histórico 24)",
    "ID.3": "sem AdministratorAccess nem *:*",
    "ID.4": "MFA no usuário de console (ou acesso pelo Identity Center)",
    "ID.5": "permissões só por grupo ou permission set",
    "ID.6": "role em quarentena: AWSDenyAll + tag quarantined-by (reversível)",
    "ID.7": "permissions boundary id-control-plane-boundary anexado",
    "ID.8": "trust policy sem Principal \"*\" e conta externa só com sts:ExternalId",
}


def expected_state(control: str, params: Dict[str, Any]) -> Dict[str, Any]:
    state: Dict[str, Any] = {"status": PASS, "description": EXPECTED.get(control, "conforme")}
    if control == "ID.7":
        state["boundary"] = params.get("boundary_policy_name") or "id-control-plane-boundary"
    if control == "ID.1":
        state["analyzer"] = params.get("analyzer_name") or "id-control-plane-analyzer"
    if control == "ID.2":
        state["passwordPolicy"] = password_target(params)
    return state


def verify(control: str, clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    kind, fn = CHECKS[control]
    try:
        return fn(clients, res, ctx)
    except ClientError as err:
        return ERROR, {"reason": "ERROR", "error": _error_detail(err)}


def _resource(kind: str, res: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": KINDS[kind]["type"], "id": res.get("locator"), "name": res.get("name")}


def _item(control: str, rule: Dict[str, Any], status: str, resource: Dict[str, Any],
          state: Dict[str, Any], detail: str = "") -> Dict[str, Any]:
    item = {
        "control": control,
        "title": rule.get("title", control),
        "status": status,
        "resource": resource,
        "verified_state": state,
        "detail": detail,
        "severity": rule.get("severity"),
        "mitre": rule.get("mitre", []) or [],
    }
    if rule.get("securityhub_id"):
        item["securityhub_id"] = rule["securityhub_id"]
    return item


def kinds_of(control: str) -> Tuple[str, ...]:
    kind = CHECKS[control][0]
    return PRINCIPAL_KINDS if kind == "principal" else (kind,)


def evaluate(clients, rules_doc: Dict[str, Any], ctx: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Avalia todos os controles do mapa. Devolve (escopo, itens).

    Cada tipo de recurso é listado uma vez só. Identidade fora do escopo não vira
    item: só entra na contagem `outOfScope`, para você saber que ela existe."""
    controls = rules_doc.get("controls", {}) or {}
    targets = rules_doc.get("targets") or {"mode": "tagged", "tag": {}}
    exc_cfg = rules_doc.get("exception", {}) or {}
    ctx.setdefault("params", {}).update({c: (r or {}).get("params") or {} for c, r in controls.items()})
    scope: Dict[str, Any] = {"mode": targets.get("mode"), "tag": targets.get("tag"), "inScope": {}, "outOfScope": {}}
    inventory: Dict[str, Any] = {}
    items: List[Dict[str, Any]] = []

    for control in sorted(controls, key=lambda c: (len(c), c)):
        rule = controls[control] or {}
        if control not in CHECKS:
            items.append(_item(control, rule, ERROR, {"type": None, "id": None, "name": None}, {"reason": "NO_CHECK"},
                               f"Sem verificador para {control} em scanner/checks.py (CHECKS)"))
            continue
        for kind in kinds_of(control):
            if kind not in inventory:
                try:
                    every = KINDS[kind]["list"](clients, ctx["region"])
                except ClientError as err:
                    inventory[kind] = err
                else:
                    scoped = KINDS[kind].get("scoped", True)
                    inventory[kind] = [dict(r, kind=kind) for r in every if not scoped or in_scope(r["tags"], targets)]
                    scope["inScope"][kind] = len(inventory[kind])
                    scope["outOfScope"][kind] = len(every) - len(inventory[kind])
            if isinstance(inventory[kind], ClientError):
                items.append(_item(control, rule, ERROR, {"type": KINDS[kind]["type"], "id": None, "name": None},
                                   {"reason": "ERROR"}, _error_detail(inventory[kind])))
                continue
            for res in inventory[kind]:
                status, state = verify(control, clients, res, ctx)
                item = _item(control, rule, status, _resource(kind, res), state, state.pop("error", ""))
                exception = exception_of(res["tags"], exc_cfg)
                if exception:
                    item["exception"] = exception
                items.append(item)
    return scope, items
