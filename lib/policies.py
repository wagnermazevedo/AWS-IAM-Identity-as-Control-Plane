"""Leitura de políticas IAM: o que conta como "o Um Anel" e o que é uma trust policy perigosa.

Funções puras, sem chamada à AWS, para o scan e os testes usarem do mesmo jeito.
"""

import fnmatch
import json
import os
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import unquote

ADMIN_POLICY_NAMES = ("AdministratorAccess",)


def parse(doc: Any) -> Dict[str, Any]:
    """Aceita dict, JSON em texto ou JSON url-encoded (como o IAM devolve em algumas APIs)."""
    if not doc:
        return {}
    if isinstance(doc, dict):
        return doc
    text = doc if doc.lstrip().startswith("{") else unquote(doc)
    return json.loads(text)


def statements(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    stmts = (doc or {}).get("Statement") or []
    return [stmts] if isinstance(stmts, dict) else list(stmts)


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_admin_statement(stmt: Dict[str, Any]) -> bool:
    """Allow de "*" (ou "*:*") em Resource "*", sem condição. É o AdministratorAccess escrito à mão."""
    if stmt.get("Effect") != "Allow" or stmt.get("Condition") or "NotAction" in stmt or "NotResource" in stmt:
        return False
    actions = [str(a) for a in _as_list(stmt.get("Action"))]
    resources = [str(r) for r in _as_list(stmt.get("Resource"))]
    return any(a in ("*", "*:*") for a in actions) and "*" in resources


def is_admin_document(doc: Any) -> bool:
    return any(is_admin_statement(s) for s in statements(parse(doc)))


def is_admin_policy_arn(arn: str) -> bool:
    return (arn or "").rsplit("/", 1)[-1] in ADMIN_POLICY_NAMES and ":aws:policy/" in (arn or "")


def _principals(stmt: Dict[str, Any]) -> List[str]:
    principal = stmt.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, dict):
        return [str(p) for p in _as_list(principal.get("AWS"))]
    return []


def _account_of(principal: str) -> Optional[str]:
    if principal.isdigit() and len(principal) == 12:
        return principal
    if principal.startswith("arn:"):
        parts = principal.split(":")
        return parts[4] if len(parts) > 4 else None
    return None


def _has_condition_key(stmt: Dict[str, Any], key: str) -> bool:
    for _, block in (stmt.get("Condition") or {}).items():
        if any(k.lower() == key.lower() for k in (block or {})):
            return True
    return False


def risky_trust(doc: Any, own_account: str) -> List[Dict[str, str]]:
    """ID.8: quem a trust policy deixa assumir a role sem o devido cuidado.

    - Principal "*" num Allow sem condição nenhuma: qualquer conta da AWS assume.
    - Conta de fora (não é a própria) sem sts:ExternalId: o problema do "confused deputy".
    Principais de serviço (ec2.amazonaws.com etc.) e federação não entram aqui.
    """
    found = []
    for stmt in statements(parse(doc)):
        if stmt.get("Effect") != "Allow":
            continue
        for principal in _principals(stmt):
            if principal == "*":
                if not stmt.get("Condition"):
                    found.append({"principal": "*", "reason": "PRINCIPAL_STAR"})
                continue
            account = _account_of(principal)
            if account and account != own_account and not _has_condition_key(stmt, "sts:ExternalId"):
                found.append({"principal": principal, "reason": "EXTERNAL_WITHOUT_EXTERNAL_ID"})
    return found


BOUNDARY_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "policies", "boundaries", "id-control-plane-boundary.json")


def boundary_document(partition: str = "aws", path: Optional[str] = None) -> Dict[str, Any]:
    """O permissions boundary do módulo: "Você não vai passar!". Lido a cada execução de
    policies/boundaries/id-control-plane-boundary.json: mudou o arquivo, mudou o boundary que o ID.7 cria.

    O boundary é um teto. Ele não dá permissão nenhuma sozinho: a role continua precisando
    da própria política. O que ele faz é cortar, para qualquer role que o tenha, as ações
    que viram escalada de privilégio ou apagam as provas, mesmo que a política peça.
    """
    with open(path or BOUNDARY_FILE, encoding="utf-8") as f:
        doc = json.load(f)
    if not statements(doc):
        raise ValueError(f"{path or BOUNDARY_FILE}: boundary sem Statement")
    return doc


def denied_by_boundary(actions: Iterable[str]) -> List[str]:
    """Quais destas ações o boundary do módulo corta (para o preview e para os testes)."""
    doc = boundary_document()
    denied = []
    for action in actions:
        for stmt in doc["Statement"]:
            if stmt["Effect"] != "Deny":
                continue
            for pattern in stmt["Action"]:
                if pattern == action or (pattern.endswith("*") and action.startswith(pattern[:-1])):
                    denied.append(action)
                    break
            else:
                continue
            break
    return denied


# ---- Regras declarativas da pasta policies/ ----------------------------------------

MATCH_KEYS = ("effect", "actions_any", "resources_any", "principals_aws_any", "principal_federated_contains",
              "without_condition_keys", "skip_full_admin")


def _grants(stmt: Dict[str, Any], action: str) -> bool:
    """O statement cobre esta ação? Entende curinga (iam:*, s3:Get*) e NotAction."""
    action = action.lower()
    if "NotAction" in stmt:
        return not any(fnmatch.fnmatchcase(action, str(p).lower()) for p in _as_list(stmt["NotAction"]))
    return any(fnmatch.fnmatchcase(action, str(p).lower()) or str(p) == "*" for p in _as_list(stmt.get("Action")))


def statement_matches(stmt: Dict[str, Any], match: Dict[str, Any]) -> bool:
    """Uma regra de policies/*.yaml casa com este statement? Todos os critérios presentes precisam casar."""
    if stmt.get("Effect", "Allow") != match.get("effect", "Allow"):
        return False
    if match.get("skip_full_admin", True) and is_admin_statement(stmt):
        return False  # admin completo já é o ID.3: não conta duas vezes
    if match.get("actions_any") and not any(_grants(stmt, a) for a in match["actions_any"]):
        return False
    if match.get("resources_any"):
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        if not any(r in resources for r in match["resources_any"]):
            return False
    if match.get("principals_aws_any"):
        if not any(p in match["principals_aws_any"] for p in _principals(stmt)):
            return False
    if match.get("principal_federated_contains"):
        principal = stmt.get("Principal")
        federated = [str(f) for f in _as_list(principal.get("Federated"))] if isinstance(principal, dict) else []
        if not any(match["principal_federated_contains"] in f for f in federated):
            return False
    for key in match.get("without_condition_keys") or []:
        if _has_condition_key(stmt, key):
            return False
    return True


def document_matches(doc: Any, match: Dict[str, Any]) -> List[str]:
    """Os Sid (ou a posição) dos statements do documento que casam com a regra."""
    hits = []
    for idx, stmt in enumerate(statements(parse(doc))):
        if statement_matches(stmt, match):
            hits.append(stmt.get("Sid") or f"#{idx}")
    return hits
