"""Carga do mapa de identidade: o identity_map.yaml e os arquivos que ele inclui.

O identity_map.yaml guarda o que vale para todos (escopo e exceções) e uma
lista `include` com padrões de arquivo, relativos à pasta do próprio mapa.
Cada arquivo incluído descreve UM controle:

    id: ID.7
    title: "Role do escopo com permissions boundary"
    decision: AUTO
    action: role_attach_boundary

A lista `policies` aponta para a pasta policies/ (padrões relativos à pasta do mapa).
Cada arquivo ali é uma regra declarativa sobre os documentos de política (identidade
ou trust) e vira um controle MANUAL, sem escrever Python:

    id: POL.1
    title: "Política que deixa assumir qualquer role"
    document: identity          # identity ou trust
    applies_to: [user, role]    # user, role, permissionset
    match:
      actions_any: ["sts:AssumeRole"]
      resources_any: ["*"]
      without_condition_keys: ["aws:ResourceOrgID"]

A pasta é lida de novo a cada execução: arquivo novo, controle novo.

Controles também podem ficar direto em `controls:` no próprio mapa. Um mesmo ID
definido duas vezes é erro, para ninguém sobrescrever um controle sem perceber.
"""

import glob
import os
from typing import Any, Dict, List

from lib.io import load_yaml

DECISIONS = ("AUTO", "MANUAL")
SCOPE_MODES = ("tagged", "all")


class RulesError(ValueError):
    pass


def _check(control_id: str, rule: Dict[str, Any], source: str) -> None:
    decision = rule.get("decision")
    if decision not in DECISIONS:
        raise RulesError(f"{source}: {control_id} tem decision={decision!r}; use {', '.join(DECISIONS)}")
    if decision == "AUTO" and not rule.get("action"):
        raise RulesError(f"{source}: {control_id} é AUTO mas não tem action")


def _add(controls: Dict[str, Any], origin: Dict[str, str], control_id: str, rule: Dict[str, Any], source: str) -> None:
    if not control_id:
        raise RulesError(f"{source}: controle sem id")
    if control_id in controls:
        raise RulesError(f"{control_id} definido duas vezes: em {origin[control_id]} e em {source}")
    _check(control_id, rule, source)
    controls[control_id] = rule
    origin[control_id] = source


def _check_targets(doc: Dict[str, Any], source: str) -> Dict[str, Any]:
    """O escopo é a trava mais importante do módulo: na dúvida, recusa o mapa."""
    targets = doc.get("targets") or {}
    mode = targets.get("mode", "tagged")
    if mode not in SCOPE_MODES:
        raise RulesError(f"{source}: targets.mode={mode!r}; use {', '.join(SCOPE_MODES)}")
    tag = {str(k): str(v) for k, v in (targets.get("tag") or {}).items()}
    if mode == "tagged" and not tag:
        raise RulesError(f"{source}: targets.mode=tagged precisa de pelo menos uma tag em targets.tag")
    return {"mode": mode, "tag": tag}


POLICY_DOCUMENTS = ("identity", "trust")
POLICY_KINDS = ("user", "role", "permissionset")


def _policy_rule(control_id: str, rule: Dict[str, Any], source: str) -> Dict[str, Any]:
    """Valida uma regra de policies/ e devolve o controle MANUAL equivalente."""
    from lib.policies import MATCH_KEYS
    document = rule.get("document", "identity")
    if document not in POLICY_DOCUMENTS:
        raise RulesError(f"{source}: document={document!r}; use {', '.join(POLICY_DOCUMENTS)}")
    applies = rule.get("applies_to") or (["role"] if document == "trust" else ["user", "role"])
    bad = [k for k in applies if k not in POLICY_KINDS or (document == "trust" and k != "role")]
    if bad:
        raise RulesError(f"{source}: applies_to com {bad}; trust só vale para role, identity para {', '.join(POLICY_KINDS)}")
    match = rule.get("match") or {}
    unknown = [k for k in match if k not in MATCH_KEYS]
    if not match or unknown:
        raise RulesError(f"{source}: match vazio ou com chave desconhecida {unknown}; use {', '.join(MATCH_KEYS)}")
    if rule.get("decision", "MANUAL") != "MANUAL":
        raise RulesError(f"{source}: regra de policies/ é sempre MANUAL (ela aponta o problema; quem corrige é o dono)")
    out = {k: v for k, v in rule.items() if k not in ("document", "applies_to", "match")}
    out["decision"] = "MANUAL"
    out.setdefault("reason", "Regra declarativa da pasta policies/")
    out["policy"] = {"document": document, "applies_to": list(applies), "match": match}
    return out


def load_rules(path: str) -> Dict[str, Any]:
    """Devolve o mapa com `controls` já juntando os inline e os incluídos.

    Também devolve `sources` (controle -> arquivo de origem) e `included`
    (arquivos lidos), que o scan grava nos metadados do export.
    """
    doc = load_yaml(path)
    base = os.path.dirname(os.path.abspath(path))
    controls: Dict[str, Any] = {}
    origin: Dict[str, str] = {}
    doc["targets"] = _check_targets(doc, os.path.basename(path))

    for control_id, rule in (doc.get("controls") or {}).items():
        _add(controls, origin, control_id, dict(rule or {}), os.path.basename(path))

    included: List[str] = []
    for pattern in doc.get("include") or []:
        files = sorted(glob.glob(os.path.join(base, pattern)))
        if not files:
            raise RulesError(f"include '{pattern}' não encontrou nenhum arquivo em {base}")
        for f in files:
            rel = os.path.relpath(f, base)
            rule = dict(load_yaml(f) or {})
            if rule.pop("enabled", True) is False:
                continue
            _add(controls, origin, rule.pop("id", None), rule, rel)
            included.append(rel)

    for pattern in doc.get("policies") or []:
        for f in sorted(glob.glob(os.path.join(base, pattern))):
            rel = os.path.relpath(f, base)
            rule = dict(load_yaml(f) or {})
            if rule.pop("enabled", True) is False:
                continue
            control_id = rule.pop("id", None)
            _add(controls, origin, control_id, _policy_rule(control_id, rule, rel), rel)
            included.append(rel)

    doc["controls"] = controls
    doc["sources"] = origin
    doc["included"] = included
    return doc
