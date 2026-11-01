"""Escopo e exceções: quem o módulo pode tocar.

Por padrão, só usuários e roles com a tag do laboratório (targets.tag no mapa).
A conta pode ter identidades de produção: essas nem entram no scan.
"""

from typing import Any, Dict, Iterable, Optional

# Modo gravação (lib/mask.py): nomes do laboratório que continuam legíveis na tela.
# Todo o resto (conta, ARNs, nomes fora do lab) vira apelido.
LAB_PREFIXES = (
    "id-lab-",            # roles e usuário do laboratório (id-lab-boromir, id-lab-merry...)
    "id-control-plane",   # stack do lab, boundary e analyzer que o módulo cria
)


def in_scope(tags: Dict[str, str], targets: Dict[str, Any]) -> bool:
    if targets.get("mode") == "all":
        return True
    wanted = targets.get("tag") or {}
    # Sem tag configurada não existe escopo seguro: nada entra.
    return bool(wanted) and all(tags.get(k) == v for k, v in wanted.items())


def exception_of(tags: Dict[str, str], exc_cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    key = exc_cfg.get("tag_key")
    if not key or key not in tags:
        return None
    return {"justification": tags.get(key), "owner": tags.get(exc_cfg.get("owner_tag_key", "exception-owner"))}


def partition(region: str) -> str:
    if (region or "").startswith("cn-"):
        return "aws-cn"
    if (region or "").startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def learn_resource_names(resources: Iterable[Dict[str, Any]]) -> None:
    """Modo gravação: nomes de fora do laboratório (ex.: targets.mode=all) também viram apelido."""
    from lib import mask
    for res in resources:
        res = res or {}
        if res.get("type") in ("AWS::IAM::User", "AWS::IAM::Role", "AWS::SSO::PermissionSet"):
            mask.learn([res.get("name"), res.get("id")], "name")
