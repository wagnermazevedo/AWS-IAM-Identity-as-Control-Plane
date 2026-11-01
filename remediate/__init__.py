"""Ações de remediação: uma função pequena por tipo de correção.

Toda ação recebe (clients, res, params, ctx, dry_run) e devolve um dict com
ok, message e changes. `res` é o recurso lido AO VIVO pelo remediate/engine.py,
que também confere escopo, exceção e estado antes de chamar a ação e confere de
novo depois (VERIFIED). Em dry-run nenhuma API de escrita é chamada; o dict
ctx["sim"] guarda o que "teria sido feito" para as ações seguintes da mesma execução.

Regra do módulo: nenhuma ação apaga usuário, role ou política. Tirar privilégio é MANUAL.

Ação nova? Crie o arquivo aqui e registre o nome usado no `action:` do controle.
"""

from remediate.analyzer_create import run as analyzer_create
from remediate.config_rules_identity import run as config_rules_identity
from remediate.password_policy_strong import run as password_policy_strong
from remediate.role_attach_boundary import run as role_attach_boundary
from remediate.role_quarantine import run as role_quarantine

REGISTRY = {
    "analyzer_create": analyzer_create,              # ID.1
    "password_policy_strong": password_policy_strong,  # ID.2
    "role_quarantine": role_quarantine,              # ID.6
    "role_attach_boundary": role_attach_boundary,    # ID.7
    "config_rules_identity": config_rules_identity,  # ID.11
}
