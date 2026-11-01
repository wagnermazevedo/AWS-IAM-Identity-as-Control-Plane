# policies/: regras de política que você escreve sem Python

Esta pasta é lida **de novo a cada execução** do scan e do plan. Cada arquivo `*.yaml` aqui vira um controle `MANUAL`, avaliado nos documentos de política das identidades do escopo. Arquivo novo, controle novo, no próximo scan.

## Formato

```yaml
id: POL.5                          # único em todo o mapa (não pode repetir um ID.x)
title: "O que a regra procura"
severity: HIGH
document: identity                 # identity (políticas da identidade) ou trust (trust policy da role)
applies_to: [user, role]           # user, role, permissionset (trust: só role)
match:                             # o statement casa se TODOS os critérios presentes casarem
  effect: Allow                    # padrão Allow
  actions_any: ["sts:AssumeRole"]  # o statement concede alguma destas? (entende curinga e NotAction)
  resources_any: ["*"]             # o Resource contém algum destes valores, literalmente?
  principals_aws_any: ["*"]        # trust: Principal.AWS contém algum destes?
  principal_federated_contains: "token.actions.githubusercontent.com"   # trust: provedor federado
  without_condition_keys: ["aws:ResourceOrgID"]   # e NÃO tem nenhuma destas chaves de condição
  skip_full_admin: true            # padrão true: Allow * em * já é o ID.3, não conta de novo
reason: "O que o dono deve fazer"
runbook: "https://docs.aws.amazon.com/..."
enabled: true                      # false desliga sem apagar o arquivo
```

O que a regra olha:
- **identity** em usuário: políticas gerenciadas (da AWS e do cliente), inline e as dos grupos dele. Em role: gerenciadas e inline. Em permission set: a inline.
- **trust**: a trust policy da role.

Toda regra daqui é `MANUAL`: ela aponta o problema com o nome da política e o `Sid` do statement (`verified_state.matches`), e quem corrige é o dono. Um `match` com chave desconhecida, um `document` inválido ou um ID repetido param o scan antes de qualquer coisa.

## As regras que já vêm

| Arquivo | O que pega |
|---|---|
| `POL.1-assume-any-role.yaml` | `sts:AssumeRole` em `*` sem restringir à organização: o pivô cross-account |
| `POL.2-passrole-any.yaml` | `iam:PassRole` em `*` sem `iam:PassedToService` |
| `POL.3-escalation-paths.yaml` | Ações de escalada (`CreatePolicyVersion`, `Attach*Policy`, `UpdateAssumeRolePolicy`...) em `*` |
| `POL.4-github-oidc-without-sub.yaml` | Trust do GitHub Actions sem a condição `sub`: qualquer repositório do GitHub assume a role |

## boundaries/

`boundaries/id-control-plane-boundary.json` é o permissions boundary que o ID.7 cria. Também é lido a cada execução: para mudar o teto, mude o arquivo. A policy que já existe na conta não é atualizada sozinha; para trocar, apague a `id-control-plane-boundary` sem uso (o `99 --destroy` faz isso no lab) e rode o apply de novo.
