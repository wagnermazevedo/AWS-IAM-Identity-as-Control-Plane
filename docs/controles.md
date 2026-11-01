# Controles

| ID | Pergunta | Tipo | O que verifica | PASS quando | Decisão | Ação | Security Hub |
|---|---|---|---|---|---|---|---|
| ID.1 | Quem vigia? | conta | Analyzer de acesso externo (`ACCOUNT` ou `ORGANIZATION`) | Existe um `ACTIVE` (ou `CREATING`) | AUTO | `analyzer_create` | IAM.28 |
| ID.2 | Quem vigia? | conta | Política de senha | 14+, símbolo, número, maiúscula, minúscula, 90 dias, histórico 24 | AUTO | `password_policy_strong` | IAM.7 |
| ID.3 | Quem tem o anel? | usuário, role, permission set | `AdministratorAccess` ou Allow `*` em `*` sem condição (direto, inline ou pelo grupo) | Nenhum | MANUAL | runbook | IAM.1 |
| ID.4 | Quem vigia? | usuário | Senha de console sem MFA | Sem senha, ou com MFA | MANUAL | runbook | IAM.5 |
| ID.5 | Quem tem o anel? | usuário | Política gerenciada ou inline direto no usuário | Só por grupo | MANUAL | runbook | IAM.2 |
| ID.6 | Quem ainda usa? | role | Último uso (ou criação, se nunca usada) | Usada há menos de `unused_days`, ou em quarentena | AUTO | `role_quarantine` | — |
| ID.7 | Quem vigia? | role | Permissions boundary | Tem algum boundary | AUTO | `role_attach_boundary` | — |
| ID.8 | Quem vigia? | role | Trust policy | Sem `Principal "*"` aberto; conta externa só com `sts:ExternalId` | MANUAL | runbook | — |

## Motivos (`verified_state.reason`)

| Controle | Motivos |
|---|---|
| ID.1 | `OK`, `NO_EXTERNAL_ACCESS_ANALYZER` |
| ID.2 | `OK`, `NO_PASSWORD_POLICY`, `WEAK_PASSWORD_POLICY` (com a lista em `gaps`) |
| ID.3 | `OK`, `ADMIN_ACCESS` (com o caminho em `adminVia`; `controlTowerDefault` nos permission sets) |
| ID.4 | `OK`, `NO_CONSOLE_PASSWORD`, `CONSOLE_WITHOUT_MFA` |
| ID.5 | `OK`, `DIRECT_POLICIES` |
| ID.6 | `OK`, `NEVER_USED`, `UNUSED`, `QUARANTINED`, `PROTECTED_ROLE` |
| ID.7 | `OK`, `NO_BOUNDARY`, `PROTECTED_ROLE` |
| ID.8 | `OK`, `PRINCIPAL_STAR`, `EXTERNAL_WITHOUT_EXTERNAL_ID` |

## Desfazendo uma correção à mão

```bash
# ID.6: tirar a quarentena
aws iam detach-role-policy --role-name <role> --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
aws iam untag-role --role-name <role> --tag-keys quarantined-by quarantined-at

# ID.7: tirar o boundary
aws iam delete-role-permissions-boundary --role-name <role>
```

A política de senha anterior fica em `changes[0].before`, no `identity_remediation_results.json` do apply.
