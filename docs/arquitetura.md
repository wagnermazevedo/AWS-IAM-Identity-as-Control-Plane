# Arquitetura

```text
 99_iam_lab_setup.py ──► guarda a política de senha atual (outputs/.id-lab-password-policy.json)
                    └──► stack id-control-plane-lab (tudo com a tag id-lab=true)
                              │   roles id-lab-boromir, -gollum, -pippin, -legolas e o usuário id-lab-merry
                              │   e "aquece" Boromir, Pippin e Legolas (o Gollum fica parado)
                              ▼
 00_iam_scan.py ── IAM, IAM Access Analyzer e IAM Identity Center (só leitura)
              ├──► scanner/inventory.py  (lista usuários, roles e permission sets com as tags; separa o escopo)
              └──► scanner/checks.py     (ID.1 a ID.8; detalhes só de quem está no escopo)
                              │
              outputs/<data-hora>/identity_scan_export.yaml
                              │
 01_iam_plan.py ── config/identity_map.yaml + config/controls/ID.N.yaml
                              │   AUTO / MANUAL / EXCEPTION / NO_ACTION + preview do antes e depois
                    outputs/remediation_plan.yaml
                              │
 02_iam_remediate.py ──► remediate/engine.py, para cada item AUTO:
   ├─ lê a identidade ao vivo (o plano pode estar velho)
   ├─ confere escopo e exceção de novo (tags ao vivo)
   ├─ já está PASS? NOOP
   ├─ chama a ação do REGISTRY (em dry-run, só descreve)
   └─ lê e avalia de novo (VERIFIED, com nova tentativa: o IAM é eventualmente consistente)
                              │
     outputs/<data-hora>/identity_remediation_results.{json,csv} + summary.md

 03_iam_boundary_check.py ── iam:SimulatePrincipalPolicy (só leitura): "Você não vai passar!"
```

## Decisões de projeto

- **Escopo por tag, fechado por padrão.** `targets.mode: tagged` com `id-lab: "true"`. Mapa com `mode: tagged` e sem tag é recusado. Fora do escopo, o scan só lê as tags (nunca as políticas) e conta quantas identidades ignorou.
- **Controles de conta valem para a conta.** ID.1 (Access Analyzer) e ID.2 (senha) não têm tag: valem para a conta inteira, como o S3.1 do episódio 2. É dito em voz alta no episódio.
- **Permission sets: só leitura.** O módulo lê os permission sets do Identity Center para o ID.3 e nunca escreve nada no `sso-admin`. Os do Control Tower são marcados como `controlTowerDefault` e o plan os mantém MANUAL com o motivo "só reportar".
- **Nada é apagado.** Quarentena é `AWSDenyAll` + tag `quarantined-by`, que sai com dois comandos. O boundary é anexado, nunca substitui outro que já existe. Tirar privilégio (ID.3, ID.4, ID.5, ID.8) é MANUAL.
- **Roles da AWS ficam de fora.** Paths `/aws-service-role/` e `/aws-reserved/` nem entram no inventário. Prefixos do Control Tower, Organizations e StackSets são `NOT_APPLICABLE` no ID.6 e no ID.7, mesmo com `mode: all`.
- **Locator sem número de conta.** Nome do usuário, nome da role, ARN do permission set (que não tem conta). O `test-control-plane.sh` troca números de conta por `123456789012` na cópia mascarada, e o remediate aceita esse valor.
- **Boundary com dono.** A `id-control-plane-boundary` nasce com `ManagedBy=aws-iam-identity-control-plane`. Policy com o mesmo nome e outro dono: `REFUSED`.
- **Senha que só endurece.** O ID.2 pega o mais rígido entre o alvo e o que a conta já tinha. O "antes" fica no resultado do remediate, e o 99 guarda o de antes do lab para o `--destroy` restaurar.
- **Último uso honesto.** Role nunca usada conta a partir da criação. Role usada precisa de pelo menos 1 dia parada para contar, mesmo com `unused_days: 0`. O 99 "aquece" as roles do lab que não são o Gollum, e avisa que o IAM leva algumas horas para mostrar o uso.
- **Ligação com os outros episódios.** Ep. 3: a SCP é o teto da conta, o boundary (ID.7) é o teto da role. Ep. 4: quem pode decifrar é quem tem `kms:Decrypt`, e o ID.3 acha quem tem tudo. Ep. 6: identidade sob controle, mas e se a chave vazar?
