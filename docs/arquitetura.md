# Arquitetura

```text
 99_iam_lab_setup.py ──► guarda a política de senha atual (outputs/.id-lab-password-policy.json)
                    └──► stack id-control-plane-lab (tudo com a tag id-lab=true)
                              │   7 casos de uso: 12 roles e 3 usuários id-lab-* (ID.3, ID.5, ID.6, ID.7, ID.8, EXCEPTION)
                              │   e a cadeia de trust saruman -> grima -> theoden -> denethor
                              │   "aquece" quem deve passar no ID.6 e percorre a cadeia (Gollum, Shelob e Radagast ficam parados)
                              ▼
 00_iam_scan.py ── IAM, Access Analyzer, Identity Center, Organizations, Config e Control Tower (só leitura)
              ├──► scanner/inventory.py  (lista usuários, roles e permission sets com as tags; separa o escopo)
              ├──► scanner/checks.py     (ID.1 a ID.12; detalhes só de quem está no escopo)
              └──► policies/*.yaml       (POL.x, relidos a cada execução, sempre MANUAL)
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
- **Trust em duas camadas.** O ID.8 olha a forma (curinga, ExternalId); o ID.9 olha quem está do outro lado, contra a lista de contas da organização. Sem acesso ao Organizations, o ID.9 não chuta: avisa `ORG_ACCOUNTS_UNKNOWN` e usa só `trusted_accounts`.
- **Detecção contínua sem virar governança.** O ID.11 cria regras do Config (AUTO, com a tag `ManagedBy`, e o `--destroy` do lab apaga só essas). O ID.12 nunca chama nada além de `list_*` no Control Tower: habilitar controle é governança, ep. 3. Os dois viram `NOT_APPLICABLE` quando o serviço não existe na conta.
- **Regras sem Python.** A pasta `policies/` é relida a cada execução. O loader recusa `document`, `applies_to` ou chave de `match` desconhecidos, e qualquer `decision` que não seja MANUAL. `skip_full_admin` evita contar duas vezes o que o ID.3 já pega.
- **Ligação com os outros episódios.** Ep. 3: a SCP é o teto da conta, o boundary (ID.7) é o teto da role. Ep. 4: quem pode decifrar é quem tem `kms:Decrypt`, e o ID.3 acha quem tem tudo. Ep. 6: identidade sob controle, mas e se a chave vazar?
