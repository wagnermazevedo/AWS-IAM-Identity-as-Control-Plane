# AWS IAM & Identity as Control Plane

**Youtube Link:** &lt;incluir URL&gt;

<p align="center">
  <a href="#-português">Português</a> •
  <a href="#-english">English</a> •
  <a href="#-español">Español</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topologia do IAM & Identity as Control Plane" width="900">
</p>

---

## Antes de tudo: clone (ou atualize) a série no AWS CloudShell

O AWS CloudShell é um terminal no navegador que já vem autenticado, com a AWS CLI e o Git instalados. É o jeito mais rápido de testar a série inteira.

**Clone (ou atualize) os módulos da série no `$HOME`**

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # já clonado: só atualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primeira vez: clona
    fi
done
```

O mesmo comando serve para a primeira vez e para atualizar depois. O `--ff-only` nunca mistura mudanças: se você alterou algum arquivo localmente, o Git avisa e não mexe naquele repositório.

(Se a GitHub CLI não estiver autenticada, rode `gh auth login` antes. Ou clone só o módulo que quiser com `git clone`.)

## Before anything: clone (or update) the series in AWS CloudShell

AWS CloudShell is a browser-based terminal that comes already authenticated, with the AWS CLI and Git installed. It is the fastest way to try the whole series.

**Clone (or update) the series modules in `$HOME`**

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # already cloned: just update
    else
        gh repo clone "wagnermazevedo/$repo"   # first time: clone
    fi
done
```

The same command works the first time and for later updates. `--ff-only` never mixes changes: if you changed a file locally, Git warns you and leaves that repository alone.

(If the GitHub CLI is not authenticated, run `gh auth login` first. Or clone only the module you want with `git clone`.)

---

## 🇧🇷 Português

No episódio anterior, a gente cifrou o dado e colocou a chave sob controle. Ficou uma pergunta no ar: **quem pode pedir para a chave decifrar?** Isso é identidade. E no episódio 3, quando as SCPs viraram o teto da organização, os permission sets ficaram para depois. Chegou a hora.

O problema mais comum de identidade na AWS não é falta de permissão. É **sobra**. O AdministratorAccess dado "só para resolver rápido", a role que ninguém usa há meses e continua lá, a trust policy que confia em quem não devia. Um anel para a todos governar, e ninguém quer devolver.

> **Privilégio que ninguém usa é só risco esperando a vez.**

Este repositório resolve isso com o mesmo contrato de sempre, scan, plan e remediate, para usuários e roles do IAM, permission sets do IAM Identity Center, IAM Access Analyzer e a política de senha da conta.

### O que você vai aprender aqui

- Responder às **três perguntas** de identidade: quem tem o anel, quem ainda usa e quem vigia.
- Entender o que é **CIEM** sem sigla: medir a distância entre o que a identidade **pode** e o que ela **usa**, e fechar essa distância.
- Ver como a AWS decide uma permissão: a política de identidade diz o que pode, o **permissions boundary** é o limite da role e a **SCP** é o teto da conta. As três precisam dizer sim, e um Deny explícito vence tudo.
- Colocar uma role esquecida em **quarentena reversível**, sem apagar nada.
- Por que tirar privilégio de alguém é sempre **MANUAL**.

### A história em três perguntas

| Pergunta | O que é | Controles |
|---|---|---|
| **Quem tem o anel?** | Privilégio demais: AdministratorAccess e `*:*` em usuários, roles e permission sets, e permissão anexada direto na pessoa | ID.3 (o Aragorn) e ID.5 (a Sociedade do Anel) |
| **Quem ainda usa?** | A role esquecida, que ninguém usa mas que continua com acesso | ID.6 (o Gollum) |
| **Quem vigia?** | IAM Access Analyzer, política de senha, MFA, permissions boundary e trust policy | ID.1, ID.2, ID.4 (o Sam), ID.7 (a ponte do "você não vai passar") e ID.8 (o Saruman) |
| **Em quem confiamos?** | Trust policy e acesso cross-account fora da organização, com o AWS Config e o Control Tower de guarda para o excesso não voltar | ID.9 a ID.12 e a pasta `policies/` (POL.1 a POL.4) |

### Usuário IAM ou Identity Center?

Regra prática: **pessoa entra pelo IAM Identity Center** (com MFA, sessão curta e permission set), e **serviço usa role**. Usuário IAM com senha de console e chave de acesso é o caminho mais curto para o próximo episódio, o de credenciais vazadas. Os controles ID.4 e ID.5 existem para os usuários IAM que ainda sobram.

### Os controles deste episódio

Os IDs são `ID.x` para não colidir com os `IAM.x` do Security Hub (a coluna da direita mostra o equivalente, quando existe).

| Controle | O que verifica | Decisão | Ação / Security Hub |
|---|---|---|---|
| ID.1 | IAM Access Analyzer de acesso externo habilitado na região | AUTO | Cria o analyzer `id-control-plane-analyzer` (gratuito) / IAM.28 |
| ID.2 | Política de senha forte na conta | AUTO | `UpdateAccountPasswordPolicy`, sem nunca afrouxar o que já era mais rígido / IAM.7 |
| ID.3 | Usuário, role ou permission set com `AdministratorAccess` ou `*:*` | MANUAL | Runbook: trocar por política de menor privilégio / IAM.1 |
| ID.4 | Usuário com senha de console e sem MFA | MANUAL | Runbook: habilitar MFA ou migrar para o Identity Center / IAM.5 |
| ID.5 | Usuário com políticas anexadas direto, em vez de grupo | MANUAL | Runbook: mover para grupo ou permission set / IAM.2 |
| ID.6 | Role sem uso há mais de `unused_days` (padrão 90) | AUTO | Quarentena: anexa a `AWSDenyAll` e a tag `quarantined-by` (reversível) |
| ID.7 | Role do escopo sem permissions boundary | AUTO | Anexa o boundary `id-control-plane-boundary`, criado pelo módulo com a tag `ManagedBy` |
| ID.8 | Trust policy com `Principal "*"` ou conta externa sem `sts:ExternalId` | MANUAL | Runbook: restringir o principal e exigir ExternalId |
| ID.9 | Trust policy que confia em conta **fora da organização** | MANUAL | Runbook: confirmar o parceiro (lista `trusted_accounts`), exigir ExternalId ou usar `aws:PrincipalOrgID` |
| ID.10 | Achados **ativos** de acesso externo no IAM Access Analyzer (buckets, chaves KMS, roles, filas...) | MANUAL | Lista os achados com recurso, principal e ações / IAM.28 |
| ID.11 | Regras do **AWS Config** para identidade ativas (detecção contínua entre um scan e outro) | AUTO | Cria as regras gerenciadas que faltam como `id-control-plane-<regra>`, com a tag `ManagedBy` |
| ID.12 | Controles de identidade do **Control Tower** habilitados na OU da conta | MANUAL | Só lê: mostra o que falta e o comando `aws controltower enable-control` pronto (governança é o ep. 3) |
| POL.1 a POL.4 | Regras declarativas da pasta `policies/`: `sts:AssumeRole` em `*`, `iam:PassRole` em `*`, caminhos de escalada e trust do GitHub Actions sem `sub` | MANUAL | Aponta a política e o `Sid` do statement |

**Por que tirar privilégio é MANUAL?** Porque quebrar o acesso de alguém em produção é pior do que o risco por mais um dia. O módulo mostra quem tem o anel, com o caminho (direto, inline ou pelo grupo), e você decide com o dono. Para descobrir o que a identidade realmente usa, o IAM tem o **último acesso por serviço** (Access Advisor), gratuito, no console de cada usuário e role.

**O que o boundary corta.** O `id-control-plane-boundary` deixa tudo até o teto, menos três famílias de ação, mesmo que a política da role peça: escalada de privilégio (`iam:CreateUser`, `iam:CreateAccessKey`, `iam:Attach*Policy`, `iam:Put*Policy`, `iam:CreatePolicyVersion`, `iam:UpdateAssumeRolePolicy`, mexer em boundary), o reino (`organizations:*`, `account:*`) e o apagamento de provas (`cloudtrail:StopLogging`, `guardduty:DeleteDetector`, `config:StopConfigurationRecorder` e afins). O boundary não dá permissão nenhuma sozinho: a role continua precisando da própria política.

**Trust e cross-account.** O ID.8 olha a forma da trust policy (curinga, ExternalId). O ID.9 olha **quem** está do outro lado: lê as contas da organização (`organizations:ListAccounts`, na conta de gerenciamento ou na administradora delegada) e aponta toda conta de fora. Statement com `aws:PrincipalOrgID` já está restrito à organização e não conta. Em conta membro, sem essa permissão, o ID.9 avisa `ORG_ACCOUNTS_UNKNOWN` e usa só a lista `trusted_accounts` do `config/controls/ID.9.yaml`. O ID.10 completa o outro lado da moeda: não é quem eu deixo entrar nas **minhas roles**, é quem de fora enxerga os **meus recursos**, segundo o Access Analyzer que o ID.1 liga.

**Config e Control Tower: para o excesso não voltar.** O scan é uma foto; o AWS Config é a câmera ligada. O ID.11 cria, se faltarem, as regras gerenciadas do Config para identidade (admin em policy, inline, política direto no usuário, access key do root, MFA no console). Uma regra que já existe com o mesmo identificador, inclusive a do Control Tower ou do Security Hub, conta como presente. Sem o Config gravando na região, o ID.11 fica `NOT_APPLICABLE` (quem liga o Config é o ep. 3). O ID.12 confere os controles de identidade do Control Tower na OU da conta e **nunca habilita nada**: mostra o que falta e o comando pronto, para quem cuida da governança rodar na conta de gerenciamento. Sem landing zone, `NOT_APPLICABLE`.

**A pasta `policies/`.** Cada arquivo YAML em `policies/` vira um controle MANUAL, relido a cada scan: arquivo novo, controle novo, sem escrever Python. Já vêm quatro (POL.1 a POL.4) e o formato está em [policies/README.md](policies/README.md). O permissions boundary do ID.7 também mora ali (`policies/boundaries/id-control-plane-boundary.json`): mudou o arquivo, mudou o teto que o módulo cria.

**Permission sets.** O ID.3 lê os permission sets do IAM Identity Center (só leitura), se o scan rodar na conta de gerenciamento ou na administradora delegada, na região do Identity Center. Em outra conta, a lista simplesmente vem vazia. Os permission sets que o Control Tower cria (`AWSAdministratorAccess`, `AWSPowerUserAccess` e afins) são **só reportados, nunca alterados**: mesma regra das SCPs do Control Tower no episódio 3.

### Como funciona: scan, plan e remediate

1. **Scan, que só olha.** Lista usuários e roles com as tags, separa os do escopo e só abre os detalhes (políticas, MFA, último uso, trust policy) de quem está nele. Identidade de produção só entra na contagem de "fora do escopo". Os controles de conta (ID.1 e ID.2) valem para a conta inteira, como o S3.1 do episódio 2.
2. **Plan, que só decide.** Cruza cada item com o `config/identity_map.yaml` e os arquivos de `config/controls/`, e escreve um plano: `AUTO`, `MANUAL` (com motivo e runbook), `EXCEPTION` ou `NO_ACTION`, com o preview do antes e do depois de cada role.
3. **Remediate, que age com cuidado.** Por padrão roda em dry-run. No modo apply, lê cada identidade ao vivo de novo, confere escopo e exceção, corrige e confere outra vez no final (`VERIFIED`).

> **A regra de ouro:** nada é apagado. O módulo nunca apaga usuário, role nem política. A quarentena é uma política anexada e uma tag, e sai com dois comandos.

**As travas de segurança do próprio módulo:**
- **Escopo por tag.** Por padrão, só usuários e roles com `id-lab=true` (`targets` no mapa). Para olhar a conta inteira, troque para `mode: all`, conscientemente, e leia o dry-run antes de qualquer apply.
- **Exceção com dono.** Uma identidade com a tag `id-exception` (o motivo) e `exception-owner` (o responsável) vira `EXCEPTION`. Sem dono, volta para `MANUAL`.
- **Tags conferidas ao vivo.** Se alguém tirar a tag do escopo, ou colocar a de exceção, entre o plan e o apply, o remediate recusa (`REFUSED`).
- **Roles da AWS ficam de fora.** Service-linked roles e as roles `AWSReservedSSO_*` do Identity Center nem entram no scan. As roles do Control Tower, do Organizations e do StackSets (`AWSControlTower*`, `aws-controltower-*`, `OrganizationAccountAccessRole`, `stacksets-exec-*`) nunca vão para quarentena nem ganham boundary, nem com `mode: all`.
- **O boundary de cada um.** O ID.7 só usa a `id-control-plane-boundary` se ela tiver a tag `ManagedBy=aws-iam-identity-control-plane`. Se existir uma policy com esse nome e outro dono, ele para e pede revisão.
- **Senha que só endurece.** O ID.2 nunca afrouxa: se a conta já exigia 20 caracteres, continua exigindo 20.
- **Plano da conta certa.** O remediate recusa um plano gerado em outra conta ou em outra região.

### Mão na massa no AWS CloudShell

Todos os comandos rodam a partir do seu `$HOME`, numa **conta de testes**, em `us-east-1`.

**1. Clone e instale**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-IAM-Identity-as-Control-Plane.git
pip3 install --user -r ~/AWS-IAM-Identity-as-Control-Plane/requirements.txt
```

**2. Monte a Terra-média**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1
```

Digite `LAB` para confirmar. O script 99 guarda a política de senha atual da conta (para o `--destroy` restaurar) e sobe a stack `id-control-plane-lab` (o CloudFormation está em `lab_insecure/identity-lab.yaml`), com tudo marcado com `id-lab=true`:

O lab é contado em **casos de uso**, do mais simples (um problema, do começo ao fim) até a cadeia de trust. Cada caso de uso tem mais de uma identidade, para o scan ter volume, como numa conta de verdade:

| Caso de uso | Identidades | O problema | Controle |
|---|---|---|---|
| 1. Quem tem o anel | Roles `id-lab-aragorn`, `id-lab-isildur` e `id-lab-denethor` | `AdministratorAccess` "só para resolver rápido", que ninguém devolveu | ID.3 |
| 2. A exceção com dono | Roles `id-lab-gandalf` e `id-lab-galadriel` | `AdministratorAccess` com `id-exception` e `exception-owner` | EXCEPTION |
| 3. A Sociedade, só que não | Usuários `id-lab-frodo`, `id-lab-gimli` e `id-lab-eowyn` | Política gerenciada anexada direto no usuário (sem senha e sem chave) | ID.5 |
| 4. Meu precioso | Roles `id-lab-gollum`, `id-lab-shelob` e `id-lab-radagast` | Ninguém usa, mas o acesso continua lá | ID.6 |
| 5. O curioso sem limite | Role `id-lab-pippin` | Sem permissions boundary, com `iam:CreateUser` em `user/id-lab-*` e `sts:AssumeRole` em `*` | ID.7 e POL.1 |
| 6. O aliado que traiu | Role `id-lab-saruman` | Trust policy numa conta de fora sem `sts:ExternalId` | ID.8 |
| 7. A cadeia de trust | `id-lab-saruman` → `id-lab-grima` → `id-lab-theoden` → `id-lab-denethor` | Cada elo parece inofensivo, mas a cadeia termina no admin | ID.8, ID.7, ID.6, ID.3 e POL.1 |

Para o lab não virar um risco de verdade, todo admin nasce com o boundary `id-lab-boundary`, que só deixa ler IAM: o Aragorn, o Isildur, o Denethor, o Gandalf e a Galadriel **têm** AdministratorAccess na política (é o que o ID.3 enxerga), mas não conseguem fazer nada de admin. Quem nasce sem boundary (Pippin, Saruman, Gríma e Théoden) só tem `ViewOnlyAccess` e, nos elos da cadeia, o `sts:AssumeRole` do próximo elo. Nenhum usuário tem senha ou chave.

O Saruman confia na **conta de gerenciamento da sua organização**, que o 99 descobre sozinho (ela nunca fica gravada no repositório). Para usar outra conta **sua**, da mesma organização, passe `--saruman-account <conta>`. Fora de uma organização, ou rodando na conta de gerenciamento, o Saruman só confia na própria conta e passa no ID.8.

#### Caso de uso 7: a cadeia de trust

Uma trust policy responde "quem pode me assumir". Uma política de identidade responde "quem eu posso assumir". Quando as duas se encaixam em sequência, uma role que ninguém olha vira a porta de entrada para o admin: é o **role chaining**. Nenhum elo é admin sozinho, então quem olha role por role não vê o caminho.

```mermaid
flowchart LR
    ALLY["Conta aliada<br/>(da sua organização)"] -- "trust sem ExternalId" --> SARUMAN["id-lab-saruman<br/>ViewOnly + assume Gríma"]
    PIPPIN["id-lab-pippin<br/>sts:AssumeRole em *"] -. "trust da conta" .-> GRIMA
    SARUMAN -- "sts:AssumeRole" --> GRIMA["id-lab-grima<br/>ViewOnly + assume Théoden"]
    GRIMA -- "trust só no Gríma" --> THEODEN["id-lab-theoden<br/>ViewOnly + assume Denethor"]
    THEODEN -- "trust só no Théoden" --> DENETHOR["id-lab-denethor<br/>AdministratorAccess"]

    C8(["ID.8 corta a entrada:<br/>trust com ExternalId<br/>ou só da organização"]) -.-> SARUMAN
    C1(["POL.1 corta o atalho:<br/>assume role só por ARN"]) -.-> PIPPIN
    C6(["ID.6 corta o elo parado:<br/>quarentena com AWSDenyAll"]) -.-> GRIMA
    C7(["ID.7 limita cada elo:<br/>boundary contra escalada"]) -.-> THEODEN
    C3(["ID.3 esvazia o prêmio:<br/>menor privilégio no fim"]) -.-> DENETHOR
```

Onde cada controle corta:

- **ID.8**, na entrada: a conta aliada assume o Saruman sem `sts:ExternalId`. Exija ExternalId ou restrinja com `aws:PrincipalOrgID`, e o caminho de fora fecha.
- **POL.1**, no atalho: o Pippin pode assumir qualquer role, então ele entra na cadeia pelo Gríma, que confia na conta. Liste os ARNs que ele precisa.
- **ID.6**, no elo esquecido: um elo que ninguém usa vai para a quarentena (`AWSDenyAll`), e a cadeia quebra ali.
- **ID.7**, em cada elo: o boundary do módulo não impede o `sts:AssumeRole`, mas impede que um elo mude a própria política ou a trust de alguém (`iam:Put*`, `iam:Attach*`, `iam:UpdateAssumeRolePolicy`) para encurtar o caminho.
- **ID.3**, no prêmio: o Denethor com menor privilégio faz a cadeia inteira terminar em nada. No lab, o `id-lab-boundary` já faz isso.

Para percorrer a cadeia na mão, no CloudShell (cada passo usa as credenciais do passo anterior):

```bash
cd ~
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
hop() { aws sts assume-role --role-arn "arn:aws:iam::${ACCOUNT}:role/$1" --role-session-name cadeia \
          --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text; }
read AK SK ST < <(hop id-lab-saruman)
read AK SK ST < <(AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$ST hop id-lab-grima)
read AK SK ST < <(AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$ST hop id-lab-theoden)
read AK SK ST < <(AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$ST hop id-lab-denethor)
AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$ST aws sts get-caller-identity --query Arn --output text
```

A última linha mostra `assumed-role/id-lab-denethor/cadeia`: quatro saltos, do "só leitura" ao admin.

Ficam de fora do lab, e são cobertos só pelos testes offline: o **ID.4**, porque criar um usuário com senha de console seria um risco real, o **ID.9**, porque exigiria uma conta fora da organização, e o **POL.4**, porque exigiria um provedor OIDC do GitHub na conta. O ID.10, o ID.11 e o ID.12 olham a conta de verdade: o resultado depende de ela ter recursos compartilhados, o Config gravando e o Control Tower.

Depois de criar, o 99 usa uma vez cada role que deve passar no ID.6 (Aragorn, Isildur, Pippin, Gandalf e Galadriel) e percorre a cadeia inteira, do Saruman ao Denethor, para todas ganharem "último uso". Gollum, Shelob e Radagast ficam parados. O IAM pode levar algumas horas para mostrar o último uso, então **rode o 99 bem antes de gravar** ou de testar o ID.6. Para só ver o estado, sem mudar nada:

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --list
```

**3. Scan**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/00_iam_scan.py --region us-east-1
```

Com o padrão de 90 dias, as roles recém-criadas do caso de uso 4 ainda não contam como esquecido. Para ver o ID.6 na hora, troque `unused_days` para `0` em `config/controls/ID.6.yaml` (com `0`, toda role do lab que ainda não aparece como usada cai no ID.6). **Depois, volte para 90.**

**4. Plan**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/01_iam_plan.py
```

O plan pega sozinho o scan mais recente e grava `outputs/remediation_plan.yaml`.

**5. Remediate: primeiro dry-run, depois apply**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode apply
```

No apply: o analyzer é criado, a política de senha fica forte, Gollum, Shelob e Radagast vão para a quarentena e Pippin, Saruman, Gríma e Théoden ganham o boundary. Tudo `VERIFIED`. Os admins (ID.3), os usuários com política direta (ID.5) e o Saruman (ID.8) ficam como `MANUAL`, com o motivo, e o Gandalf e a Galadriel como `EXCEPTION`.

**6. "Você não vai passar!" (script 03, só leitura)**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/03_iam_boundary_check.py --region us-east-1 --role id-lab-pippin
```

O script pergunta ao IAM Policy Simulator se a role consegue criar usuário, criar chave, anexar política, parar o CloudTrail ou sair da organização. Rode antes e depois do apply: a política do Pippin continua pedindo `iam:CreateUser`, e o boundary corta. O simulador considera a política e o boundary da role, mas não a SCP.

**7. A evidência**

```bash
cd ~
cat "$(ls -td ~/AWS-IAM-Identity-as-Control-Plane/outputs/2*/ | head -1)summary.md"
```

**8. Desmonte**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --destroy
```

O `--destroy` tira a quarentena e o boundary do módulo das roles do lab, apaga a stack, apaga a `id-control-plane-boundary` (só se ela tiver a tag `ManagedBy` e ninguém mais usar) e **restaura a política de senha** que a conta tinha antes do primeiro 99. O analyzer `id-control-plane-analyzer` fica, porque é gratuito e útil; o comando para apagar aparece na tela.

### Rodando com o orquestrador do template

O `test-control-plane.sh` é o mesmo orquestrador da série:

```bash
cd ~
bash ~/AWS-IAM-Identity-as-Control-Plane/test-control-plane.sh AWS-IAM-Identity-as-Control-Plane
```

Depois do scan, ele mostra o resultado controle a controle: cada recurso testado e, na linha de baixo, se **PASSOU** ou **NÃO PASSOU** (ou exceção aceita, não se aplica, erro), com uma frase sobre o impacto. Para ver esse resultado de novo, sem chamar a AWS:

```bash
cd ~
bash ~/AWS-IAM-Identity-as-Control-Plane/test-control-plane.sh AWS-IAM-Identity-as-Control-Plane report
```

### Quer adicionar um controle novo?

O caminho é sempre o mesmo, em cinco passos (o ID.7 é um bom modelo):

**Atalho para regra de política.** Se o controle novo é "a política (ou a trust policy) não pode ter tal statement", nem precisa de Python: crie um YAML em `policies/` (veja [policies/README.md](policies/README.md)) e rode o scan de novo.

1. **Declare o controle.** Crie `config/controls/ID.N.yaml` com `id`, `title`, `decision` e, se for AUTO, a `action` e os `params`. O `include` do mapa já lê o arquivo novo. Só com esse arquivo, o scan já avisa `ERROR NO_CHECK`, porque falta o próximo passo.
2. **Ensine o scanner.** Em `scanner/checks.py`, uma função `check_...` que devolve `(status, estado)`, registrada em `CHECKS` com o tipo (`user`, `role`, `permissionset`, `account` ou `principal`), e uma linha em `EXPECTED`.
3. **Escreva a correção.** Se for AUTO, crie `remediate/<acao>.py`, sempre respeitando o dry-run, e registre no `REGISTRY` do `remediate/__init__.py`. O `remediate/engine.py` cuida do resto: escopo, exceção, NOOP e `VERIFIED`.
4. **Laboratório.** Uma identidade com o problema, e a tag `id-lab`, no `lab_insecure/identity-lab.yaml`.
5. **Testes.** O cenário no `tests/fakes.py` e um teste no `tests/test_control_plane.py`. Rode os testes e o ciclo.

### O que fica salvo em cada execução

Cada execução cria uma pasta nova dentro de `outputs/`, com a data e a hora no nome, e nada é sobrescrito:

- **YAML** (`identity_scan_export.yaml`): a entrada do plan.
- **JSON** (`identity_scan_export.json`): a fonte da verdade.
- **CSV** (`identity_scan_export.csv`): pronto para o Amazon Athena (sai mascarado; para valores reais, `--no-mask`).
- **Markdown** (`summary.md`): o resumo, com a linha de escopo.

O plano fica em `outputs/remediation_plan.yaml`. O remediate grava `identity_remediation_results.json`, `.csv` e o `summary.md` numa pasta nova, com cada mudança feita (`changes`), inclusive a política de senha de antes. Se o auditor perguntar quem tinha o quê, o que mudou e o que ficou para revisão humana, a resposta está ali.

### Gravando ou compartilhando a tela? Modo gravação

O modo gravação vem **ligado por padrão**. No terminal, no `summary.md` e nos CSVs, o número da conta, ARNs, IDs e nomes de identidades fora do laboratório viram apelidos estáveis. Os nomes do laboratório (`id-lab-…` e `id-control-plane…`) continuam legíveis.

- Os arquivos **YAML e JSON continuam com os valores reais**, porque o plan e o remediate precisam deles. Não abra esses arquivos na gravação.
- Para ver tudo real no terminal, acrescente `--no-mask` ou use `SCP_MASK=0`.
- Os apelidos saem de uma chave local, `outputs/.mask-key`, que já está no `.gitignore`: **nunca** faça commit dela.
- O canto do console da AWS mostra o seu usuário: corte na edição.

### Permissões necessárias

- **Scan:** `iam:ListUsers`, `iam:ListUserTags`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy`, `iam:ListGroupsForUser`, `iam:ListAttachedGroupPolicies`, `iam:ListGroupPolicies`, `iam:GetGroupPolicy`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListRoles`, `iam:ListRoleTags`, `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:GetAccountPasswordPolicy`, `access-analyzer:ListAnalyzers`, `sso:ListInstances`, `sso:ListPermissionSets`, `sso:DescribePermissionSet`, `sso:ListTagsForResource`, `sso:ListManagedPoliciesInPermissionSet`, `sso:GetInlinePolicyForPermissionSet`, `access-analyzer:ListFindings`, `organizations:ListAccounts`, `organizations:ListParents`, `organizations:DescribeOrganization`, `config:DescribeConfigurationRecorders`, `config:DescribeConfigRules`, `controltower:ListLandingZones`, `controltower:ListEnabledControls` e `sts:GetCallerIdentity`. Sem as de `organizations` e `controltower` (conta membro), o ID.9 e o ID.12 avisam e seguem.
- **Apply:** além das de scan, `access-analyzer:CreateAnalyzer`, `access-analyzer:TagResource`, `iam:CreateServiceLinkedRole` (o analyzer usa uma), `iam:UpdateAccountPasswordPolicy`, `iam:AttachRolePolicy`, `iam:TagRole`, `iam:CreatePolicy`, `iam:TagPolicy`, `iam:ListPolicyTags`, `iam:PutRolePermissionsBoundary`, `config:PutConfigRule` e `config:TagResource`.
- **Script 03:** `iam:GetRole` e `iam:SimulatePrincipalPolicy`.
- **Laboratório:** `cloudformation:*` na stack do lab, a criação e a exclusão das roles, do usuário e da policy dela, `sts:AssumeRole` nas roles do lab, `iam:DetachRolePolicy`, `iam:UntagRole`, `iam:DeleteRolePermissionsBoundary`, `iam:ListPolicyVersions`, `iam:DeletePolicy`, `iam:DeleteAccountPasswordPolicy`, `config:ListTagsForResource` e `config:DeleteConfigRule` (só nas regras `id-control-plane-*` com a tag do módulo).

### Quanto custa

**Zero.** IAM, IAM Identity Center e o Access Analyzer de **acesso externo** são gratuitos. O Access Analyzer de **acesso não utilizado** é pago (por identidade analisada por mês), por isso fica de fora do módulo e entra só como sugestão: ele faz em escala o que o ID.6 faz no lab. A única exceção é o **ID.11**: as regras do AWS Config cobram por avaliação (centavos numa conta de testes, porque recursos IAM mudam pouco). O `--destroy` apaga as regras que o módulo criou.

### Testes

```bash
cd ~
python3 -m unittest discover -s ~/AWS-IAM-Identity-as-Control-Plane/tests -v
```

Os testes rodam numa conta simulada, sem AWS, e validam cada chamada contra o modelo oficial da API do botocore. Eles cobrem o scan do laboratório sem escrita, as identidades de produção e as roles da AWS fora do escopo, os permission sets (inclusive os do Control Tower, só reportados), a conta sem Identity Center, as decisões do plano, a exceção sem dono, o dry-run sem nenhuma escrita, o apply seguido de um scan com PASS, a segunda rodada sem nada a fazer, o `unused_days: 0`, a senha que nunca afrouxa, o boundary de outro dono, a identidade que saiu do escopo, as roles protegidas com `mode: all`, o plano de outra conta, o script 03, o setup, o `--list` e o `--destroy` do laboratório e o modo gravação. O ID.4 (Bilbo, com senha e sem MFA), o ID.9 (Sauron, com trust para fora da organização; o Elrond, parceiro da casa com ExternalId, passa) e o POL.4 (as Águias, trust do GitHub Actions sem `sub`) só existem aqui. Também cobrem os achados do Access Analyzer depois que o ID.1 liga o analyzer, as regras do Config criadas, verificadas e apagadas no `--destroy`, a conta sem Config e sem Control Tower (`NOT_APPLICABLE`), os comandos do Control Tower sem nenhuma escrita, um arquivo novo em `policies/` lido no scan seguinte, o `enabled: false` e as regras de política inválidas recusadas.

### Onde fica cada coisa

```text
AWS-IAM-Identity-as-Control-Plane/
├── test-control-plane.sh              # Orquestrador de testes do template
├── scripts/
│   ├── 00_iam_scan.py                 # Olha
│   ├── 01_iam_plan.py                 # Decide
│   ├── 02_iam_remediate.py            # Age
│   ├── 03_iam_boundary_check.py       # "Você não vai passar!" (só leitura)
│   └── 99_iam_lab_setup.py            # Monta, lista (--list) e desmonta o laboratório
├── config/
│   ├── identity_map.yaml              # O cérebro: escopo, exceções e include
│   └── controls/ID.1.yaml … ID.12.yaml # Um arquivo por controle
├── policies/                          # Regras POL.x relidas a cada scan e o boundary do ID.7
├── scanner/
│   ├── inventory.py                   # Lista e lê usuários, roles e permission sets (só leitura)
│   └── checks.py                      # Avalia ID.1 a ID.12 e as regras POL.x
├── remediate/                         # engine.py (o passo a passo) e uma correção pequena por ação
├── lab_insecure/identity-lab.yaml     # CloudFormation da Terra-média
├── lib/                               # Clientes AWS, saídas, políticas, escopo, leitor do mapa e mask.py
├── tests/                             # Testes offline
├── outputs/                           # Saídas de cada execução
└── docs/                              # Arquitetura, controles, topologia e o desafio ID.13
```

### Desafio da semana

Escreva o **ID.13: usuário sem login há 90 dias**, com a senha de console desativada (reversível: o usuário continua existindo e a senha pode voltar). O passo a passo está em [docs/desafio-id13.md](docs/desafio-id13.md). Mande um pull request: os melhores aparecem no próximo episódio. E no final, não esqueça do `--destroy`.

### Próximo episódio

A identidade está sob controle. Mas e se a chave dela vazar? No episódio 6, **Credentials & Exposure Control Plane**: chaves vazadas, credenciais expostas e o que fazer nos primeiros minutos. Saímos da Terra-média e vamos para uma galáxia muito, muito distante.

---

## 🇺🇸 English

In the previous episode we encrypted the data and put the key under control. One question was left open: **who can ask the key to decrypt?** That is identity. And back in episode 3, when SCPs became the organization's ceiling, permission sets were left for later. This is later.

The most common identity problem on AWS is not missing permissions. It is **too many**: the AdministratorAccess granted "just to fix it quickly", the role nobody has used in months, the trust policy that trusts the wrong party.

> **Privilege nobody uses is just risk waiting for its turn.**

### Controls

IDs are `ID.x` so they never collide with Security Hub's `IAM.x`.

| Control | What it checks | Decision | Action / Security Hub |
|---|---|---|---|
| ID.1 | IAM Access Analyzer (external access) enabled in the region | AUTO | Creates the free analyzer `id-control-plane-analyzer` / IAM.28 |
| ID.2 | Strong account password policy | AUTO | `UpdateAccountPasswordPolicy`, never loosening a stricter setting / IAM.7 |
| ID.3 | User, role or permission set with `AdministratorAccess` or `*:*` | MANUAL | Runbook: least privilege / IAM.1 |
| ID.4 | User with a console password and no MFA | MANUAL | Runbook: enable MFA or move to Identity Center / IAM.5 |
| ID.5 | User with policies attached directly instead of via a group | MANUAL | Runbook: move to a group or permission set / IAM.2 |
| ID.6 | Role unused for more than `unused_days` (default 90) | AUTO | Reversible quarantine: attaches `AWSDenyAll` plus a `quarantined-by` tag |
| ID.7 | In-scope role without a permissions boundary | AUTO | Attaches `id-control-plane-boundary`, created by the module with the `ManagedBy` tag |
| ID.8 | Trust policy with `Principal "*"` or an external account without `sts:ExternalId` | MANUAL | Runbook: restrict the principal and require an ExternalId |
| ID.9 | Trust policy that trusts an account **outside the organization** | MANUAL | Runbook: confirm the partner (`trusted_accounts`), require an ExternalId or use `aws:PrincipalOrgID` |
| ID.10 | **Active** external access findings in IAM Access Analyzer | MANUAL | Lists findings with resource, principal and actions / IAM.28 |
| ID.11 | **AWS Config** managed rules for identity in place | AUTO | Creates the missing ones as `id-control-plane-<rule>`, tagged `ManagedBy` |
| ID.12 | **Control Tower** identity controls enabled on the account's OU | MANUAL | Read-only: shows what is missing and the ready `aws controltower enable-control` command |
| POL.1–POL.4 | Declarative rules from `policies/`: `sts:AssumeRole` on `*`, `iam:PassRole` on `*`, escalation paths, GitHub Actions trust without `sub` | MANUAL | Points to the policy and statement `Sid` |

**The `policies/` folder** is re-read on every scan: each YAML file there becomes a MANUAL control, no Python needed (format in [policies/README.md](policies/README.md)). The ID.7 boundary lives there too (`policies/boundaries/`). Config rules (ID.11) are the only item with a cost (per evaluation); `--destroy` deletes the ones the module created.

Removing privilege is always MANUAL: breaking someone's access in production is worse than one more day of risk. Permission sets are read-only; the ones Control Tower creates are only reported, never changed.

### Safety rails

Tag-based scope (`id-lab=true` by default), exceptions with an owner, live re-check of tags before every change, AWS-managed roles (service-linked, `AWSReservedSSO_*`) excluded, Control Tower / Organizations / StackSets roles never quarantined, the boundary reused only if it carries the module's tag, the password policy never weakened, and the remediate refuses a plan from another account or region. **Nothing is ever deleted.**

### Quick start (AWS CloudShell, test account)

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-IAM-Identity-as-Control-Plane.git
pip3 install --user -r ~/AWS-IAM-Identity-as-Control-Plane/requirements.txt
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/00_iam_scan.py --region us-east-1
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/01_iam_plan.py
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode apply
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/03_iam_boundary_check.py --region us-east-1 --role id-lab-pippin
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --destroy
```

The lab (stack `id-control-plane-lab`) is told as seven use cases with 15 Middle-earth identities, all tagged `id-lab=true`: admins (ID.3), exceptions with an owner, policies attached straight to users (ID.5), unused roles (ID.6), a role without a boundary (ID.7, POL.1), a trust policy to another account of your organization without `sts:ExternalId` (ID.8, the management account by default, or `--saruman-account`), and a trust chain `saruman → grima → theoden → denethor` that ends at an admin (diagram in the Portuguese section). Every admin carries the lab boundary (IAM read-only); roles without a boundary only have `ViewOnlyAccess` plus the next hop. ID.4, ID.9 and POL.4 are covered only by the offline tests. Run the 99 a few hours before testing ID.6: IAM takes a while to show a role's last use. To see ID.6 right away, set `unused_days: 0` in `config/controls/ID.6.yaml`, then set it back to 90. `--destroy` lifts the quarantine, removes the module's boundary, deletes the stack and restores the password policy the account had before.

### Recording mode

On by default: the terminal, `summary.md` and CSV files mask account numbers, ARNs and names outside the lab. YAML and JSON keep the real values. Use `--no-mask` or `SCP_MASK=0` to turn it off. Never commit `outputs/.mask-key`.

### Costs

Zero. IAM, IAM Identity Center and the external access analyzer are free. The unused access analyzer is paid, so it is only mentioned as a suggestion.

### Outputs and tests

Every run writes a new timestamped folder under `outputs/` (YAML, JSON, CSV for Athena, and `summary.md`). Tests run offline against a simulated account: `python3 -m unittest discover -s ~/AWS-IAM-Identity-as-Control-Plane/tests -v`.

### Weekly challenge

Write **ID.13: user with no console login for 90 days**, disabling the console password (reversible). See [docs/desafio-id13.md](docs/desafio-id13.md).

---

## 🌎 Español

En el episodio anterior ciframos el dato y pusimos la clave bajo control. Quedó una pregunta en el aire: **¿quién puede pedirle a la clave que descifre?** Eso es identidad.

El problema de identidad más común en AWS no es la falta de permisos. Es el **exceso**. El AdministratorAccess dado "solo para resolver rápido", la role que nadie usa hace meses y sigue ahí, la trust policy que confía en quien no debía. Un anillo para gobernarlos a todos, y nadie quiere devolverlo.

> **Un privilegio que nadie usa es solo un riesgo esperando su turno.**

Este repositorio resuelve eso con el mismo contrato de siempre, scan, plan y remediate, para usuarios y roles de IAM, permission sets de IAM Identity Center, IAM Access Analyzer, AWS Config, Control Tower y la política de contraseñas de la cuenta.

> Este repositorio es parte de la serie **AWS Security Control Plane** y nace del template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mismo contrato, mismas salidas, mismo `test-control-plane.sh`.
>
> Esta sección en español cubre las **instrucciones de uso**. Permisos, la carpeta `policies/`, cómo agregar un control y la estructura completa están en las secciones en [portugués](#-português) e [inglés](#-english) de este mismo README.
>
> ⚠️ **Ejecútalo en una cuenta de pruebas.** El laboratorio crea identidades con privilegios de más a propósito, todas con la etiqueta `id-lab=true`.

### Antes que nada: clona (o actualiza) la serie en AWS CloudShell

AWS CloudShell es una terminal en el navegador que ya viene autenticada, con la AWS CLI y Git instalados. Es la forma más rápida de probar toda la serie.

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # ya clonado: solo actualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primera vez: clona
    fi
done
```

El mismo comando sirve para la primera vez y para actualizar después. El `--ff-only` nunca mezcla cambios: si modificaste algún archivo localmente, Git te avisa y no toca ese repositorio. (Si la GitHub CLI no está autenticada, ejecuta `gh auth login` antes.)

### Los controles de este episodio

Los IDs son `ID.x` para no chocar con los `IAM.x` de Security Hub.

| Control | Qué verifica | Decisión | Acción |
|---|---|---|---|
| ID.1 | IAM Access Analyzer de acceso externo habilitado en la región | AUTO | Crea el analyzer `id-control-plane-analyzer` (gratuito) |
| ID.2 | Política de contraseñas fuerte en la cuenta | AUTO | La endurece, sin aflojar nunca lo que ya era más estricto |
| ID.3 | Usuario, role o permission set con `AdministratorAccess` o `*:*` | MANUAL | Runbook: cambiar por una política de mínimo privilegio |
| ID.4 | Usuario con contraseña de consola y sin MFA | MANUAL | Runbook: habilitar MFA o migrar a Identity Center |
| ID.5 | Usuario con políticas adjuntas directamente, en lugar de un grupo | MANUAL | Runbook: mover a un grupo o permission set |
| ID.6 | Role sin uso hace más de `unused_days` (por defecto 90) | AUTO | Cuarentena reversible: adjunta `AWSDenyAll` y la etiqueta `quarantined-by` |
| ID.7 | Role del alcance sin permissions boundary | AUTO | Adjunta el boundary `id-control-plane-boundary` |
| ID.8 | Trust policy con `Principal "*"` o cuenta externa sin `sts:ExternalId` | MANUAL | Runbook: restringir el principal y exigir ExternalId |
| ID.9 | Trust policy que confía en una cuenta **fuera de la organización** | MANUAL | Runbook: confirmar al socio, exigir ExternalId o usar `aws:PrincipalOrgID` |
| ID.10 | Hallazgos **activos** de acceso externo en IAM Access Analyzer | MANUAL | Lista los hallazgos con recurso, principal y acciones |
| ID.11 | Reglas de **AWS Config** para identidad activas | AUTO | Crea las reglas administradas que faltan |
| ID.12 | Controles de identidad de **Control Tower** habilitados en la OU de la cuenta | MANUAL | Solo lee: muestra lo que falta y el comando listo |
| POL.1 a POL.4 | Reglas declarativas de la carpeta `policies/` | MANUAL | Señala la política y el `Sid` del statement |

**¿Por qué quitar privilegios es MANUAL?** Porque romper el acceso de alguien en producción es peor que el riesgo por un día más. El módulo muestra quién tiene el anillo, y tú decides con el responsable.

### Cómo funciona: scan, plan y remediate

1. **Scan, que solo mira.** Lista usuarios y roles con sus etiquetas, separa los del alcance y solo abre los detalles (políticas, MFA, último uso, trust policy) de quienes están en él.
2. **Plan, que solo decide.** Cruza cada ítem con `config/identity_map.yaml` y los archivos de `config/controls/`, y escribe un plan: `AUTO`, `MANUAL`, `EXCEPTION` o `NO_ACTION`.
3. **Remediate, que actúa con cuidado.** Por defecto se ejecuta en dry-run. En modo apply lee cada identidad en vivo otra vez, verifica alcance y excepción, corrige y verifica de nuevo al final (`VERIFIED`).

> **La regla de oro:** nada se borra. El módulo nunca borra usuarios, roles ni políticas. La cuarentena es una política adjunta y una etiqueta, y se quita con dos comandos.

### Manos a la obra en AWS CloudShell

Todos los comandos se ejecutan desde tu `$HOME`, en una **cuenta de pruebas**, en `us-east-1`.

**1. Clona e instala**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-IAM-Identity-as-Control-Plane.git
pip3 install --user -r ~/AWS-IAM-Identity-as-Control-Plane/requirements.txt
```

**2. Monta la Tierra Media**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1
```

Escribe `LAB` para confirmar. El script 99 guarda la política de contraseñas actual de la cuenta (para que el `--destroy` la restaure) y crea el stack `id-control-plane-lab` (`lab_insecure/identity-lab.yaml`):

El lab se cuenta en **casos de uso**, del más simple hasta la cadena de trust, con varias identidades por caso:

| Caso de uso | Identidades | El problema | Control |
|---|---|---|---|
| 1. Quién tiene el anillo | Roles `id-lab-aragorn`, `id-lab-isildur` e `id-lab-denethor` | `AdministratorAccess` "solo para resolver rápido" | ID.3 |
| 2. La excepción con dueño | Roles `id-lab-gandalf` e `id-lab-galadriel` | `AdministratorAccess` con `id-exception` y `exception-owner` | EXCEPTION |
| 3. La Comunidad, pero no | Usuarios `id-lab-frodo`, `id-lab-gimli` e `id-lab-eowyn` | Política administrada adjunta directamente al usuario | ID.5 |
| 4. Mi tesoro | Roles `id-lab-gollum`, `id-lab-shelob` e `id-lab-radagast` | Nadie las usa | ID.6 |
| 5. El curioso sin límite | Role `id-lab-pippin` | Sin permissions boundary, con `iam:CreateUser` y `sts:AssumeRole` en `*` | ID.7 y POL.1 |
| 6. El aliado que traicionó | Role `id-lab-saruman` | Trust policy en otra cuenta sin `sts:ExternalId` | ID.8 |
| 7. La cadena de trust | `id-lab-saruman` → `id-lab-grima` → `id-lab-theoden` → `id-lab-denethor` | Cada eslabón parece inofensivo, pero la cadena termina en el admin | ID.8, ID.7, ID.6, ID.3 y POL.1 |

Para que el lab no se vuelva un riesgo real, todo admin nace con el boundary `id-lab-boundary`, que solo deja leer IAM. Quien nace sin boundary (Pippin, Saruman, Gríma y Théoden) solo tiene `ViewOnlyAccess` y, en la cadena, el `sts:AssumeRole` del siguiente eslabón. Ningún usuario tiene contraseña ni clave. Saruman confía en la **cuenta de administración de tu organización**, que el 99 descubre solo (nunca queda guardada en el repositorio); para usar otra cuenta tuya de la organización, agrega `--saruman-account <cuenta>`. El diagrama de la cadena está en la sección en portugués del README.

Después de crearlas, el 99 usa una vez cada role que debe pasar el ID.6 (Aragorn, Isildur, Pippin, Gandalf y Galadriel) y recorre la cadena completa, de Saruman a Denethor. Gollum, Shelob y Radagast se quedan quietos. IAM puede tardar algunas horas en mostrar el último uso, así que **ejecuta el 99 con bastante anticipación** antes de grabar o de probar el ID.6. Para solo ver el estado, sin cambiar nada, usa `--list`.

**3. Scan**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/00_iam_scan.py --region us-east-1
```

Con el valor por defecto de 90 días, las roles recién creadas del caso de uso 4 todavía no cuentan como olvidadas. Para ver el ID.6 de inmediato, cambia `unused_days` a `0` en `config/controls/ID.6.yaml`. **Después, vuelve a 90.**

**4. Plan**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/01_iam_plan.py
```

El plan toma solo el scan más reciente y guarda `outputs/remediation_plan.yaml`.

**5. Remediate: primero dry-run, después apply**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/02_iam_remediate.py --region us-east-1 --mode apply
```

En el apply: se crea el analyzer, la política de contraseñas queda fuerte, Gollum, Shelob y Radagast entran en cuarentena y Pippin, Saruman, Gríma y Théoden reciben el boundary. Todo `VERIFIED`. Los admins, los usuarios con política directa y Saruman quedan como `MANUAL`, con el motivo, y Gandalf y Galadriel como `EXCEPTION`.

**6. "¡No pasarás!" (script 03, solo lectura)**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/03_iam_boundary_check.py --region us-east-1 --role id-lab-pippin
```

El script le pregunta al IAM Policy Simulator si la role puede crear usuarios, crear claves, adjuntar políticas, detener CloudTrail o salir de la organización. Ejecútalo antes y después del apply: la política de Pippin sigue pidiendo `iam:CreateUser`, y el boundary lo corta.

**7. La evidencia**

```bash
cd ~
cat "$(ls -td ~/AWS-IAM-Identity-as-Control-Plane/outputs/2*/ | head -1)summary.md"
```

**8. Desmonta**

```bash
cd ~
python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --destroy
```

El `--destroy` quita la cuarentena y el boundary del módulo de las roles del lab, borra el stack, borra la `id-control-plane-boundary` (solo si tiene la etiqueta `ManagedBy` y nadie más la usa) y **restaura la política de contraseñas** que tenía la cuenta. El analyzer `id-control-plane-analyzer` se queda, porque es gratuito y útil.

### Con el orquestador del template

```bash
cd ~
bash ~/AWS-IAM-Identity-as-Control-Plane/test-control-plane.sh AWS-IAM-Identity-as-Control-Plane
```

### Modo grabación

Viene **activado por defecto**: en la terminal, en el `summary.md` y en los CSV, el número de cuenta, ARNs, IDs y nombres de identidades fuera del laboratorio se enmascaran. Los nombres del laboratorio (`id-lab-…` e `id-control-plane…`) siguen legibles. YAML y JSON quedan con los valores reales: no los abras durante la grabación. Para ver todo real, agrega `--no-mask` (o `SCP_MASK=0`).

### Cuánto cuesta

**Cero.** IAM, IAM Identity Center y Access Analyzer de **acceso externo** son gratuitos. La única excepción es el **ID.11**: las reglas de AWS Config cobran por evaluación (centavos en una cuenta de pruebas). El `--destroy` borra las reglas que creó el módulo.

### Pruebas

```bash
cd ~
python3 -m unittest discover -s ~/AWS-IAM-Identity-as-Control-Plane/tests -v
```

Las pruebas se ejecutan en una cuenta simulada, sin AWS, y validan cada llamada contra el modelo oficial de la API de botocore.

### Desafío de la semana

¡Escribe el **ID.13: usuario sin login hace 90 días**, con la contraseña de consola desactivada (reversible)! El paso a paso está en [docs/desafio-id13.md](docs/desafio-id13.md) (en portugués). Envía un pull request: los mejores aparecen en el próximo episodio. Y al final, no olvides el `--destroy`.
