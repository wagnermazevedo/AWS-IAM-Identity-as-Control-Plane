# **IAM & Identity as Control Plane**
### *AWS Security Scripts*

A **practical, auditable framework** to manage AWS identity hygiene using a strict  
**scan → plan → remediate** execution model.

This repository treats **IAM & Identity** as a **Control Plane**, producing:
- **Versioned outputs**
- **Deterministic plans**
- **Guarded remediations**

It is designed for **real-world identity governance**, not academic checks.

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

## 🎯 **What This Project Covers**

Day-to-day **identity security operations**, including:

- **Identity lifecycle**
  - Creation age
  - Inactivity (console & access keys)
- **Credential hygiene**
  - Password rotation
  - Access key rotation & unused keys
- **Privilege risk**
  - Admin-like permissions
  - Create/Delete capabilities
  - Permission modification
  - `iam:PassRole` escalation paths
- **MFA enforcement**
  - Root account
  - Console-enabled IAM users
- **Permissions Boundaries**
  - Users and roles
  - High-privilege coverage
- **Break-glass posture**
  - Existence
  - MFA
  - Access keys
  - Boundaries
- **IAM Access Analyzer**
  - Analyzer presence
  - External access findings
- **IAM Identity Center (SSO)**
  - Admin-like permission sets
  - Blast radius across accounts

> ⚠️ **Important note**  
> Effective permissions in AWS depend on **SCPs, permission boundaries, conditions, session policies, and resource policies**.  
> This framework uses **strong indicators + IAM Policy Simulation** to provide an **operationally accurate posture**.

---

## 🧱 **Repository Structure**
AWS-Security-Scripts-IAM-Identity-Control-Plane/
├─ 00_identity_scan.py
├─ 01_identity_plan.py
├─ 02_identity_remediate.py
├─ lab_insecure_identity.py
├─ requirements.txt
├─ README.md
├─ MANUAL.md
├─ lib/
│ ├─ aws.py
│ ├─ cli.py
│ ├─ identity_center.py
│ ├─ io.py
│ ├─ policy_eval.py
│ └─ rules.py
└─ outputs/
└─ .gitkeep



---

## 🔧 **Prerequisites**

- **Python 3.9+**
- **AWS credentials configured** (CLI / profiles)

### Recommended IAM Permissions

**Scan**
- `iam:List*`, `iam:Get*`
- `iam:GenerateCredentialReport`
- `iam:GetCredentialReport`
- `iam:SimulatePrincipalPolicy`
- `sts:GetCallerIdentity`

**Optional**
- Access Analyzer: `accessanalyzer:List*`
- Identity Center: `sso-admin:List*`, `sso-admin:Describe*`

**Remediation**
- `iam:UpdateAccessKey`
- `iam:DeleteLoginProfile`
- `iam:PutUserPermissionsBoundary`
- Optional: `accessanalyzer:CreateAnalyzer`

---

## 📦 **Install**

```bash
pip install -r requirements.txt
export PYTHONPATH=$(pwd)

🔁 Execution Contract
1️⃣ Scan

Collects inventory and produces findings.

python 00_identity_scan.py \
  --profile default \
  --region us-east-1 \
  --include-access-analyzer \
  --include-identity-center \
  --out outputs


Output:

outputs/identity_scan_<timestamp>.json

2️⃣ Plan

Transforms findings into proposed actions.

python 01_identity_plan.py \
  --scan-file outputs/identity_scan_<timestamp>.json \
  --out outputs


Output:

outputs/identity_plan_<timestamp>.json

3️⃣ Remediate

Applies safe actions only, with guardrails.

✅ Dry-Run (no changes applied)
python 02_identity_remediate.py \
  --plan-file outputs/identity_plan_<timestamp>.json \
  --dry-run \
  --out outputs

✅ Apply safe actions
python 02_identity_remediate.py \
  --plan-file outputs/identity_plan_<timestamp>.json \
  --out outputs

🔐 Optional controls

Create Access Analyzer → --allow-create-analyzer

Attach permissions boundary → --boundary-policy-arn <ARN>

🧪 Lab Mode (Validation Only)

Creates intentionally insecure identities to validate detections.

python lab_insecure_identity.py \
  --profile default \
  --attach-admin \
  --create-breakglass \
  --out outputs


⚠️ LAB ONLY
Always delete created users after testing.

🛡️ Safety Guarantees

Dry-run supported

Max actions per run capped

No destructive remediations by default

High-impact changes require explicit opt-in
