# **Manual — IAM & Identity as Control Plane**

This manual explains **how to operate, understand, and safely apply** the  
**IAM & Identity as Control Plane** project in real AWS environments, including **production**.

The focus is **governance, security, and control**, not blind automation.

---

## 🧠 **1. Operating Model**

This repository follows a **strict execution contract**:

1. **Scan** → observe the current state  
2. **Plan** → decide what should be done  
3. **Remediate** → act in a controlled manner  

Each step produces **versioned, auditable, and traceable outputs**.

> **Golden rule:**  
> **Nothing is remediated without first being scanned and planned.**

---

## 🔐 **2. Security Principles**

This project is designed around the following principles:

- **Least Privilege**
- **Explicit opt-in for high-impact actions**
- **Dry-run by default**
- **Small, reversible changes**
- **Evidence-driven auditing (versioned JSON outputs)**

If an action **can break production**, it is **never automatic**.

---

## 🧾 **3. Required Permissions**

### **3.1 Scan (read-only)**

IAM:
- **`iam:List*`**
- **`iam:Get*`**
- **`iam:GenerateCredentialReport`**
- **`iam:GetCredentialReport`**
- **`iam:SimulatePrincipalPolicy`**

STS:
- **`sts:GetCallerIdentity`**

---

### **3.2 Optional services**

**Access Analyzer**
- `accessanalyzer:ListAnalyzers`
- `accessanalyzer:ListFindings`

**IAM Identity Center (SSO)**
- `sso-admin:ListInstances`
- `sso-admin:ListPermissionSets`
- `sso-admin:DescribePermissionSet`
- `sso-admin:GetInlinePolicyForPermissionSet`
- `sso-admin:ListManagedPoliciesInPermissionSet`
- `sso-admin:ListAccountsForProvisionedPermissionSet`

---

### **3.3 Remediation permissions**

Only required for explicitly allowed actions:

- **`iam:UpdateAccessKey`**
- **`iam:DeleteLoginProfile`**
- **`iam:PutUserPermissionsBoundary`**
- *(optional)* `accessanalyzer:CreateAnalyzer`

---

## ▶️ **4. Script Execution**

### **4.1 Scan — IAM only**

```bash
export PYTHONPATH=$(pwd)
python 00_identity_scan.py \
  --profile default \
  --out outputs
