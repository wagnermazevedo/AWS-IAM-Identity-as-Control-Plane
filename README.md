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

