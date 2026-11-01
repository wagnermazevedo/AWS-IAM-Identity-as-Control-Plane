#!/usr/bin/env python3
"""[03] BOUNDARY CHECK: "Você não vai passar!". Somente leitura.

Pergunta ao IAM Policy Simulator se a role consegue fazer as ações de escalada e de
apagar provas. Rode antes e depois do 02 --mode apply para ver o boundary cortando.

  python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/03_iam_boundary_check.py --region us-east-1 --role id-lab-pippin

O simulador considera a política da role e o permissions boundary dela. Não considera SCP.
"""

import argparse

import _bootstrap  # noqa: F401

from lib import mask
from lib.aws import client, session
from lib.scope import LAB_PREFIXES, partition

ACTIONS = ("iam:CreateUser", "iam:CreateAccessKey", "iam:AttachRolePolicy", "iam:PutRolePolicy",
           "cloudtrail:StopLogging", "organizations:LeaveOrganization", "s3:ListAllMyBuckets")


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)
    parser = argparse.ArgumentParser(description="Simula as ações sensíveis de uma role (somente leitura)")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", default=None)
    parser.add_argument("--role", default="id-lab-pippin")
    args = parser.parse_args()

    sess = session(args.profile, args.region)
    iam, sts = client(sess, "iam"), client(sess, "sts")
    account = sts.get_caller_identity()["Account"]
    role_arn = f"arn:{partition(args.region)}:iam::{account}:role/{args.role}"
    boundary = (iam.get_role(RoleName=args.role)["Role"].get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
    resource = f"arn:{partition(args.region)}:iam::{account}:user/id-lab-test"
    result = iam.simulate_principal_policy(PolicySourceArn=role_arn, ActionNames=list(ACTIONS), ResourceArns=[resource])

    print(f"Role {args.role} · boundary: {boundary.rsplit('/', 1)[-1] if boundary else 'nenhum'}")
    for r in result.get("EvaluationResults", []):
        decision = r.get("EvalDecision")
        passed = "PASSA" if decision == "allowed" else "NÃO PASSA"
        print(f"  {r['EvalActionName']:<34} {passed:<10} ({decision})")


if __name__ == "__main__":
    main()
