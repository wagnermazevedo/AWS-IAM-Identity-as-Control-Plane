#!/usr/bin/env python3
"""[99] LAB SETUP: cria a Terra-média que os scripts 00, 01 e 02 vão testar. Use SOMENTE numa conta de testes.

Sobe o lab_insecure/identity-lab.yaml (stack id-control-plane-lab), tudo com a tag id-lab=true:
  - role id-lab-aragorn com AdministratorAccess, assumível só pela própria conta (ID.3);
  - usuário id-lab-frodo com política gerenciada anexada direto, sem senha e sem chave (ID.5);
  - role id-lab-gollum, que ninguém usa (ID.6);
  - role id-lab-pippin, sem permissions boundary e com uma política curiosa (ID.7);
  - role id-lab-gandalf com AdministratorAccess, id-exception e exception-owner=identity-team (vira EXCEPTION).
As identidades do lab, menos o Pippin, nascem com o boundary id-lab-boundary (só leitura de IAM):
o Aragorn e o Gandalf TÊM AdministratorAccess na política, mas não conseguem fazer nada de admin.

Ficam de fora do lab e são cobertos só pelos testes offline: o ID.4 (criar usuário com senha de console
seria um risco real) e o ID.8 (exigiria outra conta). O ID.1 e o ID.2 são da conta: não precisam de recurso.

Depois de criar, o 99 assume o Aragorn, o Pippin e o Gandalf uma vez, para eles terem "último uso".
O Gollum fica parado. O IAM leva até umas 4 horas para mostrar o último uso: rode o 99 bem antes de gravar.
(Com unused_days: 0 no config/controls/ID.6.yaml, quem ainda não aparece como usado também cai no ID.6.)

  python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1             # cria
  python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --list      # só mostra
  python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/99_iam_lab_setup.py --region us-east-1 --destroy   # desfaz tudo

O --destroy tira a quarentena (AWSDenyAll + tags) e o boundary do módulo das roles do lab, apaga a stack,
apaga a policy id-control-plane-boundary (só se tiver a tag ManagedBy e ninguém mais usar), apaga as regras
do AWS Config id-control-plane-… (só as com a tag ManagedBy) e restaura a política de senha que a conta
tinha antes do primeiro 99. O analyzer id-control-plane-analyzer fica: é gratuito. Os controles do Control
Tower nunca são tocados.
"""

import argparse
import json
import os
import time

import _bootstrap  # noqa: F401
import boto3
from botocore.exceptions import ClientError

from lib import mask
from lib.aws import client, session
from lib.io import DEFAULT_OUTPUTS, repo_path
from lib.scope import LAB_PREFIXES, partition
from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE, QUARANTINE_TAG_KEY, deny_all_arn

STACK = "id-control-plane-lab"
TEMPLATE = repo_path("lab_insecure", "identity-lab.yaml")
LAB_ROLES = ("id-lab-aragorn", "id-lab-gollum", "id-lab-pippin", "id-lab-gandalf")
LAB_USER = "id-lab-frodo"
WARM_UP = ("id-lab-aragorn", "id-lab-pippin", "id-lab-gandalf")  # o Gollum fica parado de propósito
MODULE_BOUNDARY = "id-control-plane-boundary"
MODULE_ANALYZER = "id-control-plane-analyzer"
PASSWORD_STATE = os.path.join(DEFAULT_OUTPUTS, ".id-lab-password-policy.json")
PASSWORD_FIELDS = ("MinimumPasswordLength", "RequireSymbols", "RequireNumbers", "RequireUppercaseCharacters",
                   "RequireLowercaseCharacters", "AllowUsersToChangePassword", "MaxPasswordAge",
                   "PasswordReusePrevention", "HardExpiry")


def _code(err):
    return err.response.get("Error", {}).get("Code", "")


def describe_stack(cfn):
    try:
        return cfn.describe_stacks(StackName=STACK)["Stacks"][0]
    except ClientError as err:
        if "does not exist" in str(err):
            return None
        raise


def current_password_policy(iam):
    try:
        return iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            return None
        raise


def save_password_policy(iam):
    """Guarda a política de senha de ANTES do laboratório (só na primeira vez), para o --destroy restaurar."""
    if os.path.exists(PASSWORD_STATE):
        print("[OK] Política de senha anterior já estava guardada")
        return
    policy = current_password_policy(iam)
    os.makedirs(os.path.dirname(PASSWORD_STATE), exist_ok=True)
    with open(PASSWORD_STATE, "w", encoding="utf-8") as f:
        json.dump({"policy": {k: v for k, v in (policy or {}).items() if k in PASSWORD_FIELDS} or None}, f, indent=2)
    print("[OK] Política de senha atual guardada: " + ("nenhuma (a conta não tinha)" if not policy else
                                                     f"mínimo {policy.get('MinimumPasswordLength')}"))


def restore_password_policy(iam):
    if not os.path.exists(PASSWORD_STATE):
        print("[INFO] Sem registro da política de senha anterior; a política atual fica como está")
        return
    with open(PASSWORD_STATE, encoding="utf-8") as f:
        policy = (json.load(f) or {}).get("policy")
    if policy:
        iam.update_account_password_policy(**policy)
        print(f"[OK] Política de senha restaurada (mínimo {policy.get('MinimumPasswordLength')})")
    else:
        try:
            iam.delete_account_password_policy()
        except ClientError as err:
            if _code(err) != "NoSuchEntity":
                raise
        print("[OK] Política de senha removida: a conta não tinha uma antes do laboratório")
    os.remove(PASSWORD_STATE)


def role_session_client(creds, region):
    """Cliente IAM com as credenciais temporárias da role (separado para os testes trocarem)."""
    return boto3.client("iam", region_name=region, aws_access_key_id=creds["AccessKeyId"],
                        aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])


def warm_up(c, account, region, attempts=6, delay=10):
    """Assume cada role uma vez e faz uma leitura inofensiva, para ela ganhar "último uso"."""
    for role in WARM_UP:
        arn = f"arn:{partition(region)}:iam::{account}:role/{role}"
        for attempt in range(attempts):
            try:
                creds = c["sts"].assume_role(RoleArn=arn, RoleSessionName="id-lab-warm-up", DurationSeconds=900)["Credentials"]
                role_session_client(creds, region).list_account_aliases()
                print(f"[OK] {role} usada uma vez")
                break
            except ClientError as err:
                if attempt + 1 == attempts:
                    print(f"[WARN] Não deu para usar {role} ({_code(err)}); ela pode aparecer no ID.6 também")
                else:
                    time.sleep(delay)  # role recém-criada leva alguns segundos para poder ser assumida


def create(c, account, region, use_roles=True):
    save_password_policy(c["iam"])
    with open(TEMPLATE, "r", encoding="utf-8") as f:
        body = f.read()
    try:
        c["cloudformation"].create_stack(StackName=STACK, TemplateBody=body, Capabilities=["CAPABILITY_NAMED_IAM"],
                                         Tags=[{"Key": "id-lab", "Value": "true"}, {"Key": "Environment", "Value": "lab"}])
        c["cloudformation"].get_waiter("stack_create_complete").wait(StackName=STACK)
        print(f"[OK] Stack {STACK} criada: {', '.join(LAB_ROLES)} e {LAB_USER}")
    except ClientError as err:
        if _code(err) != "AlreadyExistsException":
            raise
        print(f"[OK] Stack {STACK} já existia")
    if use_roles:
        warm_up(c, account, region)
    print("\nPróximo passo:")
    print("  python3 ~/AWS-IAM-Identity-as-Control-Plane/scripts/00_iam_scan.py --region " + region)


def _role_tags(iam, role):
    return {t["Key"]: t.get("Value") for t in iam.list_role_tags(RoleName=role).get("Tags", [])}


def undo_role_changes(c, region):
    """Tira o que o remediate pôs nas roles do lab: quarentena e boundary do módulo."""
    iam = c["iam"]
    deny_all = deny_all_arn({"partition": partition(region)})
    for role in LAB_ROLES:
        try:
            meta = iam.get_role(RoleName=role)["Role"]
        except ClientError as err:
            if _code(err) == "NoSuchEntity":
                continue
            raise
        tags = _role_tags(iam, role)
        if tags.get("id-lab") != "true":
            print(f"[WARN] {role} existe mas não tem a tag id-lab=true; não foi tocada")
            continue
        if tags.get(QUARANTINE_TAG_KEY) == MANAGED_TAG_VALUE:
            try:
                iam.detach_role_policy(RoleName=role, PolicyArn=deny_all)
            except ClientError as err:
                if _code(err) != "NoSuchEntity":
                    raise
            iam.untag_role(RoleName=role, TagKeys=[QUARANTINE_TAG_KEY, "quarantined-at"])
            print(f"[OK] {role} saiu da quarentena")
        boundary = (meta.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", "")
        if boundary.endswith("/" + MODULE_BOUNDARY):
            iam.delete_role_permissions_boundary(RoleName=role)
            print(f"[OK] Boundary do módulo removido de {role}")


def delete_module_boundary(c, account, region):
    iam = c["iam"]
    arn = f"arn:{partition(region)}:iam::{account}:policy/{MODULE_BOUNDARY}"
    try:
        meta = iam.get_policy(PolicyArn=arn)["Policy"]
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            return
        raise
    tags = {t["Key"]: t["Value"] for t in iam.list_policy_tags(PolicyArn=arn).get("Tags", [])}
    if tags.get(MANAGED_TAG_KEY) != MANAGED_TAG_VALUE:
        print(f"[WARN] {MODULE_BOUNDARY} não tem a tag {MANAGED_TAG_KEY}; não é do módulo e ficou")
        return
    if meta.get("PermissionsBoundaryUsageCount") or meta.get("AttachmentCount"):
        print(f"[WARN] {MODULE_BOUNDARY} ainda é usado fora do laboratório "
              f"({meta.get('PermissionsBoundaryUsageCount', 0)} boundary, {meta.get('AttachmentCount', 0)} anexos); ficou")
        return
    for v in iam.list_policy_versions(PolicyArn=arn).get("Versions", []):
        if not v.get("IsDefaultVersion"):
            iam.delete_policy_version(PolicyArn=arn, VersionId=v["VersionId"])
    iam.delete_policy(PolicyArn=arn)
    print(f"[OK] Policy {MODULE_BOUNDARY} apagada")


def delete_module_config_rules(c):
    cfg = c["config"]
    names = []
    for page in cfg.get_paginator("describe_config_rules").paginate():
        for rule in page.get("ConfigRules", []):
            if not rule["ConfigRuleName"].startswith("id-control-plane-"):
                continue
            tags = {t["Key"]: t["Value"] for t in cfg.list_tags_for_resource(ResourceArn=rule["ConfigRuleArn"]).get("Tags", [])}
            if tags.get(MANAGED_TAG_KEY) == MANAGED_TAG_VALUE:
                cfg.delete_config_rule(ConfigRuleName=rule["ConfigRuleName"])
                names.append(rule["ConfigRuleName"])
    if names:
        print(f"[OK] {len(names)} regra(s) do AWS Config do módulo apagada(s)")


def destroy(c, account, region):
    undo_role_changes(c, region)
    if describe_stack(c["cloudformation"]):
        c["cloudformation"].delete_stack(StackName=STACK)
        c["cloudformation"].get_waiter("stack_delete_complete").wait(StackName=STACK)
        print(f"[OK] Stack {STACK} apagada")
    else:
        print(f"[OK] Stack {STACK} não existia")
    delete_module_boundary(c, account, region)
    delete_module_config_rules(c)
    restore_password_policy(c["iam"])
    print(f"[INFO] O analyzer {MODULE_ANALYZER}, se existir, fica: é gratuito e útil. Para apagar:")
    print(f"       aws accessanalyzer delete-analyzer --analyzer-name {MODULE_ANALYZER} --region {region}")


def show(c, region):
    stack = describe_stack(c["cloudformation"])
    print(f"Stack {STACK}: {stack['StackStatus'] if stack else 'não existe'}")
    iam = c["iam"]
    for role in LAB_ROLES:
        try:
            meta = iam.get_role(RoleName=role)["Role"]
        except ClientError as err:
            if _code(err) == "NoSuchEntity":
                continue
            raise
        tags = _role_tags(iam, role)
        boundary = (meta.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", "-").rsplit("/", 1)[-1]
        last = (meta.get("RoleLastUsed") or {}).get("LastUsedDate", "nunca")
        quarantine = " · EM QUARENTENA" if tags.get(QUARANTINE_TAG_KEY) else ""
        print(f"  {role:<16} boundary={boundary:<26} último uso={last}{quarantine}")
    policy = current_password_policy(iam)
    print("Política de senha: " + (f"mínimo {policy.get('MinimumPasswordLength')}" if policy else "nenhuma"))


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)  # modo gravação: antes do argparse, que não conhece --no-mask
    parser = argparse.ArgumentParser(description="Laboratório do AWS IAM & Identity as Control Plane (conta de testes)")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", default=None)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--destroy", action="store_true", help="Desfaz tudo o que o laboratório e o remediate criaram")
    group.add_argument("--list", action="store_true", help="Só mostra o estado, não altera nada")
    parser.add_argument("--no-warm-up", action="store_true", help="Não assume as roles depois de criar")
    parser.add_argument("--yes", action="store_true", help="Não pede a confirmação LAB (para automação)")
    args = parser.parse_args()

    sess = session(args.profile, args.region)
    c = {svc: client(sess, svc) for svc in ("cloudformation", "iam", "sts", "config")}
    account = c["sts"].get_caller_identity()["Account"]
    if args.list:
        show(c, args.region)
    elif args.destroy:
        destroy(c, account, args.region)
    else:
        if not args.yes:
            print("Isto cria identidades INSEGURAS de propósito (uma delas com AdministratorAccess na política).")
            print("Use SOMENTE numa conta de testes.")
            if input("Digite LAB para confirmar: ").strip() != "LAB":
                raise SystemExit("[CANCELADO] Nada foi criado.")
        create(c, account, args.region, use_roles=not args.no_warm_up)


if __name__ == "__main__":
    main()
