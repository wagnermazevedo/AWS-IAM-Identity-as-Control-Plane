#!/usr/bin/env python3
"""[99] LAB SETUP: cria a Terra-média que os scripts 00, 01 e 02 vão testar. Use SOMENTE numa conta de testes.

Sobe o lab_insecure/identity-lab.yaml (stack id-control-plane-lab), tudo com a tag id-lab=true:
  - ID.3, admin (AdministratorAccess): roles id-lab-aragorn, id-lab-isildur e id-lab-denethor;
  - ID.5, política anexada direto: usuários id-lab-frodo, id-lab-gimli e id-lab-eowyn (sem senha e sem chave);
  - ID.6, ninguém usa: roles id-lab-gollum, id-lab-shelob e id-lab-radagast;
  - ID.7, sem permissions boundary: id-lab-pippin (com POL.1, assume qualquer role) e os elos da cadeia;
  - ID.8, trust em outra conta sem sts:ExternalId: id-lab-saruman, o aliado de confiança até trair;
  - EXCEPTION, admin com id-exception e exception-owner: id-lab-gandalf e id-lab-galadriel.
A cadeia de trust: Saruman -> Gríma -> Théoden -> Denethor. Cada elo só lê e assume o próximo,
e quem chega no fim ganha o AdministratorAccess do Denethor.

Todos os admins nascem com o boundary id-lab-boundary (só leitura de IAM): eles TÊM AdministratorAccess
na política, mas não conseguem fazer nada de admin. Quem não tem boundary (Pippin, Saruman, Gríma e
Théoden) só tem ViewOnlyAccess e o sts:AssumeRole do próximo elo.

O Saruman confia na conta de gerenciamento da SUA organização (o 99 descobre sozinho, nunca fica no repo),
ou na conta de --saruman-account. Fora de uma organização, ele só confia na própria conta e passa no ID.8.
Ficam só nos testes offline: o ID.4 (usuário com senha de console seria um risco real) e o ID.9
(exigiria uma conta fora da organização). O ID.1 e o ID.2 são da conta: não precisam de recurso.

Depois de criar, o 99 usa uma vez cada role que deve passar no ID.6, e percorre a cadeia inteira
(Saruman, Gríma, Théoden, Denethor). Gollum, Shelob e Radagast ficam parados. O IAM leva até umas
4 horas para mostrar o último uso: rode o 99 bem antes de gravar.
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
TRUST_CHAIN = ("id-lab-saruman", "id-lab-grima", "id-lab-theoden", "id-lab-denethor")
WARM_UP = ("id-lab-aragorn", "id-lab-isildur", "id-lab-pippin", "id-lab-gandalf", "id-lab-galadriel")
UNUSED = ("id-lab-gollum", "id-lab-shelob", "id-lab-radagast")  # ficam parados de propósito (ID.6)
LAB_ROLES = ("id-lab-aragorn", "id-lab-isildur", "id-lab-denethor", "id-lab-saruman", "id-lab-grima", "id-lab-theoden",
             "id-lab-gollum", "id-lab-shelob", "id-lab-radagast", "id-lab-pippin", "id-lab-gandalf", "id-lab-galadriel")
LAB_USERS = ("id-lab-frodo", "id-lab-gimli", "id-lab-eowyn")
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


def role_session_client(creds, region, service="iam"):
    """Cliente com as credenciais temporárias da role (separado para os testes trocarem)."""
    return boto3.client(service, region_name=region, aws_access_key_id=creds["AccessKeyId"],
                        aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])


def _assume(sts, arn, attempts, delay):
    for attempt in range(attempts):
        try:
            return sts.assume_role(RoleArn=arn, RoleSessionName="id-lab-warm-up", DurationSeconds=900)["Credentials"]
        except ClientError:
            if attempt + 1 == attempts:
                raise
            time.sleep(delay)  # role recém-criada leva alguns segundos para poder ser assumida


def warm_up(c, account, region, attempts=6, delay=10):
    """Assume cada role uma vez e faz uma leitura inofensiva, para ela ganhar "último uso".
    A cadeia de trust é percorrida elo a elo, com as credenciais do elo anterior."""
    arn = lambda role: f"arn:{partition(region)}:iam::{account}:role/{role}"  # noqa: E731
    for role in WARM_UP:
        try:
            creds = _assume(c["sts"], arn(role), attempts, delay)
            role_session_client(creds, region).list_account_aliases()
            print(f"[OK] {role} usada uma vez")
        except ClientError as err:
            print(f"[WARN] Não deu para usar {role} ({_code(err)}); ela pode aparecer no ID.6 também")
    sts = c["sts"]
    for role in TRUST_CHAIN:
        try:
            creds = _assume(sts, arn(role), attempts, delay)
        except ClientError as err:
            print(f"[WARN] A cadeia parou em {role} ({_code(err)}); daqui para a frente, as roles podem aparecer no ID.6")
            return
        role_session_client(creds, region).list_account_aliases()
        print(f"[OK] {role} usada uma vez (cadeia de trust)")
        sts = role_session_client(creds, region, "sts")
    print("[OK] Cadeia completa: " + " -> ".join(TRUST_CHAIN))


def saruman_ally(c, account, override=None):
    """A conta em que o Saruman confia: a do --saruman-account ou a de gerenciamento da organização.
    Nunca uma conta inventada ou de terceiros. Vazio: ele só confia na própria conta."""
    if override:
        return override
    try:
        management = c["organizations"].describe_organization()["Organization"]["MasterAccountId"]
    except ClientError as err:
        print(f"[INFO] Sem organização visível ({_code(err)}): o Saruman só confia na própria conta e passa no ID.8")
        return ""
    if management == account:
        print("[INFO] Esta é a conta de gerenciamento: o Saruman só confia nela mesma e passa no ID.8")
        return ""
    return management


def create(c, account, region, use_roles=True, ally=None):
    save_password_policy(c["iam"])
    with open(TEMPLATE, "r", encoding="utf-8") as f:
        body = f.read()
    try:
        if describe_stack(c["cloudformation"]) is None:
            ally = saruman_ally(c, account, ally)
            if ally:
                print(f"[INFO] O Saruman vai confiar na conta {ally}, da sua organização, sem sts:ExternalId (ID.8)")
        c["cloudformation"].create_stack(StackName=STACK, TemplateBody=body, Capabilities=["CAPABILITY_NAMED_IAM"],
                                         Parameters=[{"ParameterKey": "SarumanAllyAccount", "ParameterValue": ally or ""}],
                                         Tags=[{"Key": "id-lab", "Value": "true"}, {"Key": "Environment", "Value": "lab"}])
        c["cloudformation"].get_waiter("stack_create_complete").wait(StackName=STACK)
        print(f"[OK] Stack {STACK} criada: {len(LAB_ROLES)} roles e {len(LAB_USERS)} usuários")
        print("     ID.3 aragorn, isildur, denethor · ID.5 frodo, gimli, eowyn · ID.6 gollum, shelob, radagast")
        print("     ID.7 pippin + cadeia · ID.8 saruman · EXCEPTION gandalf, galadriel")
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
        print(f"  {role:<17} boundary={boundary:<26} último uso={last}{quarantine}")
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
    parser.add_argument("--saruman-account", default=None,
                        help="Conta da SUA organização em que o Saruman confia (padrão: a de gerenciamento)")
    parser.add_argument("--yes", action="store_true", help="Não pede a confirmação LAB (para automação)")
    args = parser.parse_args()

    if args.saruman_account and not (args.saruman_account.isdigit() and len(args.saruman_account) == 12):
        parser.error("--saruman-account precisa ser um número de conta com 12 dígitos")
    sess = session(args.profile, args.region)
    c = {svc: client(sess, svc) for svc in ("cloudformation", "iam", "sts", "config", "organizations")}
    account = c["sts"].get_caller_identity()["Account"]
    if args.list:
        show(c, args.region)
    elif args.destroy:
        destroy(c, account, args.region)
    else:
        if not args.yes:
            print("Isto cria identidades INSEGURAS de propósito (algumas com AdministratorAccess na política,")
            print("limitadas pelo boundary do lab, e uma trust policy para outra conta da sua organização).")
            print("Use SOMENTE numa conta de testes.")
            if input("Digite LAB para confirmar: ").strip() != "LAB":
                raise SystemExit("[CANCELADO] Nada foi criado.")
        create(c, account, args.region, use_roles=not args.no_warm_up, ally=args.saruman_account)


if __name__ == "__main__":
    main()
