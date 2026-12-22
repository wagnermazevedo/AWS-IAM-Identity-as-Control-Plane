"""Testes offline do 99_iam_lab_setup.py: cria, mostra e desfaz sem conta AWS."""

import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import maskstate  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402
from fakes import (ACCOUNT, ARAGORN, DENETHOR, GALADRIEL, GANDALF, GOLLUM, GRIMA, ISILDUR, MANAGEMENT, PIPPIN,  # noqa: E402
                   PROD_ROLE, RADAGAST, SARUMAN, SHELOB, THEODEN, World)
from recorder import Recorder  # noqa: E402
from test_control_plane import DENY_ALL, MODULE_BOUNDARY, Runner  # noqa: E402

import yaml  # noqa: E402


def not_found():
    return ClientError({"Error": {"Code": "ValidationError", "Message": "Stack with id x does not exist"}}, "DescribeStacks")


class Lab:
    def __init__(self, world, stack_exists=False):
        self.world = world
        self.cfn = Recorder("cloudformation",
                            responses={"describe_stacks": {"Stacks": [{"StackName": "id-control-plane-lab", "StackStatus": "CREATE_COMPLETE",
                                                                       "CreationTime": "2026-11-01T00:00:00Z"}]}},
                            errors={} if stack_exists else {"describe_stacks": not_found()})
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, ".id-lab-password-policy.json")
        self.console = ""
        self.warmed = []

    def client(self, sess, service):
        return self.cfn if service == "cloudformation" else self.world.client(sess, service)

    def run(self, *args):
        screen = io.StringIO()
        warmed = self.warmed

        class _RoleIAM:
            def list_account_aliases(self):
                warmed.append(True)
                return {"AccountAliases": []}

        with maskstate.isolated(), mock.patch.object(sys, "stdout", screen), mock.patch.object(sys, "stderr", screen), \
             mock.patch("lib.aws.client", side_effect=self.client), mock.patch("lib.aws.session", return_value=None), \
             mock.patch.object(sys, "argv", ["99_iam_lab_setup.py", "--region", "us-east-1", *args]):
            g = runpy.run_path(os.path.join(REPO, "scripts", "99_iam_lab_setup.py"), run_name="not_main")
            g["main"].__globals__["PASSWORD_STATE"] = self.state
            world = self.world
            g["main"].__globals__["role_session_client"] = \
                lambda creds, region, service="iam": world.client(None, "sts") if service == "sts" else _RoleIAM()
            try:
                g["main"]()
            finally:
                self.console = screen.getvalue()


class LabSetup(unittest.TestCase):
    def test_template_is_safe_and_tagged(self):
        class Loader(yaml.SafeLoader):
            pass
        for tag in ("!Ref", "!Sub", "!GetAtt"):
            Loader.add_constructor(tag, lambda loader, node: loader.construct_scalar(node))
        for tag in ("!If", "!Not", "!Equals"):
            Loader.add_constructor(tag, lambda loader, node: loader.construct_sequence(node, deep=True))
        with open(os.path.join(REPO, "lab_insecure", "identity-lab.yaml"), encoding="utf-8") as f:
            tpl = yaml.load(f, Loader=Loader)
        identities = {k: v for k, v in tpl["Resources"].items() if v["Type"] in ("AWS::IAM::Role", "AWS::IAM::User")}
        names = sorted(v["Properties"].get("RoleName") or v["Properties"].get("UserName") for v in identities.values())
        self.assertEqual(names, sorted([ARAGORN, ISILDUR, DENETHOR, SARUMAN, GRIMA, THEODEN, GOLLUM, SHELOB, RADAGAST,
                                        PIPPIN, GANDALF, GALADRIEL, "id-lab-frodo", "id-lab-gimli", "id-lab-eowyn"]))
        own_root = "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"
        for logical, res in identities.items():
            props = res["Properties"]
            self.assertIn({"Key": "id-lab", "Value": "true"}, props["Tags"])
            self.assertNotIn("LoginProfile", props)   # sem senha de console
            for stmt in (props.get("AssumeRolePolicyDocument") or {}).get("Statement", []):
                principal = stmt["Principal"]["AWS"]
                self.assertNotIn("*", str(principal))
                if logical == "Saruman":
                    # Só a própria conta, mais a conta da organização que o 99 passa (nunca escrita no template).
                    self.assertEqual(principal, ["HasAlly", [own_root, "arn:${AWS::Partition}:iam::${SarumanAllyAccount}:root"], own_root])
                elif logical in ("Theoden", "Denethor"):
                    self.assertIn(principal, ("Grima.Arn", "Theoden.Arn"))   # o elo anterior da cadeia
                else:
                    self.assertEqual(principal, own_root)
        self.assertNotIn("AWS::IAM::AccessKey", {v["Type"] for v in tpl["Resources"].values()})
        without_boundary = sorted(v["Properties"].get("RoleName") or v["Properties"].get("UserName")
                                  for v in identities.values() if "PermissionsBoundary" not in v["Properties"])
        self.assertEqual(without_boundary, sorted([PIPPIN, SARUMAN, GRIMA, THEODEN]))
        for logical in ("Saruman", "Grima", "Theoden"):   # sem boundary: só leem e assumem o próximo elo
            props = tpl["Resources"][logical]["Properties"]
            self.assertEqual(props["ManagedPolicyArns"], ["arn:${AWS::Partition}:iam::aws:policy/job-function/ViewOnlyAccess"])
            stmts = props["Policies"][0]["PolicyDocument"]["Statement"]
            self.assertEqual([(st["Action"], st["Resource"].rsplit("/", 1)[-1]) for st in stmts],
                             [("sts:AssumeRole", {"Saruman": GRIMA, "Grima": THEODEN, "Theoden": DENETHOR}[logical])])
        admins = [v["Properties"]["RoleName"] for v in identities.values()
                  if any("AdministratorAccess" in a for a in v["Properties"].get("ManagedPolicyArns", []))]
        for res in identities.values():
            if res["Properties"].get("RoleName") in admins:
                self.assertIn("PermissionsBoundary", res["Properties"])   # admin no lab sempre com o boundary

    def test_create_saves_password_policy_and_warms_up_all_but_gollum(self):
        world = World()
        lab = Lab(world)
        lab.run("--yes")
        create = [p for s, n, p in lab.cfn.calls if n == "create_stack"][0]
        self.assertEqual(create["StackName"], "id-control-plane-lab")
        self.assertEqual(create["Capabilities"], ["CAPABILITY_NAMED_IAM"])
        with open(lab.state, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["policy"]["MinimumPasswordLength"], 8)
        self.assertEqual(create["Parameters"], [{"ParameterKey": "SarumanAllyAccount", "ParameterValue": MANAGEMENT}])
        assumed = [p["RoleArn"].rsplit("/", 1)[-1] for s, n, p in world.calls if n == "assume_role"]
        self.assertEqual(assumed, [ARAGORN, ISILDUR, PIPPIN, GANDALF, GALADRIEL, SARUMAN, GRIMA, THEODEN, DENETHOR])
        self.assertEqual(len(lab.warmed), 9)
        for idle in (GOLLUM, SHELOB, RADAGAST):
            self.assertNotIn(idle, assumed)
        self.assertIn("saruman -> id-lab-grima -> id-lab-theoden -> id-lab-denethor", lab.console)

    def test_saruman_account_override_and_validation(self):
        world = World()
        lab = Lab(world)
        lab.run("--yes", "--no-warm-up", "--saruman-account", "444455556666")
        create = [p for s, n, p in lab.cfn.calls if n == "create_stack"][0]
        self.assertEqual(create["Parameters"][0]["ParameterValue"], "444455556666")
        with self.assertRaises(SystemExit):
            Lab(World()).run("--yes", "--saruman-account", "123")

    def test_second_create_keeps_the_original_password_policy(self):
        world = World()
        lab = Lab(world)
        lab.run("--yes", "--no-warm-up")
        world.password_policy = {"MinimumPasswordLength": 14}
        lab.run("--yes", "--no-warm-up")
        with open(lab.state, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["policy"]["MinimumPasswordLength"], 8)

    def test_destroy_undoes_remediate_and_restores_password_policy(self):
        world = World()
        lab = Lab(world)
        lab.run("--yes", "--no-warm-up")
        Runner(world).cycle("apply")
        self.assertIn(DENY_ALL, world.roles[GOLLUM]["attached"])
        lab.cfn.errors = {}
        lab.run("--destroy")
        self.assertNotIn(DENY_ALL, world.roles[GOLLUM]["attached"])
        self.assertNotIn("quarantined-by", world.roles[GOLLUM]["tags"])
        self.assertIsNone(world.roles[PIPPIN]["boundary"])
        self.assertIn(("cloudformation", "delete_stack", {"StackName": "id-control-plane-lab"}), lab.cfn.calls)
        self.assertNotIn(MODULE_BOUNDARY, world.policies)
        self.assertEqual(world.password_policy["MinimumPasswordLength"], 8)
        self.assertFalse(os.path.exists(lab.state))
        self.assertTrue(any(a["name"] == "id-control-plane-analyzer" for a in world.analyzers))  # o analyzer fica
        self.assertIn("delete-analyzer", lab.console)
        # As regras do Config criadas pelo ID.11 saem; as do Control Tower e do Security Hub ficam.
        self.assertFalse([n for n in world.config_rules if n.startswith("id-control-plane-")])
        self.assertIn("AWSControlTower_AWS-GR_IAM_USER_MFA_ENABLED", world.config_rules)
        self.assertIn("securityhub-iam-root-access-key-check", world.config_rules)

    def test_destroy_keeps_boundary_used_outside_the_lab_and_foreign_roles(self):
        world = World()
        lab = Lab(world)
        lab.run("--yes", "--no-warm-up")
        Runner(world).cycle("apply")
        world.roles[PROD_ROLE]["boundary"] = MODULE_BOUNDARY      # alguém usou o boundary em produção
        world.roles[ARAGORN]["tags"]["id-lab"] = "false"
        lab.cfn.errors = {}
        lab.run("--destroy")
        self.assertIn(MODULE_BOUNDARY, world.policies)
        self.assertIn("ainda é usado fora do laboratório", lab.console)
        self.assertIn("não foi tocada", lab.console)

    def test_destroy_removes_password_policy_when_account_had_none(self):
        world = World()
        world.password_policy = None
        lab = Lab(world)
        lab.run("--yes", "--no-warm-up")
        Runner(world).cycle("apply")
        self.assertIsNotNone(world.password_policy)
        lab.run("--destroy")
        self.assertIsNone(world.password_policy)

    def test_create_asks_for_confirmation(self):
        world = World()
        lab = Lab(world)
        with mock.patch("builtins.input", return_value="nao"):
            with self.assertRaises(SystemExit):
                lab.run()
        self.assertFalse([n for s, n, p in lab.cfn.calls if n == "create_stack"])
        with mock.patch("builtins.input", return_value="LAB"):
            lab.run("--no-warm-up")
        self.assertTrue([n for s, n, p in lab.cfn.calls if n == "create_stack"])

    def test_list_changes_nothing(self):
        world = World()
        lab = Lab(world, stack_exists=True)
        lab.run("--list")
        self.assertEqual(world.writes(), [])
        self.assertFalse([n for s, n, p in lab.cfn.calls if n != "describe_stacks"])
        self.assertIn(PIPPIN, lab.console)
        self.assertNotIn(ACCOUNT, lab.console)


if __name__ == "__main__":
    unittest.main()
