"""Testes offline do ciclo scan -> plan -> remediate.

Rodar: python3 -m unittest discover -s tests -v
"""

import glob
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

from fakes import (ACCOUNT, EAGLES, ELROND, ARAGORN, CT_ROLE, BILBO, GOLLUM, GANDALF, FRODO, PIPPIN, PROD_ROLE, PROD_USER,  # noqa: E402
                   PS_ADMIN, PS_CT, SARUMAN, SAURON, World)
from lib import policies  # noqa: E402
from lib.io import load_yaml, write_yaml  # noqa: E402
import maskstate  # noqa: E402

RULES = os.path.join(REPO, "config", "identity_map.yaml")
MODULE_BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/id-control-plane-boundary"
DENY_ALL = "arn:aws:iam::aws:policy/AWSDenyAll"


class Runner:
    def __init__(self, world, rules=RULES, env=None):
        self.world = world
        self.rules = rules
        self.env = env or {}
        self.extra = []
        self.tmp = tempfile.mkdtemp()
        self.console = ""

    def _run(self, script, *args):
        screen = io.StringIO()
        with maskstate.isolated(self.env), \
             mock.patch.object(sys, "stdout", screen), mock.patch.object(sys, "stderr", screen), \
             mock.patch("lib.aws.client", side_effect=self.world.client), \
             mock.patch("lib.aws.session", return_value=None), \
             mock.patch.object(sys, "argv", [script, *args, *self.extra]):
            try:
                runpy.run_path(os.path.join(REPO, "scripts", script), run_name="__main__")
            except SystemExit as exc:
                return exc.code
            finally:
                self.console = screen.getvalue()
        return 0

    def _latest(self, pattern):
        return max(glob.glob(pattern), key=os.path.getmtime)

    def scan(self):
        out = os.path.join(self.tmp, "outputs")
        code = self._run("00_iam_scan.py", "--region", "us-east-1", "--output-dir", out, "--rules", self.rules)
        assert code == 0, (code, self.console)
        path = self._latest(os.path.join(out, "*", "identity_scan_export.yaml"))
        return path, load_yaml(path)

    def plan(self, scan_yaml):
        path = os.path.join(self.tmp, "remediation_plan.yaml")
        code = self._run("01_iam_plan.py", "--input-yaml", scan_yaml, "--rules", self.rules, "--output-yaml", path)
        assert code == 0, (code, self.console)
        return path, load_yaml(path)

    def remediate(self, plan_path, mode):
        out = os.path.join(self.tmp, "rem")
        code = self._run("02_iam_remediate.py", "--region", "us-east-1", "--yaml", plan_path, "--mode", mode, "--output-dir", out)
        with open(self._latest(os.path.join(out, "*", "identity_remediation_results.json")), encoding="utf-8") as f:
            return code, json.load(f)

    def cycle(self, mode="apply"):
        scan_path, _ = self.scan()
        plan_path, plan = self.plan(scan_path)
        code, results = self.remediate(plan_path, mode)
        return plan, code, results


def find(items, control, name=None):
    return [i for i in items if i["control"] == control
            and (name is None or name in ((i["resource"] or {}).get("name"), (i["resource"] or {}).get("id")))]


def one(items, control, name=None):
    found = find(items, control, name)
    assert len(found) == 1, (control, name, found)
    return found[0]


def rules_with(tmp, **overrides):
    """Cópia do mapa com parâmetros trocados, ex.: rules_with(tmp, **{"ID.6": {"unused_days": 0}})."""
    import shutil
    dst = os.path.join(tmp, "config")
    shutil.copytree(os.path.join(REPO, "config"), dst)
    shutil.copytree(os.path.join(REPO, "policies"), os.path.join(tmp, "policies"))
    for control, params in overrides.items():
        path = os.path.join(dst, "controls", f"{control}.yaml")
        doc = load_yaml(path)
        doc.setdefault("params", {}).update(params)
        write_yaml(path, doc)
    return os.path.join(dst, "identity_map.yaml")


class FullCycle(unittest.TestCase):
    def test_scan_flags_the_lab_and_is_read_only(self):
        world = World()
        _, scan = Runner(world).scan()
        items = scan["spec"]["items"]
        self.assertEqual(world.writes(), [])
        self.assertEqual(one(items, "ID.1")["status"], "FAIL")   # só existe o de acesso não utilizado
        self.assertEqual(one(items, "ID.2")["status"], "FAIL")
        self.assertEqual(one(items, "ID.3", ARAGORN)["status"], "FAIL")
        self.assertEqual(one(items, "ID.3", PIPPIN)["status"], "PASS")
        self.assertEqual(one(items, "ID.4", BILBO)["verified_state"]["reason"], "CONSOLE_WITHOUT_MFA")
        self.assertEqual(one(items, "ID.4", FRODO)["status"], "PASS")
        self.assertEqual(one(items, "ID.5", FRODO)["status"], "FAIL")
        self.assertEqual(one(items, "ID.5", BILBO)["status"], "PASS")   # o Bilbo recebe pelo grupo
        self.assertEqual(one(items, "ID.6", GOLLUM)["verified_state"]["reason"], "NEVER_USED")
        self.assertEqual(one(items, "ID.6", ARAGORN)["status"], "PASS")
        self.assertEqual(one(items, "ID.7", PIPPIN)["status"], "FAIL")
        self.assertEqual(one(items, "ID.7", ARAGORN)["status"], "PASS")
        self.assertEqual(one(items, "ID.8", SARUMAN)["verified_state"]["reason"], "EXTERNAL_WITHOUT_EXTERNAL_ID")
        self.assertEqual(one(items, "ID.8", ARAGORN)["status"], "PASS")

    def test_production_and_aws_managed_identities_are_out_of_scope(self):
        world = World()
        _, scan = Runner(world).scan()
        names = {(i["resource"] or {}).get("name") for i in scan["spec"]["items"]}
        for outside in (PROD_ROLE, PROD_USER, CT_ROLE, "AWSServiceRoleForSupport"):
            self.assertNotIn(outside, names)
        scope = scan["metadata"]["scope"]
        self.assertEqual(scope["outOfScope"]["role"], 2)   # prod-app-role e AWSControlTowerExecution (a service-linked nem conta)
        self.assertEqual(scope["outOfScope"]["user"], 1)
        # Nem o get_role de identidade de produção é chamado.
        self.assertFalse([p for s, n, p in world.calls if n == "get_role" and p["RoleName"] in (PROD_ROLE, CT_ROLE)])

    def test_permission_sets_are_reported_and_control_tower_ones_stay_manual(self):
        runner = Runner(World())
        scan_path, scan = runner.scan()
        items = scan["spec"]["items"]
        self.assertEqual(one(items, "ID.3", "PlatformAdmins")["status"], "FAIL")
        self.assertEqual(one(items, "ID.3", "ReadOnly")["status"], "PASS")
        ct = one(items, "ID.3", "AWSAdministratorAccess")
        self.assertTrue(ct["verified_state"]["controlTowerDefault"])
        _, plan = runner.plan(scan_path)
        ct_plan = one(plan["spec"]["items"], "ID.3", PS_CT)
        self.assertEqual(ct_plan["decision"]["type"], "MANUAL")
        self.assertIn("Control Tower", ct_plan["decision"]["reason"])
        self.assertEqual(one(plan["spec"]["items"], "ID.3", PS_ADMIN)["decision"]["type"], "MANUAL")

    def test_no_identity_center_is_not_an_error(self):
        for sso in (None, "denied"):
            world = World()
            world.sso = sso
            _, scan = Runner(world).scan()
            self.assertFalse(find(scan["spec"]["items"], "ID.3", "PlatformAdmins"))
            self.assertFalse([i for i in scan["spec"]["items"] if i["status"] == "ERROR"])

    def test_plan_decisions(self):
        runner = Runner(World())
        scan_path, _ = runner.scan()
        _, plan = runner.plan(scan_path)
        items = plan["spec"]["items"]
        self.assertEqual(one(items, "ID.1")["decision"]["type"], "AUTO")
        self.assertEqual(one(items, "ID.2")["decision"]["type"], "AUTO")
        self.assertEqual(one(items, "ID.6", GOLLUM)["decision"]["type"], "AUTO")
        self.assertEqual(one(items, "ID.7", PIPPIN)["decision"]["type"], "AUTO")
        for control, name in (("ID.3", ARAGORN), ("ID.4", BILBO), ("ID.5", FRODO), ("ID.8", SARUMAN)):
            self.assertEqual(one(items, control, name)["decision"]["type"], "MANUAL", control)
        gandalf = one(items, "ID.3", GANDALF)
        self.assertEqual(gandalf["decision"]["type"], "EXCEPTION")
        self.assertIn("identity-team", gandalf["decision"]["reason"])
        self.assertEqual(one(items, "ID.7", PIPPIN)["expected_state"]["boundary"], "id-control-plane-boundary")
        self.assertEqual(items[0]["decision"]["type"], "AUTO")   # AUTO primeiro

    def test_exception_without_owner_goes_manual(self):
        world = World()
        del world.roles[GANDALF]["tags"]["exception-owner"]
        runner = Runner(world)
        _, plan = runner.plan(runner.scan()[0])
        self.assertEqual(one(plan["spec"]["items"], "ID.3", GANDALF)["decision"]["type"], "MANUAL")

    def test_dry_run_changes_nothing(self):
        world = World()
        before = world.snapshot()
        _, code, results = Runner(world).cycle("dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(world.writes(), [])
        self.assertEqual(world.snapshot(), before)
        messages = [r["message"] for r in results["spec"]["results"] if r["decision"] == "AUTO"]
        self.assertTrue(all(m.startswith("DRY_RUN") for m in messages), messages)
        self.assertTrue(any("criaria antes a policy id-control-plane-boundary" in m for m in messages))

    def test_apply_then_rescan_passes(self):
        world = World()
        runner = Runner(world)
        _, code, results = runner.cycle("apply")
        self.assertEqual(code, 0, results)
        auto = [r for r in results["spec"]["results"] if r["decision"] == "AUTO"]
        self.assertTrue(auto and all(r["ok"] and "VERIFIED" in r["message"] for r in auto), auto)
        # O que mudou de fato
        self.assertIn(DENY_ALL, world.roles[GOLLUM]["attached"])
        self.assertEqual(world.roles[GOLLUM]["tags"]["quarantined-by"], "aws-iam-identity-control-plane")
        self.assertEqual(world.roles[PIPPIN]["boundary"], MODULE_BOUNDARY)
        self.assertEqual(world.policies[MODULE_BOUNDARY]["tags"]["ManagedBy"], "aws-iam-identity-control-plane")
        self.assertEqual(world.password_policy["MinimumPasswordLength"], 14)
        self.assertTrue(any(a["name"] == "id-control-plane-analyzer" and a["type"] == "ACCOUNT" for a in world.analyzers))
        # O que nunca muda: admin, usuários, trust policy, produção, exceção
        self.assertIn("arn:aws:iam::aws:policy/AdministratorAccess", world.roles[ARAGORN]["attached"])
        self.assertNotIn(DENY_ALL, world.roles[PROD_ROLE]["attached"])
        self.assertIsNone(world.roles[PROD_ROLE]["boundary"])
        self.assertNotIn(DENY_ALL, world.roles[GANDALF]["attached"])
        self.assertFalse([n for s, n, p in world.calls if n.startswith("delete_")])
        # Rescan: tudo que era AUTO agora passa
        _, scan = runner.scan()
        items = scan["spec"]["items"]
        for control, name in (("ID.1", None), ("ID.2", None), ("ID.6", GOLLUM), ("ID.7", PIPPIN)):
            self.assertEqual(one(items, control, name)["status"], "PASS", control)
        self.assertEqual(one(items, "ID.6", GOLLUM)["verified_state"]["reason"], "QUARANTINED")
        # Segunda rodada: nada para fazer
        _, code, again = runner.cycle("apply")
        self.assertEqual([r for r in again["spec"]["results"] if r["decision"] == "AUTO"], [])

    def test_unused_days_zero_catches_every_never_used_lab_role(self):
        world = World()
        world.roles[PIPPIN]["last_used"] = None
        world.roles[PIPPIN]["created"] = world.roles[ARAGORN]["created"]
        runner = Runner(world, rules=rules_with(tempfile.mkdtemp(), **{"ID.6": {"unused_days": 0}}))
        _, scan = runner.scan()
        items = scan["spec"]["items"]
        self.assertEqual(one(items, "ID.6", PIPPIN)["status"], "FAIL")
        self.assertEqual(one(items, "ID.6", ARAGORN)["status"], "PASS")   # usada hoje: precisa de 1 dia parada

    def test_password_policy_never_gets_weaker(self):
        world = World()
        world.password_policy.update(MinimumPasswordLength=20, PasswordReusePrevention=24, MaxPasswordAge=30,
                                     RequireSymbols=False)
        Runner(world).cycle("apply")
        self.assertEqual(world.password_policy["MinimumPasswordLength"], 20)
        self.assertEqual(world.password_policy["MaxPasswordAge"], 30)
        self.assertTrue(world.password_policy["RequireSymbols"])

    def test_refuses_boundary_name_owned_by_someone_else(self):
        world = World()
        world.policies[MODULE_BOUNDARY] = {"doc": {"Version": "2012-10-17", "Statement": []}, "tags": {"Owner": "other-team"}}
        _, code, results = Runner(world).cycle("apply")
        self.assertEqual(code, 2)
        pippin = [r for r in results["spec"]["results"] if r["control"] == "ID.7"][0]
        self.assertIn("REFUSED", pippin["message"])
        self.assertIsNone(world.roles[PIPPIN]["boundary"])

    def test_role_that_left_the_scope_or_got_an_exception_is_not_touched(self):
        for change in ({"id-lab": "false"}, {"id-exception": "migração", "exception-owner": "x"}):
            world = World()
            runner = Runner(world)
            plan_path, _ = runner.plan(runner.scan()[0])
            world.roles[GOLLUM]["tags"].update(change)
            code, results = runner.remediate(plan_path, "apply")
            gollum = [r for r in results["spec"]["results"] if r["control"] == "ID.6"][0]
            self.assertIn("REFUSED", gollum["message"])
            self.assertNotIn(DENY_ALL, world.roles[GOLLUM]["attached"])

    def test_protected_roles_are_never_quarantined_even_with_mode_all(self):
        world = World()
        tmp = tempfile.mkdtemp()
        rules = rules_with(tmp)
        doc = load_yaml(rules)
        doc["targets"] = {"mode": "all"}
        write_yaml(rules, doc)
        runner = Runner(world, rules=rules)
        _, scan = runner.scan()
        self.assertEqual(one(scan["spec"]["items"], "ID.6", CT_ROLE)["status"], "NOT_APPLICABLE")
        self.assertEqual(one(scan["spec"]["items"], "ID.6", PROD_ROLE)["status"], "FAIL")
        self.assertFalse(find(scan["spec"]["items"], "ID.6", "AWSServiceRoleForSupport"))

    def test_remediate_refuses_plan_from_another_account_or_region(self):
        runner = Runner(World())
        plan_path, plan = runner.plan(runner.scan()[0])
        plan["metadata"]["callerAccountId"] = "111122223333"
        write_yaml(plan_path, plan)
        self.assertIn("outra conta", str(runner._run("02_iam_remediate.py", "--region", "us-east-1", "--yaml", plan_path)))
        self.assertNotEqual(runner._run("02_iam_remediate.py", "--region", "sa-east-1", "--yaml", plan_path), 0)

    def test_lab_use_cases_and_trust_chain(self):
        from fakes import DENETHOR, EOWYN, GALADRIEL, GIMLI, GRIMA, ISILDUR, RADAGAST, SHELOB, THEODEN
        _, scan = Runner(World()).scan()
        items = scan["spec"]["items"]
        fails = lambda control: sorted(i["resource"]["name"] for i in find(items, control)  # noqa: E731
                                       if i["status"] == "FAIL" and (i["resource"] or {}).get("name", "").startswith("id-lab-"))
        self.assertEqual(fails("ID.3"), sorted([ARAGORN, ISILDUR, DENETHOR, GANDALF, GALADRIEL]))
        self.assertEqual(fails("ID.5"), sorted([FRODO, GIMLI, EOWYN]))
        self.assertEqual(fails("ID.6"), sorted([GOLLUM, SHELOB, RADAGAST]))
        self.assertEqual(fails("ID.7"), sorted([PIPPIN, SARUMAN, GRIMA, THEODEN]))
        self.assertIn(SARUMAN, fails("ID.8"))
        self.assertNotIn(SARUMAN, fails("ID.9"))   # o aliado é da própria organização
        for link in (GRIMA, THEODEN, DENETHOR):    # trust na própria conta ou num elo da cadeia: o ID.8 não vê
            self.assertEqual(one(items, "ID.8", link)["status"], "PASS")

    def test_boundary_check_script_shows_the_bridge(self):
        world = World()
        runner = Runner(world)
        runner._run("03_iam_boundary_check.py", "--region", "us-east-1", "--role", PIPPIN)
        self.assertRegex(runner.console, r"iam:CreateUser\s+PASSA")
        runner.cycle("apply")
        runner._run("03_iam_boundary_check.py", "--region", "us-east-1", "--role", PIPPIN)
        self.assertRegex(runner.console, r"iam:CreateUser\s+NÃO PASSA")
        self.assertIn("id-control-plane-boundary", runner.console)


class Policies(unittest.TestCase):
    def test_admin_detection(self):
        self.assertTrue(policies.is_admin_document({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}))
        self.assertTrue(policies.is_admin_document('{"Statement": [{"Effect": "Allow", "Action": ["*:*"], "Resource": ["*"]}]}'))
        self.assertFalse(policies.is_admin_document({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))
        self.assertFalse(policies.is_admin_document({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                                                                     "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}))
        self.assertTrue(policies.is_admin_policy_arn("arn:aws:iam::aws:policy/AdministratorAccess"))
        self.assertFalse(policies.is_admin_policy_arn(f"arn:aws:iam::{ACCOUNT}:policy/AdministratorAccess"))

    def test_trust_rules(self):
        own = ACCOUNT
        self.assertEqual(policies.risky_trust({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}, own)[0]["reason"],
                         "PRINCIPAL_STAR")
        self.assertEqual(policies.risky_trust({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                                                              "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-x"}}}]}, own), [])
        external = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}
        self.assertEqual(len(policies.risky_trust({"Statement": [external]}, own)), 1)
        external["Condition"] = {"StringEquals": {"sts:ExternalId": "abc"}}
        self.assertEqual(policies.risky_trust({"Statement": [external]}, own), [])
        self.assertEqual(policies.risky_trust({"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                              "Action": "sts:AssumeRole"}]}, own), [])
        self.assertEqual(policies.risky_trust({"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{own}:root"},
                                                              "Action": "sts:AssumeRole"}]}, own), [])

    def test_boundary_blocks_escalation_and_evidence_erasure(self):
        self.assertEqual(policies.denied_by_boundary(["iam:CreateUser", "s3:GetObject", "organizations:LeaveOrganization",
                                                      "cloudtrail:StopLogging"]),
                         ["iam:CreateUser", "organizations:LeaveOrganization", "cloudtrail:StopLogging"])


class ControlFiles(unittest.TestCase):
    def test_repo_map_loads_every_control_file(self):
        from lib.rules import load_rules
        doc = load_rules(RULES)
        self.assertEqual(sorted(doc["controls"], key=lambda c: (c.split(".")[0] != "ID", int(c.split(".")[1]))), [f"ID.{n}" for n in range(1, 13)] + [f"POL.{n}" for n in range(1, 5)])
        self.assertEqual(doc["targets"], {"mode": "tagged", "tag": {"id-lab": "true"}})
        from remediate import REGISTRY
        for cid, rule in doc["controls"].items():
            if rule["decision"] == "AUTO":
                self.assertIn(rule["action"], REGISTRY, cid)

    def test_recording_value_is_not_committed(self):
        doc = load_yaml(os.path.join(REPO, "config", "controls", "ID.6.yaml"))
        self.assertEqual(doc["params"]["unused_days"], 90)

    def test_new_control_without_check_is_reported(self):
        tmp = tempfile.mkdtemp()
        rules = rules_with(tmp)
        write_yaml(os.path.join(tmp, "config", "controls", "ID.13.yaml"),
                   {"id": "ID.13", "title": "Usuário sem login há 90 dias", "decision": "MANUAL", "reason": "desafio"})
        runner = Runner(World(), rules=rules)
        _, scan = runner.scan()
        self.assertEqual(one(scan["spec"]["items"], "ID.13")["verified_state"]["reason"], "NO_CHECK")

    def test_bad_map_gives_friendly_error(self):
        tmp = tempfile.mkdtemp()
        rules = rules_with(tmp)
        doc = load_yaml(rules)
        doc["targets"] = {"mode": "tagged", "tag": {}}
        write_yaml(rules, doc)
        runner = Runner(World(), rules=rules)
        code = runner._run("00_iam_scan.py", "--region", "us-east-1", "--rules", rules, "--output-dir", tmp)
        self.assertIn("Mapa de identidade inválido", str(code))


class TrustAndGuardrails(unittest.TestCase):
    """ID.9 a ID.12: confiança fora da organização, Access Analyzer, Config e Control Tower."""

    def test_trust_outside_org(self):
        _, scan = Runner(World()).scan()
        items = scan["spec"]["items"]
        self.assertEqual(one(items, "ID.9", SAURON)["verified_state"]["reason"], "TRUSTS_OUTSIDE_ORG")
        self.assertEqual(one(items, "ID.9", ELROND)["status"], "PASS")   # parceiro dentro da organização
        self.assertEqual(one(items, "ID.9", ARAGORN)["status"], "PASS")

    def test_trusted_accounts_param_and_unknown_org(self):
        from fakes import OUTSIDER
        tmp = tempfile.mkdtemp()
        runner = Runner(World(), rules=rules_with(tmp, **{"ID.9": {"trusted_accounts": [OUTSIDER]}}))
        _, scan = runner.scan()
        self.assertEqual(one(scan["spec"]["items"], "ID.9", SAURON)["status"], "PASS")
        world = World()
        world.org_visible = False
        _, scan = Runner(world).scan()
        saruman = one(scan["spec"]["items"], "ID.9", SAURON)
        self.assertEqual(saruman["verified_state"]["reason"], "ORG_ACCOUNTS_UNKNOWN")
        self.assertNotEqual(saruman["status"], "ERROR")

    def test_external_access_findings_show_up_after_analyzer_exists(self):
        world = World()
        runner = Runner(world)
        _, scan = runner.scan()
        self.assertEqual(one(scan["spec"]["items"], "ID.10")["status"], "NOT_APPLICABLE")
        runner.cycle("apply")   # o ID.1 cria o analyzer de acesso externo
        _, scan = runner.scan()
        item = one(scan["spec"]["items"], "ID.10")
        self.assertEqual(item["verified_state"]["reason"], "EXTERNAL_ACCESS_FOUND")
        _, plan = runner.plan(runner.scan()[0])
        self.assertEqual(one(plan["spec"]["items"], "ID.10")["decision"]["type"], "MANUAL")

    def test_config_rules_are_created_tagged_and_verified(self):
        world = World()
        runner = Runner(world)
        _, scan = runner.scan()
        missing = one(scan["spec"]["items"], "ID.11")["verified_state"]["missing"]
        self.assertIn("IAM_USER_NO_POLICIES_CHECK", missing)
        self.assertNotIn("IAM_USER_MFA_ENABLED", missing)   # o Control Tower já tem essa
        _, code, results = runner.cycle("apply")
        rule = one([dict(r, resource=r.get("resource")) for r in results["spec"]["results"]], "ID.11")
        self.assertTrue(rule["ok"] and "VERIFIED" in rule["message"], rule)
        created = {n: r for n, r in world.config_rules.items() if n.startswith("id-control-plane-")}
        self.assertEqual(len(created), len(missing))
        self.assertTrue(all(r["tags"]["ManagedBy"] == "aws-iam-identity-control-plane" for r in created.values()))
        self.assertEqual(one(runner.scan()[1]["spec"]["items"], "ID.11")["status"], "PASS")

    def test_without_recorder_or_control_tower_is_not_applicable(self):
        world = World()
        world.config_recorder = False
        world.control_tower = False
        _, scan = Runner(world).scan()
        items = scan["spec"]["items"]
        self.assertEqual(one(items, "ID.11")["status"], "NOT_APPLICABLE")
        self.assertEqual(one(items, "ID.12")["status"], "NOT_APPLICABLE")

    def test_control_tower_gaps_come_with_commands_and_stay_manual(self):
        world = World()
        runner = Runner(world)
        scan_path, scan = runner.scan()
        state = one(scan["spec"]["items"], "ID.12")["verified_state"]
        self.assertEqual(state["reason"], "MISSING_CONTROL_TOWER_CONTROLS")
        self.assertTrue(state["howToEnable"] and all(c.startswith("aws controltower enable-control") for c in state["howToEnable"]))
        _, plan = runner.plan(scan_path)
        self.assertEqual(one(plan["spec"]["items"], "ID.12")["decision"]["type"], "MANUAL")
        runner.cycle("apply")
        self.assertFalse([n for s, n, p in world.calls if s == "controltower" and not n.startswith("list_")])


class PolicyRules(unittest.TestCase):
    """Pasta policies/: cada YAML vira um controle MANUAL no próximo scan."""

    def test_repo_rules_flag_the_lab(self):
        runner = Runner(World())
        scan_path, scan = runner.scan()
        items = scan["spec"]["items"]
        self.assertEqual(one(items, "POL.1", PIPPIN)["verified_state"]["reason"], "POLICY_RULE_MATCHED")
        self.assertEqual(one(items, "POL.1", ARAGORN)["status"], "PASS")   # admin total já é o ID.3
        self.assertEqual(one(items, "POL.4", EAGLES)["status"], "FAIL")
        self.assertEqual(one(items, "POL.4", ELROND)["status"], "PASS")
        _, plan = runner.plan(scan_path)
        self.assertEqual(one(plan["spec"]["items"], "POL.1", PIPPIN)["decision"]["type"], "MANUAL")

    def test_new_policy_file_is_picked_up_on_next_scan(self):
        tmp = tempfile.mkdtemp()
        rules = rules_with(tmp)
        write_yaml(os.path.join(tmp, "policies", "POL.9-iam-create-user.yaml"), {
            "id": "POL.9", "title": "Pode criar usuário IAM", "document": "identity", "applies_to": ["role"],
            "match": {"actions_any": ["iam:CreateUser"]}})
        _, scan = Runner(World(), rules=rules).scan()
        self.assertEqual(one(scan["spec"]["items"], "POL.9", PIPPIN)["status"], "FAIL")
        self.assertEqual(one(scan["spec"]["items"], "POL.9", GOLLUM)["status"], "PASS")

    def test_disabled_policy_file_is_skipped(self):
        tmp = tempfile.mkdtemp()
        rules = rules_with(tmp)
        path = os.path.join(tmp, "policies", "POL.1-assume-any-role.yaml")
        doc = load_yaml(path)
        doc["enabled"] = False
        write_yaml(path, doc)
        _, scan = Runner(World(), rules=rules).scan()
        self.assertFalse(find(scan["spec"]["items"], "POL.1"))

    def test_invalid_policy_files_are_refused(self):
        from lib.rules import RulesError, load_rules
        bad = [
            {"document": "resource", "match": {"actions_any": ["s3:*"]}},
            {"document": "trust", "applies_to": ["user"], "match": {"principals_aws_any": ["*"]}},
            {"document": "identity", "match": {"wildcard": True}},
            {"document": "identity", "match": {}},
            {"document": "identity", "decision": "AUTO", "match": {"actions_any": ["*"]}},
        ]
        for i, rule in enumerate(bad):
            tmp = tempfile.mkdtemp()
            rules = rules_with(tmp)
            write_yaml(os.path.join(tmp, "policies", "POL.99-bad.yaml"), {"id": "POL.99", "title": "ruim", **rule})
            with self.assertRaises(RulesError, msg=str(i)):
                load_rules(rules)

    def test_boundary_is_read_from_policies_folder(self):
        doc = policies.boundary_document("aws")
        with open(os.path.join(REPO, "policies", "boundaries", "id-control-plane-boundary.json"), encoding="utf-8") as f:
            self.assertEqual(json.loads(f.read().replace("${Partition}", "aws"))["Statement"][0]["Sid"], doc["Statement"][0]["Sid"])


class SimpleCommands(unittest.TestCase):
    def test_plan_without_input_uses_latest_scan(self):
        runner = Runner(World())
        scan_path, _ = runner.scan()
        out = os.path.dirname(os.path.dirname(scan_path))
        plan_path = os.path.join(runner.tmp, "p.yaml")
        self.assertEqual(runner._run("01_iam_plan.py", "--output-dir", out, "--rules", RULES, "--output-yaml", plan_path), 0)
        self.assertIn("scan mais recente", runner.console)

    def test_remediate_without_plan_explains(self):
        runner = Runner(World())
        code = runner._run("02_iam_remediate.py", "--region", "us-east-1", "--yaml", "/nao/existe.yaml")
        self.assertIn("Rode o 00", str(code))


if __name__ == "__main__":
    unittest.main()
