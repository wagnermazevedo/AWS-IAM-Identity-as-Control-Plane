"""ID.11: cria as regras gerenciadas do AWS Config para identidade que faltam.

Só cria (nunca muda nem apaga regra que já existe, nem as do Control Tower). Cada regra
nova se chama id-control-plane-<identificador> e leva a tag ManagedBy. O 99 --destroy apaga
só as que têm a tag. Cobrança do Config: por avaliação de regra (centavos no laboratório).
"""

from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE, check_config_rules, config_rule_specs


def rule_name(identifier: str) -> str:
    return "id-control-plane-" + identifier.lower().replace("_", "-")


def run(clients, res, params, ctx, dry_run):
    _, state = check_config_rules(clients, res, ctx)
    specs = {s["identifier"]: s for s in config_rule_specs(params)}
    missing = [specs[m] for m in state.get("missing", [])]
    names = [rule_name(s["identifier"]) for s in missing]
    if dry_run:
        return {"ok": True, "message": f"DRY_RUN: criaria {len(names)} regra(s) do Config: {', '.join(names)}", "changes": []}
    cfg = clients["config"]
    for spec, name in zip(missing, names):
        rule = {"ConfigRuleName": name, "Source": {"Owner": "AWS", "SourceIdentifier": spec["identifier"]},
                "Description": "AWS IAM & Identity as Control Plane (ID.11)"}
        if spec.get("resource_types"):
            rule["Scope"] = {"ComplianceResourceTypes": spec["resource_types"]}
        if spec.get("frequency"):
            rule["MaximumExecutionFrequency"] = spec["frequency"]
        cfg.put_config_rule(ConfigRule=rule, Tags=[{"Key": MANAGED_TAG_KEY, "Value": MANAGED_TAG_VALUE}])
    return {"ok": True, "message": f"APPLIED: {len(names)} regra(s) do Config criada(s): {', '.join(names)}",
            "changes": [{"createdConfigRules": names}]}
