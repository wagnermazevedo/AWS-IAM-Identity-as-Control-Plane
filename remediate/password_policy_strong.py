"""ID.2: aplica a política de senha forte na conta. Guarda a anterior no resultado (changes.before)."""

from scanner.checks import current_password_policy, password_target


def run(clients, res, params, ctx, dry_run):
    iam = clients["iam"]
    target = password_target(params)
    before = current_password_policy(iam)
    request = {
        "MinimumPasswordLength": target["minimum_length"],
        "RequireSymbols": target["require_symbols"],
        "RequireNumbers": target["require_numbers"],
        "RequireUppercaseCharacters": target["require_uppercase"],
        "RequireLowercaseCharacters": target["require_lowercase"],
        "AllowUsersToChangePassword": True,
        "MaxPasswordAge": target["max_age_days"],
        "PasswordReusePrevention": target["reuse_prevention"],
    }
    # Nunca afrouxa o que já estava mais rígido.
    if before:
        request["MinimumPasswordLength"] = max(request["MinimumPasswordLength"], before.get("MinimumPasswordLength") or 0)
        request["PasswordReusePrevention"] = max(request["PasswordReusePrevention"], before.get("PasswordReusePrevention") or 0)
        if before.get("MaxPasswordAge"):
            request["MaxPasswordAge"] = min(request["MaxPasswordAge"], before["MaxPasswordAge"])
        if before.get("HardExpiry"):
            request["HardExpiry"] = True
    if dry_run:
        return {"ok": True, "message": f"DRY_RUN: aplicaria a política de senha (mínimo {request['MinimumPasswordLength']}, "
                                       f"{request['MaxPasswordAge']} dias, histórico {request['PasswordReusePrevention']})",
                "changes": []}
    iam.update_account_password_policy(**request)
    return {"ok": True, "message": f"APPLIED: política de senha (mínimo {request['MinimumPasswordLength']})",
            "changes": [{"before": before or None, "after": request}]}
