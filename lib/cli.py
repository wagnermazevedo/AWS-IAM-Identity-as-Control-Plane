import argparse

def add_common_args(p: argparse.ArgumentParser):
    p.add_argument("--region", default=None, help="AWS region (optional for IAM; required for Access Analyzer / Identity Center)")
    p.add_argument("--profile", default=None, help="AWS profile name")
    p.add_argument("--out", default="outputs", help="Output directory")
    p.add_argument("--owner", default="aws-security-scripts", help="Owner tag in outputs")
    p.add_argument("--format", default="json", choices=["json"], help="Output format")
    p.add_argument("--min-age-days", type=int, default=90, help="Identity age threshold (days)")
    p.add_argument("--pwd-max-age-days", type=int, default=90, help="Password max age (days)")
    p.add_argument("--key-max-age-days", type=int, default=90, help="Access key max age (days)")
    p.add_argument("--inactive-days", type=int, default=45, help="Inactive threshold for login/key usage (days)")

    p.add_argument("--include-identity-center", action="store_true",
                  help="Scan IAM Identity Center permission sets / assignments (requires --region)")
    p.add_argument("--include-access-analyzer", action="store_true",
                  help="Scan IAM Access Analyzer analyzers/findings (requires --region)")
    p.add_argument("--account-id", default=None, help="Optional account id to enrich outputs")

    # Break-glass heuristics (best-effort)
    p.add_argument("--breakglass-user-pattern", default="breakglass|break-glass|emergency",
                  help="Regex-ish pattern to detect break-glass user names (case-insensitive substring match)")

    # Optional: provide a boundary policy to remediate missing boundaries
    p.add_argument("--boundary-policy-arn", default=None,
                  help="If set, remediation can attach this permissions boundary to targeted users/roles")

def add_dry_run_args(p: argparse.ArgumentParser):
    p.add_argument("--dry-run", action="store_true", help="Do not make changes; only show what would change")
    p.add_argument("--max-actions", type=int, default=50, help="Safety cap for remediation actions in one run")
    p.add_argument("--allow-create-analyzer", action="store_true",
                  help="Allow remediation to create Access Analyzer if missing (safe).")

def build_parser_scan():
    p = argparse.ArgumentParser(description="IAM & Identity Control Plane - Scan")
    add_common_args(p)
    return p

def build_parser_plan():
    p = argparse.ArgumentParser(description="IAM & Identity Control Plane - Plan")
    add_common_args(p)
    p.add_argument("--scan-file", required=True, help="Scan output file (json)")
    return p

def build_parser_remediate():
    p = argparse.ArgumentParser(description="IAM & Identity Control Plane - Remediate")
    add_common_args(p)
    add_dry_run_args(p)
    p.add_argument("--plan-file", required=True, help="Plan output file (json)")
    return p
