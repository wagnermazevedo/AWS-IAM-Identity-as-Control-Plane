import json
from lib.aws import client
from lib.cli import build_parser_scan
from lib.io import write_versioned, utc_now_iso

def create_user(iam, uname: str, attach_admin: bool):
    created = {"user_name": uname}

    try:
        u = iam.create_user(UserName=uname)
        created["user"] = u["User"]
    except Exception as e:
        created["user_error"] = str(e)

    try:
        iam.create_login_profile(
            UserName=uname,
            Password="TempPassword#123!",
            PasswordResetRequired=False
        )
        created["login_profile"] = True
    except Exception as e:
        created["login_profile_error"] = str(e)

    try:
        k = iam.create_access_key(UserName=uname)
        created["access_key"] = {"AccessKeyId": k["AccessKey"]["AccessKeyId"]}
        created["access_key_secret"] = k["AccessKey"]["SecretAccessKey"]
    except Exception as e:
        created["access_key_error"] = str(e)

    try:
        doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        }
        iam.put_user_policy(
            UserName=uname,
            PolicyName="lab_admin_inline",
            PolicyDocument=json.dumps(doc)
        )
        created["inline_policy"] = True
    except Exception as e:
        created["inline_policy_error"] = str(e)

    if attach_admin:
        try:
            iam.attach_user_policy(
                UserName=uname,
                PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"
            )
            created["attached_admin_policy"] = True
        except Exception as e:
            created["attached_admin_policy_error"] = str(e)

    return created

def main():
    p = build_parser_scan()
    p.description = "Create insecure IAM identities for validation (LAB ONLY)"
    p.add_argument("--user-name", default="lab_insecure_user")
    p.add_argument("--attach-admin", action="store_true")
    p.add_argument("--create-breakglass", action="store_true")
    args = p.parse_args()

    iam = client("iam", args.profile, args.region)

    created = {"users": []}
    created["users"].append(create_user(iam, args.user_name, args.attach_admin))

    if args.create_breakglass:
        created["users"].append(create_user(iam, "breakglass_insecure", True))

    payload = {
        "meta": {"generated_at": utc_now_iso(), "lab": True},
        "created": created,
        "notes": [
            "Intentionally insecure. Delete the users after tests.",
            "SecretAccessKey is only shown once; store securely if needed."
        ]
    }
    out = write_versioned(args.out, "identity_lab_insecure", payload)
    print(out)

if __name__ == "__main__":
    main()
