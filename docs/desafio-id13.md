# Desafio da semana: ID.13, usuário sem login há 90 dias

**O problema.** Um usuário IAM com senha de console que não entra há meses é uma porta que ninguém vigia. Se a senha vazar, ninguém vai estranhar o login, porque ninguém lembra que esse usuário existe.

**A correção.** Desativar a senha de console (`iam:DeleteLoginProfile`). É reversível: o usuário continua existindo, com as mesmas permissões, e a senha pode ser recriada com `aws iam create-login-profile`. Chaves de acesso ficam para o episódio 6.

## Os cinco passos

1. **Declare o controle.** Crie `config/controls/ID.13.yaml`:

   ```yaml
   id: ID.13
   title: "Usuário com senha de console sem login há mais de inactive_days"
   decision: AUTO
   action: user_disable_console_password
   securityhub_id: IAM.8
   severity: MEDIUM
   params:
     inactive_days: 90
   note: "Reversível: o usuário fica, só a senha de console sai."
   ```

   Só com esse arquivo, o scan já mostra `ID.13 ERROR NO_CHECK`.

2. **Ensine o scanner.** Em `scanner/checks.py`, escreva `check_inactive_console`:
   - sem `get_login_profile` (`NoSuchEntity`): `PASS` com `NO_CONSOLE_PASSWORD`;
   - com senha: leia `PasswordLastUsed` do `iam.get_user(UserName=...)["User"]`. Se não existir, conte a partir da criação do login profile;
   - mais de `inactive_days`: `FAIL` com `INACTIVE_CONSOLE`.

   Registre em `CHECKS` como `"ID.13": ("user", check_inactive_console)` e acrescente uma linha em `EXPECTED`.

3. **Escreva a correção.** `remediate/user_disable_console_password.py`, no mesmo formato do `role_quarantine.py`: em dry-run só descreve; no apply chama `iam.delete_login_profile(UserName=...)`. Registre no `REGISTRY`.

4. **Laboratório.** Aqui tem um cuidado: criar um usuário com senha de console no lab seria um risco real (é por isso que o ID.4 fica só nos testes). Faça o mesmo: cubra o ID.13 só nos testes offline.

5. **Testes.** No `tests/fakes.py`, acrescente `PasswordLastUsed` no `get_user` e um `delete_login_profile`. No `tests/test_control_plane.py`, um teste com um usuário parado há 120 dias (FAIL, depois PASS no rescan) e um usado ontem (PASS).

Rode `python3 -m unittest discover -s ~/AWS-IAM-Identity-as-Control-Plane/tests -v`, depois o ciclo completo, e mande o pull request.
