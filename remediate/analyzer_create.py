"""ID.1: cria o analyzer de acesso externo do módulo (gratuito), com a tag ManagedBy."""

from botocore.exceptions import ClientError

from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE


def run(clients, res, params, ctx, dry_run):
    name = params.get("analyzer_name") or "id-control-plane-analyzer"
    if dry_run:
        return {"ok": True, "message": f"DRY_RUN: criaria o analyzer {name} (tipo ACCOUNT, gratuito)", "changes": []}
    try:
        clients["accessanalyzer"].create_analyzer(analyzerName=name, type="ACCOUNT",
                                                   tags={MANAGED_TAG_KEY: MANAGED_TAG_VALUE})
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") != "ConflictException":
            raise
        return {"ok": False, "message": f"REFUSED: já existe um analyzer chamado {name}, mas ele não está ativo; confira no console",
                "changes": []}
    return {"ok": True, "message": f"APPLIED: analyzer {name} criado", "changes": [{"createdAnalyzer": name}]}
