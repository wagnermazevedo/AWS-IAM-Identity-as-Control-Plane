#!/bin/bash

# ===================================================
# Configurações Globais
# ===================================================
AWS_REGION="us-east-1"
BASE_DIR="$HOME"
DEFAULT_REPO="AWS-IAM-Identity-as-Control-Plane"

get_repo_description() {
    local repo_name="$1"
    case "$repo_name" in
        "AWS-Security-Control-Plane-Scripts")
            echo "Ep. 1 · Template da série: contrato scan, plan e remediate, saídas versionadas e este orquestrador." ;;
        "AWS-Security-Hub-Control-Plane")
            echo "Ep. 2 · Security Hub como fonte da verdade e de compliance: corrige e fecha findings do FSBP." ;;
        "AWS-Governance-as-Control-Plane")
            echo "Ep. 3 · Governança em três camadas: Control Tower, AWS Config e SCPs como código." ;;
        "AWS-Data-Protection-as-Control-Plane")
            echo "Ep. 4 · KMS, criptografia, S3, Macie e Secrets Manager." ;;
        "AWS-IAM-Identity-as-Control-Plane")
            echo "Ep. 5 · Identidades, privilégios excessivos e CIEM." ;;
        "AWS-Credential-Exposure-Control-Plane")
            echo "Ep. 6 · Vazamento de chaves e credenciais expostas: detecção, validação e resposta." ;;
        "AWS-Network-Perimeter-as-Control-Plane")
            echo "Ep. 7 · Perímetro e tráfego de rede: SDP, VPCs, Security Groups, NACLs e portas expostas." ;;
        "AWS-PaaS-Managed-Services-Control-Plane")
            echo "Ep. 8 · Permissões em serviços gerenciados (CodeBuild, CodeDeploy, SageMaker, RDS)." ;;
        "AWS-Logging-Detection-Control-Plane")
            echo "Ep. 9 · CloudTrail, GuardDuty e detecção: os registros que tudo o mais precisa." ;;
        "AWS-Incident-Response-Control-Plane")
            echo "Ep. 10 · Resposta a incidentes e remediação automática." ;;
        "AWS-AI-Agents-Shift-Left-Control-Plane")
            echo "Ep. 11 · Agentes de IA e shift-left: segurança antes do deploy." ;;
        "AWS-Compute-Containers-Control-Plane")
            echo "Ep. 12 (bônus) · EC2, ECS, EKS e Lambda." ;;
        *)
            echo "Módulo de segurança criado a partir do template da série." ;;
    esac
}

anonimize_file() {
    # Gera uma CÓPIA mascarada (<arquivo>.masked) para mostrar na tela ou compartilhar.
    # O original nunca é alterado: o plan e o remediate precisam dos valores reais.
    local target_file="$1"
    if [ -f "$target_file" ]; then
        local masked_file="${target_file}.masked"
        sed -E \
            -e 's/[0-9]{12}/123456789012/g' \
            -e 's/arn:(aws[a-z-]*):s3:::[a-z0-9.-]+/arn:\1:s3:::bucket-masked/g' \
            -e 's/\bo-[a-z0-9]{10,32}\b/o-exemplo0000/g' \
            -e 's/\bou-[a-z0-9]{4,32}-[a-z0-9]{8,32}\b/ou-exem-plo00000/g' \
            -e 's/\b(AKIA|ASIA)[A-Z0-9]{16}\b/\1EXAMPLE000000000/g' \
            -e 's/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/user@example.com/g' \
            "$target_file" > "$masked_file"
        echo "   -> Cópia mascarada para a tela: $masked_file (o original continua intacto)"
    fi
}

find_stage_script() {
    local repo_dir="$1"
    local stage="$2"
    local target_script=""
    
    target_script=$(ls -1 "$repo_dir"/scripts/${stage}_*.py 2>/dev/null | head -n 1)

    if [ -z "$target_script" ]; then
        case "$stage" in
            "00") target_script=$(ls -1 "$repo_dir"/scripts/*scan*.py 2>/dev/null | head -n 1) ;;
            "01") target_script=$(ls -1 "$repo_dir"/scripts/*plan*.py 2>/dev/null | head -n 1) ;;
            "02") target_script=$(ls -1 "$repo_dir"/scripts/*remediat*.py 2>/dev/null | head -n 1) ;;
        esac
    fi

    if [ -z "$target_script" ]; then
        target_script=$(ls -1 "$repo_dir"/${stage}_*.py 2>/dev/null | head -n 1)
    fi

    echo "$target_script"
}

find_rules_file() {
    local repo_dir="$1"
    local rules_file=""
    
    for possible_path in \
        "$repo_dir/config/remediate_map.yaml" \
        "$repo_dir/config/governance_rules.yaml" \
        "$repo_dir/config/rules.yaml" \
        "$repo_dir/scripts/remediate_map.yaml" \
        "$repo_dir/remediate_map.yaml" \
        "$repo_dir/config/"*.yaml \
        "$repo_dir/"*.yaml; do
        
        if [ -f "$possible_path" ] && [[ "$possible_path" != *"remediation_plan"* ]]; then
            rules_file="$possible_path"
            break
        fi
    done

    echo "$rules_file"
}

validate_repo_integrity() {
    local repo_dir="$1"
    local scan_s=$(find_stage_script "$repo_dir" "00")
    local plan_s=$(find_stage_script "$repo_dir" "01")
    local reme_s=$(find_stage_script "$repo_dir" "02")

    if [ -n "$scan_s" ] && [ -n "$plan_s" ] && [ -n "$reme_s" ]; then
        echo "INTEGRO"
    else
        local missing=""
        [ -z "$scan_s" ] && missing+="[SCAN (00)] "
        [ -z "$plan_s" ] && missing+="[PLAN (01)] "
        [ -z "$reme_s" ] && missing+="[REMEDIATE (02)] "
        echo "INCOMPLETO: Faltando $missing"
    fi
}

get_all_repos() {
    local found_repos=()
    for dir in "$BASE_DIR"/*/; do
        if [ -d "$dir" ]; then
            local folder_name=$(basename "$dir")
            if [[ "$folder_name" == .* ]]; then continue; fi
            if [ -d "$dir/.git" ] || [ -d "$dir/scripts" ]; then
                found_repos+=("${dir%/}")
            fi
        fi
    done
    echo "${found_repos[@]}"
}

# ===================================================
# Execuções Individuais de Estágios
# ===================================================

exec_scan() {
    local repo_dir="$1"
    local scan_script=$(find_stage_script "$repo_dir" "00")
    echo -e "\n[1/3] Executando SCAN usando: $(basename "$scan_script")..."
    
    PYTHONPATH="$repo_dir" python3 "$scan_script" --region "$AWS_REGION" --output-dir "$BASE_DIR/outputs"
    local ret_code=$?

    if [ $ret_code -eq 0 ]; then
        local input_yaml=$(ls -1td "$BASE_DIR/outputs"/202*/*.yaml "$repo_dir"/outputs/202*/*.yaml ./202*/*.yaml 2>/dev/null | head -n 1)
        if [ -n "$input_yaml" ]; then
            anonimize_file "$input_yaml"
            echo "-> Artefato de entrada: $input_yaml"
        fi
        print_test_report "$repo_dir" "$(latest_scan_export "$repo_dir")"
    else
        echo "❌ Erro na execução do Scan."
        exit 1
    fi
}

exec_plan() {
    local repo_dir="$1"
    local plan_script=$(find_stage_script "$repo_dir" "01")
    local rules_file=$(find_rules_file "$repo_dir")
    local plan_output="$BASE_DIR/remediation_plan.yaml"
    local input_yaml=$(ls -1td "$BASE_DIR/outputs"/202*/*.yaml "$repo_dir"/outputs/202*/*.yaml ./202*/*.yaml 2>/dev/null | head -n 1)

    if [ -z "$input_yaml" ]; then
        echo "❌ Erro: Nenhum arquivo YAML de scan anterior foi encontrado. Execute 'scan' primeiro."
        exit 1
    fi

    echo -e "\n[2/3] Executando PLAN usando: $(basename "$plan_script")..."
    if [ -n "$rules_file" ]; then
        PYTHONPATH="$repo_dir" python3 "$plan_script" --input-yaml "$input_yaml" --rules "$rules_file" --output-yaml "$plan_output"
    else
        PYTHONPATH="$repo_dir" python3 "$plan_script" --input-yaml "$input_yaml" --output-yaml "$plan_output"
    fi

    if [ ! -f "$plan_output" ]; then
        echo "❌ Erro: Falha ao gerar o plano de ação $plan_output"
        exit 1
    fi

    anonimize_file "$plan_output"
    echo "-> Plano gerado: $plan_output"
}

exec_remediate() {
    local repo_dir="$1"
    local mode="$2"
    local remediate_script=$(find_stage_script "$repo_dir" "02")
    local plan_output="$BASE_DIR/remediation_plan.yaml"

    if [ ! -f "$plan_output" ]; then
        echo "❌ Erro: O arquivo '$plan_output' não existe. Execute 'plan' primeiro."
        exit 1
    fi

    echo -e "\n[3/3] Executando REMEDIATE em modo [$mode] usando: $(basename "$remediate_script")..."
    PYTHONPATH="$repo_dir" python3 "$remediate_script" --region "$AWS_REGION" --yaml "$plan_output" --mode "$mode"
}

# ===================================================
# Relatório de testes: cada controle, se passou ou não e o impacto
# ===================================================

print_test_report() {
    # Lê o export do scan (YAML) e mostra, para cada controle, os recursos testados
    # e, na linha de baixo, se PASSOU ou NÃO PASSOU, com o impacto em uma frase.
    # Só leitura: não chama a AWS. Usa o modo gravação do repositório (lib/mask.py), se existir.
    local repo_dir="$1"
    local scan_yaml="$2"

    if [ -z "$scan_yaml" ] || [ ! -f "$scan_yaml" ]; then
        echo "❌ Erro: nenhum resultado de scan encontrado. Execute 'scan' primeiro."
        return 1
    fi

    PYTHONPATH="$repo_dir" python3 - "$scan_yaml" <<'PY'
import sys

import yaml

try:  # modo gravação do repositório: mesmos apelidos do scan
    from lib import mask
    from lib.scope import LAB_PREFIXES, learn_resource_names
    mask.setup(argv=[], keep_prefixes=LAB_PREFIXES)
except Exception:
    learn_resource_names = None

# Impacto de cada controle: (se NÃO PASSOU, se PASSOU).
IMPACT = {
    "ID.1": ("ninguém vê o que está aberto para fora da conta; um compartilhamento esquecido vira porta de entrada.",
             "tudo que for compartilhado com fora da conta aparece como achado, antes de alguém de fora achar."),
    "ID.2": ("senha fraca facilita força bruta e o reuso de senha vazada no console.",
             "senha de console exige tamanho, complexidade, troca e não se repete."),
    "ID.3": ("se essa identidade for comprometida, o atacante manda na conta inteira.",
             "uma credencial roubada só faz o que essa identidade precisa, não tudo."),
    "ID.4": ("uma senha vazada basta para entrar no console; phishing vira acesso.",
             "só a senha não abre o console: precisa do segundo fator."),
    "ID.5": ("permissão espalhada pessoa a pessoa: difícil de revisar e de tirar quando alguém muda de função.",
             "a permissão vem do grupo: revisar e revogar é em um lugar só."),
    "ID.6": ("role parada é credencial esquecida: se alguém começar a usar, ninguém percebe.",
             "a role está em uso (ou já em quarentena reversível), então não é porta esquecida."),
    "ID.7": ("sem teto, qualquer permissão anexada depois vale inteira, inclusive para escalar privilégio.",
             "mesmo que alguém anexe mais permissão, o boundary segura o teto da role."),
    "ID.8": ("qualquer conta (ou uma conta externa sem ExternalId) pode assumir a role: risco de confused deputy.",
             "só quem deve, com ExternalId quando é de fora, consegue assumir a role."),
    "ID.9": ("uma conta fora da organização assume a role, longe das SCPs e da sua auditoria.",
             "a confiança fica dentro da organização (ou em parceiro com ExternalId)."),
    "ID.10": ("há recurso acessível por outra conta ou pelo público: possível vazamento de dados.",
              "nenhum acesso externo ativo sem revisão no Access Analyzer."),
    "ID.11": ("sem as regras do AWS Config, um desvio de identidade só aparece no próximo scan manual.",
              "desvios de identidade são detectados o tempo todo pelo AWS Config."),
    "ID.12": ("a OU está sem os controles de identidade do Control Tower; contas novas nascem sem esse teto.",
              "os controles de identidade do Control Tower estão ligados na OU."),
    "POL.1": ("a identidade pode assumir qualquer role que confie nela: um atalho para mais privilégio.",
              "a identidade só assume roles específicas."),
    "POL.2": ("pode entregar qualquer role (até a de admin) a um serviço e agir com os poderes dela.",
              "o iam:PassRole está limitado a roles específicas."),
    "POL.3": ("a identidade pode dar mais permissão a si mesma: caminho de escalada de privilégio.",
              "nenhum caminho de escalada de privilégio em * nas políticas."),
    "POL.4": ("qualquer repositório do GitHub pode assumir essa role pelo Actions.",
              "só o repositório certo do GitHub assume a role."),
}
GENERIC = ("o controle não está atendido; leia o motivo e o runbook no plano.",
           "o controle está atendido.")
SEVERITY = {"CRITICAL": "CRÍTICA", "HIGH": "ALTA", "MEDIUM": "MÉDIA", "LOW": "BAIXA"}


def sort_key(control):
    prefix, _, num = control.partition(".")
    return (prefix != "ID", prefix, int(num) if num.isdigit() else 0)


with open(sys.argv[1], encoding="utf-8") as f:
    doc = yaml.safe_load(f) or {}
items = (doc.get("spec") or {}).get("items") or []
if learn_resource_names:
    learn_resource_names(i.get("resource") for i in items)

by_control = {}
for item in items:
    by_control.setdefault(item.get("control", "?"), []).append(item)

totals = {"PASSOU": 0, "NÃO PASSOU": 0, "EXCEÇÃO": 0, "NÃO SE APLICA": 0, "ERRO": 0}
print("\n====================================================")
print(" RESULTADO DOS TESTES: controle a controle")
print("====================================================")

for control in sorted(by_control, key=sort_key):
    group = by_control[control]
    first = group[0]
    severity = SEVERITY.get(first.get("severity") or "", first.get("severity") or "-")
    fail_text, pass_text = IMPACT.get(control, GENERIC)
    print(f"\n🔎 {control} · {first.get('title', control)} (severidade {severity})")

    passed = []
    for item in group:
        name = (item.get("resource") or {}).get("name") or (item.get("resource") or {}).get("id") or "-"
        status = item.get("status")
        reason = (item.get("verified_state") or {}).get("reason") or ""
        exception = item.get("exception") or {}
        if status == "PASS":
            passed.append(name)
            totals["PASSOU"] += 1
            continue
        print(f"   • {name}" + (f"  [{reason}]" if reason else ""))
        if status == "FAIL" and exception.get("owner"):
            totals["EXCEÇÃO"] += 1
            print(f"     ⚠️  NÃO PASSOU, exceção aceita (dono: {exception['owner']}) · Impacto: {fail_text}"
                  " O risco é conhecido e tem dono.")
        elif status == "FAIL":
            totals["NÃO PASSOU"] += 1
            print(f"     ❌ NÃO PASSOU · Impacto: {fail_text}")
        elif status == "NOT_APPLICABLE":
            totals["NÃO SE APLICA"] += 1
            print("     ➖ NÃO SE APLICA · Impacto: nada a corrigir aqui; falta o pré-requisito indicado no motivo.")
        else:
            totals["ERRO"] += 1
            detail = item.get("detail") or "veja o detail no export do scan"
            print(f"     ⚠️  ERRO NA VERIFICAÇÃO · Impacto: resultado desconhecido, trate como risco até verificar ({detail}).")
    if passed:
        shown = ", ".join(passed[:6]) + (f" e mais {len(passed) - 6}" if len(passed) > 6 else "")
        print(f"   • {shown}")
        print(f"     ✅ PASSOU · Impacto: {pass_text}")

print("\n----------------------------------------------------")
print(" Resumo: " + " · ".join(f"{k}: {v}" for k, v in totals.items()))
print("----------------------------------------------------")
PY
}

latest_scan_export() {
    # O scan mais recente deste repositório (ignora o plano e os resultados do remediate).
    local repo_dir="$1"
    local candidate
    for candidate in $(ls -1t "$BASE_DIR/outputs"/202*/*.yaml "$repo_dir"/outputs/202*/*.yaml 2>/dev/null); do
        if grep -q "^kind: .*FindingsExport" "$candidate" 2>/dev/null; then
            echo "$candidate"
            return 0
        fi
    done
}

# ===================================================
# Comandos Globais
# ===================================================

run_list_repos() {
    echo "===================================================="
    echo " AWS Security Control Plane: REPOSITÓRIOS DISPONÍVEIS "
    echo "===================================================="
    local repos=($(get_all_repos))
    if [ ${#repos[@]} -eq 0 ]; then
        echo "❌ Erro: Nenhum repositório de segurança encontrado em $BASE_DIR"
        exit 1
    fi
    echo -e "Total de módulos encontrados: ${#repos[@]}\n"
    for repo_path in "${repos[@]}"; do
        local repo_name=$(basename "$repo_path")
        local description=$(get_repo_description "$repo_name")
        local status=$(validate_repo_integrity "$repo_path")
        
        echo "📌 Repositório: $repo_name"
        echo "   📁 Diretório : $repo_path"
        if [[ "$status" == "INTEGRO" ]]; then
            echo "   ✅ Status    : ÍNTEGRO (Scan, Plan e Remediate presentes)"
        else
            echo "   ⚠️ Status    : $status"
        fi
        echo "   💡 Descrição : $description"
        echo "----------------------------------------------------"
    done
    exit 0
}

run_scan_all() {
    echo "===================================================="
    echo " AWS Security Control Plane: MODO SCAN-ALL "
    echo "===================================================="
    local repos=($(get_all_repos))
    local total_scans=0
    local success_scans=0

    for repo_path in "${repos[@]}"; do
        local repo_name=$(basename "$repo_path")
        local scan_script=$(find_stage_script "$repo_path" "00")
        local status=$(validate_repo_integrity "$repo_path")

        total_scans=$((total_scans + 1))
        echo -e "\n[$total_scans/${#repos[@]}] Processando: $repo_name"

        if [[ "$status" != "INTEGRO" ]]; then
            echo "   ⚠️ Pulando $repo_name: Repositório não está íntegro ($status)"
            continue
        fi

        echo "   -> Executando SCAN usando: $(basename "$scan_script")..."
        PYTHONPATH="$repo_path" python3 "$scan_script" --region "$AWS_REGION" --output-dir "$BASE_DIR/outputs"
        
        if [ $? -eq 0 ]; then
            local latest_yaml=$(ls -1td "$BASE_DIR/outputs"/202*/*.yaml "$repo_path"/outputs/202*/*.yaml ./202*/*.yaml 2>/dev/null | head -n 1)
            if [ -n "$latest_yaml" ]; then
                anonimize_file "$latest_yaml"
                echo "   ✅ Scan concluído: $latest_yaml"
                success_scans=$((success_scans + 1))
            fi
        else
            echo "   ❌ Falha na execução do Scan em $repo_name"
        fi
    done
    
    echo -e "\n===================================================="
    echo " Execução do SCAN-ALL finalizada! "
    echo " Sucesso: $success_scans / $total_scans repositórios íntegros "
    echo "===================================================="
    exit 0
}

# ===================================================
# Roteamento Principal
# ===================================================

case "$1" in
    "list-repos") run_list_repos ;;
    "scan-all") run_scan_all ;;
esac

SELECTED_REPO="${1:-$DEFAULT_REPO}"
ACTION="${2:-dry-run}"

REPO_DIR="$BASE_DIR/$SELECTED_REPO"

if [ ! -d "$REPO_DIR" ]; then
    echo "❌ Erro: O repositório '$REPO_DIR' não foi encontrado em $BASE_DIR."
    echo ""
    echo "Uso da CLI:"
    echo "  $0 list-repos"
    echo "  $0 scan-all"
    echo "  $0 [NOME_REPO] [scan|report|plan|remediate-dry-run|remediate-apply|dry-run|apply]"
    exit 1
fi

INTEGRITY_STATUS=$(validate_repo_integrity "$REPO_DIR")
if [[ "$INTEGRITY_STATUS" != "INTEGRO" ]]; then
    echo "❌ Erro: O repositório '$SELECTED_REPO' não atende ao critério de integridade!"
    echo "   Detalhes: $INTEGRITY_STATUS"
    exit 1
fi

REPO_DESC=$(get_repo_description "$SELECTED_REPO")

echo "===================================================="
echo " AWS Security Control Plane Automation Suite "
echo " Repositório Alvo: $SELECTED_REPO "
echo " Diretório Path  : $REPO_DIR "
echo " Descrição       : $REPO_DESC "
echo " Ação Solicitada : $ACTION "
echo "===================================================="

cd "$REPO_DIR" || exit 1

case "$ACTION" in
    "scan")
        exec_scan "$REPO_DIR"
        ;;
    "report")
        print_test_report "$REPO_DIR" "$(latest_scan_export "$REPO_DIR")" || exit 1
        ;;
    "plan")
        exec_plan "$REPO_DIR"
        ;;
    "remediate-dry-run")
        exec_remediate "$REPO_DIR" "dry-run"
        ;;
    "remediate-apply")
        exec_remediate "$REPO_DIR" "apply"
        ;;
    "dry-run")
        exec_scan "$REPO_DIR"
        exec_plan "$REPO_DIR"
        exec_remediate "$REPO_DIR" "dry-run"
        ;;
    "apply")
        exec_scan "$REPO_DIR"
        exec_plan "$REPO_DIR"
        exec_remediate "$REPO_DIR" "apply"
        echo -e "\n-> O resultado acima é o ANTES. Para ver o DEPOIS, rode: bash $0 $SELECTED_REPO scan"
        ;;
    *)
        echo "❌ Erro: Ação '$ACTION' não reconhecida."
        echo ""
        echo "Ações válidas:"
        echo "  - scan               : Executa apenas a auditoria [00] e mostra o resultado de cada teste"
        echo "  - report             : Mostra de novo o resultado do último scan (passou/não passou e impacto), sem chamar a AWS"
        echo "  - plan               : Executa apenas a geração do plano [01]"
        echo "  - remediate-dry-run  : Executa apenas a simulação de remediação [02]"
        echo "  - remediate-apply    : Executa apenas a aplicação real da remediação [02]"
        echo "  - dry-run            : Executa o fluxo completo (Scan -> Plan -> Remediate Dry-Run)"
        echo "  - apply              : Executa o fluxo completo (Scan -> Plan -> Remediate Apply)"
        exit 1
        ;;
esac

echo -e "\n===================================================="
echo " Execução finalizada com sucesso! "
echo " Repositório: $SELECTED_REPO "
echo " Ação: $ACTION "
echo "===================================================="
