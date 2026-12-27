#!/usr/bin/env bash
# modules/audit/run.sh — orquestra os módulos de audit e gera as saídas.
# Depende de common.sh (já sourced) + report.sh + jq. Carregado via `source`.

# shellcheck source=/dev/null
. "$VPS_SEC_PREFIX/lib/report.sh"

# Lista ordenada de módulos (ordem lexicográfica dos arquivos).
_audit_modules() {
  find "$VPS_SEC_MODULES/audit" -maxdepth 1 -name '[0-9]*.sh' 2>/dev/null | sort
}

audit_main() {
  require_cmd jq

  local as_json=0 quiet=0 only="" scheduled=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)  as_json=1 ;;
      --quiet) quiet=1 ;;
      --scheduled) quiet=1; scheduled=1 ;;
      --only)  [[ -n "${2:-}" ]] || die "--only exige ID ou prefixo (ex.: SSH-001 ou SSH)"; only="$2"; shift ;;
      *) warn "audit: opção ignorada '$1'" ;;
    esac
    shift
  done

  report_init

  # Roda cada módulo. Cada arquivo define uma função audit_<slug>, executada
  # num subshell com prazo: um probe pendurado (NFS, daemon travado) não pode
  # segurar a auditoria inteira. Os findings vão para arquivo, então o
  # subshell não perde nada.
  local mod fn
  for mod in $(_audit_modules); do
    # shellcheck source=/dev/null
    . "$mod"
    fn="audit_$(basename "$mod" .sh | sed 's/^[0-9]*-//; s/-/_/g')"
    if declare -F "$fn" >/dev/null; then
      _audit_run_module "$fn" || true
    fi
  done

  # --only: auditoria parcial. Filtra o relatório e não toca no histórico de
  # findings (senão os que ficaram de fora pareceriam "resolvidos").
  if [[ -n "$only" ]]; then
    _audit_filter_only "$only"
    VPS_SEC_AUDIT_NO_ALERT=1
  fi

  # Persiste as saídas (se rodando como root com dirs disponíveis).
  ensure_dirs 2>/dev/null || true
  local ts json_out txt_out
  ts="$(now_ts)"
  json_out="$VPS_SEC_LOG_DIR/audit-$ts.json"
  txt_out="$VPS_SEC_LOG_DIR/audit-$ts.txt"

  local json; json="$(report_render_json)"
  if [[ -d "$VPS_SEC_LOG_DIR" && -z "$only" ]]; then
    printf '%s\n' "$json" >"$json_out" 2>/dev/null || true
    # Render texto sem cor no arquivo.
    ( C_RESET='' C_BOLD='' C_DIM='' C_RED='' C_GREEN='' C_YELLOW='' \
      C_BLUE='' C_MAGENTA='' C_CYAN=''; report_render_text ) \
      >"$txt_out" 2>/dev/null || true
    ln -sf "audit-$ts.json" "$VPS_SEC_LOG_DIR/audit-latest.json" 2>/dev/null || true
    _audit_prune_reports
  fi

  # Alerta findings críticos/altos NOVOS (diff contra o audit anterior),
  # se o alerting estiver disponível e configurado.
  _audit_alert_new_findings "$json" 2>/dev/null || true

  # Saída para o usuário.
  if [[ "$as_json" == "1" ]]; then
    printf '%s\n' "$json"
  elif [[ "$quiet" != "1" ]]; then
    report_render_text
  fi

  # Findings são resultados da auditoria; falhas de execução continuam não-zero.
  if [[ "$scheduled" == 1 ]]; then
    jq -e '(.findings|type)=="array" and (.score|type)=="number"' <<<"$json" >/dev/null || exit 3
    exit 0
  fi
  exit "$(report_exit_code)"
}

# _audit_run_module <função> — executa com prazo AUDIT_MODULE_TIMEOUT.
_audit_run_module() {
  local fn="$1" deadline="${AUDIT_MODULE_TIMEOUT:-300}" pid rc=0 waited=0
  ( if "$fn"; then exit 0; else exit 1; fi ) &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if (( waited >= deadline * 10 )); then
      pkill -TERM -P "$pid" 2>/dev/null || true
      kill -TERM "$pid" 2>/dev/null || true
      sleep 1; pkill -KILL -P "$pid" 2>/dev/null || true; kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      report_skip "AUDIT-TIMEOUT" "Módulo ${fn#audit_} excedeu ${deadline}s" \
        "Checks desse módulo não foram concluídos; nada aqui comprova segurança"
      warn "módulo $fn excedeu ${deadline}s — interrompido"
      return 1
    fi
    sleep 0.1; waited=$((waited + 1))
  done
  wait "$pid" || rc=$?
  (( rc == 0 )) || warn "módulo $fn retornou erro (continuando)"
  return 0
}

# Mantém só findings cujo ID (sem o sufixo @...) é um dos pedidos ou começa
# com um dos prefixos (SSH → SSH-001, SSH-002…).
_audit_filter_only() {
  local want="${1//,/ }" tmp
  tmp="$(mktemp "${REPORT_FINDINGS_FILE}.XXXXXX")" || return 0
  awk -F'\t' -v want="$want" 'BEGIN { n = split(want, w, " ") }
    { id = $1; sub(/@.*/, "", id)
      for (i = 1; i <= n; i++) if (id == w[i] || index(id, w[i] "-") == 1) { print; next } }' \
    "$REPORT_FINDINGS_FILE" >"$tmp" && mv "$tmp" "$REPORT_FINDINGS_FILE"
}

# Compara os findings críticos/altos com o penúltimo audit e alerta os novos.
_audit_alert_new_findings() {
  local current_json="$1"

  # O harden roda o audit internamente só para descobrir o que corrigir — não
  # deve, por isso, disparar alertas nem consumir o snapshot de IDs. Um
  # `harden --dry-run` precisa ser livre de efeito colateral externo.
  [[ "${VPS_SEC_AUDIT_NO_ALERT:-0}" == "1" ]] && return 0

  local prev="$VPS_SEC_STATE/audit-prev-ids.txt"
  local cur_ids
  cur_ids="$(jq -r '.findings[] | select(.status=="FAIL") |
             select(.severity=="critical" or .severity=="high") | .id' \
             <<<"$current_json" 2>/dev/null | sort -u)"

  # GOTCHA: gravar o snapshot ANTES de decidir se alerta. Antes, sem
  # canal de alerta a função retornava cedo e o arquivo nunca era escrito — então,
  # ao configurar o webhook semanas depois, TODOS os findings antigos chegavam
  # de uma vez como se fossem novos.
  local prev_ids="" first_run=1
  [[ -f "$prev" ]] && { prev_ids="$(sort -u "$prev")"; first_run=0; }
  printf '%s\n' "$cur_ids" >"$prev" 2>/dev/null || true

  alert_channels_configured || return 0
  [[ -f "$VPS_SEC_PREFIX/lib/alert.sh" ]] || return 0

  # shellcheck source=/dev/null
  . "$VPS_SEC_PREFIX/lib/alert.sh"

  # Primeira auditoria do host: tudo é "novo". Um alerta por finding virava
  # uma rajada de mensagens no celular a cada instalação. Vai UM resumo só;
  # a partir daí, apenas o que surgir de novo gera alerta individual.
  if (( first_run )); then
    [[ -n "$cur_ids" ]] || return 0
    local summary
    summary="$(jq -c '[.findings[] | select(.status=="FAIL") |
                 select(.severity=="critical" or .severity=="high")] as $f
               | {critical:([$f[] | select(.severity=="critical")] | length),
                  high:([$f[] | select(.severity=="high")] | length),
                  findings:($f | sort_by(if .severity=="critical" then 0 else 1 end)
                               | map({id, title}))}' <<<"$current_json" 2>/dev/null)" || return 0
    alert_send "audit_initial" "medium" "$summary" \
      "Relatório completo no host: vps-sec audit. Daqui em diante só problemas NOVOS geram alerta." \
      "audit_initial"
    return 0
  fi

  # Resolvidos: estavam no anterior e sumiram. Um evento só, com a lista —
  # fecha o ciclo no receptor (ticket/alerta aberto pode ser encerrado).
  local resolved
  resolved="$(comm -23 <(printf '%s\n' "$prev_ids" | sed '/^$/d' | sort -u) <(printf '%s\n' "$cur_ids" | sed '/^$/d' | sort -u))"
  if [[ -n "$resolved" ]]; then
    alert_send "audit_finding_resolved" "low" \
      "$(jq -n --argjson ids "$(printf '%s\n' "$resolved" | jq -R -s 'split("\n") | map(select(length>0))')" '{check_ids:$ids}')" \
      "" "audit_resolved:$(short_sha1 "$resolved")"
  fi

  local id
  while IFS= read -r id; do
    [[ -z "$id" ]] && continue
    if ! grep -qxF "$id" <<<"$prev_ids"; then
      # Finding novo → alerta.
      local sev title detail action
      sev="$(jq -r --arg id "$id" '.findings[] | select(.id==$id) | .severity' <<<"$current_json")"
      title="$(jq -r --arg id "$id" '.findings[] | select(.id==$id) | .title' <<<"$current_json")"
      detail="$(jq -r --arg id "$id" '.findings[] | select(.id==$id) | .detail' <<<"$current_json")"
      action="$(jq -r --arg id "$id" '.findings[] | select(.id==$id) | .suggested_action // ""' <<<"$current_json")"
      local details_json
      details_json="$(jq -n --arg id "$id" --arg t "$title" --arg d "$detail" \
                      '{check_id:$id, title:$t, detail:$d}')"
      alert_send "audit_finding" "$sev" "$details_json" "$action" "audit:$id"
    fi
  done <<<"$cur_ids"
}

# Somente relatórios históricos gerados pelo agente, sem tocar no symlink latest.
_audit_prune_reports() {
  local days="${AUDIT_RETENTION_DAYS:-30}"
  [[ "$days" =~ ^[1-9][0-9]*$ ]] || { warn "AUDIT_RETENTION_DAYS inválido — retenção ignorada"; return 0; }
  find "$VPS_SEC_LOG_DIR" -maxdepth 1 -type f \
    \( -name 'audit-[0-9]*.json' -o -name 'audit-[0-9]*.txt' \) \
    -mmin "+$((days * 1440))" -delete 2>/dev/null || true
}
