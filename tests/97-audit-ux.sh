#!/usr/bin/env bash
# Audit: --only parcial sem efeitos colaterais, cobertura, prazo por módulo e
# evento de finding resolvido.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
mkdir -p "$VPS_SEC_STATE" "$VPS_SEC_LOG_DIR"

echo "== --only =="
json="$("$SRC/bin/vps-sec" audit --json --only SSH 2>/dev/null)"
chk 'só findings do prefixo pedido' "$(jq '[.findings[].id | select(startswith("SSH-") | not)] | length' <<<"$json")" 0
chk 'há findings do prefixo' "$(jq '[.findings[]] | length > 0' <<<"$json")" true
chk 'auditoria parcial não grava relatório' "$(find "$VPS_SEC_LOG_DIR" -name 'audit-*.json' | wc -l | tr -d ' ')" 0
"$SRC/bin/vps-sec" audit --only >/dev/null 2>&1; chk '--only sem valor é erro claro' "$?" 1

echo "== cobertura =="
json="$("$SRC/bin/vps-sec" audit --json --quiet 2>/dev/null)"
chk 'cobertura no JSON' "$(jq -r '.summary.coverage_pct | type' <<<"$json")" number
chk 'cobertura entre 0 e 100' "$(jq '.summary.coverage_pct >= 0 and .summary.coverage_pct <= 100' <<<"$json")" true

echo "== prazo por módulo =="
(
  . "$SRC/lib/common.sh"; config_defaults
  . "$SRC/modules/audit/run.sh"
  report_init
  audit_hang(){ sleep 30; }
  AUDIT_MODULE_TIMEOUT=1
  start=$EPOCHSECONDS
  _audit_run_module audit_hang 2>/dev/null
  echo "elapsed=$(( EPOCHSECONDS - start ))"
  grep -c $'^AUDIT-TIMEOUT\tinfo\tSKIPPED' "$REPORT_FINDINGS_FILE"
) >"$TESTROOT/hang" 2>&1
chk 'módulo pendurado é interrompido no prazo' "$(sed -n 's/^elapsed=//p' "$TESTROOT/hang" | awk '{print ($1 <= 4)}')" 1
chk 'interrupção vira SKIPPED' "$(tail -n1 "$TESTROOT/hang")" 1

echo "== finding resolvido =="
(
  . "$SRC/lib/common.sh"; config_defaults
  . "$SRC/modules/audit/run.sh"
  WEBHOOK_URL=http://fixture.invalid
  . "$SRC/lib/alert.sh"
  alert_send(){ printf '%s|%s|%s\n' "$1" "$2" "$(jq -c . <<<"$3")" >>"$TESTROOT/sent"; }
  printf 'SSH-001\nFW-001\n' >"$VPS_SEC_STATE/audit-prev-ids.txt"
  cur='{"findings":[{"id":"SSH-001","status":"FAIL","severity":"high","title":"t","detail":"d"}]}'
  # A função recarrega $VPS_SEC_PREFIX/lib/alert.sh: aponte para um vazio
  # para o mock de alert_send sobreviver.
  VPS_SEC_PREFIX="$TESTROOT/noalert"; mkdir -p "$TESTROOT/noalert/lib"; : >"$TESTROOT/noalert/lib/alert.sh"
  _audit_alert_new_findings "$cur"
)
chk 'resolvido gera um evento com a lista' "$(grep -c '^audit_finding_resolved|low|' "$TESTROOT/sent")" 1
chk 'lista traz o check que sumiu' "$(grep '^audit_finding_resolved' "$TESTROOT/sent" | cut -d'|' -f3 | jq -r '.check_ids | join(",")')" FW-001
chk 'finding que continua não reabre' "$(grep -c '^audit_finding|' "$TESTROOT/sent")" 0
exit "$fail"
