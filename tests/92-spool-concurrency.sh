#!/usr/bin/env bash
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/alert.sh"
ensure_dirs
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
WEBHOOK_URL=http://fixture.invalid
_alert_spool_write '{"id":"one"}' fixture
_alert_post(){ printf '%s\n' "$BASHPID" >>"$TESTROOT/deliveries"; sleep 1; }
alert_flush_spool & first=$!
# Aguarde o primeiro POST para garantir sobreposição, sem depender do scheduler.
for ((i=0; i<200; i++)); do [[ ! -e "$TESTROOT/deliveries" ]] || break; sleep 0.01; done
alert_flush_spool & second=$!
wait "$first" "$second"
chk 'duas drenagens concorrentes entregam o evento uma vez' "$(wc -l <"$TESTROOT/deliveries" | tr -d ' ')" 1
chk 'evento entregue sai da fila' "$(find "$VPS_SEC_STATE/spool" -name '*.json' | wc -l | tr -d ' ')" 0
_alert_spool_write '{"id":"two"}' retry
_alert_post(){ return 1; }
if alert_flush_spool; then rc=0; else rc=$?; fi
chk 'falha de envio retorna erro' "$rc" 1
chk 'falha preserva evento para recuperação' "$(find "$VPS_SEC_STATE/spool" -name '*.json' | wc -l | tr -d ' ')" 1
_alert_post(){ printf '%s\n' "$BASHPID" >>"$TESTROOT/deliveries"; }
alert_flush_spool
chk 'lock é liberado também após falha' "$(wc -l <"$TESTROOT/deliveries" | tr -d ' ')" 2
chk 'recuperação esvazia fila' "$(find "$VPS_SEC_STATE/spool" -name '*.json' | wc -l | tr -d ' ')" 0
chk 'escrita atômica não deixa temporários' "$(find "$VPS_SEC_STATE/spool" -name '.event.*' | wc -l | tr -d ' ')" 0
exit "$fail"
