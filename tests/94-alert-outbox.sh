#!/usr/bin/env bash
# Outbox de alertas: fila sem travamento, corte por severidade, tetos por faixa,
# shellcheck disable=SC2218  # mocks redefinem funções reais ao longo da suíte
# auto-learn que não absorve o que foi cortado, HMAC, heartbeat e parada.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/alert.sh"
. "$SRC/lib/baseline.sh"
. "$SRC/modules/monitor/state-scan.sh"
ensure_dirs
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
spool_count(){ find "$VPS_SEC_STATE/spool" -maxdepth 1 -name '*.json' | wc -l | tr -d ' '; }
WEBHOOK_URL=http://fixture.invalid/hook

echo "== fila não trava em payload envenenado =="
_alert_spool_write '{"n":1}' a1 high; sleep 1
_alert_spool_write '{"n":2}' a2 high
_alert_post(){ if [[ "$1" == *'"n":1'* ]]; then ALERT_HTTP_CODE=422; return 3; fi; printf '%s\n' "$1" >>"$TESTROOT/delivered"; return 0; }
alert_flush_spool; chk 'drenagem conclui apesar do 422' "$?" 0
chk 'evento seguinte entregue' "$(grep -c '"n":2' "$TESTROOT/delivered")" 1
chk 'envenenado vai para dead-letter' "$(find "$VPS_SEC_STATE/spool/dead" -name '*a1.json' | wc -l | tr -d ' ')" 1
chk 'fila vazia' "$(spool_count)" 0

echo "== endpoint fora preserva ordem e retorna erro =="
_alert_post(){ ALERT_HTTP_CODE=404; return 1; }
_alert_spool_write '{"n":3}' a3 low
if alert_flush_spool; then rc=0; else rc=$?; fi
chk '404 (workflow desativado) é recuperável' "$rc" 1
chk '404 mantém o evento na fila' "$(spool_count)" 1

echo "== corte da fila descarta a menor severidade primeiro =="
SPOOL_MAX=3
rm -f "$VPS_SEC_STATE"/spool/*.json
_alert_spool_write '{}' crit critical
_alert_spool_write '{}' low1 low
_alert_spool_write '{}' info1 info
_alert_spool_write '{}' high1 high
chk 'fila respeita o limite' "$(spool_count)" 3
chk 'critical preservado' "$(find "$VPS_SEC_STATE/spool" -name '*-crit.json' | wc -l | tr -d ' ')" 1
chk 'info descartado primeiro' "$(find "$VPS_SEC_STATE/spool" -name '*-info1.json' | wc -l | tr -d ' ')" 0
SPOOL_MAX=500; rm -f "$VPS_SEC_STATE"/spool/*.json

echo "== tetos por faixa =="
_alert_emit(){ printf '%s|%s\n' "$1" "$2" >>"$TESTROOT/emitted"; }
GLOBAL_ALERT_CAP_HOUR=2 GLOBAL_ALERT_CAP_HOUR_HIGH=1
: >"$TESTROOT/emitted"
for i in 1 2 3 4; do alert_send new_listening_port medium '{}' '' "m$i"; done
chk 'faixa baixa cortada no teto' "$ALERT_LAST_RESULT" capped
alert_send new_listening_port high '{}' '' h1
chk 'high tem orçamento próprio' "$ALERT_LAST_RESULT" sent
alert_send new_listening_port high '{}' '' h2
chk 'high também tem teto' "$ALERT_LAST_RESULT" capped
alert_send ufw_disabled critical '{}' '' c1
chk 'critical nunca é cortado' "$ALERT_LAST_RESULT" sent
chk 'alert_storm emitido uma vez por faixa' "$(grep -c '^alert_storm|critical' "$TESTROOT/emitted")" 2
chk 'chave cortada registrada' "$(alert_was_capped m3 && echo yes)" yes
GLOBAL_ALERT_CAP_HOUR=30 GLOBAL_ALERT_CAP_HOUR_HIGH=60
rm -f "$VPS_SEC_STATE"/dedup/.global*

echo "== auto-learn não absorve novidade cortada =="
printf 'tcp *:22\n' >"$VPS_SEC_STATE/baseline/ports.txt"
baseline_collect_ports(){ printf 'tcp *:22\ntcp *:8080\ntcp *:9090\n'; }
_port_process(){ echo test; }
alert_send(){ ALERT_LAST_RESULT=sent; if [[ "$5" == *9090* ]]; then ALERT_LAST_RESULT=capped; ALERT_CAPPED_KEYS+="$5"$'\n'; fi; }
ALERT_CAPPED_KEYS=""; _scan_ports
ALERT_CAPPED_KEYS=""; _scan_ports
chk 'porta alertada entra no baseline' "$(grep -c ':8080' "$VPS_SEC_STATE/baseline/ports.txt")" 1
chk 'porta cortada fica fora do baseline' "$(grep -c ':9090' "$VPS_SEC_STATE/baseline/ports.txt")" 0
alert_send(){ ALERT_LAST_RESULT=sent; printf '%s\n' "$5" >>"$TESTROOT/realerted"; }
ALERT_CAPPED_KEYS=""; _scan_ports
chk 'porta cortada volta a alertar depois' "$(grep -c ':9090' "$TESTROOT/realerted")" 1
chk 'e então é absorvida' "$(grep -c ':9090' "$VPS_SEC_STATE/baseline/ports.txt")" 1

INTEGRITY_WATCHLIST="$TESTROOT/f1 $TESTROOT/f2"
echo a >"$TESTROOT/f1"; echo b >"$TESTROOT/f2"
baseline_refresh_integrity
echo A >"$TESTROOT/f1"; echo B >"$TESTROOT/f2"
alert_send(){ ALERT_LAST_RESULT=sent; if [[ "$5" == *"/f2:"* ]]; then ALERT_LAST_RESULT=capped; ALERT_CAPPED_KEYS+="$5"$'\n'; fi; }
ALERT_CAPPED_KEYS=""; _scan_integrity
chk 'integridade absorve o que foi alertado' "$(grep -c "$(sha256sum "$TESTROOT/f1" | cut -c1-64)" "$VPS_SEC_STATE/baseline/integrity.sha256")" 1
chk 'integridade mantém hash antigo do cortado' "$(grep -c "$(printf 'b\n' | sha256sum | cut -c1-64)" "$VPS_SEC_STATE/baseline/integrity.sha256")" 1
: >"$TESTROOT/realerted"
alert_send(){ ALERT_LAST_RESULT=sent; printf '%s\n' "$5" >>"$TESTROOT/realerted"; }
ALERT_CAPPED_KEYS=""; _scan_integrity
chk 'alteração cortada volta a alertar' "$(grep -c '/f2:' "$TESTROOT/realerted")" 1
chk 'alteração já alertada não repete' "$(grep -c '/f1:' "$TESTROOT/realerted")" 0
unset -f alert_send _alert_emit
. "$SRC/lib/alert.sh"

echo "== HMAC no POST =="
WEBHOOK_SECRET="$(printf '%064d' 7)"
curl(){ cat >"$TESTROOT/curlcfg"; printf 200; }
_alert_post '{"x":1}'; chk 'POST assinado entregue' "$?" 0
ts="$(sed -n 's/^header = "X-VpsSec-Timestamp: \([0-9]*\)"$/\1/p' "$TESTROOT/curlcfg")"
sig="$(sed -n 's/^header = "X-VpsSec-Signature: sha256=\([0-9a-f]*\)"$/\1/p' "$TESTROOT/curlcfg")"
expected="$(printf '%s.%s' "$ts" '{"x":1}' | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$WEBHOOK_SECRET" | awk '{print $NF}')"
chk 'assinatura confere com HMAC-SHA256 padrão' "$sig" "$expected"
chk 'segredo não vai para o argv' "$(grep -c "$WEBHOOK_SECRET" "$TESTROOT/curlcfg")" 0
WEBHOOK_SECRET=""
_alert_post '{"x":1}'
chk 'sem segredo, sem cabeçalho de assinatura' "$(grep -c Signature "$TESTROOT/curlcfg")" 0
unset -f curl

echo "== heartbeat e monitor =="
_alert_post(){ ALERT_HTTP_CODE=000; return 1; }
alert_heartbeat
chk 'heartbeat com webhook fora não vai para a fila' "$(spool_count)" 0
_alert_post(){ printf '%s\n' "$1" >"$TESTROOT/hb"; return 0; }
alert_heartbeat
chk 'heartbeat traz intervalo e fila' "$(jq -r '[.event_type, .details.interval_seconds, .details.spooled_alerts] | join("|")' "$TESTROOT/hb")" 'heartbeat|600|0'
VPS_SEC_IN_MONITOR=1
_alert_post(){ touch "$TESTROOT/posted-inline"; return 0; }
_alert_emit new_user high '{}' '' k
chk 'no monitor, detecção só enfileira' "$(test ! -e "$TESTROOT/posted-inline" && spool_count)" 1
VPS_SEC_IN_MONITOR=0
rm -f "$VPS_SEC_STATE"/spool/*.json

# Parada do monitor: processo real, sinal real.
cat >"$TESTROOT/stop.sh" <<'SH'
. "$SRC/lib/common.sh"; config_defaults; WEBHOOK_URL=http://fixture.invalid/hook
. "$SRC/lib/alert.sh"; . "$SRC/modules/monitor/run.sh"
_alert_post(){ printf '%s\n' "$1" >>"$TESTROOT/stop-events"; return 0; }
systemctl(){ echo "${FAKE_STATE:-running}"; }
_MONITOR_PIDS=(); MONITOR_STARTED_AT=$EPOCHSECONDS
trap '_monitor_on_term' TERM
touch "$TESTROOT/stop-ready"; while :; do sleep 0.1; done
SH
stop_case() {
  rm -f "$TESTROOT/stop-ready" "$TESTROOT/stop-events"
  FAKE_STATE="$1" bash "$TESTROOT/stop.sh" & local p=$!
  for ((i=0; i<100; i++)); do [[ -e "$TESTROOT/stop-ready" ]] && break; sleep 0.05; done
  kill -TERM "$p"; wait "$p" 2>/dev/null
}
export SRC TESTROOT VPS_SEC_STATE VPS_SEC_LOG_DIR VPS_SEC_PREFIX
stop_case running
chk 'stop manual vira agent_stop high' "$(jq -r '"\(.event_type)|\(.severity)|\(.details.reason)"' "$TESTROOT/stop-events" 2>/dev/null)" 'agent_stop|high|stop'
stop_case stopping
chk 'desligamento do host vira low' "$(jq -r '"\(.severity)|\(.details.reason)"' "$TESTROOT/stop-events" 2>/dev/null)" 'low|shutdown'
printf 'upgrade %s\n' "$EPOCHSECONDS" >"$VPS_SEC_STATE/expected-stop"
stop_case running
chk 'restart do upgrade não alerta' "$(test ! -e "$TESTROOT/stop-events" && echo yes)" yes
chk 'marcador de parada é consumido' "$(test ! -e "$VPS_SEC_STATE/expected-stop" && echo yes)" yes
printf 'upgrade %s\n' "$(( EPOCHSECONDS - 3600 ))" >"$VPS_SEC_STATE/expected-stop"
stop_case running
chk 'marcador velho não silencia a parada' "$(jq -r .event_type "$TESTROOT/stop-events" 2>/dev/null)" agent_stop
exit "$fail"
