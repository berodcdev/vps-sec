#!/usr/bin/env bash
# Contrato do evento: todo event_type emitido pelo código está no schema, e o
# payload gerado tem exatamente os campos e formatos do schema.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
schema="$SRC/docs/event.schema.json"
chk 'schema é JSON válido' "$(jq -e .properties.event_type.enum "$schema" >/dev/null && echo yes)" yes

# Chamadas reais: alert_send/_alert_emit/_alert_payload "tipo" e _notify tipo.
emitted="$(grep -rhoE '(alert_send|_alert_emit|_alert_payload) +"?[a-z_]+"? +"?(info|low|medium|high|critical|\$)' \
  "$SRC"/bin "$SRC"/lib "$SRC"/modules | awk '{gsub(/"/,"",$2); print $2}'
  grep -hoE '_notify [a-z_]+' "$SRC"/uninstall.sh | awk '{print $2}')"
missing="$(comm -23 <(sort -u <<<"$emitted") <(jq -r '.properties.event_type.enum[]' "$schema" | sort -u))"
chk 'todo event_type emitido está no schema' "${missing:-nenhum}" nenhum
stale="$(comm -13 <(sort -u <<<"$emitted") <(jq -r '.properties.event_type.enum[]' "$schema" | sort -u))"
chk 'schema não lista tipo que o código não emite' "${stale:-nenhum}" nenhum

export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/alert.sh"
NODE_NAME=vps-test PRIMARY_IP=203.0.113.7
_alert_payload new_user high '{"user":"x"}' "acao" new_user:x
p="$ALERT_PAYLOAD"
chk 'payload sem campos fora do schema' \
  "$(jq --slurpfile s "$schema" '[keys[] | select(. as $k | $s[0].properties | has($k) | not)] | length' <<<"$p")" 0
chk 'payload tem todos os obrigatórios' \
  "$(jq --slurpfile s "$schema" '[$s[0].required[] as $r | select(has($r) | not)] | length' <<<"$p")" 0
chk 'timestamp no formato do schema' "$(jq -r '.timestamp | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")' <<<"$p")" true
chk 'event_id no formato do schema' "$(jq -r '.event_id | test("^[0-9a-f]{16}$")' <<<"$p")" true
chk 'agent_version semver' "$(jq -r '.agent_version | test("^[0-9]+\\.[0-9]+\\.[0-9]+$")' <<<"$p")" true
chk 'suppressed_since_last inteiro' "$(jq -r '.suppressed_since_last | type' <<<"$p")" number
exit "$fail"
