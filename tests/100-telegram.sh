#!/usr/bin/env bash
# Canal Telegram: mensagem legível, sem som abaixo do limiar, token fora do
# argv, filtros, códigos de erro da Bot API, convivência com o webhook e
# heartbeat externo. A API é simulada por um curl falso.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/alert.sh"
ensure_dirs
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }

# curl falso: grava argv, config (stdin) e corpo; responde conforme a URL.
mkdir -p "$TESTROOT/bin"; LOG="$TESTROOT/curl.log"; export LOG
cat >"$TESTROOT/bin/curl" <<'MOCK'
#!/usr/bin/env bash
out=/dev/null body=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[i]}" in -o) out="${args[i+1]}" ;; --data-binary) body="${args[i+1]}" ;; esac
done
cfg="$(cat)"
url="$(sed -n 's/^url = "\(.*\)"$/\1/p' <<<"$cfg")"
n=$(( $(grep -c '^REQ' "$LOG" 2>/dev/null || echo 0) + 1 ))
{ printf 'REQ %s\nARGV %s\nURL %s\nBODY %s\n' "$n" "$*" "$url" "$body"; } >>"$LOG"
case "$url" in
  *hc.test*) exit 0 ;;
  *hook.test*) printf 204; exit 0 ;;
esac
# Respostas do Telegram em fila: MOCK_TG="código|descrição código|descrição ..."
read -r -a seq <<<"${MOCK_TG:-200}"
idx=$(( $(grep -c '^URL .*/bot' "$LOG") - 1 ))
(( idx >= ${#seq[@]} )) && idx=$(( ${#seq[@]} - 1 ))
code="${seq[idx]%%|*}" desc=""; [[ "${seq[idx]}" == *"|"* ]] && desc="${seq[idx]#*|}"; desc="${desc//_/ }"
if [[ "$url" == */getUpdates ]]; then
  printf '%s' '{"ok":true,"result":[{"message":{"chat":{"id":123456789,"type":"private","first_name":"Ana"}}},{"my_chat_member":{"chat":{"id":-1001234567890,"type":"supergroup","title":"Alertas VPS"}}}]}' >"$out"
else
  jq -cn --arg d "$desc" --argjson c "$code" '{ok:($c==200), description:$d}' >"$out"
fi
printf '%s' "$code"
MOCK
chmod +x "$TESTROOT/bin/curl"; export PATH="$TESTROOT/bin:$PATH"
export MOCK_TG=200
TOKEN="123456789:AAH-secretTokenValue_abcdefghijklmnop"
reset(){ : >"$LOG"; rm -rf "$VPS_SEC_STATE/spool"; }
tgq(){ find "$VPS_SEC_STATE/spool/telegram" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l | tr -d ' '; }
body(){ sed -n "s/^BODY //p" "$LOG" | sed -n "${1}p"; }

echo "== mensagem =="
NODE_NAME=vps-app-01 PRIMARY_IP=203.0.113.7
_alert_payload container_down high '{"service":"prod/<db>&x","message":"caiu"}' 'Reinicie' k
_tg_render "$ALERT_PAYLOAD"
chk 'título legível' "$(head -n1 <<<"$TG_TEXT")" '🟠 <b>Container caiu</b>'
chk 'HTML escapado' "$(grep -c 'prod/&lt;db&gt;&amp;x' <<<"$TG_TEXT")" 1
chk 'high toca o celular' "$TG_SILENT" false
_alert_payload new_listening_port medium '{}' '' k; _tg_render "$ALERT_PAYLOAD"
chk 'medium chega sem som' "$TG_SILENT" true
_alert_payload digest info '{}' '' k; _tg_render "$ALERT_PAYLOAD"
chk 'resumo diário sem som' "$TG_SILENT" true
_alert_payload test info "$(jq -n --arg m "$(printf 'x%.0s' {1..5000})" '{message:$m, extra:$m}')" '' k
_tg_render "$ALERT_PAYLOAD"
chk 'mensagem longa cabe no limite' "$(( ${#TG_TEXT} <= 4000 ))" 1

echo "== entrega =="
TELEGRAM_BOT_TOKEN="$TOKEN" TELEGRAM_CHAT_ID="-1001234567890"
reset; MOCK_TG=200
_alert_emit ssh_auth_burst critical '{"failed_attempts":50}' 'ação' burst; chk 'entregue' "$?" 0
chk 'fila do Telegram vazia' "$(tgq)" 0
chk 'token fora do argv' "$(grep '^ARGV' "$LOG" | grep -c "$TOKEN")" 0
chk 'token só na URL do --config' "$(grep -c "^URL https://api.telegram.org/bot$TOKEN/sendMessage" "$LOG")" 1
chk 'chat e HTML no corpo' "$(body 1 | jq -r '[.chat_id,.parse_mode,.disable_notification]|join(",")')" '-1001234567890,HTML,false'
chk 'sem fila no webhook (não configurado)' "$(find "$VPS_SEC_STATE/spool" -maxdepth 1 -name '*.json' | wc -l | tr -d ' ')" 0

echo "== filtros =="
reset; TELEGRAM_MIN_SEVERITY=high
_alert_emit new_listening_port medium '{}' '' p; chk 'abaixo do mínimo não vai' "$(grep -c '^REQ' "$LOG")" 0
_alert_emit digest info '{}' '' d; chk 'resumo diário vai mesmo assim' "$(grep -c '^REQ' "$LOG")" 1
TELEGRAM_MIN_SEVERITY=low

echo "== erros da Bot API =="
reset; MOCK_TG="429|Too_Many_Requests"
if _alert_emit container_down high '{}' '' a; then rc=0; else rc=$?; fi
chk '429 fica na fila' "$rc/$(tgq)" 1/1
reset; MOCK_TG="401|Unauthorized"; _alert_emit container_down high '{}' '' a
chk 'token inválido segura na fila' "$(tgq)" 1
reset; MOCK_TG="400|Bad_Request:_chat_not_found"; _alert_emit container_down high '{}' '' a
chk 'chat errado segura na fila' "$(tgq)" 1
reset; MOCK_TG="400|Bad_Request:_can't_parse_entities 200"; _alert_emit container_down high '{}' '' a
chk 'marcação recusada: reenvia em texto puro' "$(tgq)/$(body 2 | jq -r '.parse_mode // "plain"')" 0/plain
reset; MOCK_TG="400|Bad_Request:_message_is_too_long 200"
_alert_spool_write '{"event_type":"x","severity":"high","hostname":"h","timestamp":"2026-01-01T00:00:00Z","agent_version":"1"}' p1 high telegram; sleep 1
_alert_spool_write '{"event_type":"y","severity":"high","hostname":"h","timestamp":"2026-01-01T00:00:00Z","agent_version":"1"}' p2 high telegram
alert_flush_spool; chk 'recusa permanente vai para dead e a fila anda' "$(tgq)/$(find "$VPS_SEC_STATE/spool/telegram/dead" -name '*.json' | wc -l | tr -d ' ')" 0/1
chk 'contagem total de recusados' "$(alert_spool_counts)" '0 1'

echo "== Telegram + webhook =="
reset; MOCK_TG=200; WEBHOOK_URL=http://hook.test/x
_alert_emit container_down high '{}' '' both
chk 'os dois canais receberam' "$(grep -c '^URL http://hook.test' "$LOG")/$(grep -c '^URL .*/sendMessage' "$LOG")" 1/1
reset; MOCK_TG="500|x"
_alert_emit container_down high '{}' '' both2
chk 'Telegram fora não segura o webhook' "$(grep -c '^URL http://hook.test' "$LOG")/$(tgq)" 1/1
WEBHOOK_URL=""

echo "== sem canal =="
reset; TELEGRAM_BOT_TOKEN="" ; if _alert_emit container_down high '{}' '' none; then rc=0; else rc=$?; fi
chk 'sem canal: não acumula fila velha' "$rc/$(find "$VPS_SEC_STATE/spool" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')" 1/0
TELEGRAM_BOT_TOKEN="$TOKEN"

echo "== parada do monitor =="
reset; MOCK_TG="500|x"
_alert_payload agent_stop high '{}' '' s
_alert_deliver_now "$ALERT_PAYLOAD" "$ALERT_LAST_EVENT_ID" high agent_stop
chk 'parada sem rede fica na fila para o próximo start' "$(tgq)" 1

echo "== heartbeat externo =="
reset; HEARTBEAT_URL="https://hc.test/ping/abc"
alert_heartbeat; chk 'ping aceito' "$?" 0
chk 'pingou a URL' "$(grep -c '^URL https://hc.test/ping/abc' "$LOG")" 1
chk 'heartbeat não vai ao Telegram' "$(grep -c '/sendMessage' "$LOG")" 0
HEARTBEAT_URL=""

echo "== descobrir o chat id =="
reset; MOCK_TG=200; out="$(alert_telegram_chats)"
chk 'lista chat privado' "$(grep -c '^123456789 *private *Ana' <<<"$out")" 1
chk 'lista grupo' "$(grep -c '^-1001234567890 *supergroup *Alertas VPS' <<<"$out")" 1

echo "== validação do config =="
v(){ ( config_defaults; TELEGRAM_BOT_TOKEN="$1"; TELEGRAM_CHAT_ID="$2"; config_validate ) >/dev/null 2>&1 && echo ok || echo erro; }
chk 'token e chat válidos' "$(v "$TOKEN" -1001234567890)" ok
chk 'canal @nome' "$(v "$TOKEN" @alertas_vps)" ok
chk 'token malformado' "$(v 'abc' 1)" erro
chk 'chat ausente' "$(v "$TOKEN" '')" erro
chk 'severidade inválida' "$( ( config_defaults; TELEGRAM_NOTIFY_SEVERITY=alta; config_validate ) >/dev/null 2>&1 && echo ok || echo erro)" erro
exit "$fail"
