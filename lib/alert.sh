#!/usr/bin/env bash
# lib/alert.sh — envio de alertas ao webhook do n8n. Carregado via `source`.
# Depende de common.sh (já sourced), jq e curl.
#
# Modelo OUTBOX: todo alerta vira primeiro um arquivo na fila em disco
# ($VPS_SEC_STATE/spool). Quem entrega é a drenagem da fila:
#   - dentro do monitor (VPS_SEC_IN_MONITOR=1), um worker dedicado drena com
#     backoff exponencial — os loops de detecção NUNCA esperam a rede;
#   - nos comandos avulsos (audit, digest, harden), quem emite drena na hora.
# Fila travada não existe: payload recusado de forma permanente (400/413/422)
# vai para spool/dead e a drenagem segue com o próximo.
#
# Autenticidade: com WEBHOOK_SECRET configurado, cada POST leva
#   X-VpsSec-Timestamp: <epoch>
#   X-VpsSec-Signature: sha256=<HMAC-SHA256(secret, "<epoch>.<corpo>")>
# O n8n recalcula e recusa assinatura errada ou timestamp fora de ±5 min.

_alert_version() { cat "$VPS_SEC_PREFIX/VERSION" 2>/dev/null || echo "0.0.0"; }

SPOOL_MAX=500
DEAD_MAX=200

# ── HMAC-SHA256 sem expor o segredo no argv ─────────────────────────────────
# `openssl dgst -hmac <segredo>` deixaria o segredo visível em /proc/*/cmdline
# para qualquer usuário local. Aqui o HMAC é montado com sha256sum e o printf
# builtin (que não cria processo): HMAC = H((K^opad) || H((K^ipad) || msg)).
# _hmac_sha256 <hexkey> → lê a mensagem do stdin, imprime o hex.
# "a1b2" → "\\xa1\\xb2" (para printf %b).
_hex_esc() { local h="$1" out="" i; for ((i = 0; i < ${#h}; i += 2)); do out+="\\x${h:i:2}"; done; printf '%s' "$out"; }
_hmac_sha256() {
  local key="$1" i byte ipad="" opad="" inner
  # Chave maior que o bloco (64 bytes) é reduzida por hash, como na RFC 2104.
  if (( ${#key} > 128 )); then
    key="$(printf '%b' "$(_hex_esc "$key")" | sha256sum | cut -c1-64)"
  fi
  while (( ${#key} < 128 )); do key+="00"; done
  for ((i = 0; i < 128; i += 2)); do
    byte=$(( 16#${key:i:2} ))
    printf -v ipad '%s\\x%02x' "$ipad" $(( byte ^ 0x36 ))
    printf -v opad '%s\\x%02x' "$opad" $(( byte ^ 0x5c ))
  done
  inner="$({ printf '%b' "$ipad"; cat; } | sha256sum | cut -c1-64)"
  { printf '%b' "$opad"; printf '%b' "$(_hex_esc "$inner")"; } | sha256sum | cut -c1-64
}

# ── Núcleo do envio HTTP ────────────────────────────────────────────────────
# _alert_post <payload_json>
#   0 = entregue (2xx) · 1 = tentar de novo depois (rede, 5xx, 401/403/404/
#   405/410/429: endpoint fora ou desativado no n8n) · 2 = configuração
#   inválida · 3 = payload recusado de forma permanente (400/413/422).
# URL, cabeçalhos e assinatura vão via --config no stdin (nunca no argv).
_alert_post() {
  local payload="$1"
  ALERT_HTTP_CODE="invalid-url"
  [[ -z "${WEBHOOK_URL:-}" ]] && return 1
  [[ "$WEBHOOK_URL" == http://* || "$WEBHOOK_URL" == https://* ]] || return 2
  [[ "$WEBHOOK_URL" != *[$'\n\r']* ]] || return 2

  local code escaped="${WEBHOOK_URL//\\/\\\\}" cfg ts sig
  escaped="${escaped//\"/\\\"}"
  printf -v cfg 'url = "%s"\n' "$escaped"
  if [[ -n "${WEBHOOK_SECRET:-}" ]]; then
    ts="$EPOCHSECONDS"
    sig="$(printf '%s.%s' "$ts" "$payload" | _hmac_sha256 "$WEBHOOK_SECRET")" || return 1
    printf -v cfg '%sheader = "X-VpsSec-Timestamp: %s"\nheader = "X-VpsSec-Signature: sha256=%s"\n' "$cfg" "$ts" "$sig"
  fi
  code="$(printf '%s' "$cfg" | curl -sS -o /dev/null \
            -w '%{http_code}' --max-time "${ALERT_HTTP_TIMEOUT:-10}" \
            -H 'Content-Type: application/json' \
            -X POST --data-binary "$payload" \
            --config - 2>/dev/null || echo 000)"

  ALERT_HTTP_CODE="$code"
  case "$code" in
    2*) return 0 ;;
    400|413|422) return 3 ;;
    *)  return 1 ;;
  esac
}

# ── Fila (outbox) ───────────────────────────────────────────────────────────
# Nome: <epoch>-<rank da severidade>-<event_id>.json. A ordem do nome é a
# ordem cronológica de entrega; o rank decide quem sai primeiro no corte.
# _alert_spool_write <payload> <event_id> [severity]
_alert_spool_write() {
  local payload="$1" event_id="$2" sev="${3:-medium}"
  install -d -m 700 "$VPS_SEC_STATE/spool" 2>/dev/null || return 1
  local f tmp
  f="$VPS_SEC_STATE/spool/$EPOCHSECONDS-$(severity_rank "$sev")-${event_id}.json"
  tmp="$(mktemp "$VPS_SEC_STATE/spool/.event.XXXXXX")" || return 1
  if ! printf '%s\n' "$payload" >"$tmp" || ! mv "$tmp" "$f"; then
    rm -f "$tmp"; return 1
  fi
  _alert_spool_trim
}

# Corte em SPOOL_MAX: sai primeiro a menor severidade, depois o mais antigo.
# Um webhook fora por dias não pode empurrar um critical para fora da fila
# por causa de centenas de avisos de baixa prioridade.
_alert_spool_trim() {
  local dir="$VPS_SEC_STATE/spool" count
  count="$(find "$dir" -maxdepth 1 -type f -name '*.json' 2>/dev/null | wc -l)"
  (( count > SPOOL_MAX )) || return 0
  find "$dir" -maxdepth 1 -type f -name '*.json' -printf '%f\n' 2>/dev/null \
    | awk -F- '{ r = ($2 ~ /^[0-4]$/ && NF >= 3) ? $2 : 2; print r, $1, $0 }' \
    | sort -k1,1n -k2,2n | sed -n "1,$(( count - SPOOL_MAX ))p" | cut -d' ' -f3- \
    | while IFS= read -r name; do rm -f -- "$dir/$name"; done
  log_file "spool acima de $SPOOL_MAX — $(( count - SPOOL_MAX )) evento(s) de menor severidade descartado(s)" \
    "$VPS_SEC_LOG_DIR/monitor.log"
}

# Drena a fila em ordem. Serializado entre workers, digest e CLI por flock.
# Retorna 0 se esvaziou, 1 se parou porque o endpoint não aceitou agora.
alert_flush_spool() {
  [[ -z "${WEBHOOK_URL:-}" ]] && return 0
  install -d -m 700 "$VPS_SEC_STATE/spool" 2>/dev/null || return 1
  {
    flock -n 7 || return 0
    local f payload rc
    for f in "$VPS_SEC_STATE"/spool/*.json; do
      [[ -f "$f" ]] || continue
      payload="$(cat "$f" 2>/dev/null)" || continue
      if _alert_post "$payload"; then rc=0; else rc=$?; fi
      case "$rc" in
        0) rm -f "$f" ;;
        3) _alert_dead_letter "$f" ;;
        *) return 1 ;;
      esac
    done
    return 0
  } 7>"$VPS_SEC_STATE/spool/.flush.lock"
}

_alert_dead_letter() {
  local f="$1" dead="$VPS_SEC_STATE/spool/dead"
  install -d -m 700 "$dead" 2>/dev/null || { rm -f "$f"; return 0; }
  mv -f "$f" "$dead/" 2>/dev/null || rm -f "$f"
  log_file "payload recusado pelo webhook (HTTP $ALERT_HTTP_CODE): $(basename "$f") → spool/dead" \
    "$VPS_SEC_LOG_DIR/monitor.log"
  local n; n="$(find "$dead" -maxdepth 1 -type f -name '*.json' | wc -l)"
  if (( n > DEAD_MAX )); then
    find "$dead" -maxdepth 1 -type f -name '*.json' -printf '%f\n' | sort | sed -n "1,$(( n - DEAD_MAX ))p" \
      | while IFS= read -r name; do rm -f -- "$dead/$name"; done
  fi
}

# Enfileira e, fora do monitor, drena na hora.
# _alert_deliver <payload_json> <event_id> [severity]
# Retorna 0 se a fila foi entregue (ou se o worker do monitor vai entregar),
# 1 se o evento ficou na fila esperando o webhook.
_alert_deliver() {
  local payload="$1" event_id="$2" sev="${3:-medium}"
  _alert_spool_write "$payload" "$event_id" "$sev" || return 1
  [[ "${VPS_SEC_IN_MONITOR:-0}" == 1 ]] && return 0
  [[ -n "${WEBHOOK_URL:-}" ]] || return 1
  alert_flush_spool
}

# Tentativa única e curta, sem fila: heartbeat (um heartbeat velho reenviado
# depois engana o "dead-man's switch") e eventos de parada (o systemd está
# esperando o processo sair).
# _alert_post_once <payload> → 0 se entregue.
_alert_post_once() {
  ALERT_HTTP_TIMEOUT=5 _alert_post "$1"
}

# ── Worker de entrega (só dentro do monitor) ────────────────────────────────
# Drena a fila a cada 2s quando ela anda; com o webhook fora, espera de forma
# exponencial (5s → 10s → … → 300s) e volta ao ritmo normal no 1º sucesso.
# Também emite o heartbeat: ele prova monitor vivo E caminho de entrega ok.
monitor_sender_loop() {
  local backoff=0 next_try=0 next_hb=0 hb="${HEARTBEAT_INTERVAL:-600}"
  while :; do
    if (( hb > 0 && EPOCHSECONDS >= next_hb )); then
      alert_heartbeat || true
      next_hb=$(( EPOCHSECONDS + hb ))
    fi
    if (( EPOCHSECONDS >= next_try )); then
      if alert_flush_spool; then
        backoff=0; next_try=0
      else
        if (( backoff == 0 )); then backoff=5; else backoff=$(( backoff * 2 )); fi
        (( backoff > 300 )) && backoff=300
        next_try=$(( EPOCHSECONDS + backoff ))
      fi
    fi
    sleep 2
  done
}

# ── Dedup / cooldown / tetos (com flock) ────────────────────────────────────
# Retorna 0 se DEVE enviar, 1 se suprimido por dedup, 2 se suprimido por teto.
# Dois orçamentos por hora: GLOBAL_ALERT_CAP_HOUR para info..medium e
# GLOBAL_ALERT_CAP_HOUR_HIGH para high. critical nunca é cortado por teto.
# Sem a separação, dezenas de avisos de baixo risco (ex.: portas abertas por
# um usuário comum) esgotavam a cota e um alerta grave depois era descartado.
# _alert_should_send <event_type> <dedup_key> <severity>
_alert_should_send() {
  local event_type="$1" key="$2" sev="${3:-medium}"
  install -d -m 700 "$VPS_SEC_STATE/dedup" 2>/dev/null || return 0
  local lock="$VPS_SEC_STATE/dedup/.lock" lfd rc=0
  exec {lfd}>"$lock"
  flock "$lfd" 2>/dev/null || true

  local now="$EPOCHSECONDS"
  local cooldown="${ALERT_COOLDOWN:-900}"

  # 1) Dedup por chave PRIMEIRO. Repetição dentro do cooldown é suprimida sem
  #    consumir cota (senão eventos recorrentes estouram o teto).
  local kf; kf="$VPS_SEC_STATE/dedup/$(short_sha1 "$event_type|$key")"
  local last=0 suppressed=0
  if [[ -f "$kf" ]]; then
    read -r last suppressed <"$kf" 2>/dev/null || true
  fi
  if (( now - last < cooldown )); then
    printf '%s %s\n' "$last" "$(( suppressed + 1 ))" >"$kf"
    exec {lfd}>&-
    return 1
  fi

  # 2) critical não passa por teto.
  if [[ "$sev" != critical ]]; then
    local capfile cap
    if [[ "$sev" == high ]]; then
      capfile="$VPS_SEC_STATE/dedup/.global-high"; cap="${GLOBAL_ALERT_CAP_HOUR_HIGH:-60}"
    else
      capfile="$VPS_SEC_STATE/dedup/.global"; cap="${GLOBAL_ALERT_CAP_HOUR:-30}"
    fi
    local win_start=0 win_count=0
    [[ -f "$capfile" ]] && { read -r win_start win_count <"$capfile" 2>/dev/null || true; }
    (( now - win_start >= 3600 )) && { win_start="$now"; win_count=0; }
    if (( win_count >= cap )); then
      (( win_count == cap )) && ALERT_STORM_TRIGGERED=1
      printf '%s %s\n' "$win_start" "$(( win_count + 1 ))" >"$capfile"
      exec {lfd}>&-
      return 2
    fi
    printf '%s %s\n' "$win_start" "$(( win_count + 1 ))" >"$capfile"
  fi

  # 3) Envia e zera o contador de suprimidos desta chave.
  ALERT_SUPPRESSED_SINCE_LAST="$suppressed"
  printf '%s 0\n' "$now" >"$kf"
  exec {lfd}>&-
  return "$rc"
}

# ── API pública ─────────────────────────────────────────────────────────────
# alert_send <event_type> <severity> <details_json> [suggested_action] [dedup_key]
# details_json deve ser um objeto JSON válido (use jq -n para montar).
#
# Sempre retorna 0 (os loops rodam com errexit). O desfecho fica em
# ALERT_LAST_RESULT: sent | deduped | filtered | capped. Uma novidade
# cortada pelo teto entra em ALERT_CAPPED_KEYS: o auto-learn NÃO pode
# absorvê-la no baseline, senão ela sumiria sem ninguém ter sido avisado.
ALERT_CAPPED_KEYS=""
alert_send() {
  local event_type="$1" severity="$2" details_json="${3:-{\}}"
  local action="${4:-}" dedup_key="${5:-$event_type}"

  local min="${ALERT_MIN_SEVERITY:-low}"
  if (( $(severity_rank "$severity") < $(severity_rank "$min") )); then
    ALERT_LAST_RESULT=filtered
    return 0
  fi

  ALERT_SUPPRESSED_SINCE_LAST=0
  ALERT_STORM_TRIGGERED=0
  local rc=0
  _alert_should_send "$event_type" "$dedup_key" "$severity" || rc=$?
  if (( rc == 1 )); then ALERT_LAST_RESULT=deduped; return 0; fi
  if (( rc == 2 )); then
    ALERT_LAST_RESULT=capped
    ALERT_CAPPED_KEYS+="$dedup_key"$'\n'
    if [[ "${ALERT_STORM_TRIGGERED:-0}" == "1" ]]; then
      _alert_emit "alert_storm" "critical" \
        "$(jq -n --argjson cap "${GLOBAL_ALERT_CAP_HOUR:-30}" --argjson caph "${GLOBAL_ALERT_CAP_HOUR_HIGH:-60}" --arg s "$severity" \
           '{message:"Limite de alertas por hora atingido; novidades desta faixa ficam pendentes (não entram no baseline) até a próxima janela", severity_band:$s, cap_per_hour:$cap, cap_high_per_hour:$caph}')" \
        "Verifique o host — possível incidente em andamento ou tentativa de esgotar os alertas" "alert_storm:$severity"
    fi
    return 0
  fi

  ALERT_LAST_RESULT=sent
  _alert_emit "$event_type" "$severity" "$details_json" "$action" "$dedup_key"
  return 0
}

# alert_was_capped <dedup_key> → 0 se esta chave foi cortada pelo teto.
alert_was_capped() { [[ -n "$ALERT_CAPPED_KEYS" ]] && grep -qxF -- "$1" <<<"$ALERT_CAPPED_KEYS"; }

# Monta o payload (sem dedup — uso interno e eventos que nunca podem calar).
# Resultado em ALERT_PAYLOAD e ALERT_LAST_EVENT_ID (globais: chame direto,
# nunca dentro de $(...), senão o id se perde no subshell).
_alert_payload() {
  local event_type="$1" severity="$2" details_json="$3" action="${4:-}" dedup_key="${5:-$1}"
  local ts host ver event_id
  ts="$(now_utc)"; host="${NODE_NAME:-$(hostname)}"; ver="$(_alert_version)"
  event_id="$(short_sha1 "$host|$event_type|$dedup_key|$ts|$BASHPID|$RANDOM")"
  ALERT_LAST_EVENT_ID="$event_id"
  ALERT_PAYLOAD="$(jq -cn \
    --argjson sv 1 \
    --arg et "$event_type" --arg sev "$severity" --arg host "$host" \
    --arg ip "${PRIMARY_IP:-}" \
    --arg ts "$ts" --arg ver "$ver" --arg eid "$event_id" \
    --argjson details "$details_json" \
    --arg action "$action" \
    --argjson supp "${ALERT_SUPPRESSED_SINCE_LAST:-0}" \
    '{schema_version:$sv, event_type:$et, severity:$sev, hostname:$host,
      host_ip:(if $ip=="" then null else $ip end),
      timestamp:$ts, agent_version:$ver, event_id:$eid,
      details:$details,
      suggested_action:(if $action=="" then null else $action end),
      suppressed_since_last:$supp}')"
}

_alert_emit() {
  _alert_payload "$@" || return 1
  _alert_deliver "$ALERT_PAYLOAD" "$ALERT_LAST_EVENT_ID" "$2"
}

# ── Heartbeat ───────────────────────────────────────────────────────────────
# Sinal de vida a cada HEARTBEAT_INTERVAL. No n8n, a ausência de dois
# heartbeats seguidos é o alarme de "host silencioso" — o único jeito de
# notar um monitor parado à força ou um host fora do ar.
alert_heartbeat() {
  [[ -n "${WEBHOOK_URL:-}" ]] || return 0
  local spool dead release channel details
  spool="$(find "$VPS_SEC_STATE/spool" -maxdepth 1 -type f -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
  dead="$(find "$VPS_SEC_STATE/spool/dead" -maxdepth 1 -type f -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
  release="$(sed -n 's/^INSTALLED_RELEASE=//p' "$VPS_SEC_PREFIX/.source" 2>/dev/null | tail -n1)"
  channel="$(sed -n 's/^UPDATE_CHANNEL=//p' "$VPS_SEC_PREFIX/.source" 2>/dev/null | tail -n1)"
  details="$(jq -n --argjson i "${HEARTBEAT_INTERVAL:-600}" --argjson s "${spool:-0}" --argjson d "${dead:-0}" \
    --arg r "${release:-local}" --arg c "${channel:-stable}" --argjson up "$(( EPOCHSECONDS - ${MONITOR_STARTED_AT:-$EPOCHSECONDS} ))" \
    '{interval_seconds:$i, next_expected_within_seconds:($i*2), spooled_alerts:$s, dead_letters:$d,
      release:$r, update_channel:$c, monitor_uptime_seconds:$up}')"
  _alert_payload heartbeat info "$details" "" heartbeat || return 1
  _alert_post_once "$ALERT_PAYLOAD"
}

# ── test-webhook ─────────────────────────────────────────────────────────────
alert_test() {
  require_cmd jq curl
  if [[ -z "${WEBHOOK_URL:-}" ]]; then
    die "WEBHOOK_URL não configurada em $VPS_SEC_CONFIG"
  fi
  log "Enviando evento de teste para o webhook..."
  local details
  details="$(jq -n --arg h "${NODE_NAME:-$(hostname)}" --arg signed "${WEBHOOK_SECRET:+yes}" \
    '{message:"Evento de teste do vps-sec", host:$h, signed:($signed=="yes")}')"
  _alert_payload test info "$details" "" test
  if _alert_post "$ALERT_PAYLOAD"; then
    ok "Webhook respondeu HTTP $ALERT_HTTP_CODE — alerta de teste entregue${WEBHOOK_SECRET:+ (assinado com HMAC)}."
  else
    die "Webhook não confirmou entrega (HTTP ${ALERT_HTTP_CODE:-000}) — verifique URL e conectividade."
  fi
}
