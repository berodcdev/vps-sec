#!/usr/bin/env bash
# lib/alert.sh — entrega de alertas. Carregado via `source`.
# Depende de common.sh (já sourced), jq e curl.
#
# Canais (qualquer combinação):
#   telegram — mensagem legível direto no celular (bot do @BotFather). Canal
#              principal: nenhum servidor intermediário para manter.
#   webhook  — o evento JSON integral (contrato em docs/event.schema.json),
#              para integrar com SIEM, Slack, automações etc.
#
# Modelo OUTBOX: todo alerta vira primeiro um arquivo na fila em disco, uma
# fila por canal ($VPS_SEC_STATE/spool e spool/telegram). Quem entrega é a
# drenagem da fila:
#   - dentro do monitor (VPS_SEC_IN_MONITOR=1), um worker dedicado drena com
#     backoff exponencial — os loops de detecção NUNCA esperam a rede;
#   - nos comandos avulsos (audit, digest, harden), quem emite drena na hora.
# Fila travada não existe: mensagem recusada de forma permanente vai para
# <fila>/dead e a drenagem segue com a próxima.
#
# Autenticidade do webhook: com WEBHOOK_SECRET, cada POST leva
#   X-VpsSec-Timestamp: <epoch>
#   X-VpsSec-Signature: sha256=<HMAC-SHA256(secret, "<epoch>.<corpo>")>
# O receptor recalcula e recusa assinatura errada ou timestamp fora de ±5 min.

_alert_version() { cat "$VPS_SEC_PREFIX/VERSION" 2>/dev/null || echo "0.0.0"; }

SPOOL_MAX=500
DEAD_MAX=200
# Só para testes: endpoint da API do Telegram.
TELEGRAM_API_BASE="${VPS_SEC_TELEGRAM_API:-https://api.telegram.org}"

_tg_enabled() { [[ -n "${TELEGRAM_BOT_TOKEN:-}" && -n "${TELEGRAM_CHAT_ID:-}" ]]; }
# Canais ativos, um por linha.
_alert_sinks() {
  [[ -n "${WEBHOOK_URL:-}" ]] && echo webhook
  _tg_enabled && echo telegram
  return 0
}
_spool_dir() {
  case "$1" in
    telegram) printf '%s\n' "$VPS_SEC_STATE/spool/telegram" ;;
    *)        printf '%s\n' "$VPS_SEC_STATE/spool" ;;
  esac
}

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

# Escapa um valor para uma linha `chave = "valor"` do --config do curl.
_curl_cfg_quote() { local v="${1//\\/\\\\}"; printf '%s' "${v//\"/\\\"}"; }

# ── Webhook ─────────────────────────────────────────────────────────────────
# _alert_post <payload_json>
#   0 = entregue (2xx) · 1 = tentar de novo depois (rede, 5xx, 401/403/404/
#   405/410/429: endpoint fora ou desativado) · 2 = configuração inválida ·
#   3 = payload recusado de forma permanente (400/413/422).
# URL, cabeçalhos e assinatura vão via --config no stdin (nunca no argv).
_alert_post() {
  local payload="$1"
  ALERT_HTTP_CODE="invalid-url"
  [[ -z "${WEBHOOK_URL:-}" ]] && return 1
  [[ "$WEBHOOK_URL" == http://* || "$WEBHOOK_URL" == https://* ]] || return 2
  [[ "$WEBHOOK_URL" != *[$'\n\r']* ]] || return 2

  local code cfg ts sig
  printf -v cfg 'url = "%s"\n' "$(_curl_cfg_quote "$WEBHOOK_URL")"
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

# ── Telegram ────────────────────────────────────────────────────────────────
# Renderiza o evento como mensagem legível. Saída em TG_TEXT e TG_SILENT.
# _tg_render <payload_json> [html|plain]
# shellcheck disable=SC2016  # programa jq: $mode e $e são variáveis do jq
_TG_JQ='
def titles: {
  ssh_auth_burst:"Ataque de força bruta no SSH",
  ssh_login_success:"Login SSH", ssh_login_after_burst:"Login SSH logo após ataque",
  sudo_auth_failure:"Falha de senha no sudo",
  new_user:"Usuário criado", user_deleted:"Usuário removido",
  user_group_added:"Usuário adicionado a grupo", user_uid_zero:"Conta com UID 0 (poder de root)",
  docker_daemon_down:"Docker parado", containers_all_down:"Todos os containers caíram",
  container_down:"Container caiu", container_unhealthy:"Container doente (unhealthy)",
  container_restart_loop:"Container em loop de reinício", new_docker_container:"Novo container",
  new_listening_port:"Nova porta aberta", ufw_disabled:"Firewall (UFW) desligado",
  file_integrity:"Arquivo crítico alterado", file_permissions:"Permissão perigosa em arquivo",
  agent_tampered:"Código do vps-sec adulterado", agent_start:"Monitor iniciado",
  agent_stop:"Monitor parado", agent_uninstalled:"vps-sec desinstalado",
  alert_storm:"Excesso de alertas", audit_initial:"Auditoria inicial", audit_finding:"Auditoria: problema novo",
  audit_finding_resolved:"Auditoria: problema resolvido", harden_applied:"Hardening aplicado",
  harden_rollback:"Hardening revertido", digest:"Resumo diário", heartbeat:"Sinal de vida",
  test:"Teste de alerta" };
def labels: {
  failed_attempts:"tentativas", distinct_ips:"IPs distintos", ips_over_threshold:"IPs acima do limite",
  top_ips:"principais origens", source:"origem", period_local:"período", fail2ban:"fail2ban",
  service:"serviço", services:"serviços", message:"mensagem", user:"usuário", group:"grupo",
  ip:"IP", from_ip:"IP", listener:"escuta", process:"processo", path:"arquivo", paths:"arquivos",
  changed:"alterados", reason:"motivo", component:"componente", by:"por", image:"imagem",
  restarts:"reinícios", events_24h:"eventos 24h", top_attacker_ips:"principais atacantes",
  audit_score:"score", audit_grade:"nota", security_updates_pending:"atualizações de segurança",
  repeat_offenders:"reincidentes", attackers_known:"atacantes conhecidos",
  critical:"críticos", high:"altos", findings:"problemas",
  spooled_alerts:"alertas na fila", dead_letters:"alertas recusados", state_changes_24h:"mudanças absorvidas 24h" };
def skip: ["period_start","period_end","window_seconds","monitor_uptime_seconds","signed","host"];
def icon: {critical:"🔴", high:"🟠", medium:"🟡", low:"🔵", info:"⚪"}[.] // "⚪";
def esc: if $mode=="html" then gsub("&";"&amp;") | gsub("<";"&lt;") | gsub(">";"&gt;") else . end;
def b: if $mode=="html" then "<b>"+.+"</b>" else . end;
def i: if $mode=="html" then "<i>"+.+"</i>" else . end;
def c: if $mode=="html" then "<code>"+.+"</code>" else . end;
def cut($n): if length > $n then .[0:$n-1]+"…" else . end;
def sc: if type=="string" then . elif type=="null" then "—" elif type=="boolean" then (if . then "sim" else "não" end) else tojson end;
def inline: if type=="object" then (to_entries | map(select(.value!=null) | "\(.key)=\(.value|sc)") | join(", "))
            elif type=="array" then (map(if type=="object" then inline else sc end) | join(", "))
            else sc end;
def lbl: (labels[.] // gsub("_";" "));
def line($k; $v):
  if ($v|type)=="array" and ($v|length)>0 and ($v[0]|type)=="object" then
    ["• " + ($k|lbl|esc) + ":"] + ($v[0:8] | map("   ◦ " + ((to_entries|map(select(.value!=null)|.value|sc)|join(" · ")) | cut(160) | esc)))
    + (if ($v|length)>8 then ["   ◦ … +\(($v|length)-8)"] else [] end)
  elif ($v|type)=="array" and ($v|length)==0 then []
  else ["• " + ($k|lbl|esc) + ": " + ($v|inline|cut(300)|esc)] end;
. as $e
| ($e.details // {}) as $d
| ([ ($e.severity|icon) + " " + ((titles[$e.event_type] // $e.event_type)|esc|b),
     ("host"|b) + ": " + ($e.hostname|tostring|esc|c) + (if $e.host_ip and $e.host_ip != $e.hostname then " (" + ($e.host_ip|esc) + ")" else "" end) ]
   + (if ($d|type)=="object" then
        ( (if $d.message then ["» " + ($d.message|tostring|cut(400)|esc)] else [] end)
          + ($d | to_entries | map(select(.key != "message" and (.key|IN(skip[])|not) and .value != null)) | map(line(.key; .value)) | add // []) )
      else [] end)
   + (if $e.suggested_action then ["", ("➜ " + ($e.suggested_action|cut(600)|esc))] else [] end)
   + (if ($e.suppressed_since_last // 0) > 0 then ["(+\($e.suppressed_since_last) repetição(ões) suprimida(s) desde o último aviso)"|i] else [] end)
   + ["", ((($e.severity|ascii_upcase) + " · " + ($e.timestamp|sub("T";" ")|sub(":[0-9]{2}Z$";" UTC")) + " · vps-sec " + ($e.agent_version|tostring))|i)]
  ) | join("\n")
'
_tg_render() {
  local payload="$1" mode="${2:-html}" sev ev
  TG_TEXT="$(jq -r --arg mode "$mode" "$_TG_JQ" <<<"$payload" 2>/dev/null)" || return 1
  [[ -n "$TG_TEXT" ]] || return 1
  # Limite do Telegram: 4096. Cortar HTML pode partir uma tag — corta em texto puro.
  if (( ${#TG_TEXT} > 4000 )); then
    [[ "$mode" == html ]] && { _tg_render "$payload" plain; return; }
    TG_TEXT="${TG_TEXT:0:3990}…"
  fi
  TG_MODE="$mode"
  sev="$(jq -r '.severity // "info"' <<<"$payload")"; ev="$(jq -r '.event_type // ""' <<<"$payload")"
  TG_SILENT=false
  if [[ "$ev" == digest ]] || (( $(severity_rank "$sev") < $(severity_rank "${TELEGRAM_NOTIFY_SEVERITY:-high}") )); then
    TG_SILENT=true
  fi
  return 0
}

# Quais eventos vão ao Telegram. Resumo diário e teste vão sempre.
_tg_wants() { # <event_type> <severity>
  case "$1" in digest|test) return 0 ;; heartbeat) return 1 ;; esac
  (( $(severity_rank "$2") >= $(severity_rank "${TELEGRAM_MIN_SEVERITY:-medium}") ))
}

# Chamada à Bot API. O token vai via --config no stdin (nunca no argv).
# _tg_api <método> <corpo_json> → resposta em TG_RESPONSE, código em ALERT_HTTP_CODE.
_tg_api() {
  local method="$1" body="$2" cfg resp
  resp="$(mktemp "${TMPDIR:-/tmp}/vps-sec-tg.XXXXXX")" || return 1
  printf -v cfg 'url = "%s/bot%s/%s"\n' "$(_curl_cfg_quote "$TELEGRAM_API_BASE")" \
    "$(_curl_cfg_quote "$TELEGRAM_BOT_TOKEN")" "$method"
  ALERT_HTTP_CODE="$(printf '%s' "$cfg" | curl -sS -o "$resp" \
            -w '%{http_code}' --max-time "${ALERT_HTTP_TIMEOUT:-10}" \
            -H 'Content-Type: application/json' \
            -X POST --data-binary "$body" \
            --config - 2>/dev/null || echo 000)"
  TG_RESPONSE="$(head -c 4096 "$resp" 2>/dev/null)"
  rm -f "$resp"
}

# _tg_post <payload_json> → mesmo contrato de retorno de _alert_post.
_tg_post() {
  local payload="$1" body desc
  _tg_enabled || return 1
  _tg_render "$payload" html || return 3
  local attempt
  for attempt in 1 2; do
    body="$(jq -cn --arg c "$TELEGRAM_CHAT_ID" --arg t "$TG_TEXT" --arg m "$TG_MODE" --argjson s "$TG_SILENT" \
      '{chat_id:$c, text:$t, disable_notification:$s, link_preview_options:{is_disabled:true}}
       + (if $m=="html" then {parse_mode:"HTML"} else {} end)')" || return 3
    _tg_api sendMessage "$body"
    case "$ALERT_HTTP_CODE" in
      2*) return 0 ;;
      400)
        desc="$(jq -r '.description // ""' <<<"$TG_RESPONSE" 2>/dev/null)"
        # Chat errado é configuração: segura na fila até corrigirem.
        [[ "$desc" == *"chat not found"* || "$desc" == *"chat_id is empty"* ]] && return 1
        # Marcação recusada: reenvia uma vez como texto puro.
        if [[ "$attempt" == 1 && "$TG_MODE" == html && "$desc" == *"parse"* ]]; then
          _tg_render "$payload" plain || return 3; continue
        fi
        return 3 ;;
      413) return 3 ;;
      *) return 1 ;;   # 401 token, 403 bot bloqueado/removido, 429, 5xx, rede
    esac
  done
  return 3
}

# Entrega a um canal: 0/1/2/3 como _alert_post.
_alert_post_sink() { # <sink> <payload>
  case "$1" in
    telegram) _tg_post "$2" ;;
    *)        _alert_post "$2" ;;
  esac
}

# ── Fila (outbox) ───────────────────────────────────────────────────────────
# Nome: <epoch>-<rank da severidade>-<event_id>.json. A ordem do nome é a
# ordem cronológica de entrega; o rank decide quem sai primeiro no corte.
# _alert_spool_write <payload> <event_id> [severity] [canal]
_alert_spool_write() {
  local payload="$1" event_id="$2" sev="${3:-medium}" dir
  dir="$(_spool_dir "${4:-webhook}")"
  install -d -m 700 "$dir" 2>/dev/null || return 1
  local f tmp
  f="$dir/$EPOCHSECONDS-$(severity_rank "$sev")-${event_id}.json"
  tmp="$(mktemp "$dir/.event.XXXXXX")" || return 1
  if ! printf '%s\n' "$payload" >"$tmp" || ! mv "$tmp" "$f"; then
    rm -f "$tmp"; return 1
  fi
  _alert_spool_trim "$dir"
}

# Corte em SPOOL_MAX: sai primeiro a menor severidade, depois o mais antigo.
# Um canal fora por dias não pode empurrar um critical para fora da fila
# por causa de centenas de avisos de baixa prioridade.
_alert_spool_trim() {
  local dir="${1:-$VPS_SEC_STATE/spool}" count
  count="$(find "$dir" -maxdepth 1 -type f -name '*.json' 2>/dev/null | wc -l)"
  (( count > SPOOL_MAX )) || return 0
  find "$dir" -maxdepth 1 -type f -name '*.json' -printf '%f\n' 2>/dev/null \
    | awk -F- '{ r = ($2 ~ /^[0-4]$/ && NF >= 3) ? $2 : 2; print r, $1, $0 }' \
    | sort -k1,1n -k2,2n | sed -n "1,$(( count - SPOOL_MAX ))p" | cut -d' ' -f3- \
    | while IFS= read -r name; do rm -f -- "$dir/$name"; done
  log_file "fila $(basename "$dir") acima de $SPOOL_MAX — $(( count - SPOOL_MAX )) evento(s) de menor severidade descartado(s)" \
    "$VPS_SEC_LOG_DIR/monitor.log"
}

# Total na fila (todos os canais) e recusados.
alert_spool_counts() { # → "<na fila> <recusados>"
  local q d
  q="$(find "$VPS_SEC_STATE/spool" -maxdepth 2 -type f -name '*.json' -not -path '*/dead/*' 2>/dev/null | wc -l | tr -d ' ')"
  d="$(find "$VPS_SEC_STATE/spool" -maxdepth 3 -type f -name '*.json' -path '*/dead/*' 2>/dev/null | wc -l | tr -d ' ')"
  printf '%s %s\n' "${q:-0}" "${d:-0}"
}

# Drena as filas de todos os canais ativos. Serializado por flock.
# Retorna 0 se esvaziou, 1 se algum canal não aceitou agora.
alert_flush_spool() {
  local sink rc=0
  while IFS= read -r sink; do
    [[ -n "$sink" ]] || continue
    _alert_flush_sink "$sink" || rc=1
  done < <(_alert_sinks)
  return "$rc"
}

_alert_flush_sink() {
  local sink="$1" dir
  dir="$(_spool_dir "$sink")"
  install -d -m 700 "$dir" 2>/dev/null || return 1
  {
    flock -n 7 || return 0
    local f payload rc sent=0
    for f in "$dir"/*.json; do
      [[ -f "$f" ]] || continue
      # Telegram limita ~1 msg/s por chat: espaça rajadas da fila.
      [[ "$sink" == telegram ]] && (( sent > 0 )) && sleep 1
      payload="$(cat "$f" 2>/dev/null)" || continue
      if _alert_post_sink "$sink" "$payload"; then rc=0; else rc=$?; fi
      case "$rc" in
        0) rm -f "$f"; sent=$(( sent + 1 )) ;;
        3) _alert_dead_letter "$f" "$sink" ;;
        *) return 1 ;;
      esac
    done
    return 0
  } 7>"$dir/.flush.lock"
}

_alert_dead_letter() {
  local f="$1" sink="${2:-webhook}" dead
  dead="$(dirname "$f")/dead"
  install -d -m 700 "$dead" 2>/dev/null || { rm -f "$f"; return 0; }
  mv -f "$f" "$dead/" 2>/dev/null || rm -f "$f"
  log_file "mensagem recusada pelo canal $sink (HTTP $ALERT_HTTP_CODE): $(basename "$f") → $(basename "$(dirname "$f")")/dead" \
    "$VPS_SEC_LOG_DIR/monitor.log"
  local n; n="$(find "$dead" -maxdepth 1 -type f -name '*.json' | wc -l)"
  if (( n > DEAD_MAX )); then
    find "$dead" -maxdepth 1 -type f -name '*.json' -printf '%f\n' | sort | sed -n "1,$(( n - DEAD_MAX ))p" \
      | while IFS= read -r name; do rm -f -- "$dead/$name"; done
  fi
}

# Enfileira em cada canal ativo e, fora do monitor, drena na hora.
# _alert_deliver <payload_json> <event_id> [severity] [event_type]
# Retorna 0 se entregue (ou se o worker do monitor vai entregar), 1 se não há
# canal configurado ou se algum canal ficou com o evento na fila.
_alert_deliver() {
  local payload="$1" event_id="$2" sev="${3:-medium}" ev="${4:-}" sink queued=0
  while IFS= read -r sink; do
    [[ -n "$sink" ]] || continue
    [[ "$sink" == telegram ]] && ! _tg_wants "$ev" "$sev" && continue
    _alert_spool_write "$payload" "$event_id" "$sev" "$sink" && queued=1
  done < <(_alert_sinks)
  (( queued )) || { alert_channels_configured; return; }
  [[ "${VPS_SEC_IN_MONITOR:-0}" == 1 ]] && return 0
  alert_flush_spool
}

# Tentativa única e curta, sem passar pela fila primeiro: eventos de parada
# (o systemd está esperando o processo sair). Canal que falhar fica na fila.
# _alert_deliver_now <payload> <event_id> <severity> <event_type>
_alert_deliver_now() {
  local payload="$1" event_id="$2" sev="$3" ev="$4" sink rc=0
  while IFS= read -r sink; do
    [[ -n "$sink" ]] || continue
    [[ "$sink" == telegram ]] && ! _tg_wants "$ev" "$sev" && continue
    ALERT_HTTP_TIMEOUT=5 _alert_post_sink "$sink" "$payload" && continue
    _alert_spool_write "$payload" "$event_id" "$sev" "$sink" || true
    rc=1
  done < <(_alert_sinks)
  return "$rc"
}

# Compatibilidade: só webhook, sem fila (heartbeat — um heartbeat velho
# reenviado depois engana o "dead-man's switch").
_alert_post_once() {
  ALERT_HTTP_TIMEOUT=5 _alert_post "$1"
}

# Ping ao "dead-man's switch" externo (healthchecks.io, Uptime Kuma push...).
_heartbeat_ping() {
  [[ -n "${HEARTBEAT_URL:-}" ]] || return 0
  printf 'url = "%s"\n' "$(_curl_cfg_quote "$HEARTBEAT_URL")" \
    | curl -fsS -o /dev/null --max-time 10 --retry 2 --config - 2>/dev/null
}

# ── Worker de entrega (só dentro do monitor) ────────────────────────────────
# Drena as filas a cada 2s quando andam; com um canal fora, espera de forma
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
  _alert_deliver "$ALERT_PAYLOAD" "$ALERT_LAST_EVENT_ID" "$2" "$1"
}

# ── Heartbeat ───────────────────────────────────────────────────────────────
# Sinal de vida a cada HEARTBEAT_INTERVAL: ping em HEARTBEAT_URL (serviço
# externo avisa quando o host para de pingar) e/ou evento heartbeat no
# webhook. É o único jeito de notar um monitor parado à força ou um host fora
# do ar. Não vai ao Telegram (seria ruído a cada 10 min).
alert_heartbeat() {
  local rc=0
  _heartbeat_ping || rc=1
  [[ -n "${WEBHOOK_URL:-}" ]] || return "$rc"
  local spool dead release channel details
  read -r spool dead < <(alert_spool_counts)
  release="$(sed -n 's/^INSTALLED_RELEASE=//p' "$VPS_SEC_PREFIX/.source" 2>/dev/null | tail -n1)"
  channel="$(sed -n 's/^UPDATE_CHANNEL=//p' "$VPS_SEC_PREFIX/.source" 2>/dev/null | tail -n1)"
  details="$(jq -n --argjson i "${HEARTBEAT_INTERVAL:-600}" --argjson s "${spool:-0}" --argjson d "${dead:-0}" \
    --arg r "${release:-local}" --arg c "${channel:-stable}" --argjson up "$(( EPOCHSECONDS - ${MONITOR_STARTED_AT:-$EPOCHSECONDS} ))" \
    '{interval_seconds:$i, next_expected_within_seconds:($i*2), spooled_alerts:$s, dead_letters:$d,
      release:$r, update_channel:$c, monitor_uptime_seconds:$up}')"
  _alert_payload heartbeat info "$details" "" heartbeat || return 1
  _alert_post_once "$ALERT_PAYLOAD" || rc=1
  return "$rc"
}

# ── test-alert ───────────────────────────────────────────────────────────────
# Envia um evento de teste a cada canal configurado e relata cada um.
alert_test() {
  require_cmd jq curl
  alert_channels_configured || [[ -n "${HEARTBEAT_URL:-}" ]] \
    || die "Nenhum canal configurado em $VPS_SEC_CONFIG (TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID ou WEBHOOK_URL)"
  local details failed=0 sink
  details="$(jq -n --arg h "${NODE_NAME:-$(hostname)}" \
    '{message:"Teste do vps-sec: se você está lendo isto, os alertas deste host chegam aqui."}')"
  _alert_payload test info "$details" "Nenhuma ação necessária" test
  while IFS= read -r sink; do
    [[ -n "$sink" ]] || continue
    log "Enviando teste ao canal $sink..."
    if _alert_post_sink "$sink" "$ALERT_PAYLOAD"; then
      ok "$sink: entregue (HTTP $ALERT_HTTP_CODE)${WEBHOOK_SECRET:+$([[ "$sink" == webhook ]] && echo ' — assinado com HMAC')}"
    else
      failed=1
      if [[ "$sink" == telegram ]]; then
        error "telegram: falhou (HTTP ${ALERT_HTTP_CODE:-000}) $(jq -r '.description // ""' <<<"${TG_RESPONSE:-}" 2>/dev/null)"
        error "  confira o token e se você mandou /start ao bot; descubra o chat id com: vps-sec telegram-chats"
      else
        error "webhook: falhou (HTTP ${ALERT_HTTP_CODE:-000}) — verifique URL e conectividade"
      fi
    fi
  done < <(_alert_sinks)
  if [[ -n "${HEARTBEAT_URL:-}" ]]; then
    if _heartbeat_ping; then ok "heartbeat: ping aceito por HEARTBEAT_URL"; else failed=1; error "heartbeat: HEARTBEAT_URL não respondeu 2xx"; fi
  fi
  (( failed == 0 )) || die "Algum canal falhou — veja acima."
}

# Lista os chats que falaram com o bot (para descobrir TELEGRAM_CHAT_ID).
# Mande qualquer mensagem ao bot (ou adicione-o ao grupo) antes de rodar.
alert_telegram_chats() {
  require_cmd jq curl
  [[ -n "${TELEGRAM_BOT_TOKEN:-}" ]] || die "Defina TELEGRAM_BOT_TOKEN em $VPS_SEC_CONFIG (ou passe o token como argumento)"
  _tg_api getUpdates '{"limit":100,"allowed_updates":["message","channel_post","my_chat_member"]}'
  [[ "$ALERT_HTTP_CODE" == 2* ]] || die "Telegram recusou (HTTP $ALERT_HTTP_CODE): $(jq -r '.description // ""' <<<"$TG_RESPONSE" 2>/dev/null)"
  local chats
  chats="$(jq -r '[.result[] | (.message.chat // .channel_post.chat // .my_chat_member.chat) | select(.)]
                  | unique_by(.id) | .[] | "\(.id)\t\(.type)\t\(.title // ((.first_name // "") + " " + (.last_name // "")) | ltrimstr(" ") | rtrimstr(" "))"' <<<"$TG_RESPONSE")"
  if [[ -z "$chats" ]]; then
    warn "Nenhuma conversa encontrada. Abra o bot no Telegram, envie /start (ou adicione-o ao grupo e mande uma mensagem) e rode de novo."
    return 1
  fi
  printf 'CHAT_ID\tTIPO\tNOME\n%s\n' "$chats" | awk -F'\t' '{ printf "%-16s %-11s %s\n", $1, $2, $3 }'
  echo
  echo "Use o CHAT_ID desejado em TELEGRAM_CHAT_ID (grupos têm id negativo)."
}
