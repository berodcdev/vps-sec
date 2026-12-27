#!/usr/bin/env bash
# lib/common.sh — utilitários compartilhados por todos os módulos do vps-sec.
# Carregado via `source`. Não executar diretamente.

# ── Caminhos canônicos ──────────────────────────────────────────────────────
: "${VPS_SEC_PREFIX:=/opt/vps-sec}"
: "${VPS_SEC_CONFIG:=/etc/vps-sec/config}"
: "${VPS_SEC_STATE:=/var/lib/vps-sec}"
: "${VPS_SEC_LOG_DIR:=/var/log/vps-sec}"
: "${VPS_SEC_BACKUP_DIR:=/var/backups/vps-sec}"

VPS_SEC_LIB="${VPS_SEC_PREFIX}/lib"
VPS_SEC_MODULES="${VPS_SEC_PREFIX}/modules"

# ── Cores (só em TTY) ───────────────────────────────────────────────────────
if [[ -t 2 ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'; C_MAGENTA=$'\033[35m'; C_CYAN=$'\033[36m'
else
  C_RESET=''; C_BOLD=''; C_DIM=''
  C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''; C_MAGENTA=''; C_CYAN=''
fi

# ── Logging (sempre para stderr, para não poluir stdout de --json) ──────────
log()   { printf '%s[vps-sec]%s %s\n'      "$C_DIM"    "$C_RESET" "$*" >&2; }
info()  { printf '%s[info]%s %s\n'         "$C_BLUE"   "$C_RESET" "$*" >&2; }
warn()  { printf '%s[aviso]%s %s\n'        "$C_YELLOW" "$C_RESET" "$*" >&2; }
error() { printf '%s[erro]%s %s\n'         "$C_RED"    "$C_RESET" "$*" >&2; }
ok()    { printf '%s[ok]%s %s\n'           "$C_GREEN"  "$C_RESET" "$*" >&2; }
die()   { error "$*"; exit 1; }

# Log persistente para o monitor/daemon (append em arquivo, com timestamp UTC).
log_file() {
  local msg="$1" file="${2:-$VPS_SEC_LOG_DIR/vps-sec.log}"
  mkdir -p "$(dirname "$file")" 2>/dev/null || true
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$msg" >>"$file" 2>/dev/null || true
}

# ── Guards de ambiente ──────────────────────────────────────────────────────
require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    die "Este comando precisa de root. Rode: sudo vps-sec ${VPS_SEC_SUBCMD:-$*}"
  fi
}

require_cmd() {
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || die "Dependência ausente: '$c'. Instale com: apt-get install -y $c"
  done
}

# Executável no PATH. `type -P` ignora funções: o wrapper docker() abaixo
# fazia `command -v docker` responder "sim" em host SEM Docker (HAS_DOCKER=1,
# baseline de containers falhando na instalação e docker_daemon_down falso).
has_cmd() { type -P "$1" >/dev/null 2>&1; }

# ── Detecção de sistema (executada uma vez, exporta variáveis) ──────────────
# Popula: OS_ID, OS_VERSION_ID, OS_PRETTY, SSH_UNIT, SSH_SYSLOG_IDS, HAS_DOCKER,
#         HAS_UFW, HAS_FAIL2BAN
detect_system() {
  OS_ID="unknown"; OS_VERSION_ID=""; OS_PRETTY="unknown"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VERSION_ID="${VERSION_ID:-}"
    OS_PRETTY="${PRETTY_NAME:-$OS_ID $OS_VERSION_ID}"
  fi

  local units
  units="$(systemctl list-unit-files --no-pager 2>/dev/null || true)"
  # Unit do SSH: Ubuntu usa 'ssh', algumas distros usam 'sshd'.
  if grep -q '^ssh\.service' <<<"$units"; then
    SSH_UNIT="ssh"
  elif grep -q '^sshd\.service' <<<"$units"; then
    SSH_UNIT="sshd"
  else
    SSH_UNIT="ssh"
  fi

  # Identifiers do journald para o SSH: OpenSSH >= 9.6 (Ubuntu 24.04) usa
  # 'sshd-session' para as sessões; 22.04 usa só 'sshd'. Monitoramos ambos.
  SSH_SYSLOG_IDS=("sshd" "sshd-session")

  HAS_DOCKER=0; has_cmd docker && HAS_DOCKER=1
  HAS_UFW=0;    has_cmd ufw && HAS_UFW=1
  HAS_FAIL2BAN=0; has_cmd fail2ban-client && HAS_FAIL2BAN=1

  PRIMARY_IP="$(detect_primary_ip)"

  export OS_ID OS_VERSION_ID OS_PRETTY SSH_UNIT HAS_DOCKER HAS_UFW HAS_FAIL2BAN PRIMARY_IP
}

# IP primário do host (o de saída da rota default — numa VPS típica é o IP
# público). Local e instantâneo, sem depender de serviço externo. Se a VPS
# estiver atrás de NAT, defina NODE_NAME manualmente no config.
detect_primary_ip() {
  local ip=""
  if has_cmd ip; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | sed -n '1,1p')"
  fi
  [[ -z "$ip" ]] && ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  printf '%s' "$ip"
}

# ── Docker com prazo ────────────────────────────────────────────────────────
# Toda chamada `docker ...` dos módulos passa por esta função (função tem
# precedência sobre o binário do PATH), então nenhum ponto de chamada muda.
# Motivo: um daemon pendurado — o socket aceita e nunca responde — deixava
# `docker info/ps/inspect/exec` bloqueados sem limite. Isso segurava a varredura
# inteira do monitor, inclusive o próprio alerta de daemon indisponível, e
# travava o audit. Com prazo, a chamada falha com rc 124 (ou 137, se o SIGTERM
# não bastou e foi preciso SIGKILL), e os chamadores já tratam rc≠0 ou saída
# vazia como "estado não verificável" — nunca como "zero containers".
#
# Daemon pendurado fica lembrado por DOCKER_TIMEOUT segundos (_DOCKER_HUNG_UNTIL):
# durante essa janela as chamadas falham na hora, em vez de cada uma esperar o
# prazo inteiro. A memória só existe no shell que viu o timeout — o caso que
# importa é docker_alive, que roda no shell da varredura, não em $(...).
#
# GOTCHA: as suítes redefinem docker() depois do source; isso substitui este
# wrapper de propósito. A suíte 93 testa o wrapper com um docker falso no PATH.
_DOCKER_HUNG_UNTIL=0
docker() {
  local t="${DOCKER_TIMEOUT:-20}" rc=0
  if (( _DOCKER_HUNG_UNTIL > EPOCHSECONDS )); then return 124; fi
  if ! has_cmd timeout; then command docker "$@"; return; fi
  # `timeout` resolve `docker` no PATH (é um binário externo), sem recursão.
  timeout -k 5 "$t" docker "$@" || rc=$?
  # Só 124 é inequívoco: 137 também é o rc de um `docker exec` cujo processo
  # interno morreu por SIGKILL (ex.: OOM), e não é o daemon pendurado.
  if (( rc == 124 )); then
    _DOCKER_HUNG_UNTIL=$(( EPOCHSECONDS + t ))
    log_file "docker_timeout cmd=${1:-?} prazo=${t}s" "$VPS_SEC_LOG_DIR/vps-sec.log"
  fi
  return "$rc"
}

# Docker está presente E o daemon responde (dentro do prazo)?
docker_alive() {
  [[ "${HAS_DOCKER:-0}" == "1" ]] && docker info >/dev/null 2>&1
}

# Este host é um nó de Docker Swarm (manager ou worker)?
# Importa para o harden: várias opções do daemon são incompatíveis com o swarm
# mode e fazem o dockerd RECUSAR iniciar — ver fix_daemon_json.
docker_swarm_active() {
  docker_alive || return 1
  [[ "$(docker info -f '{{.Swarm.LocalNodeState}}' 2>/dev/null)" == "active" ]]
}

# ── Config ──────────────────────────────────────────────────────────────────
# Defaults. Sobrescritos pelo /etc/vps-sec/config se existir e for seguro.
config_defaults() {
  WEBHOOK_URL=""
  NODE_NAME=""
  ALERT_MIN_SEVERITY="low"
  DIGEST_ENABLED="yes"
  AUDIT_RETENTION_DAYS=30
  SSH_ALERT_ON_SUCCESS="yes"
  FAIL_BURST_THRESHOLD=10
  FAIL_BURST_WINDOW=60
  BURST_AGGREGATE_WINDOW=3600
  BURST_REPLAY_GRACE=600
  REPORT_TIMEZONE="America/Sao_Paulo"
  REPORT_TZ_LABEL="Brasília"
  ATTACKERS_RETENTION_DAYS=365
  ALERT_COOLDOWN=900
  GLOBAL_ALERT_CAP_HOUR=30
  # Orçamento próprio para severidade high; critical nunca é cortado.
  GLOBAL_ALERT_CAP_HOUR_HIGH=60
  # Telegram: canal principal de notificação (bot do @BotFather + chat id).
  TELEGRAM_BOT_TOKEN=""
  TELEGRAM_CHAT_ID=""
  # O que chega ao Telegram, e a partir de que severidade o celular toca
  # (abaixo disso a mensagem chega sem som).
  TELEGRAM_MIN_SEVERITY="medium"
  TELEGRAM_NOTIFY_SEVERITY="high"
  # Sinal de vida (s). 0 desliga. Vai ao webhook (evento heartbeat) e/ou a
  # HEARTBEAT_URL — um "dead-man's switch" externo (healthchecks.io, Uptime
  # Kuma push) que avisa quando o host fica em silêncio.
  HEARTBEAT_INTERVAL=600
  HEARTBEAT_URL=""
  # Segredo HMAC do webhook genérico (hex, 32–128). Vazio = POST sem assinatura.
  WEBHOOK_SECRET=""
  SCAN_INTERVAL=60
  # Caminhos EXTRAS de integridade (o núcleo fixo está em lib/baseline.sh).
  INTEGRITY_WATCHLIST=""
  # Auto-learn: absorve a novidade no baseline logo após alertá-la uma vez.
  MONITOR_AUTOLEARN="yes"
  # Saúde de containers (monitor) e consciência de backup (audit).
  CONTAINER_HEALTH_ENABLED="yes"
  CONTAINER_DOWN_ROUNDS=2
  RESTART_LOOP_DELTA=3
  DOCKER_DOWN_ROUNDS=3
  # Prazo (s) de cada chamada ao Docker — ver docker() acima.
  DOCKER_TIMEOUT=20
  BACKUP_WATCH=""
  # Prazo (s) de cada módulo do audit.
  AUDIT_MODULE_TIMEOUT=300
  # fail2ban: nunca banir estes endereços. O IP da sessão SSH atual só entra
  # com F2B_IGNORE_CURRENT_IP=yes (é permanente; IP dinâmico vira brecha).
  F2B_IGNOREIP="127.0.0.1/8 ::1 100.64.0.0/10"
  F2B_IGNORE_CURRENT_IP="no"
  BACKUP_DEFAULT_MAX_AGE_DAYS=2
}

# Carrega config validando dono/permissão ANTES de dar source (evita que um
# arquivo controlado por não-root injete comandos executados como root).
load_config() {
  config_defaults
  local cfg="${1:-$VPS_SEC_CONFIG}"

  if [[ -f "$cfg" ]]; then
    # Precisa ser dono root e não ter escrita para grupo/outros.
    local owner perms
    owner="$(stat -c '%u' "$cfg" 2>/dev/null || echo -1)"
    perms="$(stat -c '%a' "$cfg" 2>/dev/null || echo 777)"
    if [[ "$owner" != "0" ]]; then
      die "Config $cfg não pertence a root (uid=$owner). Recusando carregar por segurança."
    fi
    # Bloqueia se grupo/other tiverem qualquer bit de escrita (dígitos 2 e 3).
    if [[ "${perms: -2:1}" =~ [2367] || "${perms: -1:1}" =~ [2367] ]]; then
      die "Config $cfg tem permissões inseguras ($perms). Corrija: chmod 600 $cfg"
    fi
    config_parse "$cfg" || die "Config $cfg com sintaxe não suportada — veja os erros acima"
    CONFIG_LOADED=1
  else
    CONFIG_LOADED=0
  fi

  config_validate || die "Configuração inválida: $cfg"

  # A resolução abaixo roda SEMPRE (mesmo sem arquivo de config), para que
  # NODE_NAME/PRIMARY_IP fiquem corretos em qualquer fluxo.

  # IP primário do host (para o campo host_ip e como fallback do nome).
  [[ -z "${PRIMARY_IP:-}" ]] && PRIMARY_IP="$(detect_primary_ip)"

  # NODE_NAME: se o usuário não definiu um nome amigável no config, usa o IP
  # (mais identificável que o hostname padrão do provedor, ex.: "srv1359...").
  # Cai para o hostname curto só se não houver IP detectável.
  if [[ -z "${NODE_NAME:-}" ]]; then
    if [[ -n "$PRIMARY_IP" ]]; then
      NODE_NAME="$PRIMARY_IP"
    else
      NODE_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)"
    fi
  fi
  export WEBHOOK_URL NODE_NAME PRIMARY_IP ALERT_MIN_SEVERITY DIGEST_ENABLED \
         SSH_ALERT_ON_SUCCESS AUDIT_RETENTION_DAYS FAIL_BURST_THRESHOLD FAIL_BURST_WINDOW \
         BURST_AGGREGATE_WINDOW BURST_REPLAY_GRACE \
         REPORT_TIMEZONE REPORT_TZ_LABEL ATTACKERS_RETENTION_DAYS \
         ALERT_COOLDOWN GLOBAL_ALERT_CAP_HOUR GLOBAL_ALERT_CAP_HOUR_HIGH HEARTBEAT_INTERVAL \
         WEBHOOK_SECRET SCAN_INTERVAL INTEGRITY_WATCHLIST \
         TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID TELEGRAM_MIN_SEVERITY TELEGRAM_NOTIFY_SEVERITY HEARTBEAT_URL \
         CONTAINER_HEALTH_ENABLED CONTAINER_DOWN_ROUNDS RESTART_LOOP_DELTA BACKUP_WATCH \
         BACKUP_DEFAULT_MAX_AGE_DAYS MONITOR_AUTOLEARN DOCKER_DOWN_ROUNDS DOCKER_TIMEOUT \
         AUDIT_MODULE_TIMEOUT F2B_IGNOREIP F2B_IGNORE_CURRENT_IP
}

# Chaves aceitas no config: exatamente as que têm default.
config_keys() {
  declare -f config_defaults | sed -n 's/^[[:space:]]*\([A-Z_][A-Z0-9_]*\)=.*/\1/p' | sort -u
}

# Remove escapes de barra: "\\x" vira "x" (aspas, $, crase, &, ?, espaço...).
_unescape() {
  local in="$1" out="" i c
  for ((i = 0; i < ${#in}; i++)); do
    c="${in:i:1}"
    if [[ "$c" == "\\" && $((i + 1)) -lt ${#in} ]]; then i=$((i + 1)); c="${in:i:1}"; fi
    out+="$c"
  done
  printf '%s' "$out"
}

# Lê KEY=VALUE como DADO — o config nunca é executado. Antes ele era carregado
# com `source`: qualquer $(...) numa linha rodava como root. Formatos aceitos
# (os que o config.example e o instalador produzem):
#   KEY="texto"   KEY='texto'   KEY=texto\&com\?escapes (printf %q)   export KEY=...
# $(...) ou crase é recusado; $VAR é lido literalmente (com aviso).
config_parse() {
  local cfg="$1" line key val rest n=0 failed=0 known
  known="$(config_keys)"
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    if [[ ! "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      error "config linha $n: esperado CHAVE=valor"; failed=1; continue
    fi
    key="${BASH_REMATCH[2]}"; rest="${BASH_REMATCH[3]}"
    if [[ "$rest" =~ ^\"(([^\"\\]|\\.)*)\"[[:space:]]*(#.*)?$ ]]; then
      val="${BASH_REMATCH[1]}"
      if [[ "$val" =~ (^|[^\\])(\$\(|\`) ]]; then
        error "config linha $n ($key): substituição de comando não é permitida"; failed=1; continue
      fi
      [[ "$val" =~ (^|[^\\])\$[A-Za-z_{] ]] && warn "config linha $n ($key): variáveis não são expandidas; valor lido literalmente"
      val="$(_unescape "$val")"
    elif [[ "$rest" =~ ^\'([^\']*)\'[[:space:]]*(#.*)?$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$rest" =~ ^(([^[:space:]\"\'\\#$\`]|\\.)*)[[:space:]]*(#.*)?$ ]]; then
      val="$(_unescape "${BASH_REMATCH[1]}")"
    else
      error "config linha $n ($key): valor em formato não suportado (use KEY=\"valor\")"; failed=1; continue
    fi
    if ! grep -qxF -- "$key" <<<"$known"; then
      warn "config linha $n: chave desconhecida '$key' ignorada"; continue
    fi
    printf -v "$key" '%s' "$val"
  done <"$cfg"
  return "$failed"
}

# Valide antes de usar valores em sleep, jq --argjson ou aritmética Bash.
# Só inteiros decimais canônicos; 08 e expressões não entram na aritmética.
config_validate() {
  local key value failed=0
  for key in AUDIT_RETENTION_DAYS FAIL_BURST_THRESHOLD FAIL_BURST_WINDOW \
    BURST_AGGREGATE_WINDOW BURST_REPLAY_GRACE ATTACKERS_RETENTION_DAYS \
    ALERT_COOLDOWN GLOBAL_ALERT_CAP_HOUR GLOBAL_ALERT_CAP_HOUR_HIGH HEARTBEAT_INTERVAL \
    SCAN_INTERVAL CONTAINER_DOWN_ROUNDS RESTART_LOOP_DELTA DOCKER_DOWN_ROUNDS DOCKER_TIMEOUT BACKUP_DEFAULT_MAX_AGE_DAYS; do
    value="${!key}"
    if [[ ! "$value" =~ ^(0|[1-9][0-9]{0,8})$ ]]; then
      error "$key deve ser inteiro decimal entre 0 e 999999999"; failed=1; continue
    fi
    case "$key" in
      ALERT_COOLDOWN|BURST_REPLAY_GRACE|HEARTBEAT_INTERVAL) : ;;
      *) if [[ "$value" == 0 ]]; then error "$key deve ser maior que zero"; failed=1; fi ;;
    esac
  done
  if [[ ! "$F2B_IGNOREIP" =~ ^[0-9A-Fa-f:./[:space:]]*$ ]]; then error "F2B_IGNOREIP aceita só IPs/CIDRs separados por espaço"; failed=1; fi
  for key in DIGEST_ENABLED SSH_ALERT_ON_SUCCESS MONITOR_AUTOLEARN CONTAINER_HEALTH_ENABLED F2B_IGNORE_CURRENT_IP; do
    case "${!key}" in yes|no) : ;; *) error "$key deve ser yes ou no"; failed=1 ;; esac
  done
  for key in ALERT_MIN_SEVERITY TELEGRAM_MIN_SEVERITY TELEGRAM_NOTIFY_SEVERITY; do
    case "${!key}" in info|low|medium|high|critical) : ;; *) error "$key inválida (info|low|medium|high|critical)"; failed=1 ;; esac
  done
  if [[ -n "$TELEGRAM_BOT_TOKEN$TELEGRAM_CHAT_ID" ]]; then
    if [[ ! "$TELEGRAM_BOT_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{30,}$ ]]; then
      error "TELEGRAM_BOT_TOKEN inválido (formato 123456789:AA..., do @BotFather)"; failed=1
    fi
    if [[ ! "$TELEGRAM_CHAT_ID" =~ ^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,})$ ]]; then
      error "TELEGRAM_CHAT_ID inválido (número, ex.: -1001234567890, ou @canal). Descubra com: vps-sec telegram-chats"; failed=1
    fi
  fi
  if [[ -n "$HEARTBEAT_URL" ]]; then
    case "$HEARTBEAT_URL" in https://?*|http://?*) : ;; *) error "HEARTBEAT_URL deve usar HTTP(S)"; failed=1 ;; esac
    if [[ "$HEARTBEAT_URL" == *[$'\n\r"\\']* ]]; then error "HEARTBEAT_URL contém caractere inválido"; failed=1; fi
  fi
  if [[ -n "$WEBHOOK_URL" ]]; then
    case "$WEBHOOK_URL" in http://?*|https://?*) : ;; *) error "WEBHOOK_URL deve usar HTTP(S)"; failed=1 ;; esac
    if [[ "$WEBHOOK_URL" == *[$'\n\r']* ]]; then error "WEBHOOK_URL contém quebra de linha"; failed=1; fi
  fi
  if [[ -n "$WEBHOOK_SECRET" && ! "$WEBHOOK_SECRET" =~ ^([0-9a-fA-F]{2}){16,64}$ ]]; then
    error "WEBHOOK_SECRET deve ser hex com 32 a 128 caracteres (gere com: openssl rand -hex 32)"; failed=1
  fi
  (( failed == 0 ))
}

# Algum canal de alerta configurado? (Telegram e/ou webhook.)
alert_channels_configured() {
  [[ -n "${WEBHOOK_URL:-}" ]] || [[ -n "${TELEGRAM_BOT_TOKEN:-}" && -n "${TELEGRAM_CHAT_ID:-}" ]]
}

# ── Severidade ──────────────────────────────────────────────────────────────
# Ordem numérica para comparação de thresholds.
severity_rank() {
  case "$1" in
    critical) echo 4 ;;
    high)     echo 3 ;;
    medium)   echo 2 ;;
    low)      echo 1 ;;
    info)     echo 0 ;;
    *)        echo 0 ;;
  esac
}

# ── Utilidades ──────────────────────────────────────────────────────────────
now_utc()      { date -u +%Y-%m-%dT%H:%M:%SZ; }
now_ts()       { date -u +%Y%m%dT%H%M%SZ; }
# Sem `date`: o journal-watch chama isto em toda linha de log.
epoch()        { printf '%s' "$EPOCHSECONDS"; }

# ── Datas legíveis (para humanos) ───────────────────────────────────────────
# Os campos ISO-8601 UTC do payload são o contrato de dados: não-ambíguos,
# ordenáveis e iguais em qualquer host. Estes helpers geram um campo EXTRA em
# hora local para exibição — nunca substituem o ISO.

# fmt_local <epoch> [formato]  → "28/07/2026 17:32"
fmt_local() {
  local ts="$1" fmt="${2:-%d/%m/%Y %H:%M}"
  [[ "$ts" =~ ^[0-9]+$ ]] || { printf ''; return; }
  TZ="${REPORT_TIMEZONE:-America/Sao_Paulo}" date -d "@$ts" +"$fmt" 2>/dev/null || printf ''
}

# fmt_period <from_epoch> <to_epoch> → "28/07/2026 17:32 → 18:32 (Brasília)"
# Repete a data no fim só quando o período cruza a meia-noite.
fmt_period() {
  local from="$1" to="$2" label="${REPORT_TZ_LABEL:-Brasília}"
  local a b
  a="$(fmt_local "$from")"; b="$(fmt_local "$to")"
  [[ -z "$a" || -z "$b" ]] && { printf ''; return; }
  if [[ "$(fmt_local "$from" %d/%m/%Y)" == "$(fmt_local "$to" %d/%m/%Y)" ]]; then
    b="$(fmt_local "$to" %H:%M)"
  fi
  printf '%s → %s (%s)' "$a" "$b" "$label"
}

# ── Estado do fail2ban ──────────────────────────────────────────────────────
# f2b_state → absent | inactive | active-nojail | active
f2b_state() {
  has_cmd fail2ban-client || { echo absent; return; }
  systemctl is-active --quiet fail2ban 2>/dev/null || { echo inactive; return; }
  fail2ban-client status sshd >/dev/null 2>&1 && echo active || echo active-nojail
}

# IPs atualmente banidos na jail sshd (um por linha; vazio se não houver).
f2b_banned_ips() {
  has_cmd fail2ban-client || return 0
  fail2ban-client status sshd 2>/dev/null \
    | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' ' '\n' | grep . || true
}
short_sha1()   { printf '%s' "$1" | sha1sum | cut -c1-16; }

# Cria os diretórios de estado com permissões corretas (idempotente).
ensure_dirs() {
  install -d -m 700 "$VPS_SEC_STATE" "$VPS_SEC_STATE/baseline" \
    "$VPS_SEC_STATE/spool" "$VPS_SEC_STATE/dedup" 2>/dev/null || true
  install -d -m 750 "$VPS_SEC_LOG_DIR" 2>/dev/null || true
  install -d -m 700 "$VPS_SEC_BACKUP_DIR" 2>/dev/null || true
}

# Apenas falhas reais do MESSAGE SSH; nunca conte logins aceitos como atacantes.
auth_failed_ips() {
  awk '/^(Failed password|Invalid user|pam_.*authentication failure)/ {
    for (i=NF-1; i>=1; i--) {
      if ($i=="from" && $(i+1) ~ /^[0-9a-fA-F:.]+$/) { print $(i+1); next }
    }
  }'
}
