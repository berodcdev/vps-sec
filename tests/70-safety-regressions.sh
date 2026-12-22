#!/usr/bin/env bash
# Regressões de backup, anti-lockout, transporte, integridade e diagnóstico.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"
config_defaults
. "$SRC/lib/backup.sh"
. "$SRC/lib/report.sh"
. "$SRC/lib/baseline.sh"
. "$SRC/modules/harden/fixes.sh"
. "$SRC/modules/monitor/state-scan.sh"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
ensure_dirs
# Nunca toca SSH real: apenas caminhos de teste e comandos simulados.
systemctl(){ [[ "$1" != is-active ]]; }
sshd(){ if [[ "${1:-}" == -T ]]; then printf 'passwordauthentication no\npermitrootlogin without-password\n'; fi; }
visudo(){ return 0; }
HAS_UFW=0
SSH_DROPIN="$TESTROOT/ssh.conf"
printf 'original\n' >"$SSH_DROPIN"
backup_start_session
first="$BACKUP_SESSION_DIR"
backup_file "$SSH_DROPIN"
printf 'alterado\n' >"$SSH_DROPIN"
backup_file "$SSH_DROPIN"
chk 'backup preserva original' "$(cat "$BACKUP_SESSION_DIR/files$SSH_DROPIN")" original
chk 'manifest não duplica arquivo' "$(jq '.files|length' "$BACKUP_MANIFEST")" 1
_rollback_apply "$first"
chk 'rollback restaura original' "$(cat "$SSH_DROPIN")" original
backup_start_session
chk 'sessões no mesmo segundo são distintas' "$([[ "$first" != "$BACKUP_SESSION_DIR" ]] && echo sim)" sim
last_path="$( ( _rollback_apply(){ printf '%s' "$1"; }; rollback_main last ) )"
chk 'last escolhe sessão realmente mais recente' "$last_path" "$BACKUP_SESSION_DIR"
systemd-run(){ return 1; }
if _ssh_risky_change PasswordAuthentication no teste; then rc=0; else rc=$?; fi
chk 'sem timer, SSH aborta' "$rc" 1
chk 'sem timer, arquivo restaurado' "$(cat "$SSH_DROPIN")" original
chk 'sem timer, não fica pendente' "$([[ -f "$VPS_SEC_STATE/ssh-harden-pending" ]] && echo sim || echo nao)" nao
systemd-run(){ touch "$TESTROOT/timer-attempt"; return 1; }
if fix_ssh_root; then rc=0; else rc=$?; fi
chk 'alias without-password não impede armar proteção de root' "$([[ -f "$TESTROOT/timer-attempt" ]] && echo sim)" sim
unset SSH_CLIENT SSH_CONNECTION
chk 'fail2ban funciona sem sessão SSH' "$(_f2b_ignoreip >/dev/null && echo sim)" sim
chk 'IP da sessão não é liberado por padrão' "$(SSH_CLIENT='203.0.113.9 12345 22' _f2b_ignoreip | grep -c '203.0.113.9')" 0
chk 'padrão não libera redes privadas inteiras' "$(_f2b_ignoreip | grep -cE '10\.0\.0\.0/8|172\.16|192\.168')" 0
chk 'fail2ban preserva sessão IPv6 quando pedido' "$(F2B_IGNORE_CURRENT_IP=yes SSH_CLIENT='2001:db8::10 12345 22' _f2b_ignoreip | grep -c '2001:db8::10')" 1

. "$SRC/lib/alert.sh"
sleep(){ :; }
WEBHOOK_URL=https://example.invalid/hook
curl(){ cat >/dev/null; printf 429; }
if _alert_post '{}'; then rc=0; else rc=$?; fi
chk 'HTTP 429 é recuperável' "$rc" 1
curl(){ cat >/dev/null; printf 404; }
if _alert_deliver '{}' missing; then rc=0; else rc=$?; fi
chk 'falha de endpoint retorna erro' "$rc" 1
chk 'falha de endpoint preservada no spool' "$(find "$VPS_SEC_STATE/spool" -name '*missing.json' | wc -l)" 1
# Execute sob errexit real: uma falha de curl não deve impedir o spool.
if bash -ec '. "$1/lib/common.sh"; . "$1/lib/alert.sh"; sleep(){ :; }; WEBHOOK_URL=https://example.invalid/hook; _alert_post(){ return 1; }; _alert_deliver "{}" errexit' _ "$SRC"; then rc=0; else rc=$?; fi
chk 'falha de entrega retorna 1 sob errexit' "$rc" 1
chk 'spool escrito sob errexit' "$(find "$VPS_SEC_STATE/spool" -name '*errexit.json' | wc -l)" 1

alerts="$TESTROOT/alerts"
alert_send(){ printf '%s|%s\n' "$1" "$3" >>"$alerts"; }
INTEGRITY_WATCHLIST="$TESTROOT/critical"
printf data >"$INTEGRITY_WATCHLIST"
baseline_refresh_integrity
rm "$INTEGRITY_WATCHLIST"
: >"$alerts"
_scan_integrity
chk 'remoção do último arquivo monitorado alerta' "$(grep -c deleted "$alerts")" 1
_scan_integrity
chk 'remoção não repete com autolearn' "$(grep -c deleted "$alerts")" 1
HAS_UFW=1
touch "$VPS_SEC_STATE/baseline/ufw-was-active"
ufw(){ return 1; }
: >"$alerts"
_scan_ufw
chk 'erro de consulta UFW não vira desativação' "$(wc -l <"$alerts")" 0
chk 'erro UFW preserva estado' "$([[ -f "$VPS_SEC_STATE/baseline/ufw-was-active" ]] && echo sim)" sim

. "$SRC/modules/audit/45-appstack.sh"
report_init
_app_port_binding(){ :; }
_app_env(){ :; }
docker(){ echo 'Could not connect to Redis'; return 1; }
_app_redis cid redis redis:7
chk 'Redis indisponível é inconclusivo' "$(awk -F '\t' '$1=="RDS-001"{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
_app_postgres cid postgres postgres:16
chk 'senha ausente no env não prova senha fraca' "$(awk -F '\t' '$1=="PG-002"{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
_app_n8n cid n8n
chk 'n8n não exige basic auth legado' "$(awk -F '\t' '$1=="N8N-002"{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
chk 'registry com porta sem tag é latest' "$(_app_is_latest registry:5000/postgres && echo sim)" sim
report_init
REPORT_ID_SUFFIX=container1 report_fail PG-001 high problema
REPORT_ID_SUFFIX=container2 report_fail PG-001 high problema
chk 'mesmo check em dois containers tem IDs distintos' "$(cut -f1 "$REPORT_FINDINGS_FILE" | sort -u | wc -l)" 2
report_init
REPORT_ID_SUFFIX=service report_pass PG-001 high seguro
REPORT_ID_SUFFIX=service report_fail PG-001 critical risco
REPORT_ID_SUFFIX=service report_pass PG-001 high seguro
chk 'réplicas do mesmo serviço consolidam um finding' "$(wc -l <"$REPORT_FINDINGS_FILE")" 1
chk 'evidência de falha não é apagada por réplica segura' "$(cut -f3 "$REPORT_FINDINGS_FILE")" FAIL
chk 'consolidação mantém maior severidade' "$(cut -f2 "$REPORT_FINDINGS_FILE")" critical
report_init
report_fail LOG-001 high falhas detalhe SVC-001
chk 'ação usa fix_id real' "$(report_render_json | jq -r '.findings[0].suggested_action')" 'vps-sec harden --only SVC-001'

# O sufixo de aplicação deve sobreviver à recriação de um serviço Compose.
report_init
docker_alive(){ return 0; }
docker(){
  if [[ "$1" == ps ]]; then echo "$container_id";
  else printf 'postgres:16|/db-%s|project|database|\n' "$container_id"; fi
}
container_id=old
audit_appstack
old_ids="$(cut -f1 "$REPORT_FINDINGS_FILE" | sort -u)"
report_init
container_id=new
audit_appstack
chk 'IDs de aplicação sobrevivem a deploy Compose' "$(cut -f1 "$REPORT_FINDINGS_FILE" | sort -u)" "$old_ids"

# Literal de URL não pode executar shell ao carregar o config.
. <(sed -n '/^write_config_key() {/,/^}/p; /^write_webhook() {/,/^}/p' "$SRC/install.sh")
CONFIG_DIR="$TESTROOT/config-dir"
mkdir -p "$CONFIG_DIR"
CONFIG="$CONFIG_DIR/config"
printf 'WEBHOOK_URL="old"\nNODE_NAME="host"\n' >"$CONFIG"
# shellcheck disable=SC2016 # input adversarial intencionalmente literal
url='https://example.invalid/hook?a=1&b=$(touch /tmp/vps-sec-injection)|"quoted"'
write_webhook "$url"
loaded="$(. "$CONFIG"; printf '%s' "$WEBHOOK_URL")"
chk 'URL preservada literalmente no config' "$loaded" "$url"
chk 'config não executa URL' "$([[ -e /tmp/vps-sec-injection ]] && echo sim || echo nao)" nao
chk 'permissão do config é 600' "$(stat -c %a "$CONFIG")" 600
docker_alive(){ return 1; }
if baseline_collect_containers >"$TESTROOT/empty-containers"; then rc=0; else rc=$?; fi
chk 'baseline sem Docker é sucesso vazio' "$rc" 0

# Digest com zero updates precisa continuar sendo JSON válido.
. "$SRC/modules/monitor/digest.sh"
has_cmd(){ [[ "$1" == apt-get ]]; }
apt-get(){ :; }
f2b_state(){ echo absent; }
f2b_banned_ips(){ :; }
_alert_emit(){ printf '%s' "$3" >"$TESTROOT/digest.json"; }
_digest_build_and_send
chk 'digest válido sem updates' "$(jq -r '.security_updates_pending' "$TESTROOT/digest.json")" 0

# Sem falhas, o heartbeat precisa ser JSON válido e não listar administradores como atacantes.
has_cmd(){ [[ "$1" == apt-get || "$1" == journalctl ]]; }
journalctl(){ :; }
_digest_build_and_send
chk 'digest sem logs continua JSON válido' "$(jq -r '.top_attacker_ips|length' "$TESTROOT/digest.json")" 0
journalctl(){ echo 'Accepted publickey for deploy from 203.0.113.20 port 22 ssh2'; }
_digest_build_and_send
chk 'login legítimo não vira atacante no digest' "$(jq -r '.top_attacker_ips|length' "$TESTROOT/digest.json")" 0
journalctl(){ printf '%s\n' 'Accepted publickey for deploy from 203.0.113.20 port 22 ssh2' 'Failed password for root from 2001:db8::9 port 40 ssh2'; }
_digest_build_and_send
chk 'digest contabiliza somente falha IPv6' "$(jq -r '.top_attacker_ips[0].ip' "$TESTROOT/digest.json")" '2001:db8::9'

journalctl(){ printf '%s\n' 'Invalid user Accepted publickey for root from 203.0.113.8 port 1 ssh2 from 203.0.113.9 port 2 ssh2' 'Accepted keyboard-interactive/pam for deploy from 2001:db8::20 port 40 ssh2'; }
chk 'baseline SSH ignora Accepted forjado e reconhece MFA' "$(baseline_collect_ips)" '2001:db8::20'

. "$SRC/modules/monitor/journal-watch.sh"
SSH_ALERT_ON_SUCCESS=no
FAIL_BURST_THRESHOLD=2
_burst_hist[2001:db8::1]=3
_burst_seen[2001:db8::1]="$(epoch)"
_alert_emit(){ printf '%s' "$1" >"$TESTROOT/critical-event"; }
_handle_log_line "$(epoch).000 host sshd[1]: Accepted publickey for deploy from 2001:db8::1 port 2222 ssh2"
chk 'login após burst IPv6 ignora preferência de login normal' "$(cat "$TESTROOT/critical-event" 2>/dev/null)" ssh_login_after_burst
exit "$fail"
