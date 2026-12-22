#!/usr/bin/env bash
# Executar no container do tests/run.sh: escreve fixtures em /etc/ufw.
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/backup.sh"
. "$SRC/modules/harden/fixes.sh"
ensure_dirs
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
mkdir -p /etc/ufw
printf 'original\n' >/etc/ufw/user.rules
MOCK_UFW_ACTIVE=no
ufw(){
  if [[ "${1:-}" == status ]]; then
    [[ "${query_fail:-0}" != 1 ]] || return 1
    if [[ "$MOCK_UFW_ACTIVE" == yes ]]; then echo 'Status: active'; else echo 'Status: inactive'; fi
  elif [[ "${1:-}" == --force ]]; then
    [[ "${restore_fail:-0}" != 1 ]] || return 1
    if [[ "$2" == enable ]]; then MOCK_UFW_ACTIVE=yes; else MOCK_UFW_ACTIVE=no; fi
  elif [[ "${1:-}" == allow ]]; then
    echo "$2" >>/etc/ufw/user.rules
  elif [[ "${1:-}" == default ]]; then
    echo "$*" >>/etc/ufw/user.rules
  fi
}
HAS_UFW=1
sshd(){ if [[ "${1:-}" == -T ]]; then printf 'port 22\nport 2222\n'; fi; }
systemctl(){ [[ "$1" != is-active ]]; }
systemd-run(){ [[ "${timer_fail:-0}" != 1 ]]; }
backup_start_session
fix_ufw_enable
chk 'enable ativa firewall' "$MOCK_UFW_ACTIVE" yes
chk 'snapshot registra inativo antes da mudança' "$(jq -r .ufw.active "$BACKUP_MANIFEST")" false
chk 'portas SSH múltiplas liberadas' "$(grep -cE '^(22|2222)/tcp$' /etc/ufw/user.rules)" 2
chk 'rollback fica pendente' "$([[ -f "$VPS_SEC_STATE/ufw-harden-pending" ]] && echo sim)" sim
rollback_pending_ufw
chk 'rollback restaura inativo' "$MOCK_UFW_ACTIVE" no
chk 'rollback restaura regras originais' "$(cat /etc/ufw/user.rules)" original
chk 'rollback remove pendência' "$([[ -f "$VPS_SEC_STATE/ufw-harden-pending" ]] && echo sim || echo nao)" nao
MOCK_UFW_ACTIVE=yes
backup_start_session
fix_ufw_default
snapshot="$BACKUP_SESSION_DIR"
chk 'snapshot registra ativo' "$(jq -r .ufw.active "$BACKUP_MANIFEST")" true
restore_fail=1
if rollback_pending_ufw; then rc=0; else rc=$?; fi
chk 'erro ao aplicar restauro retorna falha' "$rc" 1
chk 'restauro incompleto mantém pendência' "$([[ -f "$VPS_SEC_STATE/ufw-harden-pending" ]] && echo sim)" sim
restore_fail=0
rollback_pending_ufw
chk 'nova tentativa restaura ativo' "$MOCK_UFW_ACTIVE" yes
chk 'regras voltam ao original' "$(cat /etc/ufw/user.rules)" original
backup_start_session
timer_fail=1
if fix_ufw_enable; then rc=0; else rc=$?; fi
chk 'sem timer UFW aborta' "$rc" 1
chk 'sem timer não muda regras' "$(cat /etc/ufw/user.rules)" original
chk 'sem timer não deixa pendência falsa' "$([[ -f "$VPS_SEC_STATE/ufw-harden-pending" ]] && echo sim || echo nao)" nao
timer_fail=0
backup_start_session
query_fail=1
if fix_ufw_enable; then rc=0; else rc=$?; fi
chk 'estado não verificável impede mudança' "$rc" 1
query_fail=0
backup_start_session
backup_file /etc/ufw/user.rules
rm "$BACKUP_SESSION_DIR/files/etc/ufw/user.rules"
if _rollback_apply "$BACKUP_SESSION_DIR"; then rc=0; else rc=$?; fi
chk 'arquivo de backup ausente reprova rollback' "$rc" 1
# Nunca invente porta 22 se a configuração não for verificável.
sshd(){ return 1; }
if _ensure_ssh_port_allowed; then rc=0; else rc=$?; fi
chk 'sshd inacessível impede alterar UFW' "$rc" 1
# Confirmar sem conseguir parar timer não apaga a pendência.
printf '%s\n' "$snapshot" >"$VPS_SEC_STATE/ufw-harden-pending"
systemctl(){ return 1; }
if harden_confirm_firewall; then rc=0; else rc=$?; fi
chk 'erro cancelando timer não confirma' "$rc" 1
chk 'erro cancelando timer mantém pendência' "$([[ -f "$VPS_SEC_STATE/ufw-harden-pending" ]] && echo sim)" sim
# Histórico vencido não pode elevar um login normal a comprometimento.
. "$SRC/modules/monitor/journal-watch.sh"
declare -A _burst_seen _burst_hist
_burst_seen["203.0.113.1"]=$(( $(epoch) - 86401 ))
_burst_hist["203.0.113.1"]=100
chk 'ofensor expira em memória após 24h' "$(_offender_fails 203.0.113.1)" 0
_register_failed_auth 203.0.113.1 "$(epoch)"
chk 'nova falha não herda tentativas antigas' "$(_offender_fails 203.0.113.1)" 1
exit "$fail"
