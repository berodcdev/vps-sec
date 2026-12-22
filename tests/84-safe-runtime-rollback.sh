#!/usr/bin/env bash
# Estado de kernel e serviços simulado; metadados reais em fixtures isoladas.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/backup.sh"
ensure_dirs
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
backup_start_session
mkdir "$TESTROOT/ssh"
printf key >"$TESTROOT/ssh/key"
chmod 750 "$TESTROOT/ssh"; chmod 640 "$TESTROOT/ssh/key"
chown 65534:65534 "$TESTROOT/ssh/key"
backup_metadata "$TESTROOT/ssh"
backup_metadata "$TESTROOT/ssh/key"
chmod 700 "$TESTROOT/ssh"; chmod 600 "$TESTROOT/ssh/key"
chown 0:0 "$TESTROOT/ssh/key"
backup_metadata "$TESTROOT/ssh/key"
chk 'metadados capturados uma única vez' "$(jq '.metadata|length' "$BACKUP_MANIFEST")" 2
_rollback_apply "$BACKUP_SESSION_DIR"
chk 'modo original do diretório restaurado' "$(stat -c %a "$TESTROOT/ssh")" 750
chk 'modo original da chave restaurado' "$(stat -c %a "$TESTROOT/ssh/key")" 640
chk 'UID original da chave restaurado' "$(stat -c %u "$TESTROOT/ssh/key")" 65534
chk 'GID original da chave restaurado' "$(stat -c %g "$TESTROOT/ssh/key")" 65534
mv "$TESTROOT/ssh/key" "$TESTROOT/ssh/old"
printf replacement >"$TESTROOT/ssh/key"; chmod 600 "$TESTROOT/ssh/key"
if _rollback_apply "$BACKUP_SESSION_DIR"; then rc=0; else rc=$?; fi
chk 'objeto substituído não recebe metadados antigos' "$rc" 1
chk 'arquivo substituído mantém modo atual' "$(stat -c %a "$TESTROOT/ssh/key")" 600
ln -s "$TESTROOT/ssh/key" "$TESTROOT/symlink"
if backup_metadata "$TESTROOT/symlink"; then rc=0; else rc=$?; fi
chk 'symlink não pode redirecionar chmod/chown' "$rc" 1
backup_start_session
sysctl(){ if [[ "$1" == -n ]]; then printf '2\n'; else printf '%s\n' "$2" >>"$TESTROOT/sysctl-calls"; fi; }
backup_sysctl net.ipv4.conf.all.rp_filter kernel.kptr_restrict
sysctl(){ if [[ "$1" == -n ]]; then printf '1\n'; else printf '%s\n' "$2" >>"$TESTROOT/sysctl-calls"; fi; }
backup_sysctl kernel.kptr_restrict
_rollback_apply "$BACKUP_SESSION_DIR"
chk 'snapshot preserva valor anterior à primeira alteração' "$(jq -r '.sysctl["kernel.kptr_restrict"]' "$BACKUP_MANIFEST")" 2
chk 'ambos os parâmetros vivos são restaurados' "$(wc -l <"$TESTROOT/sysctl-calls" | tr -d ' ')" 2
sysctl(){ return 1; }
if _rollback_apply "$BACKUP_SESSION_DIR"; then rc=0; else rc=$?; fi
chk 'falha no kernel não resulta em rollback bem-sucedido' "$rc" 1
backup_start_session
systemctl(){ case "$1" in is-active) return 1;; is-enabled) echo disabled; return 1;; *) printf '%s\n' "$*" >>"$TESTROOT/service-calls";; esac; }
backup_fail2ban
systemctl(){ case "$1" in is-active) return 0;; *) printf '%s\n' "$*" >>"$TESTROOT/service-calls";; esac; }
backup_fail2ban
_rollback_apply "$BACKUP_SESSION_DIR"
chk 'estado original do serviço não é sobrescrito' "$(jq -r '.fail2ban.active' "$BACKUP_MANIFEST")" false
chk 'serviço originalmente parado é parado' "$(tail -1 "$TESTROOT/service-calls")" 'stop fail2ban'
chk 'serviço originalmente desabilitado é desabilitado' "$(awk '/^disable fail2ban$/{n++} END{print n}' "$TESTROOT/service-calls")" 1
exit "$fail"
