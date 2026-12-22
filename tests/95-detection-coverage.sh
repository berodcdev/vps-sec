#!/usr/bin/env bash
# Cobertura de detecção: núcleo fixo de integridade, symlinks, metadados,
# migração sem enxurrada, grupos privilegiados, UID 0 e código do agente.
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
mkdir -p "$VPS_SEC_STATE/baseline" "$VPS_SEC_STATE/dedup" "$VPS_SEC_LOG_DIR"
. "$SRC/lib/common.sh"; config_defaults
SSH_SYSLOG_IDS=("sshd" "sshd-session")
. "$SRC/lib/alert.sh"; . "$SRC/lib/baseline.sh"; . "$SRC/lib/attackers.sh"
. "$SRC/modules/monitor/state-scan.sh"; . "$SRC/modules/monitor/journal-watch.sh"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
SENT=""
alert_send(){ ALERT_LAST_RESULT=sent; SENT+="$1|$2|$5"$'\n'; }
count(){ printf '%s' "$SENT" | grep -c -- "$1"; }

echo "== núcleo fixo =="
INTEGRITY_WATCHLIST="/etc/ssh/sshd_config"   # config antigo não reduz o núcleo
id vpstest >/dev/null 2>&1 || useradd -m -u 1500 vpstest
targets="$(_integrity_targets)"
for p in /etc/group /etc/ld.so.preload /etc/pam.d /etc/systemd/system /var/spool/cron/crontabs /etc/vps-sec/config; do
  chk "núcleo vigia $p" "$(grep -cxF "$p" <<<"$targets")" 1
done
chk 'authorized_keys de usuário comum vigiado' "$(grep -cxF /home/vpstest/.ssh/authorized_keys <<<"$targets")" 1
INTEGRITY_WATCHLIST="$TESTROOT/extra"
chk 'extra do config é somado' "$(_integrity_targets | grep -cxF "$TESTROOT/extra")" 1

echo "== symlink e metadados =="
# Núcleo isolado num diretório de teste para não depender do /etc do container.
INTEGRITY_CORE=("$TESTROOT/etc-sys" "$TESTROOT/sudoers")
INTEGRITY_WATCHLIST=""
mkdir -p "$TESTROOT/etc-sys/multi-user.target.wants" "$TESTROOT/lib"
echo unit >"$TESTROOT/lib/evil.service"; echo ok >"$TESTROOT/sudoers"; chmod 440 "$TESTROOT/sudoers"
baseline_refresh_integrity
ln -s "$TESTROOT/lib/evil.service" "$TESTROOT/etc-sys/multi-user.target.wants/evil.service"
SENT=""; _scan_integrity
chk 'symlink de unit habilitada é detectado' "$(count 'multi-user.target.wants/evil.service')" 1
chmod 666 "$TESTROOT/sudoers"
SENT=""; _scan_integrity_meta
chk 'sudoers gravável por outros é crítico' "$(printf '%s' "$SENT" | grep -c '^file_permissions|critical|')" 1
SENT=""; _scan_integrity_meta
chk 'mudança de permissão alerta uma vez' "$(count file_permissions)" 0
chmod 640 "$TESTROOT/sudoers"
SENT=""; _scan_integrity_meta
chk 'restrição de permissão é high' "$(printf '%s' "$SENT" | grep -c '^file_permissions|high|')" 1
chmod 4755 "$TESTROOT/sudoers"
SENT=""; _scan_integrity_meta
chk 'SUID novo é crítico' "$(printf '%s' "$SENT" | grep -c '^file_permissions|critical|')" 1

echo "== migração do conjunto vigiado =="
INTEGRITY_CORE=("$TESTROOT/old1")
echo v1 >"$TESTROOT/old1"; echo novo >"$TESTROOT/new1"
baseline_update --integrity >/dev/null
echo 1 >"$VPS_SEC_STATE/baseline/.integrity-format"
echo adulterado >"$TESTROOT/old1"        # mudou antes do upgrade
INTEGRITY_CORE=("$TESTROOT/old1" "$TESTROOT/new1")
baseline_ensure_integrity_format
SENT=""; _scan_integrity
chk 'caminho novo é adotado sem alerta' "$(count "$TESTROOT/new1")" 0
chk 'alteração anterior ao upgrade continua alertando' "$(count "$TESTROOT/old1")" 1
chk 'formato carimbado' "$(cat "$VPS_SEC_STATE/baseline/.integrity-format")" "$BASELINE_INTEGRITY_FORMAT"

echo "== grupos e UID 0 =="
line(){ printf '%s.1 host %s[9]: %s\n' "$EPOCHSECONDS" "$1" "$2"; }
SENT=""
_handle_log_line "$(line usermod "add 'bob' to group 'sudo'")"
_handle_log_line "$(line usermod "add 'bob' to shadow group 'sudo'")"
chk 'usermod -aG sudo é crítico' "$(printf '%s' "$SENT" | grep -c '^user_group_added|critical|group_add:bob:sudo')" 1
chk 'linha de shadow group não duplica' "$(count user_group_added)" 1
SENT=""; _handle_log_line "$(line gpasswd 'user eve added by root to group docker')"
chk 'gpasswd -a docker é crítico' "$(printf '%s' "$SENT" | grep -c '^user_group_added|critical|group_add:eve:docker')" 1
SENT=""; _handle_log_line "$(line usermod "add 'ana' to group 'video'")"
chk 'grupo comum é medium' "$(printf '%s' "$SENT" | grep -c '^user_group_added|medium|')" 1
SENT=""; _handle_log_line "$(line usermod "change user 'svc' UID from '1001' to '0'")"
chk 'UID 0 é crítico' "$(printf '%s' "$SENT" | grep -c '^user_uid_zero|critical|uid0:svc')" 1
SENT=""; _handle_log_line "$(line sshd "Invalid user add 'x' to group 'sudo' from 1.2.3.4 port 22")"
chk 'username adversarial não forja evento de grupo' "$(count user_group_added)" 0

echo "== código do agente =="
rel="$TESTROOT/release"; mkdir -p "$rel/lib"; echo code >"$rel/lib/x.sh"
(cd "$rel" && sha256sum lib/x.sh >.manifest.sha256)
VPS_SEC_PREFIX="$rel"; _SELF_CHECK_ROUND=0
SENT=""; _scan_self_integrity
chk 'código íntegro não alerta' "$(count agent_tampered)" 0
echo backdoor >>"$rel/lib/x.sh"; _SELF_CHECK_ROUND=0
SENT=""; _scan_self_integrity
chk 'código alterado é crítico' "$(printf '%s' "$SENT" | grep -c '^agent_tampered|critical|')" 1
VPS_SEC_PREFIX="$SRC"
exit "$fail"
