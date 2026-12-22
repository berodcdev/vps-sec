#!/usr/bin/env bash
# Somente no container: fixtures em /etc/docker, daemon e swarm simulados.
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/backup.sh"
. "$SRC/modules/harden/fixes.sh"
ensure_dirs
mkdir -p /etc/docker
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
backup_start_session
docker_alive(){ return 1; }
printf '{"live-restore":false}\n' >/etc/docker/daemon.json
if fix_daemon_json; then rc=0; else rc=$?; fi
chk 'daemon inacessível não presume ausência de Swarm' "$rc" 1
chk 'config preservada quando estado é desconhecido' "$(jq -r '."live-restore"' /etc/docker/daemon.json)" false
docker_alive(){ return 0; }
docker_swarm_active(){ return 0; }
printf '{"log-driver":"local","log-opts":{"compress":"true"},"live-restore":true}\n' >/etc/docker/daemon.json
fix_daemon_json
chk 'Swarm remove live-restore incompatível' "$(jq 'has("live-restore")' /etc/docker/daemon.json)" false
chk 'driver local existente é preservado' "$(jq -r '."log-driver"' /etc/docker/daemon.json)" local
chk 'opções existentes preservadas no merge' "$(jq -r '."log-opts".compress' /etc/docker/daemon.json)" true
chk 'limite de log adicionado' "$(jq -r '."log-opts"."max-size"' /etc/docker/daemon.json)" 10m
printf '{"log-driver":"journald"}\n' >/etc/docker/daemon.json
if fix_daemon_json; then rc=0; else rc=$?; fi
chk 'driver externo não é substituído automaticamente' "$rc" 1
chk 'journald permanece intacto' "$(jq -r '."log-driver"' /etc/docker/daemon.json)" journald
printf '[]\n' >/etc/docker/daemon.json
if fix_daemon_json; then rc=0; else rc=$?; fi
chk 'JSON fora do schema é recusado' "$rc" 1
chk 'JSON recusado não é sobrescrito' "$(cat /etc/docker/daemon.json)" '[]'
exit "$fail"
