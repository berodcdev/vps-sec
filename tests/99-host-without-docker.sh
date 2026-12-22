#!/usr/bin/env bash
# Host sem Docker: a função wrapper docker() não pode fazer parecer que ele existe.
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
type -P docker >/dev/null && { echo "  (docker presente no container — suíte não se aplica)"; exit 0; }
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/baseline.sh"
detect_system
chk 'sem binário docker, HAS_DOCKER=0' "$HAS_DOCKER" 0
chk 'docker_alive falso' "$(docker_alive && echo sim || echo nao)" nao
ensure_dirs
baseline_update --containers; chk 'baseline de containers vazio é sucesso' "$?" 0
chk 'baseline de containers vazio' "$(grep -c . "$VPS_SEC_STATE/baseline/containers.txt")" 0
. "$SRC/lib/alert.sh"; . "$SRC/modules/monitor/state-scan.sh"
alert_send(){ printf '%s\n' "$1" >>"$TESTROOT/sent"; }
for _ in 1 2 3 4; do _scan_docker_daemon; done
chk 'sem Docker não há docker_daemon_down' "$(grep -c docker_daemon_down "$TESTROOT/sent" 2>/dev/null || echo 0)" 0
exit "$fail"
