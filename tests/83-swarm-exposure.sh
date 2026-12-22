#!/usr/bin/env bash
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/report.sh"
. "$SRC/modules/audit/40-docker.sh"
mkdir -p /etc/docker
printf '{"log-opts":{"max-size":"10m"}}\n' >/etc/docker/daemon.json
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
HAS_UFW=1
ufw(){ echo 'Status: active'; }
docker_alive(){ return 0; }
MODE=published
docker(){
  case "$1 $2" in
    'ps --format') [[ "$MODE" != compose ]] || echo 'web: 0.0.0.0:18081->80/tcp'; return 0 ;;
    'ps -q') return 0 ;;
    'info -f') [[ "$MODE" != unknown ]] || return 1; echo active ;;
    'service ls') [[ "$MODE" != worker ]] || return 1; echo svcfixture ;;
    'service inspect') if [[ "$MODE" == private ]]; then echo 'null'; else echo '[{"PublishedPort":18081,"Protocol":"tcp","PublishMode":"ingress"}]'; fi ;;
    *) return 1 ;;
  esac
}
status(){ awk -F '\t' '$1=="DKR-001"{print $3}' "$REPORT_FINDINGS_FILE"; }
report_init; audit_docker
chk 'ingress Swarm é detectado sem porta em docker ps' "$(status)" FAIL
MODE=private; report_init; audit_docker
chk 'serviço sem publicação não gera falso positivo' "$(status)" PASS
MODE=worker; report_init; audit_docker
chk 'worker sem acesso aos serviços não afirma ausência' "$(status)" SKIPPED
MODE=unknown; report_init; audit_docker
chk 'falha na consulta Swarm não gera PASS' "$(status)" SKIPPED
MODE=compose; report_init; audit_docker
chk 'publicação Compose continua detectada' "$(status)" FAIL
exit "$fail"
