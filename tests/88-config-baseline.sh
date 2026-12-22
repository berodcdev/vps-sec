#!/usr/bin/env bash
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state"
export VPS_SEC_LOG_DIR="$TESTROOT/log" VPS_SEC_BACKUP_DIR="$TESTROOT/backups"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/baseline.sh"
ensure_dirs
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
config_validate
chk 'defaults válidos' "$?" 0

# shellcheck disable=SC2016
for value in 0 -1 abc 08 '1+1' 'x[$(touch /tmp/invalid-config-executed)]' 9999999999; do
  SCAN_INTERVAL="$value"
  if config_validate 2>/dev/null; then rc=0; else rc=$?; fi
  chk "intervalo inválido recusado: $value" "$rc" 1
done
chk 'validação não executa expressão aritmética' "$(test ! -e /tmp/invalid-config-executed && echo yes)" yes
config_defaults
ALERT_COOLDOWN=0; BURST_REPLAY_GRACE=0
config_validate
chk 'zero permitido para cooldown e grace' "$?" 0
MONITOR_AUTOLEARN=maybe
if config_validate 2>/dev/null; then rc=0; else rc=$?; fi
chk 'booleano incorreto recusado' "$rc" 1
config_defaults
WEBHOOK_URL=$'https://example.com/\nheader'
if config_validate 2>/dev/null; then rc=0; else rc=$?; fi
chk 'quebra de linha em webhook recusada' "$rc" 1
config_defaults
printf 'anterior\n' >"$_BL_DIR/ports.txt"
printf '1\n' >"$_BL_DIR/.ports-format"
baseline_collect_ports(){ printf 'parcial\n'; return 1; }
if baseline_update --ports; then rc=0; else rc=$?; fi
chk 'falha de coleta retorna erro' "$rc" 1
chk 'coleta parcial preserva baseline' "$(cat "$_BL_DIR/ports.txt")" anterior
chk 'coleta falha não carimba formato novo' "$(cat "$_BL_DIR/.ports-format")" 1
baseline_collect_ports(){ printf 'tcp *:22\n'; }
baseline_update --ports
chk 'coleta completa promove snapshot' "$(cat "$_BL_DIR/ports.txt")" 'tcp *:22'
chk 'sucesso atualiza formato' "$(cat "$_BL_DIR/.ports-format")" "$BASELINE_PORTS_FORMAT"
printf 'hash-antigo  /etc/test\n' >"$_BL_DIR/integrity.sha256"
baseline_collect_integrity(){ printf 'parcial'; return 1; }
if baseline_refresh_integrity; then rc=0; else rc=$?; fi
chk 'refresh falho retorna erro' "$rc" 1
chk 'refresh falho preserva integridade' "$(cat "$_BL_DIR/integrity.sha256")" 'hash-antigo  /etc/test'
printf 'conhecido\n' >"$_BL_DIR/containers.txt"
HAS_DOCKER=1
docker_alive(){ return 1; }
if baseline_update --containers; then rc=0; else rc=$?; fi
chk 'Docker instalado mas indisponível não vira lista vazia' "$rc" 1
chk 'baseline Docker preservado na indisponibilidade' "$(cat "$_BL_DIR/containers.txt")" conhecido
chk 'temporários de snapshots são removidos' "$(find "$_BL_DIR" -name '.snapshot.*' | wc -l | tr -d ' ')" 0
exit "$fail"
