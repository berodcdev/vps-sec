#!/usr/bin/env bash
# Timeouts e falhas de coleta não podem provar ausência de vulnerabilidades.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/report.sh"
. "$SRC/modules/audit/60-sysctl.sh"
. "$SRC/modules/audit/70-filesystem.sh"
. "$SRC/modules/audit/80-network.sh"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
sysctl(){ return 1; }
report_init; audit_sysctl
chk 'sysctls inacessíveis não viram PASS' "$(awk -F '\t' '{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
sysctl(){ printf '0\n'; return 1; }
report_init; audit_sysctl
chk 'saída parcial com erro também é inconclusiva' "$(awk -F '\t' '{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
has_cmd(){ return 0; }
ss(){ return 1; }
report_init; audit_network
chk 'falha de ss não vira ausência de exposição' "$(awk -F '\t' '{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
ss(){ :; }
report_init; audit_network
chk 'consulta vazia válida é aceita' "$(awk -F '\t' '$1=="NET-002"{print $3}' "$REPORT_FINDINGS_FILE")" PASS
timeout(){ return 124; }
report_init; audit_filesystem
chk 'timeout de world-writable não comprova segurança' "$(awk -F '\t' '$1=="FS-001"{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
chk 'timeout de SUID não comprova segurança' "$(awk -F '\t' '$1=="FS-002"{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
timeout(){ printf '/home/ubuntu/unsafe\n'; return 124; }
report_init; audit_filesystem
chk 'evidência positiva é preservada mesmo com coleta parcial' "$(awk -F '\t' '$1=="FS-001"{print $3}' "$REPORT_FINDINGS_FILE")" FAIL
stat(){ echo '630 0 shadow'; }
report_init; audit_filesystem
chk 'grupo com escrita em shadow não é seguro' "$(awk -F '\t' '$1=="FS-003"{print $3}' "$REPORT_FINDINGS_FILE")" FAIL
stat(){ echo '640 1000 shadow'; }
report_init; audit_filesystem
chk 'shadow controlado por outro UID não é seguro' "$(awk -F '\t' '$1=="FS-003"{print $3}' "$REPORT_FINDINGS_FILE")" FAIL
stat(){ echo '640 0 users'; }
report_init; audit_filesystem
chk 'grupo geral não pode ler shadow' "$(awk -F '\t' '$1=="FS-003"{print $3}' "$REPORT_FINDINGS_FILE")" FAIL
stat(){ echo '600 0 users'; }
report_init; audit_filesystem
chk 'grupo sem acesso não gera falso positivo' "$(awk -F '\t' '$1=="FS-003"{print $3}' "$REPORT_FINDINGS_FILE")" PASS
exit "$fail"
