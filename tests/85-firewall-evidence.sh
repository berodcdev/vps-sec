#!/usr/bin/env bash
# Falha de consulta não é inatividade; DROP de saída/forward não protege entrada.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
mkdir -p "$VPS_SEC_STATE" "$VPS_SEC_LOG_DIR"
. "$SRC/lib/common.sh"; config_defaults
. "$SRC/lib/report.sh"
. "$SRC/modules/audit/30-firewall.sh"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
HAS_UFW=1
ufw(){ return 1; }
report_init; audit_firewall
chk 'falha de consulta é inconclusiva' "$(awk -F '\t' '{print $3}' "$REPORT_FINDINGS_FILE")" SKIPPED
ufw(){ echo 'Status: inactive'; }
has_cmd(){ [[ "$1" == nft ]]; }
nft(){ echo '{"nftables":[{"chain":{"family":"inet","hook":"input","policy":"drop"}}]}'; }
report_init; audit_firewall
chk 'UFW inativo não invalida firewall nativo' "$(awk -F '\t' '$1=="FW-001"{print $3}' "$REPORT_FINDINGS_FILE")" PASS
nft(){ echo '{"nftables":[{"chain":{"family":"inet","hook":"forward","policy":"drop"}}]}'; }
report_init; audit_firewall
chk 'DROP em forward não comprova proteção de entrada' "$(awk -F '\t' '$1=="FW-001"{print $3}' "$REPORT_FINDINGS_FILE")" FAIL
ufw(){ printf 'Status: active\nDefault: reject (incoming), allow (outgoing), disabled (routed)\n'; }
report_init; audit_firewall
chk 'reject de entrada é política restritiva válida' "$(awk -F '\t' '$1=="FW-002"{print $3}' "$REPORT_FINDINGS_FILE")" PASS
exit "$fail"
