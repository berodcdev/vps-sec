#!/usr/bin/env bash
# Anti-flood do celular: resumo único na primeira auditoria, IP novo avisa uma
# vez só, e o que é rotina (severidade low) fica fora do Telegram por padrão.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
mkdir -p "$VPS_SEC_STATE/baseline" "$VPS_SEC_STATE/dedup" "$VPS_SEC_LOG_DIR"

echo "== primeira auditoria: um resumo só =="
cur='{"findings":[
  {"id":"SSH-001","status":"FAIL","severity":"high","title":"Senha no SSH","detail":"d"},
  {"id":"FW-001","status":"FAIL","severity":"critical","title":"Sem firewall","detail":"d"},
  {"id":"K-001","status":"FAIL","severity":"high","title":"Kernel","detail":"d"},
  {"id":"X-001","status":"FAIL","severity":"low","title":"baixo","detail":"d"},
  {"id":"P-001","status":"PASS","severity":"critical","title":"ok","detail":"d"}]}'
run_audit_alert(){
  (
    . "$SRC/lib/common.sh"; config_defaults
    . "$SRC/modules/audit/run.sh"
    TELEGRAM_BOT_TOKEN=123456:abcdefghijklmnopqrstuvwxyzABCDEFGH TELEGRAM_CHAT_ID=42
    . "$SRC/lib/alert.sh"
    alert_send(){ printf '%s|%s|%s\n' "$1" "$2" "$(jq -c . <<<"$3")" >>"$TESTROOT/sent"; }
    VPS_SEC_PREFIX="$TESTROOT/noalert"; mkdir -p "$TESTROOT/noalert/lib"; : >"$TESTROOT/noalert/lib/alert.sh"
    _audit_alert_new_findings "$1"
  )
}
rm -f "$VPS_SEC_STATE/audit-prev-ids.txt" "$TESTROOT/sent"
run_audit_alert "$cur"
chk 'um único evento na primeira auditoria' "$(wc -l <"$TESTROOT/sent" | tr -d ' ')" 1
chk 'é o resumo, sem som (medium)' "$(cut -d'|' -f1,2 "$TESTROOT/sent")" "audit_initial|medium"
chk 'conta críticos e altos' "$(cut -d'|' -f3- "$TESTROOT/sent" | jq -c '[.critical,.high]')" "[1,2]"
chk 'críticos primeiro na lista' "$(cut -d'|' -f3- "$TESTROOT/sent" | jq -r '.findings[0].id')" FW-001
chk 'snapshot gravado' "$(sort "$VPS_SEC_STATE/audit-prev-ids.txt" | tr '\n' ,)" "FW-001,K-001,SSH-001,"
rm -f "$TESTROOT/sent"
run_audit_alert "$cur"
chk 'segunda auditoria igual não manda nada' "$([[ -f "$TESTROOT/sent" ]] && wc -l <"$TESTROOT/sent" | tr -d ' ' || echo 0)" 0
cur2="$(jq -c '.findings += [{"id":"NEW-001","status":"FAIL","severity":"high","title":"novo","detail":"d"}]' <<<"$cur")"
run_audit_alert "$cur2"
chk 'problema novo depois gera alerta individual' "$(cut -d'|' -f1,2 "$TESTROOT/sent")" "audit_finding|high"
rm -f "$VPS_SEC_STATE/audit-prev-ids.txt" "$TESTROOT/sent"
run_audit_alert '{"findings":[]}'
chk 'primeira auditoria limpa não manda nada' "$([[ -f "$TESTROOT/sent" ]] && echo sim || echo nao)" nao

echo "== login: IP novo avisa uma vez =="
(
  . "$SRC/lib/common.sh"; config_defaults
  SSH_SYSLOG_IDS=("sshd" "sshd-session")
  . "$SRC/lib/alert.sh"; . "$SRC/lib/baseline.sh"; . "$SRC/lib/attackers.sh"
  . "$SRC/modules/monitor/journal-watch.sh"
  f2b_state(){ echo active; }; f2b_banned_ips(){ :; }
  alert_send(){ printf '%s|%s\n' "$1" "$2" >>"$TESTROOT/logins"; }
  printf '198.51.100.1\n' >"$VPS_SEC_STATE/baseline/ips.txt"
  l(){ _handle_log_line "$(printf '%s.1 host sshd[1]: Accepted publickey for %s from %s port 2 ssh2' "$EPOCHSECONDS" "$1" "$2")"; }
  l deploy 203.0.113.50
  l deploy 203.0.113.50
  l deploy 198.51.100.1
  l root 198.51.100.1
)
chk 'IP novo: high' "$(sed -n 1p "$TESTROOT/logins")" "ssh_login_success|high"
chk 'mesmo IP de novo: low' "$(sed -n 2p "$TESTROOT/logins")" "ssh_login_success|low"
chk 'IP conhecido: low' "$(sed -n 3p "$TESTROOT/logins")" "ssh_login_success|low"
chk 'root continua high' "$(sed -n 4p "$TESTROOT/logins")" "ssh_login_success|high"
chk 'IP aprendido no histórico' "$(grep -cxF 203.0.113.50 "$VPS_SEC_STATE/baseline/ips.txt")" 1

echo "== Telegram: rotina fica de fora por padrão =="
(
  . "$SRC/lib/common.sh"; config_defaults
  . "$SRC/lib/alert.sh"
  for s in low medium high; do _tg_wants ssh_auth_burst "$s" && echo "$s=sim" || echo "$s=nao"; done
  _tg_wants digest low && echo digest=sim
) >"$TESTROOT/tg"
chk 'padrão é medium' "$(tr '\n' ' ' <"$TESTROOT/tg")" "low=nao medium=sim high=sim digest=sim "
exit "$fail"
