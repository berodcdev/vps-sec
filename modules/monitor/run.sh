#!/usr/bin/env bash
# modules/monitor/run.sh — daemon de monitoramento (dois loops num só serviço).
# `monitor run` é o ExecStart do systemd. Carregado via `source`.

monitor_main() {
  local sub="${1:-status}"; shift || true
  case "$sub" in
    run)    monitor_run ;;
    status) monitor_status ;;
    log)    tail -n "${1:-100}" "$VPS_SEC_LOG_DIR/monitor.log" 2>/dev/null \
              || echo "(sem log ainda)" ;;
    start)  systemctl start vps-sec-monitor.service && ok "monitor iniciado" ;;
    stop)   systemctl stop vps-sec-monitor.service && ok "monitor parado" ;;
    *) die "monitor: subcomando desconhecido '$sub' (use: run|status|log|start|stop)" ;;
  esac
}

monitor_status() {
  echo "── vps-sec monitor ──"
  if systemctl is-active --quiet vps-sec-monitor.service 2>/dev/null; then
    ok "serviço: ativo"
    systemctl status vps-sec-monitor.service --no-pager -n 0 2>/dev/null \
      | grep -E 'Active:|Main PID:' || true
  else
    warn "serviço: inativo"
  fi
  local spool dead
  read -r spool dead < <(alert_spool_counts)
  echo "canais: $(_alert_sinks | paste -sd, - | sed 's/^$/nenhum/')${HEARTBEAT_URL:+ + heartbeat externo}"
  echo "alertas na fila: ${spool:-0}   recusados: ${dead:-0}"
  if [[ -f "$VPS_SEC_LOG_DIR/monitor.log" ]]; then
    echo "últimos eventos:"
    tail -n 8 "$VPS_SEC_LOG_DIR/monitor.log" 2>/dev/null | sed 's/^/  /'
  fi
}

# Loop principal: três workers supervisionados — journal (eventos de log),
# scan (estado do host) e sender (entrega da fila + heartbeat). Se qualquer um
# morrer, o conjunto encerra e o systemd reinicia (Restart=always).
monitor_run() {
  require_cmd jq
  ensure_dirs
  # shellcheck source=/dev/null
  . "$VPS_SEC_MODULES/monitor/state-scan.sh"
  # shellcheck source=/dev/null
  . "$VPS_SEC_MODULES/monitor/journal-watch.sh"

  # Detecção só enfileira; quem fala com a rede é o worker sender.
  export VPS_SEC_IN_MONITOR=1
  MONITOR_STARTED_AT="$EPOCHSECONDS"

  # Auto-cura: regenera o baseline de containers se o formato mudou desde a
  # última gravação (ex.: após um self-update que alterou a identidade estável).
  baseline_ensure_containers_format 2>/dev/null || true
  baseline_ensure_ports_format 2>/dev/null || true
  baseline_ensure_integrity_format 2>/dev/null || true

  log_file "monitor iniciado (pid $$)" "$VPS_SEC_LOG_DIR/monitor.log"

  _MONITOR_PIDS=()
  trap '_monitor_on_term' TERM INT
  ( monitor_scan_loop ) & _MONITOR_PIDS+=($!)
  ( monitor_journal_loop ) & _MONITOR_PIDS+=($!)
  ( monitor_sender_loop ) & _MONITOR_PIDS+=($!)
  alert_send "agent_start" "info" \
    "$(jq -n --arg v "$(cat "$VPS_SEC_PREFIX/VERSION" 2>/dev/null)" '{message:"Monitor vps-sec iniciado", version:$v}')" \
    "" "agent_start" 2>/dev/null || true
  wait -n "${_MONITOR_PIDS[@]}" || true
  log_file "worker do monitor encerrou — reinício solicitado" "$VPS_SEC_LOG_DIR/monitor.log"
  kill "${_MONITOR_PIDS[@]}" 2>/dev/null || true
  wait "${_MONITOR_PIDS[@]}" 2>/dev/null || true
  trap - TERM INT
  return 1
}

# Parada do monitor. Silêncio é exatamente o que um invasor quer: um
# `systemctl stop` sem aviso só seria notado pela falta de heartbeat. Aqui a
# parada vira evento, exceto quando é esperada:
#   - upgrade/uninstall: o instalador grava $VPS_SEC_STATE/expected-stop antes
#     (o uninstall manda o próprio agent_uninstalled);
#   - desligamento do host: sai como low, para distinguir de sabotagem.
_monitor_on_term() {
  trap - TERM INT
  kill "${_MONITOR_PIDS[@]}" 2>/dev/null || true
  wait "${_MONITOR_PIDS[@]}" 2>/dev/null || true
  local reason="stop" sev="high" mk="$VPS_SEC_STATE/expected-stop" r t
  if [[ -f "$mk" ]] && read -r r t <"$mk" 2>/dev/null && [[ "$t" =~ ^[0-9]+$ ]] \
      && (( EPOCHSECONDS - t < 300 )); then
    reason="$r"
  fi
  rm -f "$mk"
  if [[ "$reason" == stop ]] && [[ "$(systemctl is-system-running 2>/dev/null)" == stopping ]]; then
    reason="shutdown"; sev="low"
  fi
  case "$reason" in
    upgrade|uninstall) log_file "monitor parado ($reason)" "$VPS_SEC_LOG_DIR/monitor.log"; exit 0 ;;
  esac
  local details action="Se ninguém parou o monitor de propósito, trate como possível adulteração: verifique quem tem root e reinicie (systemctl start vps-sec-monitor)"
  [[ "$reason" == shutdown ]] && action="Desligamento/reinício do host. Confirme que foi planejado"
  details="$(jq -n --arg r "$reason" --argjson up "$(( EPOCHSECONDS - ${MONITOR_STARTED_AT:-$EPOCHSECONDS} ))" \
    '{reason:$r, monitor_uptime_seconds:$up}')"
  _alert_payload agent_stop "$sev" "$details" "$action" "agent_stop:$reason" || exit 0
  # Uma tentativa curta (o systemd espera); sem rede, fica na fila para o
  # próximo start entregar.
  _alert_deliver_now "$ALERT_PAYLOAD" "$ALERT_LAST_EVENT_ID" "$sev" agent_stop || true
  log_file "agent_stop reason=$reason" "$VPS_SEC_LOG_DIR/monitor.log"
  exit 0
}
