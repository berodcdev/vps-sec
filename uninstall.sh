#!/usr/bin/env bash
# uninstall.sh — remove o vps-sec. Não reverte hardening já aplicado.
set -euo pipefail

PREFIX="/opt/vps-sec"
CONFIG_DIR="/etc/vps-sec"
BIN_LINK="/usr/local/bin/vps-sec"
SYSTEMD_DIR="/etc/systemd/system"
STATE="/var/lib/vps-sec"
LOGS="/var/log/vps-sec"
BACKUPS="/var/backups/vps-sec"

msg() { printf '\033[36m[uninstall]\033[0m %s\n' "$*"; }
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "Rode como root." >&2; exit 1; }

PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1

exec 8>/run/lock/vps-sec-install.lock
flock -n 8 || { echo "Instalação em execução" >&2; exit 1; }
install -d -m 700 "$STATE"
exec 7>"$STATE/harden.lock"
flock -n 7 || { echo "Hardening em execução" >&2; exit 1; }
exec 6>"$STATE/rollback.lock"
flock -n 6 || { echo "Rollback em execução" >&2; exit 1; }

# Não remova o agente enquanto ele for necessário para desfazer mudanças de rede.
if [[ -f "$STATE/ssh-harden-pending" || -f "$STATE/ufw-harden-pending" ]]; then
  echo "Há rollback de rede pendente. Confirme ou reverta antes de desinstalar." >&2
  exit 1
fi

# Desinstalar o agente desliga a detecção: isso sempre vira um alerta, para
# que uma remoção não autorizada não passe em silêncio.
if [[ -x "$PREFIX/bin/vps-sec" ]]; then
  "$PREFIX/bin/vps-sec" _notify agent_uninstalled high \
    "vps-sec desinstalado (purge=$PURGE) por ${SUDO_USER:-root}" >/dev/null 2>&1 \
    || msg "aviso: não foi possível avisar o webhook sobre a desinstalação"
fi
printf 'uninstall %s\n' "$(date +%s)" >"$STATE/expected-stop"

msg "Parando e desabilitando serviços..."
for u in vps-sec-monitor.service vps-sec-audit.timer vps-sec-digest.timer \
         vps-sec-update.timer vps-sec-audit.service vps-sec-digest.service \
         vps-sec-update.service; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
systemctl stop vps-sec-ssh-rollback.timer vps-sec-ufw-rollback.timer >/dev/null 2>&1 || true

msg "Removendo units e binário..."
rm -f "$SYSTEMD_DIR"/vps-sec-*.service "$SYSTEMD_DIR"/vps-sec-*.timer
systemctl daemon-reload
rm -f /etc/logrotate.d/vps-sec
rm -f "$BIN_LINK"
rm -rf "$PREFIX"
# Caminho fixo gerenciado pelo instalador; nunca segue o destino de symlinks.
rm -rf /opt/vps-sec-releases

if [[ "$PURGE" == "1" ]]; then
  msg "Purge: removendo config, estado e logs (backups preservados)..."
  rm -rf "$CONFIG_DIR" "$STATE" "$LOGS"
  msg "Backups de hardening mantidos em $BACKUPS (remova manualmente se desejar)."
else
  msg "Config, estado, logs e backups preservados."
  msg "Para remover tudo: $0 --purge"
  msg "NOTA: correções de hardening aplicadas NÃO são revertidas."
  msg "      Reverta antes com: vps-sec rollback last  (se ainda instalado)."
fi

msg "vps-sec removido."
