#!/usr/bin/env bash
# shellcheck disable=SC2029  # caminhos remotos expandidos aqui de propósito (validados)
# scripts/deploy-host.sh — instala/atualiza o vps-sec em um host via SSH, a
# partir da máquina do mantenedor, sem expor segredos e sem sudo sem senha.
#
#   scripts/deploy-host.sh <host-ssh> [--name NOME] [--version vX.Y.Z] [--root]
#
# - O instalador inicial sai da TAG deste repositório local (não da internet);
#   ele baixa o pacote da release e confere a assinatura Ed25519 antes de
#   executar qualquer coisa.
# - Token/chat do Telegram e HEARTBEAT_URL vão num arquivo 600 lido pelo
#   instalador como variáveis de ambiente — nunca na linha de comando (`ps`).
#   O arquivo é apagado antes da instalação começar.
# - Sem --root, o SSH abre com terminal e o `sudo` pede a SUA senha.
#
# Segredos locais (chmod 600):
#   ~/.config/vps-sec/telegram-token        token do bot
#   ~/.config/vps-sec/telegram-chat         chat id
#   ~/.config/vps-sec/heartbeat/<NOME>      URL de ping (opcional, por host)
set -euo pipefail

usage() { sed -n '5,9p' "$0" | sed 's/^# \{0,1\}//'; exit 64; }
[[ $# -ge 1 ]] || usage
HOST="$1"; shift
NAME="$HOST" VERSION="" AS_ROOT=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) NAME="${2:?}"; shift ;;
    --version) VERSION="${2:?}"; shift ;;
    --root) AS_ROOT=1 ;;
    *) usage ;;
  esac
  shift
done

cd "$(dirname "$0")/.."
CFG="$HOME/.config/vps-sec"
[[ -n "$VERSION" ]] || VERSION="v$(tr -d '[:space:]' <VERSION)"
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "versão inválida: $VERSION" >&2; exit 64; }
[[ "$NAME" =~ ^[A-Za-z0-9._-]{1,63}$ ]] || { echo "nome inválido: $NAME" >&2; exit 64; }
git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null || { echo "tag $VERSION não existe localmente (git fetch --tags)" >&2; exit 1; }
gh release view "$VERSION" >/dev/null 2>&1 || { echo "release $VERSION não publicada no GitHub" >&2; exit 1; }

for f in telegram-token telegram-chat; do
  [[ -s "$CFG/$f" ]] || { echo "falta $CFG/$f" >&2; exit 1; }
  [[ "$(stat -c %a "$CFG/$f")" == 600 ]] || { echo "$CFG/$f deve ser chmod 600" >&2; exit 1; }
done
token="$(tr -d '[:space:]' <"$CFG/telegram-token")"
chat="$(tr -d '[:space:]' <"$CFG/telegram-chat")"
hb=""; [[ -s "$CFG/heartbeat/$NAME" ]] && hb="$(tr -d '[:space:]' <"$CFG/heartbeat/$NAME")"

ssh_opts=(-o ConnectTimeout=15)
(( AS_ROOT )) && ssh_opts+=(-l root)
remote_home="$(ssh "${ssh_opts[@]}" "$HOST" 'printf %s "$HOME"')"
[[ "$remote_home" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "HOME remoto inesperado: $remote_home" >&2; exit 1; }
envf="$remote_home/.vps-sec-install.env" inst="$remote_home/.vps-sec-install.sh"

# Envia o ambiente (600) e o instalador da tag, sem passar segredo no argv.
{
  printf 'VPS_SEC_TELEGRAM_TOKEN=%q\n' "$token"
  printf 'VPS_SEC_TELEGRAM_CHAT=%q\n' "$chat"
  printf 'VPS_SEC_NODE_NAME=%q\n' "$NAME"
  [[ -z "$hb" ]] || printf 'VPS_SEC_HEARTBEAT_URL=%q\n' "$hb"
} | ssh "${ssh_opts[@]}" "$HOST" "umask 077; cat >'$envf'"
git show "$VERSION:install.sh" | ssh "${ssh_opts[@]}" "$HOST" "umask 077; cat >'$inst'"

run="set -a; . '$envf'; set +a; rm -f '$envf'; bash '$inst' --version '$VERSION' --channel stable; rc=\$?; rm -f '$inst'; exit \$rc"
echo "── $HOST ($NAME): instalando $VERSION ──"
if (( AS_ROOT )); then
  ssh -t "${ssh_opts[@]}" "$HOST" "bash -c \"$run\""
else
  ssh -t "${ssh_opts[@]}" "$HOST" "sudo bash -c \"$run\""
fi

echo "── verificação ──"
ssh "${ssh_opts[@]}" "$HOST" 'printf "versão: %s\n" "$(cat /opt/vps-sec/VERSION)"; for u in vps-sec-monitor.service vps-sec-audit.timer vps-sec-digest.timer vps-sec-update.timer; do printf "%-26s %s\n" "$u" "$(systemctl is-active "$u")"; done'
echo "Confira no Telegram a mensagem de teste de \"$NAME\"."
