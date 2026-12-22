#!/usr/bin/env bash
# install.sh — instalador one-line do vps-sec (idempotente; re-rodar = upgrade).
#
# Uso:
#   curl -fsSL <url>/install.sh | sudo bash -s -- --webhook-url "https://..."
# ou, a partir do repositório:
#   sudo ./install.sh --webhook-url "https://..."
set -euo pipefail

# ── Origem do código (troque aqui, ou use as env vars, ao criar seu repo) ───
# Se nomear o repositório diferente de "vps-sec", ajuste aqui ou use --repo.
GITHUB_REPO="${VPS_SEC_REPO:-berodcdev/vps-sec}"
GITHUB_BRANCH="${VPS_SEC_BRANCH:-main}"

PREFIX="/opt/vps-sec"
CONFIG_DIR="/etc/vps-sec"
CONFIG="$CONFIG_DIR/config"
BIN_LINK="/usr/local/bin/vps-sec"
SYSTEMD_DIR="/etc/systemd/system"
# URL de tarball explícita (opcional). Se vazio, deriva de GITHUB_REPO/BRANCH.
REPO_TARBALL="${VPS_SEC_TARBALL:-}"
TMP=""
RELEASES=/opt/vps-sec-releases
STAGED=""
PREVIOUS=""
PROMOTED=0
COMMITTED=0
DEPLOY_BACKUP=""
# O código antigo permanece inteiro enquanto a nova release passa pela saúde.
finish_install() {
  local rc=$? path name enabled
  trap - EXIT
  if (( PROMOTED && ! COMMITTED )); then
    msg "Falha na atualização — restaurando release e configuração anteriores"
    systemctl stop vps-sec-monitor.service >/dev/null 2>&1 || true
    if [[ -n "$PREVIOUS" ]]; then
      ln -s "$PREVIOUS" "$STAGED.recover"
      mv -Tf "$STAGED.recover" "$PREFIX" || rc=1
    else
      rm -f "$PREFIX" "$BIN_LINK"
    fi
    for path in /etc/vps-sec /etc/logrotate.d/vps-sec "$SYSTEMD_DIR"/vps-sec-*.service "$SYSTEMD_DIR"/vps-sec-*.timer; do
      [[ -e "$path" ]] || continue
      rm -rf -- "$path"
    done
    [[ ! -d "$DEPLOY_BACKUP/files" ]] || cp -a "$DEPLOY_BACKUP/files/." / || rc=1
    systemctl daemon-reload || rc=1
    for name in vps-sec-monitor.service vps-sec-audit.timer vps-sec-digest.timer vps-sec-update.timer; do
      systemctl disable --now "$name" >/dev/null 2>&1 || true
      enabled="$(awk -v n="$name" '$1==n {print $2}' "$DEPLOY_BACKUP/enabled")"
      case "$enabled" in
        enabled) systemctl enable "$name" >/dev/null 2>&1 || rc=1 ;;
        enabled-runtime) systemctl enable --runtime "$name" >/dev/null 2>&1 || rc=1 ;;
      esac
      if grep -qx "$name active" "$DEPLOY_BACKUP/active"; then systemctl start "$name" || rc=1; fi
    done
    (( rc != 0 )) || rc=1
  fi
  [[ -z "$STAGED" ]] || rm -f -- "$STAGED.next" "$STAGED.recover"
  [[ -z "$TMP" ]] || rm -rf -- "$TMP"
  [[ -z "$DEPLOY_BACKUP" ]] || rm -rf -- "$DEPLOY_BACKUP"
  if [[ -n "$STAGED" && "$COMMITTED" == 0 ]]; then rm -rf -- "$STAGED"; fi
  exit "$rc"
}
trap finish_install EXIT

WEBHOOK_URL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --webhook-url) [[ $# -ge 2 && -n "$2" ]] || { echo "Falta valor: --webhook-url" >&2; exit 64; }; WEBHOOK_URL="$2"; shift ;;
    --webhook-url=*) WEBHOOK_URL="${1#*=}" ;;
    --repo) [[ $# -ge 2 && -n "$2" ]] || { echo "Falta valor: --repo" >&2; exit 64; }; GITHUB_REPO="$2"; shift ;;
    --repo=*) GITHUB_REPO="${1#*=}" ;;
    --branch) [[ $# -ge 2 && -n "$2" ]] || { echo "Falta valor: --branch" >&2; exit 64; }; GITHUB_BRANCH="$2"; shift ;;
    --branch=*) GITHUB_BRANCH="${1#*=}" ;;
    *) echo "opção desconhecida: $1" >&2; exit 64 ;;
  esac
  shift
done

msg()  { printf '\033[36m[install]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[erro]\033[0m %s\n' "$*" >&2; exit 1; }

# ── 1. Guards ───────────────────────────────────────────────────────────────
[[ ${EUID:-$(id -u)} -eq 0 ]] || die "Rode como root (sudo)."
command -v systemctl >/dev/null || die "systemd é obrigatório."
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:22.04|ubuntu:24.04) : ;;
    ubuntu:*) msg "Aviso: testado em Ubuntu 22.04/24.04; ${VERSION_ID} pode variar." ;;
    debian:*) msg "Aviso: Debian detectado — deve funcionar, não testado a fundo." ;;
    *) die "SO não suportado: ${PRETTY_NAME:-desconhecido}. Requer Ubuntu/Debian." ;;
  esac
else
  die "Não foi possível identificar o SO (/etc/os-release ausente)."
fi

# Serializa instalação/upgrade e não sobrepõe código durante rollback pendente.
exec 8>/run/lock/vps-sec-install.lock
flock -n 8 || die "Outra instalação/atualização está em execução"
# Usa o mesmo lock do harden para não perder uma pendência criada em paralelo.
install -d -m 700 /var/lib/vps-sec
exec 7>/var/lib/vps-sec/harden.lock
flock -n 7 || die "Há hardening em execução"
exec 6>/var/lib/vps-sec/rollback.lock
flock -n 6 || die "Há rollback em execução"
for pending in /var/lib/vps-sec/{ssh,ufw}-harden-pending; do
  [[ ! -f "$pending" ]] || die "Há confirmação de rede pendente — confirme ou reverta antes de atualizar"
done

# ── 2. Dependências duras ───────────────────────────────────────────────────
missing=()
for dependency in jq curl logrotate; do
  command -v "$dependency" >/dev/null 2>&1 || missing+=("$dependency")
done
if (( ${#missing[@]} )); then
  msg "Instalando dependências ausentes: ${missing[*]}..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1 || msg "aviso: apt-get update falhou (seguindo)"
  apt-get install -y -qq "${missing[@]}" >/dev/null 2>&1 || die "falha ao instalar dependências"
else
  msg "Dependências já disponíveis — pacotes do host preservados"
fi

# ── 3. Código → /opt/vps-sec ────────────────────────────────────────────────
# Detecta a origem: (a) tarball explícito; (b) diretório local do repo (quando
# o script está ao lado de bin/vps-sec); (c) via pipe `curl | bash` → baixa do
# GitHub derivando a URL de GITHUB_REPO/GITHUB_BRANCH.
SRC_DIR=""
SCRIPT_SELF="${BASH_SOURCE[0]:-}"
LOCAL_DIR=""
if [[ -n "$SCRIPT_SELF" && -f "$SCRIPT_SELF" ]]; then
  LOCAL_DIR="$(cd "$(dirname "$SCRIPT_SELF")" && pwd)"
fi

if [[ -n "$REPO_TARBALL" ]]; then
  msg "Baixando tarball: $REPO_TARBALL"
  TMP="$(mktemp -d)"
  curl -fsSL "$REPO_TARBALL" | tar -xz -C "$TMP" --strip-components=1 || die "falha ao baixar/extrair tarball"
  SRC_DIR="$TMP"
elif [[ -n "$LOCAL_DIR" && -f "$LOCAL_DIR/bin/vps-sec" ]]; then
  msg "Instalando a partir do repositório local: $LOCAL_DIR"
  SRC_DIR="$LOCAL_DIR"
else
  # Modo one-line (curl | bash): baixa o tarball do GitHub.
  case "$GITHUB_REPO" in
    SEU-USUARIO/*) die "Configure o repositório: use --repo usuario/repo ou VPS_SEC_REPO=usuario/repo" ;;
  esac
  # Instala o mesmo commit que forneceu o instalador no self-update.
  commit="${VPS_SEC_COMMIT:-}"
  if [[ -z "$commit" ]]; then
    commit="$(curl -fsSL --connect-timeout 10 --max-time 60 \
      "https://api.github.com/repos/$GITHUB_REPO/commits/$GITHUB_BRANCH" | jq -er '.sha')" || die "Não foi possível resolver o commit"
  fi
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "Commit inválido"
  local_tarball="https://github.com/$GITHUB_REPO/archive/$commit.tar.gz"
  msg "Baixando do GitHub: $GITHUB_REPO@$GITHUB_BRANCH"
  TMP="$(mktemp -d)"
  curl -fsSL "$local_tarball" | tar -xz -C "$TMP" --strip-components=1 \
    || die "falha ao baixar de $local_tarball (repo/branch corretos? é público?)"
  SRC_DIR="$TMP"
fi
[[ -f "$SRC_DIR/bin/vps-sec" ]] || die "código-fonte não encontrado em $SRC_DIR"

# Valide o pacote inteiro antes de substituir qualquer arquivo instalado.
for required in bin/vps-sec lib/common.sh lib/backup.sh modules/harden/fixes.sh \
  modules/monitor/run.sh systemd/vps-sec-monitor.service etc/config.example etc/logrotate.conf VERSION uninstall.sh; do
  [[ -s "$SRC_DIR/$required" ]] || die "Pacote incompleto: $required"
done
while IFS= read -r -d '' script; do
  bash -n "$script" || die "Pacote contém Bash inválido: $script"
done < <(find "$SRC_DIR/lib" "$SRC_DIR/modules" -name '*.sh' -print0)
for script in bin/vps-sec install.sh uninstall.sh; do
  bash -n "$SRC_DIR/$script" || die "Script inválido: $script"
done

# Cada execução recebe uma árvore própria; processos antigos mantêm seu prefixo.
install -d -m 755 "$RELEASES"
[[ ! -L "$RELEASES" && "$(stat -c %u "$RELEASES")" == 0 ]] || die "Diretório de releases inseguro"
STAGED="$(mktemp -d "$RELEASES/release-XXXXXXXX")"
cp -a "$SRC_DIR"/{bin,lib,modules,systemd,etc,VERSION,install.sh,uninstall.sh} "$STAGED/"
chown -R root:root "$STAGED"
chmod -R u=rwX,go=rX "$STAGED"
chmod 755 "$STAGED" "$STAGED/bin/vps-sec" "$STAGED/install.sh" "$STAGED/uninstall.sh"
{
  printf 'GITHUB_REPO=%q\n' "$GITHUB_REPO"
  printf 'GITHUB_BRANCH=%q\n' "$GITHUB_BRANCH"
  printf 'INSTALLED_COMMIT=%q\n' "${commit:-local}"
} >"$STAGED/.source"

# Snapshot externo ao código: config, units e estados de ativação anteriores.
DEPLOY_BACKUP="$(mktemp -d)"
mkdir "$DEPLOY_BACKUP/files"
: >"$DEPLOY_BACKUP/enabled"; : >"$DEPLOY_BACKUP/active"
for path in /etc/vps-sec /etc/logrotate.d/vps-sec "$SYSTEMD_DIR"/vps-sec-*.service "$SYSTEMD_DIR"/vps-sec-*.timer; do
  [[ ! -e "$path" ]] || cp -a --parents "$path" "$DEPLOY_BACKUP/files/"
done
for name in vps-sec-monitor.service vps-sec-audit.timer vps-sec-digest.timer vps-sec-update.timer; do
  enabled="$(systemctl is-enabled "$name" 2>/dev/null)" || true
  printf '%s %s\n' "$name" "$enabled" >>"$DEPLOY_BACKUP/enabled"
  if systemctl is-active --quiet "$name"; then echo "$name active" >>"$DEPLOY_BACKUP/active"; fi
done
if [[ -L "$PREFIX" ]]; then
  PREVIOUS="$(readlink -f "$PREFIX")"
elif [[ -d "$PREFIX" ]]; then
  # Migração única do layout antigo. Não interrompe os processos em execução.
  PREVIOUS="$(mktemp -d "$RELEASES/legacy-XXXXXXXX")"
  rmdir "$PREVIOUS"
  mv "$PREFIX" "$PREVIOUS"
  ln -s "$PREVIOUS" "$PREFIX"
elif [[ -e "$PREFIX" ]]; then
  die "Prefixo de instalação inválido: $PREFIX"
fi
ln -s "$STAGED" "$STAGED.next"
mv -Tf "$STAGED.next" "$PREFIX"
PROMOTED=1
ln -sf "$PREFIX/bin/vps-sec" "$BIN_LINK"

# Grave como literal Bash: URLs podem conter &, aspas e caracteres de shell.
write_webhook() {
  local value="$1" line tmp
  [[ "$value" == http://* || "$value" == https://* ]] || die "Webhook deve usar HTTP(S)"
  [[ "$value" != *[$'\n\r']* ]] || die "Webhook contém quebra de linha"
  printf -v line 'WEBHOOK_URL=%q' "$value"
  tmp="$(mktemp "$CONFIG_DIR/.config.XXXXXX")"
  awk '!/^WEBHOOK_URL=/' "$CONFIG" >"$tmp"
  printf '%s\n' "$line" >>"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$CONFIG"
}

# ── 4. Config ───────────────────────────────────────────────────────────────
mkdir -p "$CONFIG_DIR"; chmod 755 "$CONFIG_DIR"
if [[ -f "$CONFIG" ]]; then
  msg "Config existente preservada: $CONFIG"
  # Se passaram --webhook-url, atualiza só essa chave.
  if [[ -n "$WEBHOOK_URL" ]]; then
    write_webhook "$WEBHOOK_URL"
    msg "WEBHOOK_URL atualizada."
  fi
else
  cp "$PREFIX/etc/config.example" "$CONFIG"
  if [[ -n "$WEBHOOK_URL" ]]; then
    write_webhook "$WEBHOOK_URL"
  elif [[ -t 0 ]]; then
    read -r -p "URL do webhook do n8n (enter p/ configurar depois): " w
    [[ -n "$w" ]] && write_webhook "$w"
  fi
fi
chown root:root "$CONFIG"; chmod 600 "$CONFIG"

# ── 5. Units systemd ────────────────────────────────────────────────────────
msg "Criando apenas baselines ausentes antes de iniciar o monitor..."
for spec in 'ports.txt:--ports' 'containers.txt:--containers' 'ips.txt:--ips' 'integrity.sha256:--integrity'; do
  [[ -f "/var/lib/vps-sec/baseline/${spec%%:*}" ]] && continue
  "$BIN_LINK" baseline update "${spec#*:}" || die "falha ao criar baseline ${spec%%:*}"
done
install -m 644 "$PREFIX/etc/logrotate.conf" /etc/logrotate.d/vps-sec
msg "Instalando serviços systemd..."
cp "$PREFIX"/systemd/*.service "$PREFIX"/systemd/*.timer "$SYSTEMD_DIR"/
systemctl daemon-reload
# `enable` (persistência no boot) + `restart` em vez de `enable --now`: o
# `--now` só INICIA se estiver parado — num self-update (install rodando por
# cima) o daemon já está ativo e continuaria com o código antigo em memória.
# `restart` recarrega o código novo; se estiver parado, apenas inicia.
systemctl enable vps-sec-monitor.service >/dev/null 2>&1 || die "falha ao habilitar monitor"
systemctl restart vps-sec-monitor.service >/dev/null 2>&1 || die "monitor não (re)iniciou"
# Exija os dois workers vivos e o mesmo PID por três amostras consecutivas.
healthy=0
for ((attempt=0; attempt<60; attempt++)); do
  pid="$(systemctl show -p MainPID --value vps-sec-monitor.service)"
  if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && systemctl is-active --quiet vps-sec-monitor.service \
      && [[ "$(pgrep -P "$pid" -x bash | wc -l)" -ge 2 ]]; then
    if [[ "${last_pid:-}" == "$pid" ]]; then healthy=$((healthy + 1)); else healthy=1; fi
    (( healthy < 3 )) || break
  else healthy=0; fi
  last_pid="$pid"
  sleep 1
done
(( healthy >= 3 )) || die "Monitor sem workers saudáveis — atualização recusada"
systemctl enable --now vps-sec-audit.timer >/dev/null 2>&1 || die "falha ao habilitar timer audit"
systemctl enable --now vps-sec-digest.timer >/dev/null 2>&1 || die "falha ao habilitar timer digest"
# Auto-atualização diária (puxa do repositório). O self-update reinstala tudo e
# reinicia o monitor — some com o passo manual a cada correção.
systemctl enable --now vps-sec-update.timer >/dev/null 2>&1 || die "falha ao habilitar timer update"

# A promoção só é aceita após monitor e timers operacionais.
COMMITTED=1
msg "Release ativa: $STAGED; anterior preservada: ${PREVIOUS:-nenhuma}"

# ── 6. Baselines + teste + primeira auditoria ──────────────────────────────
# Baselines existentes são preservados em upgrades (mudanças continuam detectáveis).

if grep -q '^WEBHOOK_URL=.*http' "$CONFIG"; then
  msg "Testando webhook..."
  "$BIN_LINK" test-webhook || msg "aviso: teste de webhook falhou — verifique a URL"
else
  msg "WEBHOOK_URL não configurada — configure em $CONFIG e rode: vps-sec test-webhook"
fi

echo
msg "Auditoria inicial:"
"$BIN_LINK" audit || true

echo
cat <<EOF
────────────────────────────────────────────────────────
 vps-sec instalado com sucesso.

 Comandos úteis:
   vps-sec audit                # auditar agora
   vps-sec harden --dry-run     # ver o que seria corrigido
   vps-sec harden --yes         # aplicar correções seguras
   vps-sec monitor status       # estado do monitor
   vps-sec test-webhook         # testar alerta no n8n

 Config:   $CONFIG (chmod 600)
 Logs:     /var/log/vps-sec/
 Monitor:  systemctl status vps-sec-monitor
────────────────────────────────────────────────────────
EOF
