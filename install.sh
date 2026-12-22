#!/usr/bin/env bash
# install.sh — instalador one-line do vps-sec (idempotente; re-rodar = upgrade).
#
# Uso:
#   curl -fsSL <url>/install.sh | sudo bash -s -- --webhook-url "https://..."
# ou, a partir do repositório:
#   sudo ./install.sh --webhook-url "https://..."
set -euo pipefail

# ── Origem do código ────────────────────────────────────────────────────────
# Produção instala RELEASES ASSINADAS (tag vX.Y.Z + assinatura Ed25519). O
# instalador baixado pelo `curl | bash` só escolhe a release, confere a
# assinatura com a chave pública embutida abaixo e entrega a execução ao
# install.sh de DENTRO do pacote verificado. Branch sem assinatura só com
# --dev-branch, explícito, para desenvolvimento.
GITHUB_REPO="${VPS_SEC_REPO:-berodcdev/vps-sec}"
RELEASE_PUBKEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGelf1jEKfx5CWh+xCdV9Vy5t7pyvVLiSKg3mFcxkaSk=
-----END PUBLIC KEY-----'
# Canal stable só aceita releases publicadas há pelo menos este tempo: é a
# janela em que o canary roda a versão nova e uma release ruim pode ser
# retirada (apagada ou marcada como pre-release) antes de chegar à frota.
STABLE_DELAY_HOURS="${VPS_SEC_STABLE_DELAY_HOURS:-48}"

PREFIX="/opt/vps-sec"
CONFIG_DIR="/etc/vps-sec"
CONFIG="$CONFIG_DIR/config"
BIN_LINK="/usr/local/bin/vps-sec"
SYSTEMD_DIR="/etc/systemd/system"
TMP=""
RELEASES=/opt/vps-sec-releases
KEEP_RELEASES=3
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
    printf 'upgrade %s\n' "$(date +%s)" >/var/lib/vps-sec/expected-stop 2>/dev/null || true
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
  # Diretório de staging do instalador pai (pacote verificado), só o nosso.
  if [[ "${VPS_SEC_STAGE_TMP:-}" =~ ^/[^[:space:]]*/vps-sec-stage\.[A-Za-z0-9]+$ && -d "$VPS_SEC_STAGE_TMP" ]]; then
    rm -rf -- "$VPS_SEC_STAGE_TMP"
  fi
  exit "$rc"
}
trap finish_install EXIT

msg()  { printf '\033[36m[install]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[erro]\033[0m %s\n' "$*" >&2; exit 1; }

# Lê um valor do .source instalado SEM executá-lo.
_source_get() {
  local f="$PREFIX/.source"
  [[ -f "$f" ]] || return 0
  sed -n "s/^$1=//p" "$f" | sed -n '$p' | tr -d "'\""
}

# A URL do webhook pode chegar pelo ambiente quando o pai repassa a execução
# (nunca pelo argv do filho, que aparece no `ps`).
WEBHOOK_URL="${VPS_SEC_WEBHOOK_URL:-}"
WEBHOOK_SECRET="${VPS_SEC_WEBHOOK_SECRET:-}"
TELEGRAM_TOKEN="${VPS_SEC_TELEGRAM_TOKEN:-}"
TELEGRAM_CHAT="${VPS_SEC_TELEGRAM_CHAT:-}"
HEARTBEAT_URL="${VPS_SEC_HEARTBEAT_URL:-}"
NODE_NAME_SET="${VPS_SEC_NODE_NAME:-}"
CHANNEL="${VPS_SEC_CHANNEL:-}"
PIN_VERSION=""
DEV_BRANCH=""
SELF_UPDATE=0
ALLOW_DOWNGRADE=0
REPO_FLAG=""
need_arg() { [[ $2 -ge 2 && -n "$3" ]] || { echo "Falta valor: $1" >&2; exit 64; }; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --webhook-url) need_arg "$1" $# "${2:-}"; WEBHOOK_URL="$2"; shift ;;
    --webhook-url=*) WEBHOOK_URL="${1#*=}" ;;
    --webhook-secret) need_arg "$1" $# "${2:-}"; WEBHOOK_SECRET="$2"; shift ;;
    --webhook-secret=*) WEBHOOK_SECRET="${1#*=}" ;;
    --telegram-token) need_arg "$1" $# "${2:-}"; TELEGRAM_TOKEN="$2"; shift ;;
    --telegram-token=*) TELEGRAM_TOKEN="${1#*=}" ;;
    --telegram-chat) need_arg "$1" $# "${2:-}"; TELEGRAM_CHAT="$2"; shift ;;
    --telegram-chat=*) TELEGRAM_CHAT="${1#*=}" ;;
    --node-name) need_arg "$1" $# "${2:-}"; NODE_NAME_SET="$2"; shift ;;
    --node-name=*) NODE_NAME_SET="${1#*=}" ;;
    --heartbeat-url) need_arg "$1" $# "${2:-}"; HEARTBEAT_URL="$2"; shift ;;
    --heartbeat-url=*) HEARTBEAT_URL="${1#*=}" ;;
    --repo) need_arg "$1" $# "${2:-}"; REPO_FLAG="$2"; shift ;;
    --repo=*) REPO_FLAG="${1#*=}" ;;
    --channel) need_arg "$1" $# "${2:-}"; CHANNEL="$2"; shift ;;
    --channel=*) CHANNEL="${1#*=}" ;;
    --version) need_arg "$1" $# "${2:-}"; PIN_VERSION="$2"; shift ;;
    --version=*) PIN_VERSION="${1#*=}" ;;
    --dev-branch) need_arg "$1" $# "${2:-}"; DEV_BRANCH="$2"; shift ;;
    --self-update) SELF_UPDATE=1 ;;
    --allow-downgrade) ALLOW_DOWNGRADE=1 ;;
    # Instalações antigas chamam `curl main/install.sh | bash -s -- --repo R
    # --branch main`. Esse é o caminho de migração delas para releases
    # assinadas: --branch é aceito e ignorado.
    --branch) need_arg "$1" $# "${2:-}"; shift ;;
    --branch=*) : ;;
    *) echo "opção desconhecida: $1" >&2; exit 64 ;;
  esac
  shift
done

# Origem e canal: flag > ambiente > instalação atual > padrão.
[[ -n "$REPO_FLAG" ]] && GITHUB_REPO="$REPO_FLAG"
if [[ -z "$REPO_FLAG" && -z "${VPS_SEC_REPO:-}" ]]; then
  prev_repo="$(_source_get GITHUB_REPO)"; [[ -z "$prev_repo" ]] || GITHUB_REPO="$prev_repo"
fi
[[ -n "$CHANNEL" ]] || CHANNEL="$(_source_get UPDATE_CHANNEL)"
[[ -n "$CHANNEL" ]] || CHANNEL=stable
case "$CHANNEL" in stable|canary) : ;; *) die "Canal inválido: $CHANNEL (use stable ou canary)" ;; esac
[[ "$GITHUB_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Repositório inválido: $GITHUB_REPO"
[[ -z "$PIN_VERSION" || "$PIN_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Versão inválida: $PIN_VERSION (formato vX.Y.Z)"
[[ -z "$WEBHOOK_SECRET" || "$WEBHOOK_SECRET" =~ ^([0-9a-fA-F]{2}){16,64}$ ]] || die "--webhook-secret deve ser hex com 32 a 128 caracteres (openssl rand -hex 32)"
[[ -z "$TELEGRAM_TOKEN" || "$TELEGRAM_TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{30,}$ ]] || die "--telegram-token inválido (formato 123456789:AA..., do @BotFather)"
[[ -z "$TELEGRAM_CHAT" || "$TELEGRAM_CHAT" =~ ^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,})$ ]] || die "--telegram-chat inválido (id numérico ou @canal)"
[[ -z "$NODE_NAME_SET" || "$NODE_NAME_SET" =~ ^[A-Za-z0-9._-]{1,63}$ ]] || die "--node-name aceita letras, números, ponto, hífen e _ (até 63)"
[[ -z "$HEARTBEAT_URL" || "$HEARTBEAT_URL" =~ ^https?://[^[:space:]\"]+$ ]] || die "--heartbeat-url deve ser uma URL HTTP(S)"
[[ "$STABLE_DELAY_HOURS" =~ ^[0-9]+$ ]] || die "VPS_SEC_STABLE_DELAY_HOURS inválido"
[[ -z "$DEV_BRANCH" || "$DEV_BRANCH" =~ ^[A-Za-z0-9._/-]+$ ]] || die "Branch inválida: $DEV_BRANCH"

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

# ── 2. Dependências duras ───────────────────────────────────────────────────
# Antes da origem: a verificação de assinatura precisa de openssl.
missing=()
for dependency in jq curl logrotate openssl; do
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

# ── 3. Origem: release assinada, branch de desenvolvimento ou pacote local ──
SCRIPT_SELF="${BASH_SOURCE[0]:-}"
LOCAL_DIR=""
if [[ -n "$SCRIPT_SELF" && -f "$SCRIPT_SELF" ]]; then
  LOCAL_DIR="$(cd "$(dirname "$SCRIPT_SELF")" && pwd)"
fi
REMOTE=1
if [[ -n "$LOCAL_DIR" && -f "$LOCAL_DIR/bin/vps-sec" ]] && (( ! SELF_UPDATE )) \
    && [[ -z "$PIN_VERSION" && -z "$DEV_BRANCH" ]]; then
  REMOTE=0
fi

# version_cmp A B → -1, 0 ou 1 (X.Y.Z numérico).
version_cmp() {
  local a="$1" b="$2" i x y
  IFS=. read -r -a xa <<<"$a"; IFS=. read -r -a xb <<<"$b"
  for i in 0 1 2; do
    x="${xa[i]:-0}"; y="${xb[i]:-0}"
    [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]] || { echo 0; return; }
    if (( 10#$x < 10#$y )); then echo -1; return; fi
    if (( 10#$x > 10#$y )); then echo 1; return; fi
  done
  echo 0
}

# Escolhe a tag do canal. canary: a release mais nova (inclui pre-release).
# stable: a mais nova que não é pre-release e passou da janela de soak.
resolve_release_tag() {
  local json
  json="$(curl -fsSL --retry 2 --connect-timeout 10 --max-time 60 \
    -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/$GITHUB_REPO/releases?per_page=30")" || return 1
  jq -er --arg ch "$CHANNEL" --argjson now "$(date +%s)" \
    --argjson delay "$(( STABLE_DELAY_HOURS * 3600 ))" '
    [ .[] | select((.draft // false) | not)
          | select(.tag_name | test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))
          | select($ch == "canary"
                   or (((.prerelease // false) | not)
                       and ((.published_at | fromdateiso8601) <= ($now - $delay)))) ]
    | sort_by(.tag_name | ltrimstr("v") | split(".") | map(tonumber))
    | last | .tag_name' <<<"$json"
}

verify_signature() {
  local file="$1" sig="$2" pub
  pub="$TMP/release-pubkey.pem"
  if [[ -n "${VPS_SEC_PUBKEY_FILE:-}" ]]; then cp "$VPS_SEC_PUBKEY_FILE" "$pub"
  else printf '%s\n' "$RELEASE_PUBKEY" >"$pub"; fi
  openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$file" -sigfile "$sig" >/dev/null 2>&1
}

if (( REMOTE )) && [[ -n "$DEV_BRANCH" ]]; then
  # Desenvolvimento: commit da branch, SEM assinatura. Nunca é o padrão.
  msg "AVISO: --dev-branch instala código NÃO ASSINADO de $GITHUB_REPO@$DEV_BRANCH"
  commit="$(curl -fsSL --connect-timeout 10 --max-time 60 \
    "https://api.github.com/repos/$GITHUB_REPO/commits/$DEV_BRANCH" | jq -er '.sha')" || die "Não foi possível resolver o commit"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "Commit inválido"
  TMP="$(mktemp -d)"
  curl -fsSL --max-time 300 "https://github.com/$GITHUB_REPO/archive/$commit.tar.gz" \
    | tar -xz -C "$TMP" --strip-components=1 || die "falha ao baixar o commit $commit"
  SRC_DIR="$TMP"
  RELEASE_TAG="dev-$DEV_BRANCH"
elif (( REMOTE )); then
  if [[ -n "$PIN_VERSION" ]]; then tag="$PIN_VERSION"
  else
    tag="$(resolve_release_tag)" || die "Nenhuma release elegível no canal $CHANNEL de $GITHUB_REPO"
  fi
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Tag de release inválida: $tag"
  target="${tag#v}"
  current=""; [[ -f "$PREFIX/VERSION" ]] && current="$(tr -d '[:space:]' <"$PREFIX/VERSION")"
  installed_release="$(_source_get INSTALLED_RELEASE)"
  if [[ -n "$current" && "$installed_release" == v* ]]; then
    case "$(version_cmp "$target" "$current")" in
      0) if (( SELF_UPDATE )); then msg "Release $tag já instalada (canal $CHANNEL)"; exit 0; fi ;;
      -1) if (( ! ALLOW_DOWNGRADE )); then
            if (( SELF_UPDATE )); then msg "Instalada $current é mais nova que $tag — nada a fazer"; exit 0; fi
            die "Recusando downgrade $current → $target (use --allow-downgrade)"
          fi ;;
    esac
  fi
  TMP="$(mktemp -d -t vps-sec-stage.XXXXXXXX)"
  base="https://github.com/$GITHUB_REPO/releases/download/$tag/vps-sec-$tag.tar.gz"
  msg "Baixando release $tag ($GITHUB_REPO, canal $CHANNEL)"
  curl -fsSL --retry 2 --connect-timeout 10 --max-time 300 "$base" -o "$TMP/pkg.tar.gz" \
    || die "falha ao baixar $base"
  curl -fsSL --retry 2 --connect-timeout 10 --max-time 60 "$base.sig" -o "$TMP/pkg.sig" \
    || die "falha ao baixar a assinatura de $tag"
  verify_signature "$TMP/pkg.tar.gz" "$TMP/pkg.sig" || die "ASSINATURA INVÁLIDA para $tag — instalação recusada"
  msg "Assinatura Ed25519 verificada"
  mkdir "$TMP/src"
  tar -xzf "$TMP/pkg.tar.gz" -C "$TMP/src" --strip-components=1 || die "pacote corrompido"
  [[ "$(tr -d '[:space:]' <"$TMP/src/VERSION" 2>/dev/null)" == "$target" ]] \
    || die "VERSION do pacote não corresponde à tag $tag"
  [[ -f "$TMP/src/install.sh" ]] || die "pacote sem install.sh"
  # O instalador do pacote verificado assume. Ele limpa o staging ao sair.
  stage="$TMP"; TMP=""
  trap - EXIT
  VPS_SEC_STAGE_TMP="$stage" VPS_SEC_RELEASE_TAG="$tag" VPS_SEC_CHANNEL="$CHANNEL" \
    VPS_SEC_WEBHOOK_URL="$WEBHOOK_URL" VPS_SEC_WEBHOOK_SECRET="$WEBHOOK_SECRET" VPS_SEC_REPO="$GITHUB_REPO" \
    VPS_SEC_TELEGRAM_TOKEN="$TELEGRAM_TOKEN" VPS_SEC_TELEGRAM_CHAT="$TELEGRAM_CHAT" VPS_SEC_HEARTBEAT_URL="$HEARTBEAT_URL" VPS_SEC_NODE_NAME="$NODE_NAME_SET" \
    exec bash "$stage/src/install.sh"
else
  msg "Instalando a partir do pacote local: $LOCAL_DIR"
  SRC_DIR="$LOCAL_DIR"
  RELEASE_TAG="${VPS_SEC_RELEASE_TAG:-local}"
  [[ "$RELEASE_TAG" =~ ^(local|v[0-9]+\.[0-9]+\.[0-9]+)$ ]] || die "Release inválida: $RELEASE_TAG"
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
# Manifesto do código instalado: o monitor confere e alerta adulteração.
(cd "$STAGED" && find bin lib modules systemd etc install.sh uninstall.sh VERSION -type f -print0 \
  | sort -z | xargs -0 sha256sum >.manifest.sha256) || die "falha ao gerar manifesto da release"
chmod 444 "$STAGED/.manifest.sha256"
{
  printf 'GITHUB_REPO=%s\n' "$GITHUB_REPO"
  printf 'UPDATE_CHANNEL=%s\n' "$CHANNEL"
  printf 'INSTALLED_RELEASE=%s\n' "$RELEASE_TAG"
  printf 'INSTALLED_COMMIT=%s\n' "${commit:-none}"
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
write_config_key() {
  local key="$1" value="$2" line tmp
  [[ "$value" != *[$'\n\r']* ]] || die "$key contém quebra de linha"
  printf -v line '%s=%q' "$key" "$value"
  tmp="$(mktemp "$CONFIG_DIR/.config.XXXXXX")"
  awk -v k="$key=" 'index($0, k) != 1' "$CONFIG" >"$tmp"
  printf '%s\n' "$line" >>"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$CONFIG"
}
write_webhook() {
  [[ "$1" == http://* || "$1" == https://* ]] || die "Webhook deve usar HTTP(S)"
  write_config_key WEBHOOK_URL "$1"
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
  fi
fi
if [[ -n "$WEBHOOK_SECRET" ]]; then write_config_key WEBHOOK_SECRET "$WEBHOOK_SECRET"; msg "WEBHOOK_SECRET atualizado (POSTs assinados com HMAC)."; fi
if [[ -n "$TELEGRAM_TOKEN" ]]; then write_config_key TELEGRAM_BOT_TOKEN "$TELEGRAM_TOKEN"; msg "TELEGRAM_BOT_TOKEN atualizado."; fi
if [[ -n "$TELEGRAM_CHAT" ]]; then write_config_key TELEGRAM_CHAT_ID "$TELEGRAM_CHAT"; msg "TELEGRAM_CHAT_ID atualizado."; fi
if [[ -n "$NODE_NAME_SET" ]]; then write_config_key NODE_NAME "$NODE_NAME_SET"; msg "NODE_NAME=$NODE_NAME_SET."; fi
if [[ -n "$HEARTBEAT_URL" ]]; then write_config_key HEARTBEAT_URL "$HEARTBEAT_URL"; msg "HEARTBEAT_URL atualizada."; fi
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
# Parada esperada: o monitor não confunde o restart do upgrade com sabotagem.
printf 'upgrade %s\n' "$(date +%s)" >/var/lib/vps-sec/expected-stop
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
msg "Release ativa: $STAGED ($RELEASE_TAG); anterior preservada: ${PREVIOUS:-nenhuma}"

# Retenção: a ativa, a anterior (alvo de recuperação) e as mais recentes até
# KEEP_RELEASES. Caminho fixo, só diretórios nossos, nunca segue symlink.
prune_releases() {
  local keep_extra=$(( KEEP_RELEASES - 2 )) dir kept=0
  while IFS= read -r dir; do
    [[ -d "$dir" && ! -L "$dir" ]] || continue
    [[ "$dir" == "$STAGED" || "$dir" == "${PREVIOUS:-}" ]] && continue
    if (( kept < keep_extra )); then kept=$((kept + 1)); continue; fi
    rm -rf -- "$dir"
  done < <(find "$RELEASES" -mindepth 1 -maxdepth 1 -type d \( -name 'release-*' -o -name 'legacy-*' \) \
             -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2-)
}
prune_releases || msg "aviso: limpeza de releases antigas falhou (seguindo)"

# ── 6. Baselines + teste + primeira auditoria ──────────────────────────────
# Baselines existentes são preservados em upgrades (mudanças continuam detectáveis).

if grep -qE '^(WEBHOOK_URL=.*http|TELEGRAM_BOT_TOKEN=.)' "$CONFIG"; then
  # Só no install interativo ou com canal recém-informado: o self-update
  # diário não deve mandar "teste" ao celular todo dia.
  if [[ "$SELF_UPDATE" == 0 && ( -t 1 || -n "$TELEGRAM_TOKEN$WEBHOOK_URL" ) ]]; then
    msg "Testando os canais de alerta..."
    "$BIN_LINK" test-alert || msg "aviso: teste de alerta falhou — veja acima"
  fi
else
  msg "Nenhum canal de alerta configurado. Configure o Telegram em $CONFIG"
  msg "(TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_ID; veja: vps-sec telegram-chats) e rode: vps-sec test-alert"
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
   vps-sec test-alert           # testar os canais (Telegram/webhook)

 Config:   $CONFIG (chmod 600)
 Logs:     /var/log/vps-sec/
 Monitor:  systemctl status vps-sec-monitor
────────────────────────────────────────────────────────
EOF
