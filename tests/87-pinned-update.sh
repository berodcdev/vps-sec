#!/usr/bin/env bash
# Atualização só por release assinada: canal, janela do stable, assinatura,
# VERSION do pacote, downgrade e migração de instalações antigas.
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
mkdir -p "$TESTROOT/mock" "$TESTROOT/assets"
export TESTROOT

# Chave de teste: o instalador aceita outra âncora só por VPS_SEC_PUBKEY_FILE.
openssl genpkey -algorithm ed25519 -out "$TESTROOT/key.pem" 2>/dev/null
openssl pkey -in "$TESTROOT/key.pem" -pubout -out "$TESTROOT/pub.pem"
export VPS_SEC_PUBKEY_FILE="$TESTROOT/pub.pem"

# Pacote falso: o install.sh interno só registra que recebeu a execução.
make_pkg() {
  local tag="$1" version="${2:-${1#v}}" d="$TESTROOT/build/vps-sec-$1"
  rm -rf "$d"; mkdir -p "$d/bin" "$TESTROOT/assets/$tag"
  echo "$version" >"$d/VERSION"; : >"$d/bin/vps-sec"
  # shellcheck disable=SC2016
  printf '#!/usr/bin/env bash\nprintf "%%s|%%s|%%s|%%s\\n" "$VPS_SEC_RELEASE_TAG" "$VPS_SEC_CHANNEL" "$VPS_SEC_REPO" "$(test -d "$VPS_SEC_STAGE_TMP/src" && echo staged)" >"$TESTROOT/executed"\n' >"$d/install.sh"
  tar -czf "$TESTROOT/assets/$tag/vps-sec-$tag.tar.gz" -C "$TESTROOT/build" "vps-sec-$tag"
  openssl pkeyutl -sign -inkey "$TESTROOT/key.pem" -rawin \
    -in "$TESTROOT/assets/$tag/vps-sec-$tag.tar.gz" -out "$TESTROOT/assets/$tag/vps-sec-$tag.tar.gz.sig"
}
make_pkg v1.0.1
make_pkg v1.1.0
make_pkg v1.2.0
old="$(date -u -d '-3 days' +%Y-%m-%dT%H:%M:%SZ)"; now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat >"$TESTROOT/releases.json" <<JSON
[{"tag_name":"v1.2.0","draft":false,"prerelease":true,"published_at":"$old"},
 {"tag_name":"v1.1.0","draft":false,"prerelease":false,"published_at":"$now"},
 {"tag_name":"v1.0.1","draft":false,"prerelease":false,"published_at":"$old"},
 {"tag_name":"v9.9.9","draft":true,"prerelease":false,"published_at":"$old"}]
JSON

cat >"$TESTROOT/mock/curl" <<'MOCK'
#!/usr/bin/env bash
dest="" url=""
for ((i=1; i<=$#; i++)); do
  case "${!i}" in -o) i=$((i+1)); dest="${!i}" ;; https://*) url="${!i}" ;; esac
done
printf '%s\n' "$url" >>"$TESTROOT/requests"
case "$url" in
  https://api.github.com/*/releases*) out="$TESTROOT/releases.json" ;;
  */releases/download/*) rel="${url#*/releases/download/}"; out="$TESTROOT/assets/$rel" ;;
  *) exit 22 ;;
esac
[[ -f "$out" ]] || exit 22
if [[ -n "$dest" ]]; then cp "$out" "$dest"; else cat "$out"; fi
MOCK
printf '#!/usr/bin/env bash\nexit 0\n' >"$TESTROOT/mock/systemctl"
printf '#!/usr/bin/env bash\nexit 0\n' >"$TESTROOT/mock/logrotate"
chmod +x "$TESTROOT/mock/"*
export PATH="$TESTROOT/mock:$PATH"

install_state() { # versão instalada simulada
  rm -rf /opt/vps-sec /opt/vps-sec-releases; mkdir -p /opt/vps-sec
  echo "$1" >/opt/vps-sec/VERSION
  printf 'GITHUB_REPO=test/repo\nUPDATE_CHANNEL=%s\nINSTALLED_RELEASE=%s\n' "$2" "$3" >/opt/vps-sec/.source
}
run() { rm -f "$TESTROOT/executed"; bash "$SRC/install.sh" "$@" >"$TESTROOT/out" 2>&1; }

install_state 1.0.0 stable v1.0.0
run --self-update; chk 'stable atualiza' "$?" 0
chk 'stable ignora release recente, pre-release e draft' "$(cat "$TESTROOT/executed" 2>/dev/null)" 'v1.0.1|stable|test/repo|staged'
chk 'assinatura conferida antes de executar' \
  "$(grep -c 'Assinatura Ed25519 verificada' "$TESTROOT/out")" 1

install_state 1.0.0 canary v1.0.0
run --self-update
chk 'canary recebe a mais nova, inclusive pre-release' "$(cut -d'|' -f1,2 "$TESTROOT/executed" 2>/dev/null)" 'v1.2.0|canary'

install_state 1.0.1 stable v1.0.1
run --self-update; chk 'mesma release é sucesso' "$?" 0
chk 'mesma release não reinstala' "$(test ! -e "$TESTROOT/executed" && echo yes)" yes

install_state 2.0.0 stable v2.0.0
run --self-update; chk 'self-update não rebaixa' "$?" 0
chk 'self-update não executa downgrade' "$(test ! -e "$TESTROOT/executed" && echo yes)" yes
run --version v1.0.1; chk 'downgrade explícito exige --allow-downgrade' "$?" 1
run --version v1.0.1 --allow-downgrade
chk 'downgrade autorizado executa' "$(cut -d'|' -f1 "$TESTROOT/executed" 2>/dev/null)" v1.0.1

# Pacote adulterado depois de assinado.
install_state 1.0.0 stable v1.0.0
printf 'x' >>"$TESTROOT/assets/v1.0.1/vps-sec-v1.0.1.tar.gz"
run --self-update; chk 'assinatura inválida é recusada' "$?" 1
chk 'pacote adulterado não executa' "$(test ! -e "$TESTROOT/executed" && echo yes)" yes
chk 'erro explícito de assinatura' "$(grep -c 'ASSINATURA INVÁLIDA' "$TESTROOT/out")" 1
make_pkg v1.0.1

# Pacote assinado cujo VERSION não bate com a tag (replay de pacote antigo).
make_pkg v1.0.1 0.9.0
run --self-update; chk 'VERSION divergente da tag é recusada' "$?" 1
chk 'replay não executa' "$(test ! -e "$TESTROOT/executed" && echo yes)" yes
make_pkg v1.0.1

# Instalação antiga: `curl main/install.sh | bash -s -- --repo R --branch main`.
install_state 0.6.1 stable ''
sed -i '/^INSTALLED_RELEASE=/d' /opt/vps-sec/.source
rm -f "$TESTROOT/executed"
bash -s -- --repo test/repo --branch main <"$SRC/install.sh" >"$TESTROOT/out" 2>&1
chk 'instalação antiga migra para release assinada do stable' "$(cut -d'|' -f1,2 "$TESTROOT/executed" 2>/dev/null)" 'v1.0.1|stable'

# Sem release elegível (repo novo): falha sem tocar em nada.
printf '[]' >"$TESTROOT/releases.json"
install_state 1.0.0 stable v1.0.0
run --self-update; chk 'sem release elegível falha' "$?" 1
chk 'sem release a instalação atual fica intacta' "$(cat /opt/vps-sec/VERSION)" 1.0.0
rm -rf /opt/vps-sec /opt/vps-sec-releases
exit "$fail"
