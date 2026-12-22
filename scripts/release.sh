#!/usr/bin/env bash
# scripts/release.sh — publica uma release assinada do vps-sec.
#
#   scripts/release.sh v1.0.0 [--prerelease] [--dry-run]
#
# Roda na máquina do mantenedor (a chave privada NUNCA vai para o CI nem para
# o repositório). Exige árvore limpa, VERSION == tag e gate verde. Gera
# dist/vps-sec-<tag>.tar.gz (+ .sig Ed25519 + .sha256), confere a assinatura
# com a chave pública embutida no install.sh e cria a release no GitHub.
#
# Fluxo da frota: canary instala na hora; stable só depois de 48h publicada.
# Para retirar uma release ruim nessa janela: `gh release edit <tag> --prerelease`
# (some do stable) ou `gh release delete <tag>`.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY="${VPS_SEC_SIGNING_KEY:-$HOME/.config/vps-sec/release-ed25519.pem}"
tag="${1:-}"; shift || true
prerelease=0 dry=0
for a in "$@"; do
  case "$a" in --prerelease) prerelease=1 ;; --dry-run) dry=1 ;; *) echo "opção desconhecida: $a" >&2; exit 64 ;; esac
done
die() { printf '\033[31m[release]\033[0m %s\n' "$*" >&2; exit 1; }
msg() { printf '\033[36m[release]\033[0m %s\n' "$*"; }

[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "uso: $0 vX.Y.Z [--prerelease] [--dry-run]"
cd "$REPO_DIR"
[[ -f "$KEY" ]] || die "chave de assinatura ausente: $KEY"
[[ "$(stat -c %a "$KEY")" == 600 ]] || die "permissão da chave deve ser 600: $KEY"
[[ -z "$(git status --porcelain)" ]] || die "árvore com alterações — commit antes de liberar"
[[ "$(tr -d '[:space:]' <VERSION)" == "${tag#v}" ]] || die "VERSION ($(cat VERSION)) difere da tag $tag"

# A chave pública embutida no instalador é a âncora de confiança da frota.
embedded="$(sed -n "/^RELEASE_PUBKEY='/,/END PUBLIC KEY/p" install.sh | sed "s/^RELEASE_PUBKEY='//; s/'\$//")"
[[ "$embedded" == "$(cat etc/release-pubkey.pem)" ]] || die "etc/release-pubkey.pem difere da chave embutida no install.sh"
[[ "$(openssl pkey -in "$KEY" -pubout)" == "$embedded" ]] || die "a chave privada não corresponde à chave pública embutida"

if [[ "${VPS_SEC_SKIP_TESTS:-0}" != 1 ]]; then
  msg "Gate de regressão (24.04 e 22.04)..."
  ./tests/run.sh >/dev/null || die "gate falhou em 24.04"
  VPS_SEC_TEST_IMAGE=ubuntu:22.04 ./tests/run.sh >/dev/null || die "gate falhou em 22.04"
fi

if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  git tag -a "$tag" -m "vps-sec $tag"
fi
[[ "$(git rev-parse "$tag^{commit}")" == "$(git rev-parse HEAD)" ]] || die "a tag $tag não aponta para HEAD"

mkdir -p dist
pkg="dist/vps-sec-$tag.tar.gz"
git archive --format=tar --prefix="vps-sec-$tag/" "$tag" | gzip -n -9 >"$pkg"
openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$pkg" -out "$pkg.sig"
openssl pkeyutl -verify -pubin -inkey etc/release-pubkey.pem -rawin -in "$pkg" -sigfile "$pkg.sig" >/dev/null \
  || die "assinatura gerada não confere"
(cd dist && sha256sum "vps-sec-$tag.tar.gz" >"vps-sec-$tag.tar.gz.sha256")
msg "Pacote assinado: $pkg"

if (( dry )); then msg "--dry-run: nada publicado (tag local criada: $tag)"; exit 0; fi
command -v gh >/dev/null || die "gh (GitHub CLI) é necessário para publicar"
git push origin "$tag"
flags=(); (( prerelease )) && flags+=(--prerelease)
gh release create "$tag" "$pkg" "$pkg.sig" "dist/vps-sec-$tag.tar.gz.sha256" \
  --title "vps-sec $tag" --notes-file <(sed -n "/^## \\[${tag#v}\\]/,/^## \\[/p" CHANGELOG.md | sed '$d') "${flags[@]}"
msg "Release $tag publicada. canary: imediato · stable: após 48h."
