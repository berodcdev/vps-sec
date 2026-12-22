#!/usr/bin/env bash
# Download completo e commit único antes de executar o instalador como root.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
mkdir -p "$TESTROOT/prefix/lib" "$TESTROOT/mock"
cp "$SRC/lib/common.sh" "$TESTROOT/prefix/lib/"
printf 'GITHUB_REPO=test/repo\nGITHUB_BRANCH=main\nINSTALLED_COMMIT=local\n' >"$TESTROOT/prefix/.source"
export VPS_SEC_PREFIX="$TESTROOT/prefix"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
cat >"$TESTROOT/mock/curl" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TESTROOT/requests"
if [[ "$*" == *api.github.com* ]]; then
  if [[ -f "$TESTROOT/invalid-sha" ]]; then echo '{"sha":"main"}'
  else printf '{"sha":"%040d"}\n' 1; fi
else
  for ((i=1; i<=$#; i++)); do
    if [[ "${!i}" == -o ]]; then i=$((i+1)); dest="${!i}"; break; fi
  done
  # shellcheck disable=SC2016
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$VPS_SEC_COMMIT|$*" >"$TESTROOT/executed"\n' >"$dest"
  if [[ -f "$TESTROOT/truncated" ]]; then exit 18; fi
fi
MOCK
chmod +x "$TESTROOT/mock/curl"
export PATH="$TESTROOT/mock:$PATH"
"$SRC/bin/vps-sec" self-update >"$TESTROOT/output" 2>&1
chk 'atualização usa instalador baixado' "$?" 0
sha=0000000000000000000000000000000000000001
chk 'instalador recebe commit e origem' "$(cat "$TESTROOT/executed")" "$sha|--repo test/repo --branch main"
chk 'URL do instalador usa o mesmo SHA' "$(grep -c "raw.githubusercontent.com/test/repo/$sha/install.sh" "$TESTROOT/requests")" 1
rm "$TESTROOT/executed"
touch "$TESTROOT/truncated"
if "$SRC/bin/vps-sec" self-update >"$TESTROOT/output" 2>&1; then rc=0; else rc=$?; fi
chk 'download incompleto é recusado' "$rc" 1
chk 'download incompleto não executa trecho recebido' "$(test ! -e "$TESTROOT/executed" && echo yes)" yes
rm "$TESTROOT/truncated"
touch "$TESTROOT/invalid-sha"
if "$SRC/bin/vps-sec" self-update >"$TESTROOT/output" 2>&1; then rc=0; else rc=$?; fi
chk 'API sem SHA imutável é recusada' "$rc" 1
rm "$TESTROOT/invalid-sha"
printf 'INSTALLED_COMMIT=%s\n' "$sha" >>"$TESTROOT/prefix/.source"
"$SRC/bin/vps-sec" self-update >"$TESTROOT/output" 2>&1
chk 'commit já instalado é sucesso sem reinstalar' "$?" 0
chk 'commit já instalado não executa instalador' "$(test ! -e "$TESTROOT/executed" && echo yes)" yes
exit "$fail"
