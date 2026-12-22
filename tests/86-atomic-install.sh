#!/usr/bin/env bash
# Instalador real em /opt do container descartável, serviços simulados.
set -uo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'Execute via tests/run.sh no container descartável' >&2; exit 77; }
: "${SRC:?}" "${TESTROOT:?}"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
mkdir -p "$TESTROOT/package" "$TESTROOT/mock" /etc/logrotate.d
cp -a "$SRC"/{bin,lib,modules,systemd,etc,VERSION,install.sh,uninstall.sh} "$TESTROOT/package/"
# Evite auditoria do container; mantenha o caminho real de instalação/baseline.
cat >"$TESTROOT/package/bin/vps-sec" <<'CLI'
#!/usr/bin/env bash
case "$1" in
  baseline) mkdir -p /var/lib/vps-sec/baseline
    for f in ports.txt containers.txt ips.txt integrity.sha256; do
      [[ -f /var/lib/vps-sec/baseline/$f ]] || touch /var/lib/vps-sec/baseline/$f
    done ;;
  audit|test-webhook|test-alert) exit 0 ;;
  *) exit 1 ;;
esac
CLI
cat >"$TESTROOT/mock/systemctl" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TESTROOT/systemctl.log"
case "$1" in
  is-enabled) echo enabled; exit 0 ;;
  is-active) exit 0 ;;
  show) echo 12345 ;;
  enable) if [[ -f "$TESTROOT/fail-timer" && "$*" == *vps-sec-digest.timer* ]]; then exit 1; fi ;;
esac
MOCK
# shellcheck disable=SC2016
printf '#!/usr/bin/env bash\nprintf "apt\\n" >>"$TESTROOT/apt-calls"\n' >"$TESTROOT/mock/apt-get"
printf '#!/usr/bin/env bash\nexit 0\n' >"$TESTROOT/mock/curl"
printf '#!/usr/bin/env bash\nexit 0\n' >"$TESTROOT/mock/logrotate"
# shellcheck disable=SC2016
printf '#!/usr/bin/env bash\nprintf "100\\n200\\n"\n' >"$TESTROOT/mock/pgrep"
chmod +x "$TESTROOT/mock/"* "$TESTROOT/package/bin/vps-sec"
export PATH="$TESTROOT/mock:$PATH"
# Outra suíte pode ter configuração; isole o estado conhecido.
rm -rf /opt/vps-sec /opt/vps-sec-releases /etc/vps-sec
rm -f /var/lib/vps-sec/{ssh,ufw}-harden-pending
bash "$TESTROOT/package/install.sh" --webhook-url http://127.0.0.1:18080/ >"$TESTROOT/install.log" 2>&1
chk 'primeira instalação conclui' "$?" 0
chk 'dependências existentes não provocam operações apt' "$(test ! -e "$TESTROOT/apt-calls" && echo yes)" yes
old="$(readlink -f /opt/vps-sec)"
chk 'prefixo é symlink para release completa' "$(test -L /opt/vps-sec && test -f "$old/lib/backup.sh" && echo yes)" yes
printf '\nNODE_NAME="preservado"\n' >>/etc/vps-sec/config
printf 'sentinela\n' >/var/lib/vps-sec/baseline/ports.txt
cp /etc/vps-sec/config "$TESTROOT/config-before"
touch "$TESTROOT/fail-timer"
if bash "$TESTROOT/package/install.sh" --webhook-url http://alterado/ >"$TESTROOT/failure.log" 2>&1; then rc=0; else rc=$?; fi
chk 'falha de timer rejeita release inteira' "$rc" 1
chk 'ponteiro retorna à release anterior' "$(readlink -f /opt/vps-sec)" "$old"
chk 'config anterior restaurada inclusive webhook' "$(cmp -s /etc/vps-sec/config "$TESTROOT/config-before" && echo yes)" yes
chk 'baseline existente não é sobrescrito' "$(cat /var/lib/vps-sec/baseline/ports.txt)" sentinela
rm "$TESTROOT/fail-timer"
bash "$TESTROOT/package/install.sh" >"$TESTROOT/upgrade.log" 2>&1
chk 'upgrade saudável conclui' "$?" 0
new="$(readlink -f /opt/vps-sec)"
chk 'upgrade troca árvore e preserva a anterior' "$(test "$new" != "$old" && test -d "$old" && echo yes)" yes
# Emule o layout de uma instalação anterior ao suporte a releases.
rm /opt/vps-sec
cp -a "$new" /opt/vps-sec
bash "$TESTROOT/package/install.sh" >"$TESTROOT/migration.log" 2>&1
chk 'migração do layout antigo conclui' "$?" 0
chk 'migração mantém cópia legada' "$(find /opt/vps-sec-releases -maxdepth 1 -name 'legacy-*' -type d | wc -l | tr -d ' ')" 1
before="$(readlink -f /opt/vps-sec)"
printf '\nif\n' >>"$TESTROOT/package/modules/monitor/run.sh"
if bash "$TESTROOT/package/install.sh" >"$TESTROOT/syntax.log" 2>&1; then rc=0; else rc=$?; fi
chk 'pacote com sintaxe inválida é recusado antes da promoção' "$rc" 1
chk 'pacote inválido não altera ponteiro' "$(readlink -f /opt/vps-sec)" "$before"
sed -i '$d' "$TESTROOT/package/modules/monitor/run.sh"; sed -i '$d' "$TESTROOT/package/modules/monitor/run.sh"
for _ in 1 2 3 4; do bash "$TESTROOT/package/install.sh" >"$TESTROOT/prune.log" 2>&1 || echo "falhou: $(tail -2 "$TESTROOT/prune.log")"; done
chk 'retenção mantém no máximo 3 releases' "$(find /opt/vps-sec-releases -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')" 3
active="$(readlink -f /opt/vps-sec)"
chk 'release ativa nunca é removida' "$(test -f "$active/bin/vps-sec" && echo yes)" yes
chk 'origem registra canal e release' "$(grep -c '^UPDATE_CHANNEL=stable$' "$active/.source")$(grep -c '^INSTALLED_RELEASE=local$' "$active/.source")" 11
# Não deixe webhook de fixture contaminar a auditoria real da próxima suíte.
rm -rf /etc/vps-sec
exit "$fail"
