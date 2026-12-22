#!/usr/bin/env bash
# O config é lido como dado: nada nele executa, e os formatos que o
# shellcheck disable=SC2016  # as strings literais com $ são o próprio objeto do teste
# config.example e o instalador (printf %q) produzem continuam válidos.
set -uo pipefail
: "${SRC:?}" "${TESTROOT:?}"
export VPS_SEC_PREFIX="$SRC" VPS_SEC_STATE="$TESTROOT/state" VPS_SEC_LOG_DIR="$TESTROOT/log"
. "$SRC/lib/common.sh"
fail=0
chk(){ if [[ "$2" == "$3" ]]; then echo "  ok  $1"; else echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; fi; }
cfg="$TESTROOT/config"
parse(){ config_defaults; config_parse "$cfg" 2>"$TESTROOT/err"; }

chk 'chaves conhecidas incluem webhook e heartbeat' "$(config_keys | grep -cxE 'WEBHOOK_URL|HEARTBEAT_INTERVAL')" 2

# O config.example inteiro precisa passar sem erro nem aviso.
cp "$SRC/etc/config.example" "$cfg"; parse
chk 'config.example é aceito' "$?" 0
chk 'config.example sem avisos' "$(wc -l <"$TESTROOT/err" | tr -d ' ')" 0

url='https://n8n.example.com/webhook/abc?x=1&y=$(touch /tmp/pwn)|"q"'
printf 'WEBHOOK_URL=%q\nNODE_NAME="vps \\"um\\""   # comentário\nexport SCAN_INTERVAL=30\nREPORT_TZ_LABEL='"'"'São Paulo'"'"'\n' "$url" >"$cfg"
parse; chk 'formatos do instalador e do exemplo aceitos' "$?" 0
chk 'URL com %q volta literal' "$WEBHOOK_URL" "$url"
chk 'aspas escapadas e comentário' "$NODE_NAME" 'vps "um"'
chk 'export aceito' "$SCAN_INTERVAL" 30
chk 'aspas simples literais' "$REPORT_TZ_LABEL" 'São Paulo'
chk 'nada executado' "$(test -e /tmp/pwn && echo sim || echo nao)" nao

printf 'NODE_NAME="$(touch %s/pwned)"\n' "$TESTROOT" >"$cfg"
parse; chk 'substituição de comando recusada' "$?" 1
chk 'e não executada' "$(test -e "$TESTROOT/pwned" && echo sim || echo nao)" nao
printf 'NODE_NAME=`id`\n' >"$cfg"
parse; chk 'crase recusada' "$?" 1
printf 'touch %s/pwned2\n' "$TESTROOT" >"$cfg"
parse; chk 'linha de comando recusada' "$?" 1
chk 'comando solto não executa' "$(test -e "$TESTROOT/pwned2" && echo sim || echo nao)" nao
printf 'PATH="/tmp/evil"\nLD_PRELOAD=/tmp/x.so\nNODE_NAME=ok\n' >"$cfg"
parse; chk 'chave desconhecida não bloqueia' "$?" 0
chk 'PATH não é sobrescrito pelo config' "$([[ "$PATH" != /tmp/evil ]] && echo yes)" yes
chk 'chave desconhecida gera aviso' "$(grep -c 'desconhecida' "$TESTROOT/err")" 2
printf 'NODE_NAME="$HOSTNAME-x"\n' >"$cfg"
parse; chk '$VAR é literal' "$NODE_NAME" '$HOSTNAME-x'
printf 'NODE_NAME="a\nb"\n' >"$cfg"
parse; chk 'valor multilinha recusado' "$?" 1
exit "$fail"
