#!/usr/bin/env bash
# Suíte: prazo nas chamadas ao Docker (wrapper docker() do lib/common.sh).
# Daemon pendurado = socket aceita e nunca responde; simulado com um `docker`
# falso no PATH que dorme. Esta suíte NÃO redefine docker(): é o wrapper real.
set -uo pipefail
# VPS_SEC_TEST_HEADER — rodar via tests/run.sh (que provê SRC e TESTROOT).
: "${SRC:?defina SRC=<raiz do repo> ou rode via tests/run.sh}"
: "${TESTROOT:?defina TESTROOT=<dir temporário> ou rode via tests/run.sh}"
export VPS_SEC_PREFIX="$SRC"
export VPS_SEC_STATE="${TESTROOT:?}/state" VPS_SEC_LOG_DIR="${TESTROOT}/log"
mkdir -p "$VPS_SEC_STATE/baseline" "$VPS_SEC_STATE/dedup" "$VPS_SEC_LOG_DIR"
. "$SRC/lib/common.sh"; config_defaults; HAS_DOCKER=1
fail=0
chk(){ [[ "$2" == "$3" ]] && echo "  ok  $1" || { echo "  FAIL $1: esperado '$3', obtido '$2'"; fail=1; }; }

# Docker falso: o modo vem de um arquivo, para mudar sem recriar o PATH.
# `exec sleep` substitui o processo: o timeout mata o próprio "docker", sem
# deixar um sleep órfão segurando o pipe de um $(...).
MOCK="$TESTROOT/mock"; mkdir -p "$MOCK"
MODE="$TESTROOT/docker-mode"
cat >"$MOCK/docker" <<EOF
#!/usr/bin/env bash
case "\$(cat "$MODE")" in
  hang) exec sleep 30 ;;
  rc3)  echo "saida-parcial"; exit 3 ;;
  *)    printf 'ok %s\n' "\$*" ;;
esac
EOF
chmod +x "$MOCK/docker"
export PATH="$MOCK:$PATH"
LOG="$VPS_SEC_LOG_DIR/vps-sec.log"
# Mede no shell atual (sem $(...)): a memória de "pendurado" vive no shell que
# viu o timeout, como no monitor, onde docker_alive roda no shell da varredura.
MS=0; R=""
ms(){ local t0=$EPOCHREALTIME; if "$@" >/dev/null 2>&1; then R=sim; else R=nao; fi
      local t1=$EPOCHREALTIME; MS=$(( (${t1/[.,]/} - ${t0/[.,]/}) / 1000 )); }

echo "== daemon saudável: o wrapper é transparente =="
echo ok >"$MODE"; DOCKER_TIMEOUT=2
chk "stdout e argumentos passam" "$(docker ps -q --all)" "ok ps -q --all"
chk "docker_alive verdadeiro" "$(docker_alive && echo sim || echo nao)" "sim"
echo rc3 >"$MODE"
out="$(docker inspect x)"; rc=$?
chk "rc do docker é preservado" "$rc" "3"
chk "saída junto com rc≠0 é preservada" "$out" "saida-parcial"
chk "rc≠0 comum não vira timeout" "$(grep -c docker_timeout "$LOG" 2>/dev/null || echo 0)" "0"

echo "== daemon pendurado: falha dentro do prazo =="
echo hang >"$MODE"; DOCKER_TIMEOUT=1; _DOCKER_HUNG_UNTIL=0
ms docker_alive
chk "docker_alive falso" "$R" "nao"
chk "volta em ~1 s, não em 30 s" "$(( MS < 3000 ? 1 : 0 ))" "1"
chk "evento docker_timeout no log" "$(grep -c 'docker_timeout cmd=info prazo=1s' "$LOG")" "1"

echo "== daemon lembrado como pendurado: não espera o prazo de novo =="
ms docker_alive
chk "2ª checagem falsa" "$R" "nao"
chk "2ª checagem imediata (<500 ms)" "$(( MS < 500 ? 1 : 0 ))" "1"
docker ps -q >/dev/null 2>&1; rc=$?
chk "demais chamadas falham com 124" "$rc" "124"
chk "sem log duplicado na janela" "$(grep -c docker_timeout "$LOG")" "1"

echo "== janela expira: volta a consultar o daemon =="
echo ok >"$MODE"; _DOCKER_HUNG_UNTIL=$(( EPOCHSECONDS - 1 ))
ms docker_alive
chk "docker_alive verdadeiro de novo" "$R" "sim"

echo "== chamada dentro de subshell não trava o chamador =="
echo hang >"$MODE"; _DOCKER_HUNG_UNTIL=0
t0=$EPOCHREALTIME; ids="$(docker ps -q 2>/dev/null)"; t1=$EPOCHREALTIME
chk "snapshot vazio" "$ids" ""
chk "subshell volta em ~1 s" "$(( (${t1/[.,]/} - ${t0/[.,]/}) / 1000 < 3000 ? 1 : 0 ))" "1"

echo "== config: DOCKER_TIMEOUT validado =="
config_defaults; chk "default 20" "$DOCKER_TIMEOUT" "20"
DOCKER_TIMEOUT=0;   chk "0 recusado"     "$(config_validate 2>/dev/null && echo aceito || echo recusado)" "recusado"
DOCKER_TIMEOUT=abc; chk "texto recusado" "$(config_validate 2>/dev/null && echo aceito || echo recusado)" "recusado"
DOCKER_TIMEOUT=15;  chk "15 aceito"      "$(config_validate 2>/dev/null && echo aceito || echo recusado)" "aceito"

exit $fail
