#!/usr/bin/env bash
# modules/monitor/state-scan.sh — varredura periódica de estado (loop 2).
# Compara o estado atual contra os baselines e alerta divergências.
# Carregado via `source` pelo run.sh. Depende de baseline.sh e alert.sh.

monitor_scan_loop() {
  local interval="${SCAN_INTERVAL:-60}"
  while :; do
    # Uma foto por rodada: deploy entre coletas não pode ser adotado sem alerta.
    unset _CONTAINER_SCAN_SNAPSHOT
    _CONTAINER_SCAN_FAILED=0
    # Novidades cortadas pelo teto nesta rodada não entram no baseline.
    ALERT_CAPPED_KEYS=""
    local snapshot
    if snapshot="$(container_snapshot)"; then
      _CONTAINER_SCAN_SNAPSHOT="$snapshot"
    else _CONTAINER_SCAN_FAILED=1; fi
    _scan_ports           || true
    _scan_docker_daemon   || true
    _scan_containers      || true
    _scan_container_state || true
    _absorb_containers    || true
    _scan_ufw             || true
    _scan_integrity       || true
    _scan_integrity_meta  || true
    _scan_self_integrity  || true
    unset _CONTAINER_SCAN_SNAPSHOT
    _CONTAINER_SCAN_FAILED=0
    sleep "$interval"
  done
}

# Contador persistente de rodadas consecutivas em que algo esteve "anormal".
# Em arquivo (não em memória) para sobreviver a restart do monitor.
# _rounds_bump <nome> → imprime o total após incrementar
_rounds_bump() {
  local f="$VPS_SEC_STATE/$1-rounds" n
  n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 ))
  printf '%s\n' "$n" >"$f" 2>/dev/null || true
  printf '%s' "$n"
}
_rounds_reset() { rm -f "$VPS_SEC_STATE/$1-rounds" 2>/dev/null || true; }

# O daemon do Docker morreu?
#
# GOTCHA: todas as checagens de container começam com `docker_alive || return 0`.
# Isso protege contra falso positivo enquanto o daemon reinicia — mas também
# significa que um Docker MORTO produzia silêncio absoluto: nenhum
# container_down, nenhum aviso, nada. O host podia estar com tudo fora do ar e o
# monitor seguia quieto. Aqui é o único lugar que checa a saúde do próprio
# daemon; exige N rodadas consecutivas para não alertar em restart normal.
_scan_docker_daemon() {
  [[ "${HAS_DOCKER:-0}" == "1" ]] || return 0
  if docker_alive; then
    if [[ -f "$VPS_SEC_STATE/docker-daemon-rounds" ]]; then
      log_file "docker_daemon_recovered" "$VPS_SEC_LOG_DIR/monitor.log"
      _rounds_reset docker-daemon
    fi
    return 0
  fi
  local n; n="$(_rounds_bump docker-daemon)"
  local need="${DOCKER_DOWN_ROUNDS:-3}"
  if (( n < need )); then
    log_file "docker daemon não responde (rodada $n/$need) — aguardando confirmação" \
      "$VPS_SEC_LOG_DIR/monitor.log"
    return 0
  fi
  alert_send "docker_daemon_down" "critical" \
    "$(jq -n --argjson r "$n" --argjson s "${SCAN_INTERVAL:-60}" \
       '{message:"O daemon do Docker não responde", failed_checks:$r, seconds_down:($r*$s)}')" \
    "Estado dos containers não verificável; live-restore pode mantê-los ativos. Verifique: systemctl status docker ; journalctl -u docker -n 50" \
    "docker_daemon_down"
  log_file "docker_daemon_down rounds=$n" "$VPS_SEC_LOG_DIR/monitor.log"
}

# Auto-learn ligado? Quando ligado, uma novidade gera UM alerta e em seguida é
# absorvida no baseline — em vez de reaparecer como "nova" em toda varredura e
# ser realertada a cada ALERT_COOLDOWN, indefinidamente, até alguém rodar
# `vps-sec baseline update` na mão. Desligue (no) para o comportamento antigo,
# em que a divergência insiste até ser confirmada manualmente.
_autolearn() { [[ "${MONITOR_AUTOLEARN:-yes}" == "yes" ]]; }

# Descobre o processo dono de uma porta (busca pelo número, já que o endereço
# no baseline está canonizado e não casa literalmente com a saída do `ss`).
_port_process() {
  local port="$1"
  ss -tulnpH 2>/dev/null \
    | awk -v p=":$port" '!seen && $5 ~ p"$" {print; seen=1}' \
    | grep -oE 'users:\(\("[^"]+"' | sed -n '1,1p' | sed 's/users:((//; s/"//g'
}

# Linhas não vazias, ordenadas e sem repetição — formato que o `comm` exige.
_sorted_lines() { printf '%s\n' "$1" | grep . | sort -u || true; }

# Nova porta em escuta (não presente no baseline).
#
# GOTCHA: `ss -uln` lista sockets UDP NÃO CONECTADOS — e como UDP não tem estado
# de conexão, um socket de SAÍDA (consulta DNS, NTP, STUN do Tailscale) aparece
# exatamente como um listener, com porta efêmera aleatória e vida de segundos.
# Alertar na primeira aparição gerava um evento novo por socket, eternamente
# ("udp *:54819", process "?" porque o socket já sumiu). Por isso a porta só
# vira alerta depois de sobreviver a DUAS varreduras consecutivas: o que é
# efêmero desaparece nesse intervalo, o que é listener de verdade permanece.
# Custo: até um SCAN_INTERVAL de atraso no alerta de uma porta legítima.
_scan_ports() {
  local base="$VPS_SEC_STATE/baseline/ports.txt"
  [[ -f "$base" ]] || return 0
  local current; current="$(baseline_collect_ports)" || return 0
  # Guard: coleta vazia = `ss` falhou/ausente. Não é "todas as portas fecharam",
  # e nunca deve sobrescrever o baseline com nada.
  [[ -z "$current" ]] && return 0

  local pendfile="$VPS_SEC_STATE/ports-pending.txt"
  local prev_pending=""; [[ -f "$pendfile" ]] && prev_pending="$(cat "$pendfile" 2>/dev/null)"

  local cur_s base_s; cur_s="$(_sorted_lines "$current")"; base_s="$(_sorted_lines "$(cat "$base")")"
  # Divergentes do baseline nesta rodada.
  local fresh; fresh="$(comm -23 <(printf '%s\n' "$cur_s") <(printf '%s\n' "$base_s") 2>/dev/null)"
  # Confirmadas = divergentes que também estavam pendentes na rodada anterior.
  local confirmed
  confirmed="$(comm -12 <(_sorted_lines "$fresh") <(_sorted_lines "$prev_pending") 2>/dev/null)"
  # As de agora ficam pendentes para a próxima rodada.
  printf '%s\n' "$fresh" >"$pendfile" 2>/dev/null || true

  local line
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    # Severidade pelo escopo real de exposição: 0.0.0.0/:: é alto; um bind na
    # rede do Tailscale/Docker é médio; loopback é info (filtrado no default).
    local addr_port="${line#* }" port addr scope sev proc
    port="${addr_port##*:}"; addr="${addr_port%:*}"
    scope="$(port_scope "$addr")"
    sev="$(port_scope_severity "$scope")"
    proc="$(_port_process "$port")"
    local details; details="$(jq -n --arg l "$line" --arg p "${proc:-?}" --arg s "$scope" \
      '{listener:$l, process:$p, scope:$s}')"
    alert_send "new_listening_port" "$sev" "$details" \
      "Nova porta em escuta. Se não é esperado, investigue o processo" \
      "port:$line"
    log_file "new_listening_port $line scope=$scope proc=${proc:-?}" "$VPS_SEC_LOG_DIR/monitor.log"
  done <<<"$confirmed"

  # Absorve: mantém as conhecidas que ainda existem e acrescenta as confirmadas.
  # As pendentes (vistas só uma vez) NÃO entram — senão seriam adotadas sem
  # nunca terem sido alertadas, e um listener real que subiu agora passaria batido.
  if _autolearn; then
    local keep newbase
    keep="$(comm -12 <(printf '%s\n' "$cur_s") <(printf '%s\n' "$base_s") 2>/dev/null)"
    # Confirmada mas cortada pelo teto: fica fora do baseline e volta a ser
    # alertada na próxima janela, em vez de sumir sem aviso.
    local absorbed="" l
    while IFS= read -r l; do
      [[ -n "$l" ]] && ! alert_was_capped "port:$l" && absorbed+="$l"$'\n'
    done <<<"$confirmed"
    newbase="$(_sorted_lines "$keep
$absorbed")"
    if [[ "$newbase" != "$base_s" ]]; then
      _baseline_store ports.txt "$newbase" || return 1
      _baseline_stamp_ports_format
      log_file "autolearn_ports baseline de portas sincronizado" "$VPS_SEC_LOG_DIR/monitor.log"
    fi
  fi
}

# Novo container (não presente no baseline).
_scan_containers() {
  docker_alive || return 0
  local base="$VPS_SEC_STATE/baseline/containers.txt"
  [[ -f "$base" ]] || return 0
  # Identidade estável = serviço do compose (ou nome). Não dispara em deploy que
  # apenas recria o container (nome muda, serviço não).
  local id image ports
  while IFS=$'\t' read -r id image ports; do
    [[ -z "$id" ]] && continue
    if ! grep -qxF "$id" "$base"; then
      local sev="medium"
      [[ "$ports" == *"0.0.0.0:"* || "$ports" == *":::"* ]] && sev="high"
      local details; details="$(jq -n --arg i "$image" --arg n "$id" --arg p "$ports" \
        '{image:$i, service:$n, ports:$p}')"
      alert_send "new_docker_container" "$sev" "$details" \
        "Novo container/serviço detectado. Confirme se foi um deploy legítimo" \
        "container:$id"
      log_file "new_docker_container id=$id image=$image" "$VPS_SEC_LOG_DIR/monitor.log"
    fi
  done < <(container_snapshot)
}

# Absorve o estado atual dos containers no baseline. Roda DEPOIS de
# _scan_containers (novos) e _scan_container_state (caídos) — se rodasse antes,
# apagaria justamente a diferença que esses dois precisam ver.
_absorb_containers() {
  _autolearn || return 0
  docker_alive || return 0
  local base="$VPS_SEC_STATE/baseline/containers.txt"
  [[ -f "$base" ]] || return 0
  local expected current
  expected="$(grep -v '^[[:space:]]*$' "$base" | sort -u)"
  current="$(container_ids)" || return 0
  # Mesmo guard do container_down: snapshot vazio com baseline populado é quase
  # sempre um `docker ps` transitório — não zera o baseline por causa disso.
  [[ -n "$expected" && -z "$current" ]] && return 0
  # Preserve serviços ausentes enquanto a queda ainda está em confirmação.
  local missing rounds key pending=""
  while IFS= read -r missing; do
    [[ -n "$missing" ]] || continue
    key="container-down/$(short_sha1 "$missing")"
    rounds="$(cat "$VPS_SEC_STATE/$key-rounds" 2>/dev/null || echo 0)"
    if (( rounds < ${CONTAINER_DOWN_ROUNDS:-2} )); then pending+="$missing"$'\n';
    else _rounds_reset "$key"; fi
  done < <(comm -23 <(_sorted_lines "$expected") <(_sorted_lines "$current"))
  # Serviço novo cujo alerta foi cortado pelo teto ainda não é "conhecido".
  local id kept=""
  while IFS= read -r id; do
    [[ -z "$id" ]] && continue
    if ! grep -qxF -- "$id" <<<"$expected" && alert_was_capped "container:$id"; then continue; fi
    kept+="$id"$'\n'
  done <<<"$current"
  current="$(_sorted_lines "$kept
$pending")"
  [[ "$current" == "$expected" ]] && return 0
  _baseline_store containers.txt "$current" || return 1
  _baseline_stamp_containers_format
  log_file "autolearn_containers baseline de containers sincronizado" "$VPS_SEC_LOG_DIR/monitor.log"
}

# UFW foi desativado (só alerta se o baseline indicava ativo).
_scan_ufw() {
  [[ "${HAS_UFW:-0}" == "1" ]] || return 0
  local flag="$VPS_SEC_STATE/baseline/ufw-was-active"
  local status
  status="$(ufw status 2>/dev/null)" || return 0
  if grep -qi 'Status: active' <<<"$status"; then
    touch "$flag" 2>/dev/null || true
    return 0
  fi
  # Inativo agora: se antes estava ativo, alerta.
  if [[ -f "$flag" ]]; then
    alert_send "ufw_disabled" "critical" \
      "$(jq -n '{message:"UFW foi desativado"}')" \
      "Reative o firewall: ufw enable (garanta a regra da porta SSH antes)" \
      "ufw_disabled"
    log_file "ufw_disabled" "$VPS_SEC_LOG_DIR/monitor.log"
    rm -f "$flag"   # evita re-alertar a cada scan até reativar
  fi
}

# Integridade dos arquivos críticos (sha256 vs baseline).
# A chave de dedup inclui o HASH: cada conteúdo novo gera o seu alerta, e o
# mesmo conteúdo não volta a alertar. Sem isso, um arquivo alterado uma vez
# realertava a cada ALERT_COOLDOWN para sempre.
_scan_integrity() {
  local base="$VPS_SEC_STATE/baseline/integrity.sha256"
  [[ -f "$base" ]] || return 0
  local current; current="$(baseline_collect_integrity)" || return 0
  # Diferença por linha (hash + caminho).
  local changed
  changed="$(comm -13 <(sort "$base") <(sort <<<"$current") 2>/dev/null)"
  local removed file
  removed="$(comm -23 <(awk '{sub(/^[^ ]+  /, ""); print}' "$base" | sort) <(printf '%s\n' "$current" | sed '/^$/d; s/^[^ ]*  //' | sort))"
  while IFS= read -r file; do
    [[ -n "$file" ]] || continue
    alert_send "file_integrity" "high" \
      "$(jq -n --arg f "$file" '{file:$f, change:"deleted"}')" \
      "Arquivo crítico removido. Investigue a alteração" "integrity:$file:deleted"
    log_file "file_integrity deleted=$file" "$VPS_SEC_LOG_DIR/monitor.log"
  done <<<"$removed"
  local line hash
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    hash="${line%% *}"; file="${line#*  }"
    local details; details="$(jq -n --arg f "$file" --arg h "${hash:0:16}" \
      '{file:$f, sha256_prefix:$h}')"
    alert_send "file_integrity" "high" "$details" \
      "Arquivo crítico alterado. Se não foi você, pode ser comprometimento" \
      "integrity:$file:$hash"
    log_file "file_integrity changed=$file" "$VPS_SEC_LOG_DIR/monitor.log"
  done <<<"$changed"

  # Absorve o novo estado: o alerta de CADA alteração já foi entregue, e manter
  # o hash antigo só produziria repetição. Uma alteração posterior tem hash
  # diferente e volta a alertar.
  if _autolearn && [[ -n "$changed$removed" ]]; then
    # Alteração cortada pelo teto mantém o hash ANTIGO no baseline (ou fica de
    # fora, se o arquivo é novo): ela volta a alertar na próxima janela.
    local newbase="" f h oldline
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      h="${line%% *}"; f="${line#*  }"
      if alert_was_capped "integrity:$f:$h"; then
        oldline="$(awk -v f="$f" '{p=$0; sub(/^[^ ]+  /, "", p)} p==f {print; exit}' "$base")"
        [[ -n "$oldline" ]] && newbase+="$oldline"$'\n'
      else
        newbase+="$line"$'\n'
      fi
    done <<<"$current"
    while IFS= read -r f; do
      [[ -n "$f" ]] && alert_was_capped "integrity:$f:deleted" \
        && newbase+="$(awk -v f="$f" '{p=$0; sub(/^[^ ]+  /, "", p)} p==f {print; exit}' "$base")"$'\n'
    done <<<"$removed"
    current="$(printf '%s' "$newbase" | sed '/^$/d')"
    _baseline_store integrity.sha256 "$current" || return 1
    log_file "autolearn_integrity baseline de integridade sincronizado" "$VPS_SEC_LOG_DIR/monitor.log"
  fi
}

# Saúde dos containers: caiu, unhealthy, restart loop. Uma coleta em lote.
_scan_container_state() {
  [[ "${CONTAINER_HEALTH_ENABLED:-yes}" == "yes" ]] || return 0
  docker_alive || return 0

  # ── (A) container_down: serviço do baseline não está mais rodando ──
  # Compara por identidade estável (serviço do compose), não pelo nome efêmero
  # do container — assim um deploy que recria o container não vira "caiu".
  local base="$VPS_SEC_STATE/baseline/containers.txt"
  if [[ -f "$base" ]]; then
    local expected current down n
    expected="$(grep -v '^[[:space:]]*$' "$base" | sort -u)"
    current="$(container_ids)" || return 0
    # Guard: se o baseline espera serviços mas o snapshot atual veio VAZIO, é
    # quase certo um `docker ps` transitório (daemon reiniciando, transição de
    # restart) — não a queda simultânea de todos os serviços. Sem o guard, o
    # comm marcaria TODO o baseline como container_down de uma só vez.
    #
    # Mas pular para SEMPRE era um silêncio perigoso: se tudo caiu de verdade,
    # ninguém era avisado, nunca. Após DOCKER_DOWN_ROUNDS rodadas consecutivas
    # vazias, tratamos como queda real — e como o problema aí é sistêmico,
    # emitimos UM alerta agregado em vez de um container_down por serviço.
    if [[ -n "$expected" && -z "$current" ]]; then
      local ne; ne="$(_rounds_bump containers-empty)"
      local need="${DOCKER_DOWN_ROUNDS:-3}"
      if (( ne < need )); then
        log_file "container_down: snapshot vazio (rodada $ne/$need) — checagem pulada" \
          "$VPS_SEC_LOG_DIR/monitor.log"
        return 0
      fi
      local list count
      list="$(printf '%s\n' "$expected" | jq -R -s 'split("\n")|map(select(length>0))')"
      count="$(printf '%s\n' "$expected" | grep -c . || true)"
      alert_send "containers_all_down" "critical" \
        "$(jq -n --argjson n "$count" --argjson l "$list" --argjson r "$ne" \
           '{message:"Nenhum container em execução — todos os serviços do baseline sumiram",
             expected_services:$n, services:$l, failed_checks:$r}')" \
        "Todos os serviços esperados estão fora do ar. Verifique o Docker e as stacks: docker ps -a ; systemctl status docker" \
        "containers_all_down"
      log_file "containers_all_down expected=$count rounds=$ne" "$VPS_SEC_LOG_DIR/monitor.log"
      # NÃO segue para o comm: um alerta agregado já cobriu o caso, e emitir
      # também N container_down seria a enxurrada que o guard evita.
      return 0
    fi
    _rounds_reset containers-empty
    install -d -m 700 "$VPS_SEC_STATE/container-down"
    while IFS= read -r n; do
      [[ -n "$n" ]] && _rounds_reset "container-down/$(short_sha1 "$n")"
    done <<<"$current"
    down="$(comm -23 <(printf '%s\n' "$expected") <(printf '%s\n' "$current") 2>/dev/null)"
    while IFS= read -r n; do
      [[ -z "$n" ]] && continue
      local rounds
      rounds="$(_rounds_bump "container-down/$(short_sha1 "$n")")"
      (( rounds >= ${CONTAINER_DOWN_ROUNDS:-2} )) || continue
      alert_send "container_down" "high" \
        "$(jq -n --arg n "$n" '{service:$n, message:"Serviço do baseline não está mais em execução"}')" \
        "Serviço esperado parou/sumiu. Reinicie ou, se foi intencional, rode: vps-sec baseline update --containers" \
        "container_down:$n"
      log_file "container_down id=$n" "$VPS_SEC_LOG_DIR/monitor.log"
    done <<<"$down"
  fi

  # ── (B)+(C) unhealthy e restart loop: um inspect em lote ──
  local ids; ids="$(docker ps -q 2>/dev/null)"; [[ -z "$ids" ]] && return 0
  local statefile="$VPS_SEC_STATE/restart-counts.txt"
  local now; now="$(epoch)"
  local newstate="" name rc restarting health prev_rc delta
  # shellcheck disable=SC2086
  while read -r name rc restarting health; do
    [[ -z "$name" ]] && continue
    name="${name#/}"

    # (B) unhealthy — ignora none/starting/healthy.
    if [[ "$health" == "unhealthy" ]]; then
      alert_send "container_unhealthy" "high" \
        "$(jq -n --arg n "$name" '{container:$n, health:"unhealthy"}')" \
        "Healthcheck falhando. Verifique 'docker logs $name'" \
        "container_unhealthy:$name"
      log_file "container_unhealthy name=$name" "$VPS_SEC_LOG_DIR/monitor.log"
    fi

    # (C) restart loop — Restarting=true ou RestartCount crescendo rápido.
    prev_rc="$(awk -v n="$name" '$1==n {print $2}' "$statefile" 2>/dev/null)"
    prev_rc="${prev_rc:-$rc}"
    delta=$(( rc - prev_rc ))
    if [[ "$restarting" == "true" ]] || (( delta >= ${RESTART_LOOP_DELTA:-3} )); then
      alert_send "container_restart_loop" "high" \
        "$(jq -n --arg n "$name" --argjson rc "$rc" --argjson d "$delta" \
           '{container:$n, restart_count:$rc, delta_since_last_scan:$d}')" \
        "Container em loop de reinício. Veja 'docker logs $name' e a saúde das dependências" \
        "container_restart_loop:$name"
      log_file "container_restart_loop name=$name rc=$rc delta=$delta" "$VPS_SEC_LOG_DIR/monitor.log"
    fi
    newstate+="$name $rc $now"$'\n'
  done < <(docker inspect -f \
        '{{.Name}} {{.RestartCount}} {{.State.Restarting}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
        $ids 2>/dev/null)

  printf '%s' "$newstate" >"$statefile" 2>/dev/null || true
}

# Dono/modo dos arquivos vigiados. Conteúdo igual com permissão diferente
# (sudoers gravável por outros, SUID novo, shadow legível) passa batido no
# sha256. SUID/SGID novo ou escrita para "outros" é crítico.
_scan_integrity_meta() {
  local base="$VPS_SEC_STATE/baseline/integrity.meta"
  [[ -f "$base" ]] || return 0
  local current; current="$(baseline_collect_meta)" || return 0
  [[ -n "$current" ]] || return 0
  local changed line mode uid gid path old sev key absorbed=""
  # Só caminhos que existiam: arquivo novo/removido é assunto do _scan_integrity.
  changed="$(awk 'NR==FNR { p=$0; sub(/^[^ ]+ [^ ]+ [^ ]+  /, "", p); old[p]=$1" "$2" "$3; next }
                  { p=$0; sub(/^[^ ]+ [^ ]+ [^ ]+  /, "", p); m=$1" "$2" "$3
                    if ((p in old) && old[p] != m) print old[p] "|" $0 }' "$base" - <<<"$current")"
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    old="${line%%|*}"; line="${line#*|}"
    read -r mode uid gid <<<"$line"; path="${line#*  }"
    sev="high"
    if [[ "$mode" =~ ^[2-7][0-7]{3}$ || "${mode: -1}" =~ [2367] ]]; then sev="critical"; fi
    key="integrity-meta:$path:$mode:$uid:$gid"
    alert_send "file_permissions" "$sev" \
      "$(jq -n --arg f "$path" --arg o "$old" --arg n "$mode $uid $gid" '{file:$f, before:$o, after:$n, format:"modo uid gid"}')" \
      "Permissão/dono de arquivo crítico mudou. SUID/SGID novo ou escrita para outros é sinal clássico de escalada" "$key"
    log_file "file_permissions $path $old → $mode $uid $gid" "$VPS_SEC_LOG_DIR/monitor.log"
    alert_was_capped "$key" && absorbed+="$path"$'\n'
  done <<<"$changed"
  _autolearn || return 0
  local newbase
  # Caminho cujo alerta foi cortado mantém a linha antiga (volta a alertar).
  newbase="$(awk -v keep="$absorbed" 'BEGIN { n=split(keep, k, "\n"); for (i=1;i<=n;i++) if (k[i]!="") hold[k[i]]=1 }
      NR==FNR { p=$0; sub(/^[^ ]+ [^ ]+ [^ ]+  /, "", p); old[p]=$0; next }
      { p=$0; sub(/^[^ ]+ [^ ]+ [^ ]+  /, "", p); print ((p in hold) && (p in old)) ? old[p] : $0 }' "$base" - <<<"$current" | sort -u)"
  [[ "$newbase" == "$(sort -u "$base")" ]] && return 0
  _baseline_store integrity.meta "$newbase" || return 1
}

# O próprio código do agente. O instalador grava .manifest.sha256 na release;
# uma divergência é adulteração do vps-sec (ou de quem deveria vigiar o host).
# A cada 10 rodadas: o hash de ~60 arquivos não precisa rodar todo minuto.
_SELF_CHECK_ROUND=0
_scan_self_integrity() {
  _SELF_CHECK_ROUND=$(( (_SELF_CHECK_ROUND + 1) % 10 ))
  (( _SELF_CHECK_ROUND == 1 )) || return 0
  local dir; dir="$(cd -P "$VPS_SEC_PREFIX" 2>/dev/null && pwd)" || return 0
  [[ -f "$dir/.manifest.sha256" ]] || return 0
  local bad
  bad="$(cd "$dir" && sha256sum -c --quiet .manifest.sha256 2>/dev/null | sed -n 's/: FAILED.*$//p; s/: FAILED open or read$//p' | sort -u)" || true
  [[ -n "$bad" ]] || return 0
  alert_send "agent_tampered" "critical" \
    "$(jq -n --arg d "$dir" --argjson f "$(printf '%s\n' "$bad" | jq -R -s 'split("\n") | map(select(length>0))')" \
       '{release_dir:$d, modified_files:$f}')" \
    "O código do vps-sec foi alterado fora do instalador. Trate como comprometimento: reinstale a release assinada e investigue o acesso root" \
    "agent_tampered:$(short_sha1 "$bad")"
  log_file "agent_tampered $(tr '\n' ' ' <<<"$bad")" "$VPS_SEC_LOG_DIR/monitor.log"
}
