#!/usr/bin/env bash
# modules/harden/fixes.sh — aplicação guiada de correções de segurança.
# Depende de common.sh, backup.sh (já sourced) e jq.
#
# Classificação:
#   SAFE  — reversível, não derruba acesso; pode aplicar com --yes.
#   RISKY — pode trancar o acesso (SSH/UFW); exige confirmação digitando
#           CONFIRMO e nunca é aplicado só com --yes.

SSH_DROPIN="/etc/ssh/sshd_config.d/00-vps-sec.conf"
SYSCTL_DROPIN="/etc/sysctl.d/99-vps-sec.conf"

# Tabela: check_id → "classe:função:descrição"
_fix_table() {
  cat <<'EOF'
SVC-001|SAFE|fix_fail2ban|Instala e habilita fail2ban com jail sshd
SVC-002|SAFE|fix_unattended|Habilita atualizações automáticas de segurança
SYS-001|SAFE|fix_sysctl|Aplica parâmetros de kernel endurecidos
SSH-005|SAFE|fix_ssh_dropin|Endurece SSH (drop-in): sem senha vazia, MaxAuthTries, etc.
SSH-006|SAFE|fix_ssh_dropin|Endurece SSH (drop-in): MaxAuthTries/LoginGraceTime
SSH-007|SAFE|fix_ssh_dropin|Endurece SSH (drop-in): desabilita X11Forwarding
SSH-009|SAFE|fix_ssh_key_perms|Corrige permissões dos authorized_keys
FS-003|SAFE|fix_shadow_perms|Corrige permissões de /etc/shadow
DKR-004|SAFE|fix_docker_sock|Corrige permissões do docker.sock
DKR-005|SAFE|fix_daemon_json|Adiciona limites de log ao daemon.json
USR-001|SAFE|fix_lock_empty|Trava contas com senha vazia
SSH-001|RISKY|fix_ssh_root|Restringe login de root a chaves públicas
SSH-003|RISKY|fix_ssh_password|Desabilita autenticação por senha no SSH
FW-001|RISKY|fix_ufw_enable|Habilita o UFW (liberando a porta SSH antes)
FW-002|RISKY|fix_ufw_default|Define política default de entrada como deny
EOF
}

harden_main() {
  require_cmd jq
  local dry=0 assume_yes=0 allow_risky=0 only=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run)     dry=1 ;;
      --yes)         assume_yes=1 ;;
      --allow-risky) allow_risky=1 ;;
      --only)        [[ -n "${2:-}" ]] || die "--only exige um ID"; only="$2"; shift ;;
      --confirm-ssh) harden_confirm_ssh; return $? ;;
      --confirm-firewall) harden_confirm_firewall; return $? ;;
      *) die "harden: opção desconhecida '$1'" ;;
    esac
    shift
  done

  if [[ -n "$only" ]]; then
    local requested known
    known="$(_fix_table | cut -d'|' -f1)"
    for requested in ${only//,/ }; do
      grep -qxF "$requested" <<<"$known" || die "Correção desconhecida: $requested"
    done
  fi

  ensure_dirs
  local harden_lock
  exec {harden_lock}>"$VPS_SEC_STATE/harden.lock"
  flock -n "$harden_lock" || die "Outro hardening está em execução"

  # Descobre o que está falhando rodando o audit em JSON.
  log "Rodando auditoria para identificar correções aplicáveis..."
  # shellcheck source=/dev/null
  . "$VPS_SEC_MODULES/audit/run.sh"
  local audit_json
  audit_json="$( _harden_capture_audit )"
  jq -e '(.findings | type) == "array"' <<<"$audit_json" >/dev/null || die "Auditoria inválida — hardening abortado"

  local failed_ids
  failed_ids="$(jq -r '.findings[] | select(.status=="FAIL" or .status=="WARN") | .id' <<<"$audit_json" 2>/dev/null | sort -u)"

  # Filtro --only.
  if [[ -n "$only" ]]; then
    only="${only//,/ }"
  fi

  if [[ "$dry" != "1" && ( -f "$VPS_SEC_STATE/ssh-harden-pending" || -f "$VPS_SEC_STATE/ufw-harden-pending" ) ]]; then
    die "Há mudança de rede pendente. Confirme SSH/firewall ou aguarde o rollback."
  fi
  [[ "$dry" == "1" ]] || backup_start_session
  local applied=() skipped=() refused=()

  local id class fn desc
  while IFS='|' read -r id class fn desc; do
    [[ -z "$id" ]] && continue
    # Só oferece se o check falhou (ou está na lista --only explícita).
    if [[ -n "$only" ]]; then
      grep -qw "$id" <<<"$only" || continue
    else
      grep -qxF "$id" <<<"$failed_ids" || continue
    fi

    if [[ "$class" == "RISKY" ]]; then
      if [[ "$allow_risky" != "1" && -z "$only" ]]; then
        skipped+=("$id (RISKY — use --allow-risky)")
        continue
      fi
      if [[ "$dry" == "1" ]]; then
        echo "[dry-run] RISKY $id: $desc"; applied+=("$id (dry)"); continue
      fi
      if _harden_confirm_risky "$id" "$desc"; then
        if "$fn"; then applied+=("$id"); else refused+=("$id (erro)"); fi
      else
        refused+=("$id (recusado)")
      fi
    else
      # SAFE
      if [[ "$dry" == "1" ]]; then
        echo "[dry-run] SAFE $id: $desc"; applied+=("$id (dry)"); continue
      fi
      if [[ "$assume_yes" == "1" ]] || _harden_confirm_safe "$id" "$desc"; then
        if "$fn"; then applied+=("$id"); else refused+=("$id (erro)"); fi
      else
        skipped+=("$id (pulado)")
      fi
    fi
  done < <(_fix_table)

  # Atualiza baseline de integridade (mudanças nossas não devem auto-alertar).
  if [[ "$dry" != "1" && -f "$VPS_SEC_PREFIX/lib/baseline.sh" ]]; then
    # shellcheck source=/dev/null
    . "$VPS_SEC_PREFIX/lib/baseline.sh"
    baseline_refresh_integrity 2>/dev/null || true
  fi

  _harden_report applied skipped refused "$dry"
  [[ ${#refused[@]} -eq 0 ]]
}

# Captura o JSON do audit sem que o exit code (2 p/ crítico) mate o harden.
# VPS_SEC_AUDIT_NO_ALERT: este audit é interno (descobrir o que corrigir), então
# não pode disparar audit_finding nem consumir o snapshot de IDs — senão um
# `harden --dry-run` teria efeito colateral externo.
_harden_capture_audit() {
  ( export VPS_SEC_AUDIT_NO_ALERT=1; audit_main --json --quiet ) || true
}

# ── Confirmações ────────────────────────────────────────────────────────────
_harden_confirm_safe() {
  local id="$1" desc="$2"
  [[ -t 0 ]] || return 1
  printf '%sAplicar [%s]%s %s? [s/N] ' "$C_CYAN" "$id" "$C_RESET" "$desc" >&2
  local ans; read -r ans; [[ "$ans" =~ ^[sSyY] ]]
}

_harden_confirm_risky() {
  local id="$1" desc="$2"
  [[ -t 0 ]] || { warn "[$id] RISKY requer terminal interativo — pulando"; return 1; }
  printf '\n%s⚠ MUDANÇA ARRISCADA [%s]%s\n  %s\n' "$C_RED$C_BOLD" "$id" "$C_RESET" "$desc" >&2
  printf '  Isto pode afetar seu acesso ao servidor. Digite %sCONFIRMO%s para prosseguir: ' \
    "$C_BOLD" "$C_RESET" >&2
  local ans; read -r ans; [[ "$ans" == "CONFIRMO" ]]
}

# ── Fixes SAFE ──────────────────────────────────────────────────────────────
# Redes que nunca devem ser banidas: loopback, RFC1918, CGNAT do Tailscale e —
# crucialmente — o IP de onde a sessão SSH atual vem. Sem isto é fácil se
# trancar do lado de fora testando a própria configuração.
_f2b_ignoreip() {
  local base="${F2B_IGNOREIP:-127.0.0.1/8 ::1 100.64.0.0/10}"
  [[ "${F2B_IGNORE_CURRENT_IP:-no}" == yes ]] || { printf '%s' "$base"; return; }
  local here="${SSH_CLIENT:-}"; here="${here%% *}"
  [[ -z "$here" ]] && { here="${SSH_CONNECTION:-}"; here="${here%% *}"; }
  if [[ "$here" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || ( "$here" == *:* && "$here" =~ ^[0-9a-fA-F:]+$ ) ]]; then
    base="$base $here"
  fi
  printf '%s' "$base"
}

fix_fail2ban() {
  backup_fail2ban || return 1
  DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban >/dev/null 2>&1 || return 1
  # GOTCHA: o Ubuntu 24.04 não instala mais o rsyslog, então /var/log/auth.log
  # não existe. Com o backend padrão (auto→file) a jail sshd sobe "ativa" mas
  # lê um arquivo inexistente e nunca bane nada — falha silenciosa, o pior tipo.
  # backend=systemd lê o journald e funciona em 22.04 e 24.04; precisa do
  # binding python3-systemd.
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3-systemd >/dev/null 2>&1 || return 1

  local ignore; ignore="$(_f2b_ignoreip)"
  backup_file /etc/fail2ban/jail.d/vps-sec.conf || return 1
  cat >/etc/fail2ban/jail.d/vps-sec.conf <<EOF || return 1
# Gerado por vps-sec. Editar aqui é seguro (não é sobrescrito sem backup).
[DEFAULT]
backend = systemd
ignoreip = $ignore

[sshd]
enabled = true
backend = systemd
bantime = 1h
findtime = 10m
maxretry = 5
EOF
  systemctl enable fail2ban >/dev/null 2>&1 || return 1
  systemctl restart fail2ban >/dev/null 2>&1 || return 1

  # Validação real: "ativo" não basta — a jail sshd precisa existir e responder.
  local state; state="$(_f2b_verify)"
  case "$state" in
    active)
      backup_record_cmd "instalou e habilitou fail2ban (jail sshd, backend systemd)"
      ok "fail2ban configurado e a jail sshd está ativa (ignoreip: $ignore)"
      baseline_refresh_integrity 2>/dev/null || true
      ;;
    *)
      error "fail2ban foi instalado mas a jail sshd NÃO está funcionando ($state)."
      error "Diagnostique com: fail2ban-client status sshd ; journalctl -u fail2ban -n 30"
      return 1
      ;;
  esac
}

# Espera a jail subir (o fail2ban leva alguns segundos após o restart) e
# devolve o estado final.
_f2b_verify() {
  local i
  for i in 1 2 3 4 5 6; do
    case "$(f2b_state)" in
      active) echo active; return 0 ;;
      absent) echo absent; return 0 ;;
    esac
    sleep 2
  done
  f2b_state
}

fix_unattended() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades >/dev/null 2>&1 || return 1
  backup_file /etc/apt/apt.conf.d/20auto-upgrades || return 1
  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF' || return 1
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  backup_record_cmd "habilitou unattended-upgrades"
  ok "atualizações automáticas de segurança habilitadas"
}

fix_sysctl() {
  backup_sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects \
    net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route \
    net.ipv4.tcp_syncookies net.ipv4.icmp_echo_ignore_broadcasts \
    kernel.kptr_restrict fs.protected_symlinks fs.protected_hardlinks || return 1
  backup_file "$SYSCTL_DROPIN" || return 1
  cat >"$SYSCTL_DROPIN" <<'EOF' || return 1
# vps-sec — endurecimento de rede/kernel (não altera ip_forward por causa do Docker)
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
kernel.kptr_restrict = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
EOF
  sysctl -p "$SYSCTL_DROPIN" >/dev/null 2>&1 || return 1
  backup_record_cmd "aplicou sysctl endurecido"
  ok "parâmetros de kernel aplicados"
}

fix_ssh_dropin() {
  backup_file "$SSH_DROPIN" || return 1
  install -d -m 755 /etc/ssh/sshd_config.d || return 1
  # Merge idempotente: reescreve o bloco básico do drop-in preservando linhas RISKY já presentes.
  {
    echo "# vps-sec — endurecimento leve do SSH (seguro)"
    echo "PermitEmptyPasswords no"
    echo "MaxAuthTries 3"
    echo "LoginGraceTime 30"
    echo "X11Forwarding no"
    # Preserva diretivas RISKY já aplicadas por nós (root/senha), se existirem.
    grep -E '^(PermitRootLogin|PasswordAuthentication|Port) ' "$SSH_DROPIN" 2>/dev/null || true
  } >"$SSH_DROPIN.tmp" || return 1
  mv "$SSH_DROPIN.tmp" "$SSH_DROPIN" || return 1
  if sshd -t 2>/dev/null; then
    if ! systemctl reload "${SSH_UNIT:-ssh}"; then
      _rollback_apply "$BACKUP_SESSION_DIR" || return 1
      return 1
    fi
    backup_record_cmd "endureceu SSH via drop-in (leve)"
    ok "SSH endurecido (mudanças seguras, sessão preservada)"
  else
    error "sshd -t falhou — revertendo drop-in"
    cp -a "$BACKUP_SESSION_DIR/files$SSH_DROPIN" "$SSH_DROPIN" 2>/dev/null || rm -f "$SSH_DROPIN"
    return 1
  fi
}

fix_ssh_key_perms() {
  local user uid home ak
  while IFS=: read -r user _ uid _ _ home _; do
    [[ "$uid" -ge 1000 || "$user" == "root" ]] || continue
    ak="$home/.ssh/authorized_keys"
    [[ -f "$ak" ]] || continue
    backup_metadata "$ak" && backup_metadata "$home/.ssh" || return 1
    chmod 600 "$ak" 2>/dev/null || return 1
    chmod 700 "$home/.ssh" 2>/dev/null || return 1
    # -h: se algo virar symlink entre a checagem e aqui, o dono do ALVO não muda.
    [[ ! -L "$ak" && ! -L "$home/.ssh" ]] || return 1
    chown -h "$user" "$ak" "$home/.ssh" 2>/dev/null || return 1
  done </etc/passwd
  backup_record_cmd "corrigiu permissões de authorized_keys"
  ok "permissões de authorized_keys corrigidas"
}

fix_shadow_perms() {
  backup_file /etc/shadow || return 1
  chown root:shadow /etc/shadow 2>/dev/null || chown root:root /etc/shadow || return 1
  chmod 640 /etc/shadow || return 1
  backup_record_cmd "corrigiu permissões de /etc/shadow"
  ok "/etc/shadow com permissão 640"
}

fix_docker_sock() {
  [[ -S /var/run/docker.sock ]] || return 0
  backup_metadata /var/run/docker.sock || return 1
  chmod 660 /var/run/docker.sock || return 1
  chown root:docker /var/run/docker.sock 2>/dev/null || return 1
  backup_record_cmd "corrigiu permissões do docker.sock"
  ok "docker.sock com permissão 660 root:docker"
}

fix_daemon_json() {
  docker_alive || { error "Docker indisponível — estado Swarm não verificável, configuração preservada"; return 1; }
  local dj=/etc/docker/daemon.json
  install -d -m 755 /etc/docker || return 1
  backup_file "$dj" || return 1
  local base='{}'
  if [[ -f "$dj" ]]; then base="$(cat "$dj")" || return 1; fi
  jq -e 'type == "object"' <<<"$base" >/dev/null || { error "daemon.json não é um objeto válido"; return 1; }
  local driver
  driver="$(jq -r '."log-driver" // "json-file"' <<<"$base")"
  case "$driver" in json-file|local) : ;; *) error "Driver de log $driver exige política própria — preservado"; return 1 ;; esac

  # GOTCHA GRAVE: `live-restore` é INCOMPATÍVEL com o swarm mode — o dockerd
  # recusa iniciar ("live-restore daemon configuration is incompatible with
  # swarm mode"). Como este fix é SAFE (roda com --yes) e termina pedindo um
  # `systemctl restart docker`, aplicá-lo num nó Swarm derrubava o host inteiro
  # e o Docker não voltava. Só habilitamos live-restore fora do Swarm.
  local patch='{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"},"live-restore":true}'
  local note="live-restore habilitado (containers sobrevivem a restart do daemon)"
  if docker_swarm_active; then
    patch='{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}'
    note="nó Swarm detectado: live-restore NÃO aplicado (incompatível — impediria o Docker de iniciar)"
    # Se uma versão anterior do vps-sec já gravou live-restore aqui, remove.
    if grep -q '"live-restore"[[:space:]]*:[[:space:]]*true' "$dj" 2>/dev/null; then
      base="$(jq 'del(."live-restore")' <<<"$base" 2>/dev/null || printf '%s' "$base")"
      note="$note; a chave live-restore preexistente foi REMOVIDA"
    fi
  fi

  patch="$(jq --arg driver "$driver" '."log-driver"=$driver' <<<"$patch")"
  jq ". * $patch" <<<"$base" >"$dj.tmp" 2>/dev/null \
    || { error "daemon.json inválido — abortando"; rm -f "$dj.tmp"; return 1; }
  mv "$dj.tmp" "$dj" || return 1
  log "$note"
  warn "daemon.json atualizado — requer 'systemctl restart docker' para valer"
  backup_record_cmd "ajustou daemon.json ($note; restart do docker pendente)"
  ok "daemon.json atualizado (aplique com: systemctl restart docker)"
}

fix_lock_empty() {
  backup_file /etc/shadow || return 1
  local user
  while IFS=: read -r user pass _; do
    if [[ -z "$pass" ]]; then
      passwd -l "$user" >/dev/null 2>&1 || return 1
      log "conta travada: $user"
    fi
  done </etc/shadow
  backup_record_cmd "travou contas com senha vazia"
  ok "contas com senha vazia travadas"
}

# ── Fixes RISKY (com anti-lockout) ──────────────────────────────────────────
fix_ssh_root()     { _ssh_risky_change "PermitRootLogin" "prohibit-password" "PermitRootLogin=prohibit-password"; }
fix_ssh_password() { _ssh_risky_change "PasswordAuthentication" "no" "PasswordAuthentication=no"; }

# Aplica uma diretiva RISKY no drop-in do SSH com proteção anti-lockout:
# backup → sshd -t → agenda rollback em 5min → reload → instrui a testar.
_ssh_risky_change() {
  local directive="$1" value="$2" label="$3"
  backup_file "$SSH_DROPIN" || return 1
  install -d -m 755 /etc/ssh/sshd_config.d || return 1
  touch "$SSH_DROPIN"
  # Remove a diretiva antiga e adiciona a nova.
  grep -vE "^${directive} " "$SSH_DROPIN" >"$SSH_DROPIN.tmp" 2>/dev/null || true
  echo "$directive $value" >>"$SSH_DROPIN.tmp"
  mv "$SSH_DROPIN.tmp" "$SSH_DROPIN" || return 1

  if ! sshd -t 2>/dev/null; then
    error "sshd -t falhou — revertendo"
    _rollback_apply "$BACKUP_SESSION_DIR"
    return 1
  fi


  # OpenSSH usa o primeiro valor encontrado: sintaxe válida não comprova aplicação.
  local effective effective_config
  if ! effective_config="$(sshd -T 2>/dev/null)"; then
    _rollback_apply "$BACKUP_SESSION_DIR" || return 1
    return 1
  fi
  effective="$(awk -v key="${directive,,}" '$1==key{print $2; exit}' <<<"$effective_config")"
  # OpenSSH normaliza a opção equivalente para "without-password" no dump.
  if [[ "${directive,,}" == permitrootlogin && "$value" == prohibit-password && "$effective" == without-password ]]; then
    effective=prohibit-password
  fi
  if [[ "$effective" != "$value" ]]; then
    error "$directive não ficou efetivo (outra diretiva tem precedência) — revertendo"
    _rollback_apply "$BACKUP_SESSION_DIR" || return 1
    return 1
  fi

  # Agenda rollback automático em 5 min (cancelável por --confirm-ssh).
  echo "$BACKUP_SESSION_DIR" >"$VPS_SEC_STATE/ssh-harden-pending"
  # Uma segunda diretiva da mesma sessão usa o timer já armado.
  if ! systemctl is-active --quiet vps-sec-ssh-rollback.timer 2>/dev/null; then
    if ! systemd-run --collect --unit=vps-sec-ssh-rollback --on-active=5min --timer-property=AccuracySec=1s \
      "$VPS_SEC_PREFIX/bin/vps-sec" _rollback-pending >/dev/null 2>&1; then
      error "Rollback automático indisponível — mudança abortada"
      _rollback_apply "$BACKUP_SESSION_DIR"
      rm -f "$VPS_SEC_STATE/ssh-harden-pending"
      return 1
    fi
  fi
  if ! systemctl reload "${SSH_UNIT:-ssh}" 2>/dev/null; then
    error "Reload SSH falhou — revertendo"
    rollback_pending_ssh
    return 1
  fi
  backup_record_cmd "aplicou $label (aguardando confirmação)"

  printf '\n%s╔══════════════════════════════════════════════════════════════╗%s\n' "$C_YELLOW$C_BOLD" "$C_RESET" >&2
  printf '%s║  MUDANÇA DE SSH APLICADA — TESTE ANTES DE CONFIRMAR           ║%s\n' "$C_YELLOW$C_BOLD" "$C_RESET" >&2
  printf '%s╚══════════════════════════════════════════════════════════════╝%s\n' "$C_YELLOW$C_BOLD" "$C_RESET" >&2
  echo "  Aplicado: $label" >&2
  echo "  1. NÃO feche esta sessão." >&2
  echo "  2. Abra um NOVO terminal e conecte via SSH." >&2
  echo "  3. Se conseguir, rode:  vps-sec harden --confirm-ssh" >&2
  echo "  Sem confirmação em 5 minutos, a mudança é revertida automaticamente." >&2
  ok "$label aplicado (reversão automática armada)"
}

_ensure_ssh_port_allowed() {
  [[ "${HAS_UFW:-0}" == "1" ]] || return 0
  local cfg ports port cur
  cfg="$(sshd -T 2>/dev/null)" || { error "Não foi possível descobrir portas SSH — abortando UFW"; return 1; }
  ports="$(awk 'tolower($1)=="port"{print $2}' <<<"$cfg")"
  [[ -n "$ports" ]] || { error "Nenhuma porta SSH confirmada — abortando UFW"; return 1; }
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    cur="$(awk '{print $4}' <<<"$SSH_CONNECTION")"
    ports+=$'\n'"$cur"
  fi
  while IFS= read -r port; do
    [[ "$port" =~ ^[0-9]+$ && "$port" -gt 0 && "$port" -le 65535 ]] || return 1
    ufw allow "$port/tcp" >/dev/null 2>&1 || return 1
  done <<<"$ports"
  log "Portas SSH confirmadas e liberadas no UFW"
}

# Proteção armada antes de tocar em regras/políticas.
_ufw_prepare() {
  backup_ufw || return 1
  local pending="$VPS_SEC_STATE/ufw-harden-pending"
  printf '%s\n' "$BACKUP_SESSION_DIR" >"$pending" || return 1
  if ! systemctl is-active --quiet vps-sec-ufw-rollback.timer; then
    if ! systemd-run --collect --unit=vps-sec-ufw-rollback --on-active=5min --timer-property=AccuracySec=1s \
      "$VPS_SEC_PREFIX/bin/vps-sec" _rollback-ufw-pending; then
      rm -f "$pending"
      error "Não foi possível armar rollback do firewall — abortando"
      return 1
    fi
  fi
}

fix_ufw_enable() {
  if [[ "${HAS_UFW:-0}" != "1" ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y ufw >/dev/null 2>&1 || return 1
    HAS_UFW=1
  fi
  _ufw_prepare || return 1
  if ! _ensure_ssh_port_allowed || ! ufw --force enable; then
    rollback_pending_ufw || return 1
    return 1
  fi
  touch "$VPS_SEC_STATE/baseline/ufw-was-active"
  backup_record_cmd "habilitou UFW (confirmação pendente, rollback em 5 min)"
  warn "Teste uma NOVA conexão SSH e rode: vps-sec harden --confirm-firewall (prazo: 5 minutos)"
}

fix_ufw_default() {
  _ufw_prepare || return 1
  if ! _ensure_ssh_port_allowed || ! ufw default deny incoming || ! ufw default allow outgoing; then
    rollback_pending_ufw || return 1
    return 1
  fi
  backup_record_cmd "default deny incoming / allow outgoing (confirmação pendente)"
  warn "Teste uma NOVA conexão SSH e rode: vps-sec harden --confirm-firewall (prazo: 5 minutos)"
}

harden_confirm_firewall() {
  local pending="$VPS_SEC_STATE/ufw-harden-pending"
  [[ -f "$pending" ]] || { log "Nenhuma mudança de firewall pendente"; return 0; }
  systemctl stop vps-sec-ufw-rollback.timer || return 1
  if systemctl is-active --quiet vps-sec-ufw-rollback.service; then
    error "Rollback do firewall já está em execução"; return 1
  fi
  rm -f "$pending"
  ok "Mudança de firewall confirmada"
}

# ── Confirmação de SSH (cancela o rollback pendente) ────────────────────────
harden_confirm_ssh() {
  local pending="$VPS_SEC_STATE/ssh-harden-pending"
  if [[ ! -f "$pending" ]]; then
    warn "Nenhuma mudança de SSH pendente de confirmação."
    return 0
  fi
  systemctl stop vps-sec-ssh-rollback.timer 2>/dev/null || return 1
  if systemctl is-active --quiet vps-sec-ssh-rollback.service; then
    error "Rollback SSH já está em execução"; return 1
  fi
  systemctl reset-failed vps-sec-ssh-rollback.service 2>/dev/null || true
  rm -f "$pending"
  ok "Mudança de SSH confirmada. Reversão automática cancelada."
}

# ── Relatório final + alerta ────────────────────────────────────────────────
_harden_report() {
  local -n _ap="$1" _sk="$2" _rf="$3"; local dry="$4"
  echo >&2
  printf '%s── Resumo do harden%s ──%s\n' "$C_BOLD" "$([[ "$dry" == 1 ]] && echo ' (dry-run)')" "$C_RESET" >&2
  printf '  aplicados: %d   pulados: %d   recusados/erro: %d\n' \
    "${#_ap[@]}" "${#_sk[@]}" "${#_rf[@]}" >&2
  [[ ${#_ap[@]} -gt 0 ]] && printf '  %s✓%s %s\n' "$C_GREEN" "$C_RESET" "${_ap[*]}" >&2
  [[ ${#_sk[@]} -gt 0 ]] && printf '  %s•%s %s\n' "$C_DIM" "$C_RESET" "${_sk[*]}" >&2
  [[ ${#_rf[@]} -gt 0 ]] && printf '  %s✗%s %s\n' "$C_RED" "$C_RESET" "${_rf[*]}" >&2

  if [[ "$dry" != "1" && ${#_ap[@]} -gt 0 && -f "$VPS_SEC_PREFIX/lib/alert.sh" ]]; then
    # shellcheck source=/dev/null
    . "$VPS_SEC_PREFIX/lib/alert.sh"
    local details; details="$(jq -n --arg a "${_ap[*]}" \
      '{applied:($a|split(" ")|map(select(length>0)))}')"
    alert_send "harden_applied" "info" "$details" "" "harden_applied" 2>/dev/null || true
  fi
}
