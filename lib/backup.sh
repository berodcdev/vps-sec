#!/usr/bin/env bash
# lib/backup.sh — backup, manifest e rollback para o módulo harden.
# Carregado via `source`. Depende de common.sh e jq.

# Inicia um novo conjunto de backup para uma sessão de harden.
# Popula BACKUP_SESSION_DIR e cria o manifest vazio.
backup_start_session() {
  ensure_dirs
  BACKUP_SESSION_DIR="$(mktemp -d "$VPS_SEC_BACKUP_DIR/$(now_ts)-XXXXXX")"
  install -d -m 700 "$BACKUP_SESSION_DIR"
  BACKUP_MANIFEST="$BACKUP_SESSION_DIR/manifest.json"
  jq -n --arg ts "$(now_utc)" --arg host "${NODE_NAME:-$(hostname)}" \
    '{timestamp:$ts, hostname:$host, files:[], commands:[]}' \
    >"$BACKUP_MANIFEST"
  _backup_retention
}

# Faz backup de um arquivo, espelhando o caminho absoluto dentro da sessão.
# backup_file <path>
backup_file() {
  local path="$1"
  [[ -n "${BACKUP_SESSION_DIR:-}" ]] || die "backup: sessão não iniciada"
  # Preserve o estado ANTERIOR à sessão, mesmo se vários fixes tocam o arquivo.
  jq -e --arg p "$path" 'any(.files[]; .path == $p)' "$BACKUP_MANIFEST" >/dev/null && return 0
  local dest="$BACKUP_SESSION_DIR/files$path"
  install -d -m 700 "$(dirname "$dest")"
  local sha="ausente"
  if [[ -f "$path" ]]; then
    cp -a "$path" "$dest" || return 1
    sha="$(sha256sum "$path" | awk '{print $1}')"
  else
    # Marca que o arquivo não existia (rollback = remover).
    : >"$dest.ABSENT" || return 1
  fi
  # Registra no manifest.
  local tmp; tmp="$(mktemp)"
  jq --arg p "$path" --arg s "$sha" \
    '.files += [{path:$p, sha256_before:$s}]' "$BACKUP_MANIFEST" >"$tmp" \
    && mv "$tmp" "$BACKUP_MANIFEST"
}

# Salva configuração e estado do UFW antes da primeira mudança da sessão.
backup_ufw() {
  jq -e 'has("ufw")' "$BACKUP_MANIFEST" >/dev/null && return 0
  local status active path tmp
  status="$(LC_ALL=C ufw status 2>/dev/null)" || return 1
  case "$status" in
    'Status: active'*) active=true ;;
    'Status: inactive'*) active=false ;;
    *) error "Estado UFW desconhecido — abortando"; return 1 ;;
  esac
  for path in /etc/default/ufw /etc/ufw/ufw.conf /etc/ufw/user.rules \
    /etc/ufw/user6.rules /etc/ufw/before.rules /etc/ufw/before6.rules \
    /etc/ufw/after.rules /etc/ufw/after6.rules /etc/ufw/sysctl.conf; do
    backup_file "$path" || return 1
  done
  tmp="$(mktemp "$BACKUP_SESSION_DIR/.manifest.XXXXXX")" || return 1
  if ! jq --argjson active "$active" '.ufw = {active:$active}' "$BACKUP_MANIFEST" >"$tmp"; then
    rm -f "$tmp"; return 1
  fi
  mv "$tmp" "$BACKUP_MANIFEST"
}

# Metadados sem copiar diretórios ou conteúdo de sockets. Identidade impede
# aplicar permissões antigas a um objeto que foi substituído após o hardening.
backup_metadata() {
  local path="$1" mode uid gid identity tmp
  [[ ! -L "$path" ]] || { error "Recusando metadados de symlink: $path"; return 1; }
  jq -e --arg p "$path" 'any(.metadata[]?; .path == $p)' "$BACKUP_MANIFEST" >/dev/null && return 0
  read -r mode uid gid identity < <(stat -c '%a %u %g %d:%i' "$path")
  [[ -n "$identity" ]] || return 1
  tmp="$(mktemp "$BACKUP_SESSION_DIR/.manifest.XXXXXX")" || return 1
  jq --arg p "$path" --arg m "$mode" --arg u "$uid" --arg g "$gid" --arg i "$identity" \
    '.metadata += [{path:$p,mode:$m,uid:$u,gid:$g,identity:$i}]' "$BACKUP_MANIFEST" >"$tmp" \
    && mv "$tmp" "$BACKUP_MANIFEST"
}

backup_sysctl() {
  local key value tmp
  for key in "$@"; do
    jq -e --arg k "$key" '.sysctl | has($k)' "$BACKUP_MANIFEST" >/dev/null 2>&1 && continue
    value="$(sysctl -n "$key")" || return 1
    tmp="$(mktemp "$BACKUP_SESSION_DIR/.manifest.XXXXXX")" || return 1
    jq --arg k "$key" --arg v "$value" '.sysctl[$k]=$v' "$BACKUP_MANIFEST" >"$tmp" \
      && mv "$tmp" "$BACKUP_MANIFEST" || return 1
  done
}

backup_fail2ban() {
  jq -e 'has("fail2ban")' "$BACKUP_MANIFEST" >/dev/null && return 0
  local active=false enabled tmp
  if systemctl is-active --quiet fail2ban; then active=true; fi
  enabled="$(systemctl is-enabled fail2ban 2>/dev/null)" || true
  case "$enabled" in enabled|disabled|static|masked|indirect|enabled-runtime|masked-runtime) : ;; *) enabled=absent ;; esac
  tmp="$(mktemp "$BACKUP_SESSION_DIR/.manifest.XXXXXX")" || return 1
  jq --argjson a "$active" --arg e "$enabled" '.fail2ban={active:$a,enabled:$e}' "$BACKUP_MANIFEST" >"$tmp" \
    && mv "$tmp" "$BACKUP_MANIFEST"
}

_rollback_runtime() {
  local manifest="$1" failed=0 key value row path mode uid gid identity enabled
  while IFS=$'\t' read -r key value; do
    [[ -n "$key" ]] || continue
    sysctl -w "$key=$value" >/dev/null || failed=1
  done < <(jq -r '.sysctl // {} | to_entries[] | [.key,.value] | @tsv' "$manifest")
  while IFS= read -r row; do
    path="$(jq -r '.path' <<<"$row")"
    mode="$(jq -r '.mode' <<<"$row")"; uid="$(jq -r '.uid' <<<"$row")"
    gid="$(jq -r '.gid' <<<"$row")"; identity="$(jq -r '.identity' <<<"$row")"
    if [[ -L "$path" || "$(stat -c '%d:%i' "$path" 2>/dev/null)" != "$identity" ]]; then
      error "Objeto substituído/ausente — metadados preservados: $path"; failed=1; continue
    fi
    chown "$uid:$gid" "$path" && chmod "$mode" "$path" || failed=1
  done < <(jq -c '.metadata[]?' "$manifest")
  if jq -e 'has("fail2ban")' "$manifest" >/dev/null; then
    enabled="$(jq -r '.fail2ban.enabled' "$manifest")"
    systemctl unmask fail2ban >/dev/null 2>&1 || failed=1
    case "$enabled" in
      enabled) systemctl enable fail2ban >/dev/null 2>&1 || failed=1 ;;
      enabled-runtime) systemctl enable --runtime fail2ban >/dev/null 2>&1 || failed=1 ;;
      *) systemctl disable fail2ban >/dev/null 2>&1 || failed=1 ;;
    esac
    if jq -e '.fail2ban.active' "$manifest" >/dev/null; then
      # reload relê a configuração restaurada preservando bans ainda vigentes.
      if systemctl is-active --quiet fail2ban; then fail2ban-client reload >/dev/null || failed=1
      else systemctl start fail2ban || failed=1; fi
    else systemctl stop fail2ban || failed=1; fi
    case "$enabled" in
      masked) systemctl mask fail2ban >/dev/null 2>&1 || failed=1 ;;
      masked-runtime) systemctl mask --runtime fail2ban >/dev/null 2>&1 || failed=1 ;;
    esac
  fi
  (( failed == 0 ))
}

# Registra um comando aplicado (para o relatório/rollback informativo).
backup_record_cmd() {
  local desc="$1"
  [[ -n "${BACKUP_MANIFEST:-}" ]] || return 0
  local tmp; tmp="$(mktemp)"
  jq --arg c "$desc" '.commands += [$c]' "$BACKUP_MANIFEST" >"$tmp" \
    && mv "$tmp" "$BACKUP_MANIFEST"
}

# Retenção: mantém os 20 backups mais recentes.
_backup_retention() {
  local dirs; mapfile -t dirs < <(find "$VPS_SEC_BACKUP_DIR" -maxdepth 1 -mindepth 1 -type d -printf '%T@ %p\n' 2>/dev/null | sort -n | cut -d' ' -f2-)
  local excess=$(( ${#dirs[@]} - 20 ))
  local i
  for (( i=0; i<excess; i++ )); do
    rm -rf "${dirs[$i]}"
  done
}

# ── Rollback ────────────────────────────────────────────────────────────────
rollback_main() {
  local target="${1:-last}"
  case "$target" in
    --list|list)
      echo "Backups disponíveis:"
      find "$VPS_SEC_BACKUP_DIR" -maxdepth 1 -mindepth 1 -type d 2>/dev/null \
        | sort -r | while read -r d; do
          local ts; ts="$(jq -r '.timestamp' "$d/manifest.json" 2>/dev/null || echo '?')"
          local n; n="$(jq -r '.files | length' "$d/manifest.json" 2>/dev/null || echo 0)"
          printf '  %s  (%s arquivos)  %s\n' "$(basename "$d")" "$n" "$ts"
        done
      return 0
      ;;
    last)
      target="$(find "$VPS_SEC_BACKUP_DIR" -maxdepth 1 -mindepth 1 -type d -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-)"
      [[ -n "$target" ]] || die "Nenhum backup encontrado"
      ;;
    *)
      [[ "$target" != */* && "$target" != . && "$target" != .. ]] || die "Identificador de backup inválido"
      target="$VPS_SEC_BACKUP_DIR/$target"
      ;;
  esac
  _rollback_apply "$target"
}

_rollback_apply() {
  flock -w 30 8 || { error "Outro rollback está em execução"; return 1; }
  local dir="$1" failed=0 ssh_changed=0
  [[ -d "$dir" && -f "$dir/manifest.json" ]] || { error "Backup inválido: $dir"; return 1; }
  jq -e '.files | type == "array"' "$dir/manifest.json" >/dev/null || return 1
  warn "Restaurando backup: $(basename "$dir")"

  local path src
  while IFS= read -r path; do
    src="$dir/files$path"
    [[ "$path" != /etc/ssh/* ]] || ssh_changed=1
    if [[ -f "$src.ABSENT" ]]; then
      if rm -f "$path"; then log "removido (não existia antes): $path"; else failed=1; fi
    elif [[ -f "$src" ]]; then
      if mkdir -p "$(dirname "$path")" && cp -a "$src" "$path"; then
        log "restaurado: $path"
      else failed=1; fi
    else
      error "Arquivo de backup ausente: $path"; failed=1
    fi
  done < <(jq -r '.files[].path' "$dir/manifest.json")

  # Não aplique regras ou recarregue SSH a partir de um restauro incompleto.
  if (( failed )); then error "Rollback incompleto — snapshot preservado para nova tentativa"; return 1; fi
  if jq -e 'has("ufw")' "$dir/manifest.json" >/dev/null; then
    if jq -e '.ufw.active' "$dir/manifest.json" >/dev/null; then
      LC_ALL=C ufw --force enable >/dev/null 2>&1 || failed=1
    else
      LC_ALL=C ufw --force disable >/dev/null 2>&1 || failed=1
    fi
    # O monitor precisa acompanhar também a reversão ativa → inativa.
    if (( failed == 0 )); then
      if jq -e '.ufw.active' "$dir/manifest.json" >/dev/null; then
        touch "$VPS_SEC_STATE/baseline/ufw-was-active"
      else rm -f "$VPS_SEC_STATE/baseline/ufw-was-active"; fi
    fi
  fi
  _rollback_runtime "$dir/manifest.json" || failed=1
  if (( ssh_changed )); then
    if ! sshd -t || ! systemctl reload "${SSH_UNIT:-ssh}"; then failed=1; fi
  fi
  if (( failed )); then error "Rollback não aplicado ao serviço — confirmação pendente preservada"; return 1; fi
  # Um rollback manual também desarma os timers que apontam para esta sessão.
  local kind pending
  for kind in ssh ufw; do
    pending="$VPS_SEC_STATE/$kind-harden-pending"
    if [[ -f "$pending" && "$(cat "$pending")" == "$dir" ]]; then
      systemctl stop "vps-sec-$kind-rollback.timer" || return 1
      rm -f "$pending"
    fi
  done
  ok "Rollback concluído a partir de $(basename "$dir")."
} 8>"$VPS_SEC_STATE/rollback.lock"

# ── Rollback automático de SSH (chamado pelo timer transiente) ─────────────
# Restaura o último backup marcado como "pendente de confirmação" e alerta.
rollback_pending_ssh() {
  local pending="$VPS_SEC_STATE/ssh-harden-pending"
  [[ -f "$pending" ]] || { log "sem harden de SSH pendente — nada a reverter"; return 0; }
  local dir; dir="$(cat "$pending")"
  warn "Confirmação de SSH não recebida em tempo — revertendo automaticamente"
  _rollback_apply "$dir" || return 1
  rm -f "$pending"

  _rollback_notify ssh "$dir"

}

# Chamado pelo timer de proteção do firewall.
rollback_pending_ufw() {
  local pending="$VPS_SEC_STATE/ufw-harden-pending" dir
  [[ -f "$pending" ]] || return 0
  dir="$(cat "$pending")"
  _rollback_apply "$dir" || return 1
  rm -f "$pending"
  _rollback_notify ufw "$dir"
}

_rollback_notify() {
  local component="$1" dir="$2"
  alert_channels_configured && [[ -f "$VPS_SEC_PREFIX/lib/alert.sh" ]] || return 0
  . "$VPS_SEC_PREFIX/lib/alert.sh"
  alert_send "harden_rollback" "high" \
    "$(jq -n --arg d "$(basename "$dir")" --arg c "$component" \
      '{backup:$d, component:$c, reason:"Confirmação de rede não recebida em 5 min"}')" \
    "Configuração e acesso revertidos por falta de confirmação" "harden_rollback:$component" 2>/dev/null || true
}
