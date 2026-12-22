#!/usr/bin/env bash
# modules/audit/30-firewall.sh — firewall (UFW / nftables / iptables).

# Portas de administração/serviços que não deveriam estar abertas ao mundo.
_ADMIN_PORTS="3306 5432 6379 27017 9200 5984 11211 2375 2376 8080 3000 9000 8443 15672"

audit_firewall() {
  if [[ "${HAS_UFW:-0}" == "1" ]]; then
    local status
    if ! status="$(LC_ALL=C ufw status verbose 2>/dev/null)"; then
      report_skip "FW-000" "Estado do firewall não verificável (consulta UFW falhou)"
      return 0
    fi
    if grep -qi 'Status: active' <<<"$status"; then
      report_pass "FW-001" "critical" "UFW ativo"

      # FW-002: política default de entrada.
      if grep -qiE '(deny|reject) \(incoming\)' <<<"$status"; then
        report_pass "FW-002" "high" "UFW nega conexões de entrada por padrão"
      else
        report_fail "FW-002" "high" "UFW não bloqueia entrada por padrão" \
          "Default incoming deveria ser 'deny' ou 'reject'" "FW-002"
      fi

      # FW-003: portas de admin liberadas para Anywhere.
      local exposed=""
      local p
      for p in $_ADMIN_PORTS; do
        if grep -qE "^${p}[/ ].*(ALLOW).*(Anywhere)" <<<"$status"; then
          exposed+="$p "
        fi
      done
      if [[ -n "$exposed" ]]; then
        report_fail "FW-003" "medium" "Porta(s) sensível liberada para qualquer origem" \
          "UFW permite de Anywhere: $exposed"
      else
        report_pass "FW-003" "medium" "Nenhuma porta sensível aberta a Anywhere no UFW"
      fi
    else
      _audit_firewall_fallback
    fi
  else
    _audit_firewall_fallback
  fi
}

_audit_firewall_fallback() {
  # UFW não é o único firewall: estar instalado/inativo não invalida regras nativas.
  local has_rules=0
  if has_cmd nft && nft -j list ruleset 2>/dev/null | jq -e \
    'any(.nftables[]?.chain; .hook == "input" and .policy == "drop")' >/dev/null; then
    has_rules=1
  elif has_cmd iptables && iptables -S 2>/dev/null | grep -E '^-P INPUT DROP' >/dev/null; then
    has_rules=1
  fi
  if [[ "$has_rules" == 1 ]]; then
    report_pass "FW-001" "critical" "Política DROP de entrada detectada em nftables/iptables"
  else
    report_fail "FW-001" "critical" "Nenhuma política restritiva de entrada detectada" \
      "UFW ausente/inativo e sem política INPUT DROP identificada; confira também o firewall do provedor" "FW-001"
  fi
}
