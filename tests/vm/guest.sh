#!/usr/bin/env bash
# Homologação destrutiva APENAS na VM descartável criada por run.py.
set -euo pipefail
[[ -f /etc/vps-sec-test-vm ]] || { echo 'VM de teste não identificada' >&2; exit 77; }
case "$(systemd-detect-virt)" in qemu|kvm) : ;; *) exit 77 ;; esac
# Type=simple fica ativo antes de o Bash terminar a inicialização dos workers.
wait_monitor_child() {
  # Só workers: um filho bash que persiste entre duas amostras. Subshells
  # transitórios de $(...) também são filhos bash do processo principal, e
  # matar um deles não testa a supervisão.
  local main="$1" first second i
  for ((i=0; i<60; i++)); do
    first="$(pgrep -P "$main" -x bash | sort || true)"
    sleep 3
    second="$(pgrep -P "$main" -x bash | sort || true)"
    stable="$(comm -12 <(printf '%s\n' "$first") <(printf '%s\n' "$second") | sed '/^$/d')"
    if [[ "$(wc -l <<<"$stable")" -ge 3 ]]; then
      printf '%s\n' "$stable" | sed -n '1p'
      return 0
    fi
  done
  echo 'Workers do monitor não iniciaram em 3 minutos' >&2
  return 1
}

export VPS_SEC_PREFIX=/opt/vps-sec
ROOT=/home/ubuntu/vps-sec-src
stage="${1:?prepare|confirm|expire|verify|upgrade|safe|compose|swarm|detect}"
vm_failure() {
  local rc="$1" line="$2"
  echo "FALHA VM: stage=$stage linha=$line rc=$rc" >&2
  systemctl --no-pager -l status vps-sec-ssh-rollback.service vps-sec-ufw-rollback.service vps-sec-monitor.service >&2 || true
  journalctl --no-pager -u vps-sec-ssh-rollback.service -u vps-sec-ufw-rollback.service -n 80 >&2 || true
  exit "$rc"
}
trap 'vm_failure "$?" "$LINENO"' ERR
if [[ "$stage" == prepare || "$stage" == bootstrap ]]; then
  export DEBIAN_FRONTEND=noninteractive
  cloud-init status --wait || [[ $? == 2 ]]
  apt-get update -qq
  apt-get install -y -qq ufw jq curl python3 openssh-server
  cat >/usr/local/lib/vps-sec-test-webhook.py <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import json
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Ping de heartbeat externo (HEARTBEAT_URL).
        with Path('/var/log/vps-sec-test-webhook.jsonl').open('a') as f:
            f.write(json.dumps({'_path': self.path, '_method': 'GET'}) + '\n')
        self.send_response(200)
        self.end_headers()
    def do_POST(self):
        raw = self.rfile.read(int(self.headers['Content-Length']))
        data = json.loads(raw)
        data['_path'] = self.path
        # Guarda corpo cru e cabeçalhos de assinatura para conferir o HMAC.
        data['_raw'] = raw.decode('utf-8')
        data['_ts'] = self.headers.get('X-VpsSec-Timestamp')
        data['_sig'] = self.headers.get('X-VpsSec-Signature')
        with Path('/var/log/vps-sec-test-webhook.jsonl').open('a') as f:
            f.write(json.dumps(data) + '\n')
        self.send_response(204)
        self.end_headers()
    def log_message(self, *a):
        pass
HTTPServer(('127.0.0.1', 18080), Handler).serve_forever()
PY
  if ! systemctl is-active --quiet vps-sec-test-webhook; then
    systemd-run --unit=vps-sec-test-webhook /usr/bin/python3 /usr/local/lib/vps-sec-test-webhook.py
  fi
  bash "$ROOT/install.sh" --webhook-url http://127.0.0.1:18080/
  systemctl disable --now vps-sec-update.timer vps-sec-audit.timer vps-sec-digest.timer
  systemctl is-active --quiet vps-sec-monitor
  vps-sec test-webhook
  echo 'ok VM: instalação + monitor + webhook reais'
fi
. /opt/vps-sec/lib/common.sh
# O wrapper docker() (prazo de DOCKER_TIMEOUT) é do agente; os comandos do
# próprio roteiro (pull/compose sob emulação lenta) usam o binário real.
unset -f docker
config_defaults
load_config
detect_system
. /opt/vps-sec/lib/backup.sh
. /opt/vps-sec/modules/harden/fixes.sh
ensure_dirs
case "$stage" in
  bootstrap) echo "ok VM: bootstrap para homologação Docker" ;;
  upgrade)
    # O mesmo instalador deve preservar baseline/config e reiniciar código novo.
    systemctl stop vps-sec-monitor
    printf '\nMONITOR_AUTOLEARN="no"\n' >>/etc/vps-sec/config
    printf 'tcp *:65534\n' >>/var/lib/vps-sec/baseline/ports.txt
    previous="$(readlink -f /opt/vps-sec)"
    cp -a "$ROOT" /home/ubuntu/vps-sec-bad
    printf '\nreturn 1\n' >>/home/ubuntu/vps-sec-bad/modules/monitor/run.sh
    if bash /home/ubuntu/vps-sec-bad/install.sh; then echo 'Release defeituosa foi aceita' >&2; exit 1; fi
    [[ "$(readlink -f /opt/vps-sec)" == "$previous" ]]
    # O monitor estava parado antes da tentativa e deve continuar assim.
    ! systemctl is-active --quiet vps-sec-monitor
    grep -q 'MONITOR_AUTOLEARN="no"' /etc/vps-sec/config
    rm -rf /home/ubuntu/vps-sec-bad
    bash "$ROOT/install.sh"
    [[ "$(readlink -f /opt/vps-sec)" != "$previous" && -d "$previous" ]]
    systemctl disable --now vps-sec-update.timer vps-sec-audit.timer vps-sec-digest.timer
    grep -qF 'tcp *:65534' /var/lib/vps-sec/baseline/ports.txt
    grep -qF 'http://127.0.0.1:18080/' /etc/vps-sec/config
    sed -i 's/^MONITOR_AUTOLEARN=.*/MONITOR_AUTOLEARN="yes"/' /etc/vps-sec/config
    vps-sec baseline update
    systemctl restart vps-sec-monitor
    main_pid="$(systemctl show -p MainPID --value vps-sec-monitor)"
    child="$(wait_monitor_child "$main_pid")"
    kill "$child"
    # Espera limitada (TCG sem KVM é lento): o supervisor precisa reerguer.
    for ((i=0; i<60; i++)); do
      new_pid="$(systemctl show -p MainPID --value vps-sec-monitor)"
      [[ "$new_pid" != "$main_pid" && "$new_pid" != 0 ]] && systemctl is-active --quiet vps-sec-monitor && break
      sleep 1
    done
    systemctl is-active --quiet vps-sec-monitor
    [[ "$(systemctl show -p MainPID --value vps-sec-monitor)" != "$main_pid" ]]
    systemctl start vps-sec-audit.service || { journalctl --no-pager -u vps-sec-audit.service -n 40 >&2; exit 1; }
    [[ "$(systemctl show -p Result --value vps-sec-audit.service)" == success ]]
    logrotate --debug /etc/logrotate.d/vps-sec
    echo 'ok VM: upgrade preserva baseline/config, worker supervisionado e auditoria agendada saudável'
    ;;
  safe)
    # Compare os nove valores reais antes/depois, sem depender dos defaults.
    sysctl -w kernel.kptr_restrict=0
    backup_start_session
    fix_sysctl
    [[ "$(sysctl -n kernel.kptr_restrict)" == 1 ]]
    _rollback_apply "$BACKUP_SESSION_DIR"
    while IFS=$'\t' read -r key value; do
      [[ "$(sysctl -n "$key")" == "$value" ]]
    done < <(jq -r '.sysctl | to_entries[] | [.key,.value] | @tsv' "$BACKUP_MANIFEST")
    chmod 750 /home/ubuntu/.ssh
    chmod 640 /home/ubuntu/.ssh/authorized_keys
    backup_start_session
    fix_ssh_key_perms
    [[ "$(stat -c %a /home/ubuntu/.ssh/authorized_keys)" == 600 ]]
    _rollback_apply "$BACKUP_SESSION_DIR"
    [[ "$(stat -c %a /home/ubuntu/.ssh)" == 750 ]]
    [[ "$(stat -c %a /home/ubuntu/.ssh/authorized_keys)" == 640 ]]
    chmod 700 /home/ubuntu/.ssh; chmod 600 /home/ubuntu/.ssh/authorized_keys
    backup_start_session
    fix_fail2ban
    systemctl is-active --quiet fail2ban
    _rollback_apply "$BACKUP_SESSION_DIR"
    ! systemctl is-active --quiet fail2ban
    ! systemctl is-enabled --quiet fail2ban
    [[ ! -e /etc/fail2ban/jail.d/vps-sec.conf ]]
    # Exercite também um serviço previamente ativo, sua jail e seus bans.
    printf '[sshd]\nenabled=true\nbackend=systemd\nmaxretry=11\n' >/etc/fail2ban/jail.d/vps-sec.conf
    systemctl enable --now fail2ban
    [[ "$(_f2b_verify)" == active ]]
    fail2ban-client set sshd banip 203.0.113.10
    backup_start_session
    fix_fail2ban
    _rollback_apply "$BACKUP_SESSION_DIR"
    systemctl is-active --quiet fail2ban
    systemctl is-enabled --quiet fail2ban
    [[ "$(fail2ban-client get sshd maxretry)" == 11 ]]
    fail2ban-client get sshd banip | grep -q '203.0.113.10'
    fail2ban-client set sshd unbanip 203.0.113.10
    systemctl disable --now fail2ban
    echo 'ok VM: nove sysctls, metadados SSH, serviço/jail e ban fail2ban restaurados'
    ;;
  detect)
    # Monitor CONFINADO pelo systemd real: precisa continuar enxergando UFW,
    # Docker, sockets, homes e /etc, e entregar com HMAC e heartbeat.
    log=/var/log/vps-sec-test-webhook.jsonl
    # Reinicia o receptor para gravar cabeçalhos (versão nova do script).
    systemctl stop vps-sec-test-webhook 2>/dev/null || true
    systemctl reset-failed vps-sec-test-webhook 2>/dev/null || true
    systemd-run --unit=vps-sec-test-webhook /usr/bin/python3 /usr/local/lib/vps-sec-test-webhook.py
    sleep 1
    secret="$(openssl rand -hex 32)"
    cp /etc/vps-sec/config /root/config.before-detect
    sed -i '/^WEBHOOK_SECRET=/d; /^SCAN_INTERVAL=/d; /^HEARTBEAT_INTERVAL=/d' /etc/vps-sec/config
    sed -i '/^TELEGRAM_/d; /^HEARTBEAT_URL=/d' /etc/vps-sec/config
    printf 'WEBHOOK_SECRET="%s"\nSCAN_INTERVAL=10\nHEARTBEAT_INTERVAL=30\n' "$secret" >>/etc/vps-sec/config
    # Telegram e heartbeat externo de verdade (curl confinado pelo systemd),
    # com a Bot API simulada pelo receptor local.
    printf 'TELEGRAM_BOT_TOKEN="123456789:AAtestTokenForVmHomologation_000"\nTELEGRAM_CHAT_ID="42"\nHEARTBEAT_URL="http://127.0.0.1:18080/hc/ping"\n' >>/etc/vps-sec/config
    install -d /etc/systemd/system/vps-sec-monitor.service.d
    printf '[Service]\nEnvironment=VPS_SEC_TELEGRAM_API=http://127.0.0.1:18080\n' >/etc/systemd/system/vps-sec-monitor.service.d/tg-test.conf
    systemctl daemon-reload
    vps-sec baseline update >/dev/null
    # O processo antigo (ainda sem o segredo) avisa a própria parada sem
    # assinatura; só o que vem depois do reinício conta.
    systemctl restart vps-sec-monitor
    sleep 3
    : >"$log"
    wait_event() { # <filtro jq> <segundos>
      local i
      for ((i=0; i<$2; i++)); do
        if jq -e -s "map(select($1)) | length > 0" "$log" >/dev/null 2>&1; then return 0; fi
        sleep 1
      done
      echo "evento não chegou em $2s: $1" >&2; tail -n 5 "$log" >&2; return 1
    }
    wait_event '.event_type=="heartbeat"' 90
    # Toda entrega veio assinada e a assinatura confere.
    jq -c 'select(._sig != null) | [._ts, ._sig, ._raw]' "$log" | while IFS= read -r row; do
      ts="$(jq -r '.[0]' <<<"$row")"; sig="$(jq -r '.[1]' <<<"$row")"; raw="$(jq -r '.[2]' <<<"$row")"
      want="$(printf '%s.%s' "$ts" "$raw" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$secret" | awk '{print $NF}')"
      [[ "$sig" == "sha256=$want" ]] || { echo "HMAC não confere" >&2; exit 1; }
    done
    [[ "$(jq -s 'map(select(._sig == null and ._method != "GET" and (._path|startswith("/bot")|not))) | length' "$log")" == 0 ]]
    wait_event '._method=="GET" and ._path=="/hc/ping"' 60
    echo 'ok VM: heartbeat (webhook e ping externo) e HMAC conferidos'

    id vpsdetect >/dev/null 2>&1 || useradd -m vpsdetect
    usermod -aG sudo vpsdetect
    wait_event '.event_type=="user_group_added" and .severity=="critical" and .details.user=="vpsdetect"' 60
    wait_event '(._path|test("^/bot123456789:[^/]+/sendMessage$")) and .chat_id=="42" and .parse_mode=="HTML" and .disable_notification==false and (.text|test("Usuário adicionado a grupo")) and (.text|test("vpsdetect"))' 60
    echo 'ok VM: mesmo alerta entregue ao Telegram, tocando (critical)'
    gpasswd -d vpsdetect sudo >/dev/null
    chmod 666 /etc/security/limits.conf
    wait_event '.event_type=="file_permissions" and .severity=="critical"' 60
    chmod 644 /etc/security/limits.conf
    python3 -m http.server 18999 --bind 0.0.0.0 >/dev/null 2>&1 & srv=$!
    wait_event '.event_type=="new_listening_port" and (.details.listener|test(":18999")) and .details.process=="python3"' 90
    kill "$srv"
    docker run -d --name vpsdetect nginx:alpine >/dev/null
    wait_event '.event_type=="new_docker_container" and .details.service=="vpsdetect"' 60
    docker rm -f vpsdetect >/dev/null
    ufw disable >/dev/null
    wait_event '.event_type=="ufw_disabled"' 60
    ufw --force enable >/dev/null
    echo '# adulteração de teste' >>/opt/vps-sec/lib/report.sh
    wait_event '.event_type=="agent_tampered"' 150
    sed -i '$d' /opt/vps-sec/lib/report.sh
    echo 'ok VM: grupo, permissão, porta (com processo), container, UFW e código adulterado detectados sob confinamento'

    systemctl stop vps-sec-monitor
    wait_event '.event_type=="agent_stop" and .severity=="high" and .details.reason=="stop"' 30
    systemctl start vps-sec-monitor
    systemd-analyze security vps-sec-monitor.service --no-pager | tail -n 1
    cp /root/config.before-detect /etc/vps-sec/config
    rm -f /etc/systemd/system/vps-sec-monitor.service.d/tg-test.conf
    systemctl daemon-reload
    vps-sec baseline update >/dev/null
    systemctl restart vps-sec-monitor
    echo 'ok VM: parada não planejada alertada; confinamento medido'
    ;;
  compose)
    export DEBIAN_FRONTEND=noninteractive
    # Disco exclusivo da VM. Jamais executado em máquina sem marcador + QEMU.
    [[ -b /dev/vdb ]]
    if ! mountpoint -q /var/lib/docker; then
      mkfs.ext4 -F /dev/vdb
      mkdir -p /var/lib/docker /var/lib/containerd
      mount /dev/vdb /var/lib/docker
      mkdir -p /var/lib/docker/containerd-store
      mount --bind /var/lib/docker/containerd-store /var/lib/containerd
    fi
    install -d -m 755 /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    . /etc/os-release
    printf 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' "$VERSION_CODENAME" >/etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
    apt-get clean
    detect_system
    docker version
    docker compose version
    mkdir -p /root/vps-sec-compose
    cat >/root/vps-sec-compose/compose.yaml <<'YAML'
services:
  web:
    image: nginx:alpine
    ports: ["18081:80"]
    restart: unless-stopped
YAML
    docker compose -p vpssectest -f /root/vps-sec-compose/compose.yaml up -d
    backup_start_session
    fix_daemon_json
    dockerd --validate --config-file=/etc/docker/daemon.json
    systemctl restart docker
    docker compose -p vpssectest -f /root/vps-sec-compose/compose.yaml up -d --force-recreate
    ufw allow 22/tcp
    ufw --force enable
    curl -fsS --retry 20 --retry-all-errors --retry-delay 2 http://127.0.0.1:18081/ >/dev/null
    id="$(docker compose -p vpssectest -f /root/vps-sec-compose/compose.yaml ps -q web)"
    [[ "$(docker inspect -f '{{.HostConfig.LogConfig.Type}}' "$id")" == json-file ]]
    [[ "$(docker inspect -f '{{index .HostConfig.LogConfig.Config "max-size"}}' "$id")" == 10m ]]
    docker logs "$id" 2>&1 | grep 'GET /' >/dev/null
    chmod 666 /var/run/docker.sock
    backup_start_session
    fix_docker_sock
    [[ "$(stat -c %a /var/run/docker.sock)" == 660 ]]
    _rollback_apply "$BACKUP_SESSION_DIR"
    [[ "$(stat -c %a /var/run/docker.sock)" == 666 ]]
    chmod 660 /var/run/docker.sock
    echo 'ok VM: Compose real, porta publicada, logging e metadados socket com UFW ativo'
    ;;
  swarm)
    docker compose -p vpssectest -f /root/vps-sec-compose/compose.yaml down
    # live-restore precisa sair antes de inicializar Swarm.
    jq 'del(."live-restore")' /etc/docker/daemon.json >/etc/docker/daemon.json.tmp
    mv /etc/docker/daemon.json.tmp /etc/docker/daemon.json
    systemctl restart docker
    docker swarm init --advertise-addr 10.0.2.15
    backup_start_session
    fix_daemon_json
    ! jq -e '."live-restore"' /etc/docker/daemon.json
    dockerd --validate --config-file=/etc/docker/daemon.json
    systemctl restart docker
    docker network create --driver overlay --attachable vps-sec-overlay
    docker service create --name vps-sec-web --network vps-sec-overlay --replicas 2 \
      --publish published=18081,target=80 nginx:alpine
    for ((i=0; i<120; i++)); do
      [[ "$(docker service ls --filter name=vps-sec-web --format '{{.Replicas}}')" != 2/2 ]] || break
      sleep 2
    done
    [[ "$(docker service ls --filter name=vps-sec-web --format '{{.Replicas}}')" == 2/2 ]]
    docker run --rm --network vps-sec-overlay nginx:alpine wget -qO- http://vps-sec-web/ >/dev/null
    docker service update --force vps-sec-web
    curl -fsS --retry 20 --retry-all-errors --retry-delay 2 http://127.0.0.1:18081/ >/dev/null
    docker service logs vps-sec-web 2>&1 | grep 'GET /' >/dev/null
    LC_ALL=C ufw status | grep -q 'Status: active'
    . "$ROOT/lib/report.sh"
    . "$ROOT/modules/audit/40-docker.sh"
    report_init
    audit_docker
    awk -F '\t' '$1=="DKR-001" && $3=="FAIL" {found=1} END {exit !found}' "$REPORT_FINDINGS_FILE"
    echo 'ok VM: Swarm de um nó, duas réplicas, overlay/DNS, ingress, redeploy e auditoria da exposição com UFW ativo'
    ;;
  prepare)
    # Força um estado inicial conhecido antes de testar mudança e restauro.
    printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' >"$SSH_DROPIN"
    sshd -t
    systemctl reload "$SSH_UNIT"
    ufw --force disable
    backup_start_session
    _ssh_risky_change PasswordAuthentication no teste
    fix_ssh_root
    fix_ufw_enable
    systemctl is-active --quiet vps-sec-ssh-rollback.timer
    systemctl is-active --quiet vps-sec-ufw-rollback.timer
    [[ "$(systemctl show -p AccuracyUSec --value vps-sec-ssh-rollback.timer)" == 1s ]]
    [[ "$(systemctl show -p AccuracyUSec --value vps-sec-ufw-rollback.timer)" == 1s ]]
    [[ "$(sshd -T | awk '$1=="passwordauthentication"{print $2}')" == no ]]
    echo 'ok VM: SSH restrito e UFW ativo, timers de proteção armados'
    ;;
  confirm)
    vps-sec harden --confirm-ssh
    vps-sec harden --confirm-firewall
    [[ ! -f /var/lib/vps-sec/ssh-harden-pending && ! -f /var/lib/vps-sec/ufw-harden-pending ]]
    ! systemctl is-active --quiet vps-sec-ssh-rollback.timer
    ! systemctl is-active --quiet vps-sec-ufw-rollback.timer
    echo 'ok VM: conexão SSH nova e cancelamento dos dois timers'
    ;;
  expire)
    printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' >"$SSH_DROPIN"
    sshd -t
    systemctl reload "$SSH_UNIT"
    ufw --force disable
    cp /etc/ufw/user.rules /var/lib/vps-sec/test-rules-before
    backup_start_session
    _ssh_risky_change PasswordAuthentication no teste
    fix_ssh_root
    fix_ufw_enable
    echo 'ok VM: aguardando expiração REAL de 5 minutos'
    ;;
  verify)
    # Os 5 min são reais; aguarde também a conclusão do serviço de restauro.
    for ((i=0; i<60; i++)); do
      [[ -f /var/lib/vps-sec/ssh-harden-pending || -f /var/lib/vps-sec/ufw-harden-pending ]] || break
      sleep 2
    done
    [[ ! -f /var/lib/vps-sec/ssh-harden-pending && ! -f /var/lib/vps-sec/ufw-harden-pending ]]
    [[ "$(sshd -T | awk '$1=="passwordauthentication"{print $2}')" == yes ]]
    LC_ALL=C ufw status | grep -q 'Status: inactive'
    cmp /etc/ufw/user.rules /var/lib/vps-sec/test-rules-before
    systemctl restart vps-sec-monitor
    systemctl is-active --quiet vps-sec-monitor
    main_pid="$(systemctl show -p MainPID --value vps-sec-monitor)"
    child="$(wait_monitor_child "$main_pid")"
    kill "$child"
    # Espera limitada (TCG sem KVM é lento): o supervisor precisa reerguer.
    for ((i=0; i<60; i++)); do
      new_pid="$(systemctl show -p MainPID --value vps-sec-monitor)"
      [[ "$new_pid" != "$main_pid" && "$new_pid" != 0 ]] && systemctl is-active --quiet vps-sec-monitor && break
      sleep 1
    done
    systemctl is-active --quiet vps-sec-monitor
    [[ "$(systemctl show -p MainPID --value vps-sec-monitor)" != "$main_pid" ]]
    echo 'ok VM: morte de worker provoca reinício supervisionado'
    vps-sec test-webhook
    jq -s -e 'any(.[]; .event_type == "test")' /var/log/vps-sec-test-webhook.jsonl >/dev/null
    echo 'ok VM: timers expiraram, regras/estado UFW e SSH restaurados, novo acesso e monitor funcionais'
    ;;
esac
