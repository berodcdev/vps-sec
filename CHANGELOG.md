# Changelog

Formato: [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). Versões: [SemVer](https://semver.org/lang/pt-BR/).

## [1.0.1] - 2026-12-26

Menos ruído no celular, sem perder o que exige ação.

### Alterado
- Primeira auditoria de um host manda **um** resumo ("Auditoria inicial") em
  vez de uma mensagem por problema.
- Força bruta já contida pelo fail2ban vai como `low` (resumo diário/webhook).
  Sem fail2ban protegendo ou com salto de volume continua `critical`.
- Login de IP novo avisa uma vez e o IP entra no histórico; antes repetia a
  cada janela de cooldown.
- `TELEGRAM_MIN_SEVERITY` padrão passa de `low` para `medium`.

## [1.0.0] - 2026-12-22

Primeira release assinada. Hosts com versões anteriores migram sozinhos para
o canal stable no próximo `self-update`.

### Segurança
- Atualização só por release assinada (Ed25519), com canais `stable` (janela
  de 48 h) e `canary`; sem downgrade automático; `VERSION` do pacote conferida.
- Config lido como dado (sem `source`): só chaves conhecidas, `$(...)` recusado.
- Webhook autenticado por HMAC-SHA256 (`WEBHOOK_SECRET`); token do Telegram,
  URLs e segredos nunca no argv.
- Units systemd confinadas (`ProtectSystem=strict`, capacidades mínimas,
  filtro de syscalls) e prazo em todas as oneshot.
- fail2ban não libera mais RFC1918 inteira nem, por padrão, o IP da sessão.

### Detecção
- `heartbeat` a cada 10 min; `agent_stop`, `agent_uninstalled`, `agent_tampered`.
- Núcleo fixo de integridade (grupos, PAM, `ld.so.preload`, units e symlinks
  de enable, crons de usuário, profile, regras UFW, `authorized_keys` de todos).
- Dono/modo de arquivos críticos (`file_permissions`; SUID novo é crítico).
- `user_group_added` (sudo/docker/…) e `user_uid_zero` em tempo real.
- Novidade cortada pelo teto de alertas não é absorvida no baseline.

### Entrega de alertas
- **Telegram nativo** (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`): mensagem
  legível direto do servidor, toca a partir de `TELEGRAM_NOTIFY_SEVERITY`
  (high), resumo diário sem som; `vps-sec telegram-chats` descobre o chat id.
- **Host silencioso** via `HEARTBEAT_URL` (healthchecks.io, Uptime Kuma push).
- Webhook passa a ser opcional (evento JSON integral para integrações).
- `vps-sec test-alert` testa cada canal (`test-webhook` continua como alias).
- Uma fila por canal: um canal fora não atrasa o outro.
- Fila outbox com worker dedicado e backoff; detecção não espera a rede.
- Mensagem recusada vai para `<fila>/dead` sem travar a fila.
- Sem canal configurado, nada é enfileirado (evita enxurrada de alertas velhos
  quando o canal for configurado depois).
- Corte da fila por severidade; tetos separados para high; critical sem teto.

### Correções
- Host sem Docker era tratado como se tivesse Docker (`has_cmd` enxergava a
  função `docker()`): instalação nova falhava no baseline de containers.

### Auditoria
- `--only` por ID/prefixo, prazo por módulo, `coverage_pct`, evento
  `audit_finding_resolved`.

### Operação
- Mantém as 3 últimas árvores em `/opt/vps-sec-releases`.
- `docs/event.schema.json` (contrato do payload) e `docs/ALERTAS.md`.
- Actions do CI fixadas por SHA; homologação em VM também nas tags.

## [0.6.1]
Última versão publicada a partir de `main`, sem assinatura.
