# Validação — 22/12/2026 (v1.0.0)

Estado validado: branch `release/1.0`, todos os commits da 1.0.0, antes da implantação nas VPS.

## Gate de regressão

| Ambiente | Suítes | Verificações | Falhas | ShellCheck |
|---|---:|---:|---:|---|
| Ubuntu 22.04 | 27 | todas | 0 | obrigatório, passou |
| Ubuntu 24.04 | 27 | todas | 0 | obrigatório, passou |

```bash
./tests/run.sh
VPS_SEC_TEST_IMAGE=ubuntu:22.04 ./tests/run.sh
```

Os testes que escrevem em `/etc`, `/opt` ou criam fixtures SUID recusam execução fora de container. O runner usa containers descartáveis, com o repositório montado somente para leitura e cópia isolada de trabalho.

## Homologação real em VMs

QEMU em TCG, sem KVM: 2 vCPUs e 2 GiB RAM por VM. Imagens oficiais Ubuntu verificadas por SHA256; SSH e HTTP acessíveis somente por encaminhamentos locais do QEMU. As units rodam com o confinamento real do systemd (`ProtectSystem=strict`, capacidades mínimas, filtro de syscalls).

| Cenário | 22.04 | 24.04 | 26.04 |
|---|---|---|---|
| Instalação, workers, webhook | passou | passou | passou |
| Nova conexão SSH, confirmação dos dois timers | passou | passou | passou |
| Expiração real (5 min), restauro SSH/UFW e novo acesso | passou | passou | passou |
| Worker morto provoca reinício supervisionado | passou | passou | passou |
| Release quebrada recusada e anterior restaurada | passou | passou | passou |
| Upgrade preserva config/baseline; auditoria agendada confinada | passou | passou | passou |
| Nove sysctls, metadados SSH, fail2ban (jail e ban) restaurados | passou | passou | passou |
| Compose real com UFW ativo; socket Docker | passou | passou | passou |
| Heartbeat (webhook + ping externo) e HMAC conferido com openssl | passou | passou | passou |
| Alerta crítico entregue ao Telegram (API simulada), tocando | passou | passou | passou |
| Sob confinamento: sudo, permissão, porta com processo, container, UFW off, código adulterado | passou | passou | passou |
| Parada não planejada gera `agent_stop` | passou | passou | passou |
| Swarm: duas réplicas, overlay/DNS, ingress, redeploy, auditoria da exposição | passou | passou | passou |
| `systemd-analyze security vps-sec-monitor` | 2.9 OK | 2.9 OK | 2.9 OK |

```bash
python3 tests/vm/run.py --release 22.04   # também 24.04 e 26.04
```

A homologação achou, antes da produção: `has_cmd` enxergando a função `docker()`
(host sem Docker tratado como com Docker — instalação nova falhava), e `/tmp`
somente leitura para a auditoria confinada. Ambos corrigidos, com regressão.

`--keep-on-failure` preserva a VM para diagnóstico. As execuções terminaram com as VMs desligadas.

## Nova busca: correções adicionais

- Baselines usam temporário e rename; coleta parcial retorna erro e preserva o snapshot anterior, inclusive no auto-learn.
- Treze valores numéricos, quatro booleanos, severidade e URL são validados antes dos loops; zeros fora dos campos permitidos, números com zeros à esquerda e expressões são recusados antes da aritmética.
- Falhas de sysctl/ss e timeouts do filesystem não geram PASS. Evidência positiva encontrada numa coleta parcial continua no relatório.
- `/etc/shadow` verifica dono/grupo e bits de escrita; UFW com entrada `reject` é aceito.
- Publicações Swarm são consultadas nos serviços. Workers sem permissão para esse inventário ficam inconclusivos quando não há evidência positiva.
- Dreno concorrente da fila foi reproduzido com 1 evento e 2 entregas; o lock passou a produzir uma entrega nesse caso. Escrita da fila é atômica; falha HTTP preserva o evento.
- Instalação/desinstalação compartilham locks com hardening e rollback. Atualização não aciona apt quando as dependências já existem.

## Limites e próximos passos

Swarm foi validado com **um nó e duas réplicas**, em duas versões Ubuntu independentes. Não cobre overlay entre hosts, firewall do provedor, VPN ou as aplicações/configurações reais das VPS. A disponibilidade HTTP sob UFW não comprova restrição de portas Docker publicadas.

Rollback não desinstala pacotes. Metadados são restaurados somente no mesmo objeto de filesystem; substituição ou symlink resulta em erro. A recuperação de release cobre falhas da instalação/saúde inicial; releases anteriores ficam preservadas, sem coleta automática.

Toda chamada ao Docker passa pelo wrapper com prazo (`DOCKER_TIMEOUT`). A entrega ao Telegram foi validada contra a API simulada na VM e contra a API real a partir da máquina do mantenedor. Homologação Swarm entre hosts segue em [IDEIAS.md](IDEIAS.md).
