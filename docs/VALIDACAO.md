# Validação — 23/10/2026

Estado validado: árvore de trabalho local, ainda sem commit e sem implantação nas VPS de produção.

## Gate de regressão

| Ambiente | Suítes | Verificações | Falhas | ShellCheck |
|---|---:|---:|---:|---|
| Ubuntu 22.04 | 18 | 353 | 0 | obrigatório, passou |
| Ubuntu 24.04 | 18 | 353 | 0 | obrigatório, passou |

```bash
./tests/run.sh
VPS_SEC_TEST_IMAGE=ubuntu:22.04 ./tests/run.sh
```

Os testes que escrevem em `/etc`, `/opt` ou criam fixtures SUID recusam execução fora de container. O runner usa containers descartáveis, com o repositório montado somente para leitura e cópia isolada de trabalho.

## Homologação real em VMs

QEMU em TCG, sem KVM: 2 vCPUs e 2 GiB RAM por VM, raiz temporária de 12 GiB e disco Docker/containerd de 8 GiB. Imagens oficiais Ubuntu verificadas por SHA256; SSH e HTTP acessíveis somente por encaminhamentos locais do QEMU.

| Cenário | Ubuntu 22.04 | Ubuntu 24.04 |
|---|---|---|
| Instalação, dois workers, webhook HTTP 204 | passou | passou |
| Nova conexão SSH, confirmação dos dois timers | passou | passou |
| Expiração real, restauro SSH/UFW e novo acesso | passou | passou |
| Worker morto provoca reinício supervisionado | passou | passou |
| Release quebrada recusada e anterior restaurada | passou | passou |
| Upgrade preserva configuração/baseline e auditoria agendada funciona | passou | passou |
| Nove sysctls vivos e metadados SSH restaurados | passou | passou |
| Fail2ban originalmente ausente/inativo e ativo; jail e ban vigente preservados | passou | passou |
| Metadados do socket Docker restaurados | passou | passou |
| Compose, logging/limites configurados e HTTP externo com UFW ativo | passou | passou |
| Swarm: duas réplicas, overlay/DNS, ingress, redeploy e logs | passou | passou |
| Auditoria detecta a publicação nativa do Swarm | passou | passou |

No 22.04, a execução completa final passou. No 24.04, SSH/UFW, release/upgrade e SAFE passaram na execução completa anterior; Docker foi repetido com sucesso após corrigir SIGPIPE no teste de logs. A falha estava no `grep -q` fechando o pipe do Docker antes de consumir toda a saída.

A primeira rodada 22.04 falhou na verificação após a espera fixa. O harness ganhou diagnóstico da linha/serviços e espera limitada pela conclusão do restauro. Os timers de proteção passaram a definir `AccuracySec=1s`, evitando a janela padrão de até um minuto do [systemd.timer](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html). A repetição validou essa propriedade e o restauro real.

```bash
python3 tests/vm/run.py --release 22.04
python3 tests/vm/run.py --release 24.04
# Repetição focada de Docker, em VM nova:
python3 tests/vm/run.py --release 24.04 --scenario docker
```

`--keep-on-failure` preserva a VM para diagnóstico e imprime PID, porta e chave. O padrão encerra a VM em falhas. As execuções desta validação terminaram com as VMs desligadas.

Logs locais preservados nesta sessão:

- `/tmp/vps-sec-acceptance-2204.log`
- `/tmp/vps-sec-acceptance-2404.log`
- `/tmp/vps-sec-round3-2204.log`
- `/tmp/vps-sec-round2-2404.log` — inclui as etapas concluídas e a falha SIGPIPE do teste antigo.
- `/tmp/vps-sec-round3-2404-docker.log` — repetição Docker concluída.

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

Ainda há 33 pontos de chamada Docker sem deadline individual, distribuídos em 6 arquivos. Um probe pendurado foi reproduzido com Docker simulado, encerrado apenas por timeout externo. Essa lacuna e a homologação Swarm entre hosts estão medidas em [IDEIAS.md](IDEIAS.md).
