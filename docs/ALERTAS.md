# Alertas: Telegram, host silencioso e webhook

O vps-sec entrega cada alerta direto do servidor, sem nenhum serviço
intermediário. Três canais, combináveis:

| Canal | Para quê | Config |
|---|---|---|
| **Telegram** | mensagem legível no celular — o canal principal | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |
| **Heartbeat externo** | avisar quando o host **para de falar** (caiu, agente derrubado) | `HEARTBEAT_URL` |
| **Webhook genérico** | o evento JSON integral para SIEM, Slack, automações | `WEBHOOK_URL`, `WEBHOOK_SECRET` |

Cada canal tem fila própria em disco: Telegram fora do ar não atrasa o webhook
e vice-versa, e nada se perde enquanto a rede volta (até 500 eventos por canal,
cortando primeiro a menor severidade).

## 1. Telegram (uma vez para todas as VPS)

1. No Telegram, abra **@BotFather** → `/newbot` → escolha nome e usuário → copie o **token**.
2. Abra o bot criado e mande `/start`. Para um grupo (ex.: celular de alertas +
   seu celular pessoal), adicione o bot ao grupo e mande qualquer mensagem.
3. Em qualquer VPS com o vps-sec, descubra o chat id:

   ```bash
   sudo vps-sec telegram-chats 123456789:AA...token
   ```

   Chats privados têm id positivo; grupos, negativo (`-100…`).

O **mesmo bot e o mesmo chat** servem para todas as VPS — cada mensagem diz de
qual host veio (`NODE_NAME`, ou o IP se vazio).

Instalação nova já com Telegram:

```bash
curl -fsSL https://raw.githubusercontent.com/berodcdev/vps-sec/main/install.sh \
  | sudo bash -s -- --telegram-token 123456789:AA... --telegram-chat -1001234567890
```

Host já instalado: rode o mesmo comando (é upgrade e só grava essas chaves) ou
edite `/etc/vps-sec/config` e reinicie o monitor
(`sudo systemctl restart vps-sec-monitor`). Teste com `sudo vps-sec test-alert`.

### O que chega e quando o celular toca

| Config | Padrão | Efeito |
|---|---|---|
| `TELEGRAM_MIN_SEVERITY` | `medium` | abaixo disso não vai ao Telegram |
| `TELEGRAM_NOTIFY_SEVERITY` | `high` | a partir disso **toca**; abaixo chega sem som |

O resumo diário (08:00) e o teste chegam sempre, sem som. O heartbeat nunca vai
ao Telegram.

Para não virar ruído, o que é rotina fica só no resumo diário:

- varredura de força bruta já contida pelo fail2ban (`low`). Chega ao celular
  quando o fail2ban não está protegendo ou quando o volume dispara (`critical`);
- login de um usuário comum vindo de um IP já conhecido (`low`). Um IP novo
  avisa uma vez (`high`) e entra no histórico;
- problema de auditoria resolvido (`low`).

A primeira auditoria de um host manda **um** resumo ("Auditoria inicial") em
vez de uma mensagem por problema; depois disso só problemas novos geram alerta. Exemplo de mensagem:

```
🔴 Ataque de força bruta no SSH
host: vps-app-01 (203.0.113.7)
• tentativas: 532
• IPs distintos: 41
• principais origens:
   ◦ 45.1.2.3 · 210
   ◦ 185.4.5.6 · 98
• fail2ban: status=absent, currently_banned=0

➜ ATENÇÃO: não há fail2ban neste host — nenhuma tentativa está sendo bloqueada…

CRITICAL · 2026-12-22 14:31 UTC · vps-sec 1.0.0
```

Erros da Bot API: token inválido (401), bot bloqueado/removido do grupo (403),
chat inexistente e limite de envio (429) **seguram a fila** até corrigir;
mensagem recusada por conteúdo vai para `spool/telegram/dead` e a fila segue.
`vps-sec monitor status` mostra canais, fila e recusados. O token nunca aparece
na linha de comando dos processos (`ps`).

## 2. Host silencioso (dead-man's switch)

Nenhum alerta chega de um host desligado, sem rede ou com o agente derrubado
por um invasor com root. Para isso o monitor faz um ping em `HEARTBEAT_URL` a
cada `HEARTBEAT_INTERVAL` (600 s), e um serviço **externo** avisa quando os
pings param:

- **healthchecks.io** (grátis até 20 checks): crie um check por VPS com
  *Period* 10 min e *Grace* 10 min, conecte a integração **Telegram** do próprio
  healthchecks e use a URL `https://hc-ping.com/<uuid>`.
- **Uptime Kuma** (self-hosted, fora das VPS monitoradas): monitor tipo *Push*,
  intervalo 600 s; URL `https://kuma.exemplo/api/push/<token>?status=up`.

```bash
sudo bash install.sh --heartbeat-url https://hc-ping.com/<uuid>   # ou edite o config
```

Além disso, uma parada do monitor sem upgrade/desinstalação gera `agent_stop`
(high) na hora, e código adulterado gera `agent_tampered` (critical).

## 3. Webhook genérico (opcional)

Um POST JSON por evento, no contrato [`event.schema.json`](event.schema.json)
(`schema_version: 1`). Com `WEBHOOK_SECRET` (hex, `openssl rand -hex 32`), cada
POST leva:

```
X-VpsSec-Timestamp: <epoch>
X-VpsSec-Signature: sha256=<HMAC-SHA256(chave, "<epoch>.<corpo cru>")>
```

A chave do HMAC é o segredo **decodificado de hex**. Verifique sobre os bytes
exatos do corpo e recuse timestamp fora de ±5 min (replay). Python:

```python
import hmac, hashlib, time

def verify(secret_hex: str, ts: str, signature: str, raw_body: bytes) -> bool:
    if abs(time.time() - int(ts)) > 300:
        return False
    msg = ts.encode() + b"." + raw_body
    expected = hmac.new(bytes.fromhex(secret_hex), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + expected, signature)
```

Node.js:

```javascript
const crypto = require('crypto');
function verify(secretHex, ts, signature, rawBody) {
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', Buffer.from(secretHex, 'hex'))
    .update(`${ts}.`).update(rawBody).digest('hex');
  return expected.length === signature.length &&
    crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}
```

Respostas: 2xx entrega; 400/413/422 = recusa permanente (vai para `spool/dead`);
qualquer outra coisa (rede, 401/403/404/429/5xx) mantém o evento na fila com
backoff de 5 s a 5 min. Com webhook configurado, o evento `heartbeat` também é
enviado a ele (`details.next_expected_within_seconds` diz quando esperar o próximo).
