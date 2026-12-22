# Integração com o n8n

O vps-sec envia um POST JSON por evento ([schema](event.schema.json)). Este
guia monta o workflow mínimo recomendado: **verificar a assinatura**, rotear
por severidade e **alertar host silencioso**.

## 1. Segredo compartilhado

Gere um segredo e use o mesmo valor nos hosts e no n8n:

```bash
openssl rand -hex 32
```

- Host novo: `install.sh --webhook-url URL --webhook-secret SEGREDO`.
- Host existente: `sudo vps-sec self-update` não altera o config; rode o instalador
  com `--webhook-secret SEGREDO` ou edite `/etc/vps-sec/config` (`WEBHOOK_SECRET="SEGREDO"`)
  e reinicie: `sudo systemctl restart vps-sec-monitor`.
- No n8n: guarde em uma credencial ou variável de ambiente (`VPS_SEC_SECRET`).

## 2. Webhook + verificação

Nó **Webhook**: método POST, *Respond* imediatamente, opção **Raw Body** ligada
(a assinatura é calculada sobre os bytes exatos do corpo).

Nó **Code** logo após, em modo *Run Once for Each Item*:

```javascript
const crypto = require('crypto');
const secret = $env.VPS_SEC_SECRET;
const h = $json.headers;
const ts = h['x-vpssec-timestamp'];
const sig = (h['x-vpssec-signature'] || '').replace(/^sha256=/, '');
const raw = Buffer.from($binary.data.data, 'base64').toString('utf8');

if (!ts || !sig) throw new Error('evento sem assinatura');
if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) throw new Error('timestamp fora da janela (replay?)');
const expected = crypto.createHmac('sha256', Buffer.from(secret, 'hex')).update(`${ts}.${raw}`).digest('hex');
if (!crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(sig, 'hex'))) {
  throw new Error('assinatura inválida');
}
return { json: JSON.parse(raw) };
```

> Confira no seu n8n onde o *Raw Body* aparece (`$binary.data` nas versões
> atuais do nó Webhook) antes de ligar a recusa: teste com `vps-sec test-webhook`
> e só então troque o `throw` por bloqueio definitivo.
>
> A chave do HMAC é o segredo **decodificado de hex** (`Buffer.from(secret, 'hex')`).
> Se o n8n estiver atrás de um proxy que reescreve o corpo, a verificação falha — por desenho.

Em n8n self-hosted, `require('crypto')` exige `NODE_FUNCTION_ALLOW_BUILTIN=crypto`.

## 3. Roteamento

**Switch** em `{{$json.severity}}` / `{{$json.event_type}}`:

| Condição | Ação sugerida |
|---|---|
| `critical`, `high` | notificação imediata (Telegram/Discord/e-mail) |
| `agent_stop` com `details.reason == "stop"`, `agent_uninstalled`, `agent_tampered` | imediata — possível sabotagem |
| `heartbeat` | gravar `hostname` → `timestamp` e `details.next_expected_within_seconds` (Data Store/planilha/DB) |
| `digest` | uma mensagem-resumo por host |
| `audit_finding_resolved` | fechar o alerta/ticket aberto do check |
| demais | log |

## 4. Host silencioso (dead-man's switch)

Workflow separado com **Schedule** a cada 5 minutos:

1. Ler a tabela de últimos heartbeats.
2. Para cada host: se `agora - último_timestamp > next_expected_within_seconds`
   (1200 s no padrão), alertar **"host silencioso: monitor parado, host fora do ar ou rede bloqueada"**.
3. Marcar como alertado para não repetir até o próximo heartbeat.

O heartbeat não passa pela fila: um heartbeat velho reenviado mais tarde
mascararia exatamente a ausência que este workflow procura.
