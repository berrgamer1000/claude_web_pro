# Pagamentos seguros (PCI-DSS)

Conteúdo: 1. Regras inegociáveis · 2. Qual gateway recomendar · 3. Fluxo correto · 4. Webhooks: verificação por gateway · 5. Código de referência · 6. Checklist

## 1. Regras inegociáveis

1. **Nunca processe, armazene ou trafegue dados brutos de cartão** (número, validade, CVV) no seu servidor, nem em logs, nem em campos do seu HTML. Isso inclui `req.body.cardNumber`, `<input name="cartao">` e `autocomplete="cc-number"` em página sua.
2. Use **Checkout hospedado** pelo gateway (redirecionamento) ou **SDK/campos oficiais tokenizados** (iframes do gateway). Seu servidor só vê tokens, IDs e status. Nessa modalidade o escopo PCI do site tende a ser o mais enxuto (questionário SAQ A); a conformidade final depende de como o negócio opera, então não afirme "certificado PCI" ao usuário.
3. **Preço, desconto, frete e total são calculados no servidor** a partir do catálogo. O front envia `produtoId` e `quantidade`, nunca o valor (ver `security-owasp-2025.md`, fronteira front × back).
4. **A confirmação de pagamento vem exclusivamente de Webhook com assinatura verificada no back-end**. A página de sucesso (redirect `success_url`, `?status=approved`) serve só para mostrar uma mensagem; ela não libera produto, acesso nem pedido.
5. Chaves secretas (`sk_…`, `APP_USR-…`, `$aact_…`) e segredos de webhook (`whsec_…`) só no servidor, em variável de ambiente. A chave *publicável* (`pk_…`, public key) pode ir ao front.
6. HTTPS em tudo; endpoint de webhook sem CORS e sem cookie de sessão.

## 2. Qual gateway recomendar

| Cenário | Opções | Notas |
|---|---|---|
| Global / SaaS, cartões internacionais, assinaturas | **Stripe**, **Paddle**, **Lemon Squeezy** | Paddle e Lemon Squeezy atuam como *merchant of record* (cuidam de impostos sobre venda digital), o que simplifica SaaS e produtos digitais. Confira a situação atual do Lemon Squeezy (foi adquirido pela Stripe) e a disponibilidade para o seu país. |
| Brasil: Pix, boleto, parcelamento local | **Mercado Pago**, **Pagar.me**, **Asaas** | Stripe também pode oferecer Pix e boleto no Brasil conforme a conta; confirme antes de prometer. Confirme suporte a Pix/boleto em qualquer gateway global antes de recomendar. |

Critério para escolher: método de pagamento do público (Pix/boleto ⇒ opções brasileiras), tipo de produto (digital/assinatura ⇒ MoR é vantagem), tarifas e prazo de repasse (consulte a página de preços vigente; não cite números de memória) e qualidade da documentação/SDK em Node, PHP ou Python.

## 3. Fluxo correto

```
Cliente ──produtoId──▶ Seu servidor: calcula total do catálogo, cria sessão/cobrança no gateway (chave secreta)
Cliente ◀──URL do checkout hospedado── Seu servidor
Cliente ──paga no gateway (dados do cartão só ali)──▶ Gateway
Gateway ──Webhook assinado──▶ Seu servidor: VERIFICA assinatura → (confirma na API se preciso) → marca pedido como pago (idempotente)
Cliente ──volta para success_url──▶ página informativa (não libera nada)
```

## 4. Webhooks: verificação por gateway

Regras gerais: use o **corpo cru** (bytes recebidos) para calcular a assinatura (reserializar o JSON muda o hash); compare em **tempo constante**; rejeite com 400/401 se não conferir; trate o evento de forma **idempotente** (guarde o ID do evento processado); responda 2xx rápido e processe com fila se for pesado.

| Gateway | Mecanismo | Verificação |
|---|---|---|
| **Stripe** | cabeçalho `Stripe-Signature` (HMAC-SHA256 com `whsec_…`) | `stripe.webhooks.constructEvent(corpoCru, assinatura, segredo)` (também verifica tolerância de tempo) |
| **Paddle** | cabeçalho `Paddle-Signature` (`ts` + `h1`, HMAC-SHA256) | SDK oficial (`paddle.webhooks.unmarshal`) ou HMAC sobre `ts:corpoCru` |
| **Lemon Squeezy** | cabeçalho `X-Signature` (HMAC-SHA256 hex do corpo cru com o *signing secret*) | HMAC equivalente + comparação em tempo constante |
| **Mercado Pago** | cabeçalho `x-signature` no formato `ts=…,v1=…` (HMAC-SHA256 hex) | manifesto `id:[data.id];request-id:[x-request-id];ts:[ts];` assinado com a *assinatura secreta* do painel; SDKs oficiais trazem `WebhookSignatureValidator`. Se `data.id` ou `x-request-id` não vierem, remova-os do manifesto. Depois, **consulte o pagamento na API** com o access token para confirmar status e valor, pois o webhook só carrega o ID |
| **Asaas** | cabeçalho `asaas-access-token` com o token que você cadastrou. **Não é assinatura criptográfica do corpo** | compare o token em tempo constante e **confirme o pagamento consultando a API do Asaas** antes de liberar |
| **Pagar.me** | não localizei esquema de assinatura documentado em fonte oficial na última verificação | **leia a documentação atual**; se não houver assinatura do corpo, restrinja o endpoint (segredo na URL, autenticação básica sobre HTTPS) **e confirme sempre consultando a API** (chave secreta) antes de liberar o pedido |

Quando o gateway **não assina o corpo**, a camada que fecha o risco é a **confirmação ativa**: o webhook vira só um aviso ("verifique o pagamento X") e o servidor busca o estado real na API do gateway com a chave secreta. Registre no checklist qual dos dois mecanismos foi usado.

Documentação muda: antes de implementar, abra a documentação oficial atual do gateway escolhido e confirme nomes de cabeçalhos e formato do manifesto.

## 5. Código de referência

Stripe (Checkout hospedado + webhook assinado):

```js
import express from "express";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const CATALOGO = { plano_pro: { priceId: process.env.STRIPE_PRICE_PRO } };      // preços vivem no servidor/Stripe
const app = express();

// 1) Criar sessão: o cliente manda só produtoId e quantidade
app.post("/api/checkout", requireAuth, express.json({ limit: "5kb" }), async (req, res, next) => {
  try {
    const item = CATALOGO[req.body?.produtoId];
    if (!item) return res.status(400).json({ erro: "Produto inválido" });
    const sessao = await stripe.checkout.sessions.create({
      mode: "payment",
      line_items: [{ price: item.priceId, quantity: 1 }],
      client_reference_id: String(req.user.id),                                 // ata o pagamento ao usuário (posse)
      success_url: process.env.APP_ORIGIN + "/obrigado",
      cancel_url: process.env.APP_ORIGIN + "/cancelado",
    });
    res.json({ url: sessao.url });                                              // front redireciona para o checkout hospedado
  } catch (err) { next(err); }
});

// 2) Webhook: corpo CRU (express.raw, com teto de tamanho), SEM express.json antes desta rota
app.post("/webhooks/stripe", express.raw({ type: "application/json", limit: "100kb" }), async (req, res) => {
  let evento;
  try {
    evento = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET);
  } catch {
    return res.status(400).end();                                               // assinatura inválida: falha fechada
  }
  try {
    if (await eventoJaProcessado(evento.id)) return res.json({ recebido: true }); // idempotência
    if (evento.type === "checkout.session.completed" && evento.data.object.payment_status === "paid") {
      await liberarPedido(evento.data.object.client_reference_id, evento.data.object.id);
    }
    await marcarEventoProcessado(evento.id);
    res.json({ recebido: true });
  } catch (err) {
    console.error("falha_webhook", evento.id, err.name);                         // sem payload nem dados do cliente nos logs
    res.status(500).end();                                                      // gateway tentará de novo
  }
});
```

Mercado Pago (verificação HMAC do cabeçalho `x-signature`, comparação em tempo constante):

```js
import crypto from "node:crypto";

function assinaturaMercadoPagoValida(req, segredo) {
  const partes = Object.fromEntries(String(req.headers["x-signature"] || "").split(",").map((p) => p.trim().split("=")));
  const { ts, v1 } = partes;
  if (!ts || !v1) return false;
  const dataId = req.query["data.id"];                                           // vem na query da URL de notificação
  const requestId = req.headers["x-request-id"];
  const manifesto = [dataId && `id:${String(dataId).toLowerCase()};`, requestId && `request-id:${requestId};`, `ts:${ts};`].filter(Boolean).join("");
  const esperado = crypto.createHmac("sha256", segredo).update(manifesto).digest("hex");
  const a = Buffer.from(esperado), b = Buffer.from(v1);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

app.post("/webhooks/mercadopago", express.raw({ type: "*/*", limit: "100kb" }), async (req, res) => {
  if (!assinaturaMercadoPagoValida(req, process.env.MP_WEBHOOK_SECRET)) return res.status(401).end();
  // Confirme na API (o webhook só traz o ID): GET /v1/payments/{id} com o access token e valide status === "approved" e o valor esperado
  res.sendStatus(200);
});
```

Valide também a janela de tempo do `ts` (anti-replay) respeitando a unidade que a documentação atual do gateway usar.

Asaas (token do cabeçalho + confirmação na API):

```js
app.post("/webhooks/asaas", express.json({ limit: "20kb" }), async (req, res) => {
  const recebido = Buffer.from(String(req.headers["asaas-access-token"] || ""));
  const esperado = Buffer.from(process.env.ASAAS_WEBHOOK_TOKEN || "");
  if (esperado.length === 0 || recebido.length !== esperado.length || !crypto.timingSafeEqual(recebido, esperado)) return res.status(401).end();
  // O corpo não é assinado: confirme o pagamento consultando a API do Asaas com sua chave antes de liberar o pedido.
  res.sendStatus(200);
});
```

## 6. Checklist de pagamentos (inclua no que for entregue)

```
[x] Nenhum dado de cartão no HTML, no servidor ou nos logs (checkout hospedado / SDK tokenizado)
[x] Preço, desconto e total calculados no servidor; front só envia produtoId e quantidade
[x] Pedido liberado SOMENTE via webhook com assinatura verificada (ou confirmação ativa na API quando o gateway não assina)
[x] Webhook com corpo cru, comparação em tempo constante e idempotência por ID de evento
[x] Chaves secretas e segredo de webhook em variáveis de ambiente (não no repositório nem no front)
[ ] Pendente (usuário): cadastrar a URL do webhook no painel do gateway, testar em modo sandbox, revisar termos/tarifas e política de reembolso
```
