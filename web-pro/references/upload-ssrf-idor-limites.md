# Upload seguro, anti-SSRF, IDOR e limites de recursos (OWASP A01/A05/A10)

Conteúdo: 1. Upload seguro · 2. Anti-SSRF · 3. Trava contra IDOR · 4. Limites de recursos e anti-abuso · 5. Verificação · 6. Checklist

Bibliotecas prontas e **testadas** (12 testes, `npm test` em `assets/starter/server/`): `lib/magic-bytes.js` (upload) e `lib/ssrf.js` (requisições de saída). Copie para o projeto em vez de reescrever de memória.

Quando ler este arquivo: qualquer `<input type="file">`, avatar, anexo, importação por URL, preview de link, imagem remota, webhook de saída, rota com `:id`, comentário/post de usuário, ou API pública.

## 1. Upload seguro

O atributo `accept` do HTML é só conveniência de interface: qualquer cliente (curl, script, Burp) envia o que quiser. O mesmo vale para `Content-Type`/`mimetype` e para a extensão do nome. **Nada disso é prova do conteúdo.**

Regras (todas obrigatórias):
1. **Tipo real pelos magic bytes**: leia os primeiros bytes do arquivo no servidor e compare com a assinatura (`FF D8 FF` JPEG, `89 50 4E 47 0D 0A 1A 0A` PNG, `GIF87a/GIF89a`, `RIFF…WEBP`, `%PDF-`). Use **allowlist** de tipos; o que não está na lista é negado. **SVG, HTML, PHP, EXE e scripts ficam de fora** (SVG executa JavaScript).
2. **Tamanho máximo no parser**, antes de o arquivo ir para a memória ou para o disco (ex.: `multer` com `limits.fileSize`), mais `files: 1` e limite de campos. Um teto só na função que grava chega tarde demais.
3. **Renomear com UUID aleatório** gerado no servidor, com extensão derivada do tipo **detectado** (nunca do nome enviado). O nome original nunca entra em caminho de arquivo (path traversal, sobrescrita, `foto.php.jpg`).
4. **Salvar fora de qualquer diretório servido ou executável**: nunca em `public/`, `www/`, `static/`. Use um diretório de dados fora da raiz web (ex.: `/var/app-data/uploads`), com permissão `0640` (sem bit de execução) e gravação com `wx` (nunca sobrescrever).
5. **Servir por rota autenticada**, com checagem de posse (IDOR) e cabeçalhos: `X-Content-Type-Options: nosniff`, `Content-Type` fixo vindo do tipo detectado (não do cliente), `Content-Disposition: attachment` para PDF/desconhecidos, `Content-Security-Policy: sandbox; default-src 'none'`.
6. **Cota por usuário** (armazenamento total e quantidade por dia): ver seção 4.
7. Melhor ainda para imagens: **reprocessar** (ex.: `sharp(buffer).rotate().toFormat("webp")`), o que descarta metadados e payloads escondidos depois do cabeçalho. Os magic bytes confirmam só o cabeçalho: um arquivo `GIF89a<?php…` passa na assinatura. Por isso a regra 4 (nunca executar/incluir) é indispensável. Antivírus (ClamAV) para anexos de terceiros em contexto corporativo.
8. Não descompacte arquivos enviados (zip bomb, zip slip) sem limites de tamanho total, número de entradas e validação de cada caminho.

```js
import express from "express";
import multer from "multer";
import fs from "node:fs";
import path from "node:path";
import { salvarUpload, UploadInvalido } from "./lib/magic-bytes.js";

const DIR_UPLOADS = process.env.UPLOAD_DIR;                      // absoluto e FORA de public/, ex.: /var/app-data/uploads
const MAX_ARQUIVO = 2 * 1024 * 1024;                             // 2 MB por arquivo
const COTA_TOTAL = 50 * 1024 * 1024;                             // 50 MB por usuário
const COTA_DIARIA = 20;                                          // 20 uploads por usuário por dia
const TIPOS = ["image/jpeg", "image/png", "image/webp"];

// Teto NO PARSER: o arquivo nunca passa de 2 MB na memória; 1 arquivo; poucos campos
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_ARQUIVO, files: 1, fields: 3, fieldSize: 1024 } });

app.post("/api/arquivos", requireAuth, limiteUpload, upload.single("arquivo"), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ erro: "Arquivo ausente." });

    // Cota por usuário (consulta parametrizada, usuário vem da sessão)
    const { rows } = await db.query(
      "SELECT COALESCE(SUM(bytes), 0) AS total, COUNT(*) FILTER (WHERE criado_em > now() - interval '1 day') AS hoje FROM arquivos WHERE usuario_id = $1",
      [req.user.id]
    );
    if (Number(rows[0].total) + req.file.size > COTA_TOTAL || Number(rows[0].hoje) >= COTA_DIARIA) {
      return res.status(413).json({ erro: "Cota de armazenamento excedida." });
    }

    // Tipo real (magic bytes), tamanho, UUID e gravação fora da raiz web
    const r = await salvarUpload(req.file.buffer, { diretorio: DIR_UPLOADS, permitidos: TIPOS, maxBytes: MAX_ARQUIVO });
    await db.query("INSERT INTO arquivos (id, usuario_id, tipo, bytes) VALUES ($1, $2, $3, $4)", [r.id, req.user.id, r.tipo, r.bytes]);
    res.status(201).json({ id: r.id });                         // devolve só o id; o nome original do usuário não é guardado nem usado
  } catch (err) {
    if (err instanceof UploadInvalido) return res.status(400).json({ erro: "Arquivo não permitido." });
    next(err);                                                  // tratador central: sem stack trace para o usuário
  }
});

// Download: rota autenticada, posse verificada na consulta (anti-IDOR), cabeçalhos defensivos
app.get("/api/arquivos/:id", requireAuth, async (req, res, next) => {
  try {
    const { rows } = await db.query("SELECT id, tipo FROM arquivos WHERE id = $1 AND usuario_id = $2", [req.params.id, req.user.id]);
    if (rows.length === 0) return res.status(404).json({ erro: "Não encontrado." });          // de outro usuário = 404, igual ao inexistente
    const ext = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" }[rows[0].tipo];
    res.set({
      "Content-Type": rows[0].tipo,                             // do banco (tipo detectado), nunca do cliente
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "sandbox; default-src 'none'",
      "Cache-Control": "private, no-store",
    });
    fs.createReadStream(path.join(DIR_UPLOADS, `${rows[0].id}.${ext}`)).on("error", next).pipe(res);   // nome montado a partir do id do banco
  } catch (err) { next(err); }
});
```

No HTML: `<input type="file" name="arquivo" accept="image/png,image/jpeg,image/webp">` (só UX) com o tamanho máximo dito ao usuário; o `accept` nunca substitui a validação acima. Nginx: `client_max_body_size` maior **só** na rota de upload.

## 2. Anti-SSRF (requisições de saída)

SSRF acontece quando o **servidor** busca uma URL que o usuário informou (preview de link, importar imagem por URL, "testar webhook", proxy, conversão de PDF/HTML). O atacante aponta para `http://169.254.169.254/` (metadados de nuvem, com credenciais), `http://localhost:6379`, `http://10.0.0.5/admin` e usa o seu servidor como ponte para a rede interna.

Bloqueie, no servidor, destinos que resolvam para:

| Faixa | Exemplos |
|---|---|
| Loopback | `127.0.0.0/8`, `localhost`, `::1` |
| Redes privadas | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| Link-local e metadados de nuvem | `169.254.0.0/16` (inclui `169.254.169.254`), `fe80::/10` |
| Outros reservados | `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), multicast, `fc00::/7` (IPv6 privado), IPv4 mapeado em IPv6 (`::ffff:127.0.0.1`) |

Regras que fazem a proteção valer:
1. **Valide o IP resolvido, não o texto da URL.** Filtrar a string `"localhost"` não basta: `http://2130706433/`, `http://0x7f.1/`, `http://[::ffff:7f00:1]/` e um domínio do atacante com registro DNS apontando para `127.0.0.1` driblam listas de texto.
2. **Fixe o IP validado na conexão** (anti DNS rebinding): resolver, validar e conectar usando o **mesmo** endereço. Resolver duas vezes permite que o DNS troque de resposta no meio.
3. **Redirecionamentos**: não siga automaticamente. Um `302` para `169.254.169.254` passa por qualquer checagem feita só na primeira URL. Siga manualmente (limite de 3) e **revalide cada destino**.
4. Só `https` (e `http` apenas se necessário), **sem credenciais** na URL (`user:pass@`), portas allowlist (80/443), timeout curto, **teto de tamanho** da resposta, allowlist de `Content-Type`, sem `Accept-Encoding` (descompressão).
5. Sempre que possível, **allowlist de domínios** em vez de blocklist de IPs (ex.: só o domínio do gateway de pagamento).
6. Não devolva ao usuário o corpo cru nem mensagens de erro de rede (revelam a topologia interna). Erro genérico; detalhes só no log.
7. Em nuvem, exija IMDSv2 (AWS) e restrinja o acesso aos metadados na rede/permissão. É defesa adicional, não substitui o código.
8. Vale também para **webhooks de saída** (URL configurada por cliente) e para qualquer biblioteca que "busque a imagem pela URL".

```js
import { buscarSeguro, UrlBloqueada } from "./lib/ssrf.js";

app.get("/api/preview", requireAuth, limitePreview, async (req, res, next) => {
  try {
    const { url } = req.query;
    if (typeof url !== "string" || url.length > 2048) return res.status(400).json({ erro: "URL inválida." });
    const r = await buscarSeguro(url, { maxBytes: 500_000, timeoutMs: 4000 });     // valida DNS/IP, fixa o IP, revalida redirects
    res.json({ tipo: r.tipo, titulo: extrairTitulo(r.corpo.toString("utf8")) });
  } catch (err) {
    if (err instanceof UrlBloqueada) return res.status(400).json({ erro: "URL não permitida." });   // `err.motivo` só no log interno
    next(err);
  }
});
```

## 3. Trava contra IDOR (Insecure Direct Object Reference)

Trocar `/api/pedidos/124` por `/api/pedidos/125` e ver o pedido de outra pessoa é a falha de autorização mais comum. **Esconder ou tornar o ID imprevisível (UUID) não é controle de acesso**: o controle é a posse verificada.

Regras:
1. **Toda consulta de dado privado filtra pela posse do usuário autenticado**, na própria consulta:
   `SELECT … WHERE id = $1 AND user_id = $2` com `$2 = req.user.id` (da **sessão**, nunca do corpo, da URL ou de cabeçalho).
2. Registro de outro usuário responde **404**, igual ao inexistente (403 confirma que o ID existe).
3. Vale para **tudo**: leitura, atualização, exclusão, download de arquivo, exportação, listas (`WHERE user_id = $1`), contagens, buscas, rotas aninhadas (`/projetos/:p/tarefas/:t`: confirme a posse de **ambos**) e operações em lote (valide cada ID).
4. **Mass assignment**: nunca aceite `user_id`, `owner_id`, `tenant_id`, `role`, `is_admin` vindos do cliente. Monte o objeto com campos permitidos (allowlist) e injete o dono pela sessão.
5. ORM: use escopo por dono (`findFirst({ where: { id, userId: req.user.id } })`, `Model.findOne({ _id: id, owner: req.user.id })`), nunca `findById(req.params.id)` direto. Row Level Security (Postgres/Supabase) como segunda camada.
6. Multi-tenant: `tenant_id` da sessão em **todas** as consultas; teste com duas contas.
7. Teste obrigatório: com a conta A, peça os IDs da conta B (leitura, edição, exclusão, download). Todos devem dar **404**.

```js
app.get("/api/pedidos/:id", requireAuth, async (req, res, next) => {
  try {
    // ERRADO (qualquer usuário logado lê qualquer pedido):
    //   db.query("SELECT * FROM pedidos WHERE id = $1", [req.params.id])
    // CERTO: a posse faz parte da consulta; o que não é dele responde 404
    const { rows } = await db.query("SELECT id, total, status FROM pedidos WHERE id = $1 AND usuario_id = $2", [req.params.id, req.user.id]);
    if (rows.length === 0) return res.status(404).json({ erro: "Não encontrado." });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

// Atualização e exclusão também carregam a posse (e conferem se alguma linha mudou)
app.patch("/api/pedidos/:id", requireAuth, express.json({ limit: "10kb" }), async (req, res, next) => {
  try {
    const obs = typeof req.body?.observacao === "string" ? req.body.observacao.slice(0, 500) : null;   // campo permitido; dono NUNCA vem do corpo
    const r = await db.query("UPDATE pedidos SET observacao = $1 WHERE id = $2 AND usuario_id = $3", [obs, req.params.id, req.user.id]);
    if (r.rowCount === 0) return res.status(404).json({ erro: "Não encontrado." });
    res.json({ ok: true });
  } catch (err) { next(err); }
});
```

## 4. Limites de recursos e anti-abuso (A10/A06)

Sem teto, uma requisição grande esgota **memória**, um usuário enche o **disco**, um loop de comentários infla o **banco** e conexões lentas seguram o servidor. Falhe fechado: acima do limite, a requisição é recusada (413/400/429), nunca "tentar processar mesmo assim".

| Recurso | Limite rígido (ajuste ao caso) | Onde |
|---|---|---|
| Corpo JSON | `express.json({ limit: "100kb" })` (formulários simples e auth: `"10kb"`) | parser, **por rota** |
| `urlencoded` | `{ extended: false, limit: "10kb", parameterLimit: 50 }` | parser |
| Corpo cru (webhooks) | `express.raw({ type: "application/json", limit: "100kb" })` | parser |
| Upload | `limits: { fileSize, files: 1, fields, fieldSize }` | parser (multer/busboy) |
| Corpo na borda | Nginx `client_max_body_size 1m;` (maior só na rota de upload); Apache `LimitRequestBody` | proxy/servidor |
| Texto em campos | `maxlength` no HTML **e** o mesmo máximo no servidor (nome 80, e-mail 120, mensagem 600, comentário 2000) | front (UX) + **servidor (autoridade)** |
| Paginação | `Math.min(Number(req.query.limit) \|\| 20, 100)`; teto de `page`/`offset` | servidor |
| Cotas por usuário | armazenamento total, uploads/dia, comentários/hora, itens totais | banco + servidor |
| Taxa | rate limit por IP **e** por usuário nas rotas de escrita, login e busca | servidor/proxy |
| Tempo | `headersTimeout`, `requestTimeout`, timeout de consulta (`statement_timeout`) e de requisição de saída | servidor/banco |
| Banco | `LIMIT` em toda listagem, pool de conexões com teto, sem `SELECT *` sem limite | consultas |
| Entrada complexa | profundidade/tamanho de JSON, regex sem backtracking catastrófico, nada de descompactar sem limite | validação |

```js
const comentarioSchema = (corpo) => {
  const texto = typeof corpo?.texto === "string" ? corpo.texto.trim() : "";
  if (texto.length < 1 || texto.length > 2000) return null;     // máximo imposto no servidor, igual ao maxlength do HTML
  return { texto };                                             // só o campo esperado: o resto do corpo é descartado
};

app.post("/api/comentarios", requireAuth, limiteEscrita, express.json({ limit: "10kb" }), async (req, res, next) => {
  try {
    const dados = comentarioSchema(req.body);
    if (!dados) return res.status(400).json({ erro: "Dados inválidos." });
    const { rows } = await db.query("SELECT COUNT(*) AS n FROM comentarios WHERE usuario_id = $1 AND criado_em > now() - interval '1 hour'", [req.user.id]);
    if (Number(rows[0].n) >= 30) return res.status(429).json({ erro: "Limite de comentários por hora atingido." });   // cota por usuário
    await db.query("INSERT INTO comentarios (usuario_id, texto) VALUES ($1, $2)", [req.user.id, dados.texto]);
    res.status(201).json({ ok: true });
  } catch (err) { next(err); }
});
```

No Express, trate também o estouro do limite no tratador central: `err.type === "entity.too.large"` ⇒ **413** com mensagem genérica (o starter já faz). Configure os timeouts do servidor (`server.headersTimeout`, `server.requestTimeout`) como no `server.js` do starter.

## 5. Verificação

- `python scripts/audit.py <projeto>` acusa: `express.json()` sem limit, upload sem `limits.fileSize`/magic bytes/UUID ou salvo em `public/`, fetch de URL do usuário sem anti-SSRF, consulta por id sem filtro de posse, dono vindo do corpo, `<textarea>` sem `maxlength`, Nginx sem `client_max_body_size`.
- `cd assets/starter/server && npm test` roda os testes das bibliotecas (tipos disfarçados, `169.254.169.254`, `::ffff:127.0.0.1`, DNS que aponta para IP interno, redirect para metadados, servidor real em `127.0.0.1` que nunca recebe conexão).
- Teste manual: enviar um `.php` renomeado para `.jpg`, um arquivo acima do limite, `?url=http://169.254.169.254/`, `?url=http://127.0.0.1:6379`, e pedir o ID de outra conta. Todos devem ser negados (400/413/404).

## 6. Checklist (inclua só o que se aplica)

```
[x] Upload: tipo real por magic bytes, tamanho no parser, UUID, fora de public/, servido por rota autenticada com nosniff
[x] Cota por usuário (armazenamento e quantidade) e rate limit no upload
[x] Anti-SSRF: IP resolvido validado e fixado, redirects revalidados, 169.254.169.254/127.0.0.1/10.x/172.16-31.x/192.168.x bloqueados
[x] IDOR: toda consulta privada filtra por user_id da sessão; 404 para registro alheio; sem user_id vindo do cliente
[x] Limites: corpo JSON com limit, maxlength no HTML e no servidor, paginação com teto, timeouts e rate limit
[ ] Pendente (usuário): client_max_body_size/LimitRequestBody no proxy, IMDSv2 na nuvem, teste com duas contas (IDOR), antivírus se receber anexos de terceiros
```
