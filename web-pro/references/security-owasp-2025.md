# Segurança web-pro (OWASP Top 10:2025)

Conteúdo: A01 · A02 · **Fronteira front-end × back-end** · **Arquivos públicos por allowlist e blindagem do front-end** · **Painel admin isolado** · **Mass Assignment** · **Projeção estrita** · **Aleatoriedade segura** · **Inteiros** · **Reautenticação e transações** · **Rotas administrativas (404 para não autorizados)** · A03/A08 · A04/A07 · A05 · A06 · A09/A10 · Mapa rápido · Limites do front-end

Outros arquivos: `auth-providers.md` (login), `payments-pci.md` (pagamentos), `lgpd-privacidade.md` (dados pessoais), `upload-ssrf-idor-limites.md` (upload, SSRF, IDOR, limites de recursos).

Princípio: o navegador é território do atacante. Tudo que o front-end faz para segurança é conforto de uso; a barreira real fica no servidor.

## A01 Broken Access Control
- Deny by default: toda rota exige autenticação e autorização explícitas.
- Verifique **posse do registro** no servidor, não só o papel. Evita IDOR (acessar `/pedidos/124` de outra pessoa).

```js
// Express: consulta já filtra pelo dono; se não é dele, é 404 (não revela existência)
app.get("/api/pedidos/:id", requireAuth, async (req, res, next) => {
  try {
    const { rows } = await db.query(
      "SELECT id, total FROM pedidos WHERE id = $1 AND usuario_id = $2",
      [req.params.id, req.user.id]
    );
    if (rows.length === 0) return res.status(404).json({ erro: "Não encontrado" });
    res.json(rows[0]);
  } catch (err) { next(err); }
});
```
- **IDOR:** toda consulta de dado privado filtra pela posse do usuário da sessão (`WHERE id = $1 AND user_id = $2`), 404 para registro alheio; nunca `user_id` vindo do cliente. Detalhes em `upload-ssrf-idor-limites.md`.
- Rotas administrativas: ver a seção *Rotas administrativas* (sem rastro no front-end e **404** para não autorizados, nunca 401/403).
- CORS: lista fixa de origens. Nunca `*` com credenciais, nunca refletir o `Origin` recebido.

```js
const ORIGENS = new Set(["https://www.exemplo.com.br"]);
const corsOptions = { origin: (o, cb) => cb(null, !o || ORIGENS.has(o)), credentials: true };
```

## A02 Security Misconfiguration
Cabeçalhos como **cabeçalhos HTTP** (meta CSP é fallback e não cobre `frame-ancestors`; HSTS só vale por cabeçalho):

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
```
- **Sem `'unsafe-inline'` e sem `'unsafe-eval'`** em `script-src`. Para isso, JS e CSS ficam em arquivos. Se houver script inline inevitável, use nonce por requisição ou hash.
- `preload` em HSTS só depois de confirmar que todos os subdomínios têm HTTPS.
- Nginx: `add_header ... always;` · Netlify/Cloudflare Pages: arquivo `_headers` · Vercel: `vercel.json` → `headers`. O starter traz `server/headers.conf` e `server/server.js`.
- Produção: `NODE_ENV=production`, sem páginas de debug, sem listagem de diretório, `X-Powered-By` desativado.
- Erros ao usuário: mensagem genérica + ID de correlação. Stack trace só no log.

## Fronteira front-end × back-end (A01, A04, A06)

Tudo que roda no navegador é público e alterável: o usuário vê o código, edita o DOM e forja requisições. Por isso estas operações **só existem no servidor/API**:

| Operação | No front-end é... | No servidor |
|---|---|---|
| Chave de API privada (pagamento, e-mail, IA, `service_role`) | vazamento imediato | variável de ambiente; o front chama **seu** endpoint |
| Conexão com banco (`pg`, `mongoose`, string `postgres://…`) | banco exposto | só a API se conecta; consultas parametrizadas |
| Cálculo de preço, frete, desconto, cupom, total | o usuário escolhe o valor que quiser | recalcula do catálogo; o cliente envia só `produtoId` e `quantidade` |
| Validação final de permissão e posse do registro | decorativa (esconder botão ≠ proteger) | verificada em toda requisição, deny by default |
| Decisão "pagamento aprovado", "pedido liberado" | qualquer um simula a página de sucesso | muda de estado só por webhook com assinatura verificada |
| Validação de entrada | só UX | autoridade: tipo, tamanho, formato, lista de permitidos |

Padrão correto para preço (nunca confie em valor vindo do cliente):

```js
const CATALOGO = { plano_pro: { precoCentavos: 9900 }, plano_basico: { precoCentavos: 4900 } };   // ou banco

app.post("/api/pedidos", requireAuth, express.json({ limit: "10kb" }), async (req, res, next) => {
  try {
    const { produtoId, quantidade, cupom } = req.body;
    const item = CATALOGO[produtoId];
    if (!item || !Number.isInteger(quantidade) || quantidade < 1 || quantidade > 20) return res.status(400).json({ erro: "Pedido inválido" });
    const desconto = await descontoDoCupom(cupom, req.user.id);          // cupom validado AQUI (existência, validade, limite de uso)
    const total = Math.max(0, item.precoCentavos * quantidade - desconto);
    // total vai para o gateway; o front nunca envia nem vê a conta
    res.status(201).json({ total });
  } catch (err) { next(err); }
});
```
Segredo no front-end por engano: variáveis com prefixo público (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_`) são **embutidas no bundle**. Só chaves *publicáveis* (ex.: Stripe `pk_…`) podem ter esse prefixo. Se um segredo já foi publicado, **revogue e gere outro**; apagar do código não basta (fica no histórico e em caches).

## Arquivos públicos por ALLOWLIST (deny by default) e blindagem do front-end (A01, A02)

### Política: só o que está na lista é servido
Uma **lista de proibidos** (".env, .bak, .sql, .git...") falha por construção: nega só o que alguém lembrou. `.map`, `.json`, `.md`, `.txt`, `.php`, `.sh`, `package.json` e qualquer extensão nova passam. Por isso a regra é a inversa:

| Decisão | Regra |
|---|---|
| **Serve** | `/` (sem extensão) e arquivos com extensão em **`.html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico`**; `/api/` segue para o servidor |
| **404 sempre** | segmento que começa com ponto **após decodificação múltipla** (`/.env`, `/%2eenv`, `/%252eenv`, `/.git`, `/css/.env`, `/.env.html`); byte nulo (`\0`, `%00`); `\`, `..`, codificação inválida ou com mais de 5 camadas; diretório, barra final ou caminho sem extensão |
| **404 por padrão** | toda outra extensão: `.map .bak .sql .json .md .txt .php .sh .yml .log .zip`... |

Detalhes que evitam os dois tipos de bug:
- **Falso bloqueio** (derruba o site): o critério é "extensão fora da lista" e "segmento que *começa* com ponto". Um ponto no meio do nome (`base.css`, `privacidade.html`, `main.min.js`, `foto.2x.png`) é normal e passa. Todo servidor entregue precisa de teste que prove **200** nesses arquivos e **404** nos sensíveis.
- **Falso permissivo** (vaza): o 404 tem **corpo idêntico** para arquivo inexistente, extensão proibida e oculto (não confirma existência); o arquivo é resolvido por `realpath` dentro de `public/` (link simbólico para fora é negado); só `GET`/`HEAD`.
- SVG da allowlist é **ativo próprio** do site. SVG enviado por usuário nunca entra em `public/` (ver `upload-ssrf-idor-limites.md`).
- `.well-known/` fica bloqueado. Para certificado por HTTP-01, abra uma exceção **estreita** (`/.well-known/acme-challenge/`) ou use DNS-01.

Implementações equivalentes no starter (copie, não reescreva de memória):
- **Node:** `server/bloqueio.js` (`decidirCaminho`, `servirPublico`, `EXTENSOES_PUBLICAS`), usado como middleware no `server.js`. Testes: `npm test` (bloqueio e painel admin, entre outros), incluindo servidor HTTP real e a `public/` verdadeira do starter.
- **Nginx:** `server/headers.conf`: `if` de URI bruta, `location ~ /\.` (404), `location ^~ /api/`, `location = /`, `location ~* \.(html|css|js|woff2?|png|jpe?g|webp|svg|ico)$`, e `location / { return 404; }`.
- **Apache:** `server/apache.htaccess`: `RewriteRule (^|/)\. - [R=404,L]`, condições `!\.(html|css|js|...)$` e `Options -Indexes` (404 explícito, não 403).
- `server/simular_config.py` simula essas regras a partir dos próprios arquivos (41 casos); **não é** o Nginx/Apache real: confirme depois de publicar com `curl -sI https://SEU-SITE/privacidade.html` (200) e `/.env`, `/%2eenv`, `/main.js.map`, `/backup.sql` (404).
- Netlify/Vercel/Cloudflare Pages: publique só `public/`/`dist/`, sem `.map`, `.json`, `.md`, `.txt`, `.sql`, `.env`; confirme o diretório de publicação.

Estrutura (continua valendo; a allowlist é a segunda barreira, não a primeira):

```
projeto/
├── .env                ← FORA da raiz web (e no .gitignore)
├── .git/               ← FORA
├── server/             ← código do servidor FORA
├── backups/*.sql       ← FORA
└── public/             ← única pasta servida; só ativos da allowlist
```
Nunca em `public/`: `.env*`, `.git/`, `.svn/`, `.htpasswd`, backups (`.bak`, `.old`, `*~`), dumps e bancos (`.sql`, `.sqlite`, `.db`), chaves (`.pem`, `.key`), logs, `package.json`, `docker-compose.yml`, `.map`, `.md`, `.php`, `.sh`. Use `.env.example` sem valores reais.

### Blindagem do front-end: `.js`, `.css` e `.html` de `public/` são públicos
O navegador baixa e mostra tudo. Regras:
1. **Nenhuma lógica sensível, estrutura de banco, nome de tabela ou rota administrativa** em `public/`: nada de SQL, ORM/conexão (`sequelize`, `mongoose`, `prisma`, `Pool`), esquema, `.from('tabela')`, cálculo de preço/desconto/frete/comissão, decisão de permissão (`isAdmin`, `role === 'admin'`) como controle real, nem `/admin`. O front só chama a API; autoridade é do servidor (ver *Fronteira front-end × back-end*).
2. **Nenhum comentário interno** em `.js`, `.css` ou `.html` públicos: `// TODO`, `FIXME`, `/* rota ... */`, descrições de banco, servidor, ambientes ou defesas (CSRF, rate limit, honeypot), detalhes de arquitetura. Só banner de licença (`/*! ... */`, `@license`). Documentação mora no repositório, fora de `public/`; o build de produção minifica e remove comentários.
3. **Nenhum Source Map**: sem arquivos `.map` em `public/` e sem `//# sourceMappingURL=` (ou `/*# sourceMappingURL= */`) nos arquivos. O `.map` contém o código original, os comentários e a árvore do projeto. Configure o bundler para produção sem source maps (ou publique-os só em ambiente interno autenticado).
4. Revise o bundle final (`view-source`, aba Sources do DevTools): se algo que você não mostraria a um atacante aparece lá, não pode estar lá.

Como verificar: `python scripts/audit.py <projeto>` acusa comentários internos (erro) e demais comentários (aviso), `sourceMappingURL`, `.map`/`.sql`/`.md`/`.php`/`.sh`/ocultos em `public/`, SQL/ORM no front, e avisa sobre permissão e preço decididos no navegador. Também reprova config que bloqueie por lista de proibidos em vez de allowlist e allowlist que inclua `.map`, `.json`, `.txt`, `.md` etc.

## Rotas administrativas: nenhum rastro no front-end, 404 no servidor (A01)

Esconder no navegador **não esconde nada**: `display:none`, atributo `hidden`, `visibility:hidden`, classe `.d-none` e `opacity:0` deixam o link no código-fonte e no DevTools. Quem lê o HTML, o JS ou o CSS acha o caminho.

**Proibido em tudo que chega ao navegador** (HTML, CSS, JS, bundles, source maps, `robots.txt`, `sitemap.xml`, manifest):
- links, botões ou menus para o painel, mesmo ocultos ou desabilitados;
- comentários citando rotas admin, endpoints restritos ou "TODO: só equipe" (`<!-- -->`, `//`, `/* */`);
- caminhos óbvios: `/admin`, `/administrator`, `/painel`, `/backoffice`, `/wp-admin`, `/wp-login.php`, `/phpmyadmin`, `/cpanel`, `/api/admin/…`;
- `Disallow: /admin` no `robots.txt` (é um aviso de onde fica o painel; `robots.txt` não protege nada);
- JS que mostra/oculta elemento de admin conforme o papel (`if (user.isAdmin) el.hidden = false`): o elemento já está no DOM;
- nomes de pasta `admin/` ou `painel/` dentro de `public/`.

**Como chegar ao painel sem rastro no front-end**
1. A interface administrativa é entregue **pelo servidor, só depois de autenticação e permissão**. Para quem não é admin, o HTML **nem contém** o link (o servidor não o renderiza), em vez de escondê-lo com CSS.
2. Em SPA: o *bundle* do admin fica fora de `public/` e é servido por uma rota protegida que devolve 404 aos demais. Não coloque o código do painel no bundle público.
3. O caminho do painel vem de configuração (`ADMIN_BASE_PATH` em variável de ambiente), não é `/admin` e não aparece em nenhum arquivo servido. Quem administra guarda o endereço (favorito, gerenciador de senhas, documentação interna). Um caminho pouco óbvio **complementa** o controle real, não o substitui.
4. Opcional e recomendado: painel em outro host/subdomínio acessível só por VPN ou lista de IPs, e MFA obrigatório para administradores.

**No servidor: autenticação + permissão (RBAC) em toda rota administrativa, deny by default, e 404 para qualquer não autorizado.** Responder 401, 403 ou redirecionar para a tela de login **confirma que a rota existe**. O não autenticado e o autenticado sem papel recebem a **mesma resposta 404** de uma rota inexistente (mesmo corpo e mesmos cabeçalhos).

```js
// Resposta idêntica à de qualquer rota inexistente
const naoEncontrado = (_req, res) => res.status(404).json({ erro: "Não encontrado." });

// Guard: sessão válida + papel exigido; qualquer falha (inclusive erro interno) vira 404 = falha fechada
export const exigirPapel = (...papeis) => async (req, res, next) => {
  try {
    const usuario = await usuarioDaSessao(req);                    // valida sessão no servidor
    if (!usuario || !papeis.includes(usuario.papel)) return naoEncontrado(req, res);
    req.user = usuario;
    next();
  } catch {
    return naoEncontrado(req, res);
  }
};

// Caminho vem de configuração, nunca de literal no front-end
const BASE = process.env.ADMIN_BASE_PATH;                           // ex.: /gestao-9f3k2x (secreto, só em variável de ambiente)
if (BASE) {
  const admin = express.Router();
  admin.use(exigirPapel("admin"));                                  // vale para TODAS as rotas do roteador
  admin.get("/usuarios", async (req, res, next) => { try { res.json(await listarUsuarios()); } catch (e) { next(e); } });
  admin.post("/usuarios/:id/desativar", exigirCsrf, async (req, res, next) => { try { /* ... */ res.json({ ok: true }); } catch (e) { next(e); } });
  app.use(BASE, admin);
}
app.use(naoEncontrado);                                             // 404 final, o mesmo para tudo que não existe
```

Complementos: rate limit nas tentativas de acesso à área admin e alerta em picos de 404 nesse prefixo (A09); log do acesso admin sem dados pessoais; CORS fechado; ações sensíveis com reautenticação. Proteja também os endpoints de API que o painel usa (um endpoint `/api/usuarios` sem RBAC é um painel admin sem porta).

Como verificar: `curl -si https://SEU-SITE/admin` e a rota real do painel, sem sessão e com sessão de usuário comum: as duas respostas devem ser **404 idêntico**. O auditor (`scripts/audit.py`) acusa qualquer rastro no front-end e guards que devolvem 401/403.

## Painel admin isolado em `server/private-admin/` (A01)

`admin.html`, `admin.css` e `admin.js` **nunca** ficam em `public/` (nem com outro nome: `admin-panel.js`, `user-admin.js`). Todos os ativos do painel moram em `server/private-admin/` e só saem por uma rota autenticada que valida **sessão e cargo (RBAC) no servidor**; para qualquer não autorizado a resposta é **404 idêntico** ao de uma rota inexistente.

- **Implementação no starter:** `server/admin.js` (`tratarAdmin`, `validarBaseAdmin`), ligado no `server.js` antes do handler público. O prefixo vem de `ADMIN_BASE_PATH` no `.env` (ex.: `/gestao-9f3k2x7q1m`): longo, aleatório, nunca `/admin`, `/painel`, `/backoffice`; `validarBaseAdmin` recusa os óbvios. Sem a variável, o painel simplesmente não existe.
- **Fluxo:** sem sessão, usuário comum, erro ao ler a sessão ou método diferente de GET → 404 (falha fechada). Admin autenticado → ativos servidos pela mesma allowlist (`.html .css .js`), com `Cache-Control: private, no-store`, `X-Robots-Tag: noindex` e `nosniff`. `.env`, `.json`, `..`, `%2e` continuam 404 até para o admin. `GET ADMIN_BASE_PATH` sem barra final redireciona (308) só para quem está autorizado.
- **API do painel** (`ADMIN_BASE_PATH/api/...`): depois de autenticado o handler devolve o controle ao roteador, e **cada rota repete a verificação** de papel e posse. Sessão é validada por `usuarioDaSessao`, que no starter é um stub que **nega tudo** (troque pela validação real; ver `auth-providers.md`).
- **Nunca verifique ou libere permissão de administrador no front-end:** nada de `isAdmin`, `profile.role === 'admin'` vindo de JSON interceptável para decidir o que renderizar, exibir menu ou liberar rota. O link do painel não existe no HTML público; quem administra guarda o endereço. O front do painel (`private-admin/admin.js`) só chama a API e mostra o que o servidor devolver.
- **Testes:** `server/admin.test.mjs` (`npm test`) cobre 404 idêntico para os quatro casos negados, 200 com cabeçalhos privados para o admin, allowlist dentro do painel, prefixo fora do escopo, base óbvia recusada e a verificação de que `public/` não contém nenhum `admin.*`.
- **Auditor:** `ERRO` para `admin.*`, `admin-*.js`, `painel`, `backoffice` dentro de `public/`, comparação de cargo/`isAdmin` no front-end e links/comentários/`robots.txt` com rota admin.

## Mass Assignment: nunca passe `req.body` ao banco (A01)

Um `PATCH /perfil` com `update(req.body)` deixa o cliente enviar `{"role":"admin","isAdmin":true,"is_exempt":true,"saldo":999999,"plano":"enterprise"}` e se promover. Regra: o servidor **extrai explicitamente** só os campos editáveis (allowlist) e ignora o resto.

```js
import { extrair, CamposInvalidos } from "./lib/campos.js";

const CAMPOS_EDITAVEIS = ["nome", "bio"];

app.patch("/api/perfil", requireAuth, express.json({ limit: "10kb" }), async (req, res, next) => {
  try {
    // ERRADO: Usuario.update(req.body) / Object.assign(usuario, req.body) / { ...req.body } / Object.keys(req.body) como colunas
    const dados = extrair(req.body, CAMPOS_EDITAVEIS, { estrito: true });      // estrito: campo extra => CamposInvalidos
    if (!dados) return res.status(400).json({ erro: "Dados inválidos." });
    await db.query("UPDATE usuarios SET nome = COALESCE($1, nome), bio = COALESCE($2, bio) WHERE id = $3", [dados.nome ?? null, dados.bio ?? null, req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    if (err instanceof CamposInvalidos) return res.status(400).json({ erro: "Dados inválidos." });   // tentativa registrada no log, sem listar os campos ao cliente
    next(err);
  }
});
```
- `extrair()` **falha na configuração** se a allowlist de edição incluir campo privilegiado (`role`, `isAdmin`, `is_exempt`, `saldo`, `plano`, `user_id`, `password`, `twoFactorSecret`, `id`...). Esses campos só mudam por rota administrativa própria (RBAC no servidor) com `permitirPrivilegiados: true`.
- O dono do registro (`user_id`, `tenant_id`) vem sempre da **sessão**, nunca do corpo (ver IDOR em `upload-ssrf-idor-limites.md`).
- A allowlist também barra *prototype pollution* (`__proto__`, `constructor`): só chaves listadas são copiadas.

## Projeção estrita: nunca `SELECT *` nem segredo na resposta (A01, A02)

- **Proibido** `SELECT *` e `RETURNING *`. Liste as colunas. Proibido devolver `password`, `passwordHash`, `senha_hash`, `twoFactorSecret`, `totp_secret`, `segredoCifrado`, códigos de backup, `refresh_token` ou `token_hash` em qualquer resposta de API.
- Devolva ao cliente só a **projeção pública**: `projetar(registro, ["id", "nome", "email"])` (`lib/campos.js`). Se a lista pública contiver um campo sensível, a função **lança erro** (falha fechada).
- O estado de 2FA vai ao cliente como `{ ativo, pendente, backupRestantes }`, nunca o segredo (`estadoPublico` em `lib/doisfatores.js`).
- **Token jamais derivado da senha** (`SHA256(senha)`, `md5(email+senha)`): token de sessão/reset é `crypto.randomBytes` e só o hash dele vai ao banco.
- **Valide acesso no servidor antes de enviar qualquer HTML restrito**: a página de área logada, o painel e o `.html` de admin são entregues por rota que checa sessão (e papel) primeiro; não existem como arquivo público "escondido".

## Aleatoriedade segura (A04)

Nunca use `Math.random()` (nem `random.random`, `rand`, `mt_rand`, `uniqid`) para token, código 2FA, senha temporária, id público, convite, cupom, nonce ou **sorteio**. Use exclusivamente o gerador criptográfico **do servidor**: `lib/aleatorio.js` (`tokenSeguro`, `codigoNumerico6` = `crypto.randomInt(100000, 1000000)`, `inteiroSeguro`, `embaralhar`/`sortear` com Fisher-Yates sobre `randomInt`). **Nunca aceite seed, token, nonce, salt ou código gerado no cliente.** `Math.random()` só serve para efeito visual sem consequência (um tremor de animação, por exemplo).

## Inteiros estritos e dinheiro (A06)

Todo índice, quantidade, id numérico e valor em centavos passa por `inteiro()` (`lib/campos.js`) no servidor: aceita número inteiro seguro ou string `^-?(0|[1-9]\d{0,14})$` e recusa `7.5`, `"7.5"`, `NaN`, `Infinity`, `"1e3"`, `"0x10"`, `" 7"`, `true`, `null`, arrays e objetos. `parseInt("7.5")` vira `7` em silêncio e `Number("")` vira `0`: não use para validar. Dinheiro em **centavos inteiros**, nunca `float`.

## Reautenticação e atomicidade em dados críticos (A06, A07)

- **Trocar senha ou e-mail exige a senha atual, verificada no servidor** (`alterarSenha`, `alterarEmail` em `lib/transacoes.js`). A senha atual vive só no objeto `credenciais` durante a verificação e é **descartada logo depois** (`credenciais.senhaAtual = undefined`, inclusive se a verificação falhar); nunca vai para `localStorage`/`sessionStorage`, log ou banco. Limite honesto: strings em JavaScript são imutáveis e não dá para "zerar" a memória; reduza o tempo de vida e não deixe a senha em estruturas de longa duração. Após trocar a senha, as outras sessões são encerradas.
- **Saldo, estoque e credenciais mudam dentro de transação atômica com lock de linha**: `BEGIN` → `SELECT ... FOR UPDATE` → `UPDATE` condicionado → `COMMIT`, com `ROLLBACK` em qualquer erro e conexão sempre devolvida (`transacao()`). O `UPDATE` repete a condição (`WHERE saldo >= $1`, `WHERE estoque >= $1`), então mesmo sem lock ele não deixa o saldo negativo. Ler o saldo, calcular no JavaScript e gravar **perde atualizações** em requisições simultâneas (race condition).
- **Como foi verificado:** o contrato (ordem `BEGIN`/`FOR UPDATE`/`UPDATE`/`COMMIT`/`ROLLBACK`, parametrização, descarte da senha, `inteiro()`) é testado com um cliente Postgres simulado em `lib/transacoes.test.mjs`. Uma demonstração com SQLite real da perda de atualização existe no mesmo arquivo e é opcional (`TESTE_SQLITE=1`). O comportamento do lock em si depende do PostgreSQL: teste com duas conexões no seu banco.

## A03 + A08 Supply Chain e Integridade
- Dependência só se for necessária. Versões **fixas** (lockfile commitado), `npm audit` / `npm ci` no deploy.
- Recurso externo (script, CSS, fonte):

```html
<script src="https://cdn.exemplo.com/lib@1.2.3/lib.min.js"
        integrity="sha384-HASH_REAL_AQUI"
        crossorigin="anonymous" defer></script>
```
  Gere o hash com `openssl dgst -sha384 -binary arquivo.js | openssl base64 -A`. **Nunca invente um hash**: se não puder calcular, hospede o arquivo localmente e avise.
- Fontes e ícones: hospede localmente. O CSS do Google Fonts não tem hash estável.
- Links externos: `target="_blank"` sempre com `rel="noopener noreferrer"`.
- **Scripts de instalação** (`preinstall`/`postinstall`) são vetor clássico de roubo de `.env`: instale com `npm ci --ignore-scripts` quando possível, revise dependências novas e nunca deixe código que leia o `.env`/`process.env` inteiro e faça requisição de rede. O auditor acusa esses padrões.
- Não carregue scripts de terceiros "por via das dúvidas" (analytics, chat). Cada um é superfície de ataque e precisa entrar na CSP.

## A04 + A07 Criptografia e Autenticação

**Prioridade: não escreva autenticação do zero.** Use Better Auth, Auth.js, Auth0 ou Clerk (escolha e justificativa em `auth-providers.md`). O restante desta seção descreve os controles que valem tanto para um provedor (configuração) quanto para o modo caseiro, que só é feito a pedido explícito do usuário e depois de um aviso (ver `auth-providers.md`).
- HTTPS em tudo + HSTS. Segredos em variáveis de ambiente, nunca no repositório ou no JS do cliente.
- Senhas: **Argon2id** (preferido) ou bcrypt (custo ≥ 12). Nunca SHA/MD5 puro.

```js
import argon2 from "argon2";
const hash = await argon2.hash(senha, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
const ok = await argon2.verify(hash, senhaDigitada);
```
- Sessão em cookie:

```js
res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "strict", maxAge: 1000 * 60 * 60 * 8, path: "/" });
```
  Token aleatório de ≥ 128 bits (`crypto.randomBytes(32)`), regenerado no login, invalidado no logout.
- Login: rate limit por IP **e** por conta (ex.: 5 tentativas / 15 min), mensagem sempre igual e tempo de resposta parecido, mesmo quando o usuário não existe:

```js
const INVALIDO = { erro: "Usuário ou senha inválidos" };
const user = await buscarPorEmail(email);
const hashAlvo = user?.hash ?? HASH_FALSO;      // hash falso pré-calculado: iguala o tempo de resposta
const ok = await argon2.verify(hashAlvo, senha);
if (!user || !ok) return res.status(401).json(INVALIDO);
```
- Recuperação de senha: resposta idêntica exista ou não o e-mail; token de uso único com expiração curta.
- CSRF: `SameSite=Strict` + token anti-CSRF **e** verificação de `Origin`/`Sec-Fetch-Site` em toda rota que altera estado (código em `auth-providers.md`).

## A05 Injection e XSS

**Upload e SSRF também são entradas hostis** (detalhes e código testado em `upload-ssrf-idor-limites.md`):
- **Upload:** `accept` do HTML não é segurança. O servidor valida o tipo real (magic bytes), impõe tamanho máximo no parser, renomeia com UUID e grava fora de qualquer diretório servido/executável (`lib/magic-bytes.js`).
- **SSRF:** se o servidor busca URL informada por usuário (preview, importar imagem, webhook de saída), bloqueie `127.0.0.1`/`localhost`, `10.x`, `172.16-31.x`, `192.168.x`, `169.254.169.254` e IPv6 interno **pelo IP resolvido**, fixe o IP na conexão e revalide cada redirect (`lib/ssrf.js`).
Front-end:
```js
// ERRADO: el.innerHTML = dadoDoUsuario;
el.textContent = dadoDoUsuario;                     // certo
const a = document.createElement("a");              // montar elementos, não strings HTML
a.href = new URL(url, location.origin).href;        // valide esquemas: só http(s)
```
- Se for imprescindível renderizar HTML do usuário: sanitização estrita com DOMPurify (versão fixa, hospedada localmente) e, idealmente, Trusted Types.
- Proibidos: `eval`, `new Function`, `document.write`, `setTimeout("string")`, `javascript:` em href.

Back-end/banco:
```js
// ERRADO: db.query(`SELECT * FROM users WHERE email = '${email}'`)
await db.query("SELECT id FROM users WHERE email = $1", [email]);   // parametrizado
```
Use ORM com consultas parametrizadas; para ordenação/colunas dinâmicas, **lista de permitidos** (nunca interpolar). Valide entrada por esquema (tipo, tamanho, formato) e **escape na saída** conforme o contexto (HTML, atributo, URL).

## A06 Insecure Design (complementa o pedido)
Modele o abuso antes de codar: o que um robô faria com este formulário? Todo recurso tem teto: corpo (`limit`), campos (`maxlength` no HTML **e** no servidor), paginação, cotas por usuário e timeouts (tabela completa em `upload-ssrf-idor-limites.md`, seção 4). Limite tamanho do corpo (`express.json({ limit: "10kb" })`), rate limit por rota, campos com tamanho máximo no servidor, e-mail de contato sem reflexo do conteúdo em outras mensagens (header injection).

## A09 + A10 Logs e Exceções (fail closed)
- **Tratamento centralizado**: um único middleware de erros; rotas usam `try/catch` e chamam `next(err)`.
- **Falha fechada**: se a validação, a autenticação ou o armazenamento falharem, a operação é **negada**, nunca concluída "por padrão". No cliente: se o `fetch` falhar, mostrar erro, não sucesso.
- **Esgotamento de recursos é falha de A10:** acima do limite, recuse (413/400/429); nunca "tente processar mesmo assim". Trate `entity.too.large` como 413 genérico.
- Também capture `unhandledRejection`/`uncaughtException`: registrar e encerrar o processo (o orquestrador reinicia), em vez de continuar em estado incerto.
- Logs: eventos de segurança (login falho, 403, rate limit) com data, IP, rota e ID de correlação. **Nunca** senha, token, cookie, corpo do formulário, e-mail completo ou dado pessoal. Redija campos sensíveis:

```js
const SENSIVEIS = /^(senha|password|token|authorization|cookie|email|mensagem)$/i;
const limpar = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, SENSIVEIS.test(k) ? "[redigido]" : v]));
```
- Alertas: picos de 401/403/429 devem gerar notificação (A09 fala também de "alerting", não só de gravar).

## Mapa rápido: onde cada coisa vive

| Proteção | Cliente | Servidor/host |
|---|---|---|
| CSP | meta (fallback) | cabeçalho (**autoridade**) |
| HSTS, frame-ancestors | não funciona via meta | cabeçalho |
| Validação de formulário | UX | **obrigatória** (autoridade) |
| Honeypot / rate limit | desencoraja bots simples | rate limit real no servidor/proxy |
| Autorização | nunca confiável | **toda** verificação |
| Cookies de sessão | n/a (HttpOnly impede leitura por JS) | flags HttpOnly/Secure/SameSite |
| Chaves privadas, banco, preço/desconto, confirmação de pagamento | **nunca** | **sempre** (ver *Fronteira front-end × back-end*) |
| `.env`, `.git`, `.map`, backups, `.json`/`.txt`/`.md` | n/a | fora de `public/` + **allowlist** de extensões (deny by default) e 404 para segmento com ponto |
| Comentários, SQL, tabelas, Source Maps | **nenhum** em `public/` | servidor guarda lógica e esquema |
| Upload | `accept` só UX | magic bytes + tamanho no parser + UUID + fora de `public/` + rota autenticada |
| Busca de URL externa | nunca | anti-SSRF (IP resolvido validado e fixado, redirects revalidados) |
| Posse do registro (IDOR) | nunca confiável | `WHERE id = $1 AND user_id = $2` com o usuário da sessão |
| Limites de corpo, campos, cotas | `maxlength` (UX) | `limit` nos parsers + validação de tamanho + cotas por usuário |
| Campos editáveis, projeção da resposta, aleatoriedade, inteiros | nunca confiável | allowlist (`extrair`), `projetar`, `crypto.randomInt/randomBytes`, `inteiro()` |
| Troca de senha/e-mail, saldo, estoque | só coleta a senha atual | reautenticação + transação com `FOR UPDATE` |
| Rotas/links de painel admin | **nenhum rastro** (nem `hidden`, nem comentário, nem `robots.txt`) | RBAC em toda rota admin + 404 para não autorizados |
| Consentimento LGPD | checkbox (UX) | validar `consentimento === true` e guardar a prova (`lgpd-privacidade.md`) |

## Limites do front-end
Site estático sem back-end não tem login, nem dados protegidos, nem controle de acesso real: não finja ter. Para formulário de contato, use um endpoint próprio (como o do starter) ou um serviço confiável; se a ação for simulada, deixe claro no código e na resposta que **nada é enviado**.
