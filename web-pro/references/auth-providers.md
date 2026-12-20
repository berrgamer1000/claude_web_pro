# Autenticação: provedor primeiro, caseiro só com aviso

Conteúdo: 1. Regra de decisão · 2. Qual provedor recomendar · 3. O que continua sendo seu mesmo com provedor · 4. Modo caseiro (aviso obrigatório + código) · 5. Bibliotecas do starter (senha com pepper, tokens ES256, 2FA, reautenticação)

## 1. Regra de decisão

1. Login, cadastro, recuperação de senha, OAuth e sessão são terreno onde pequenos erros viram invasão. **Priorize sempre bibliotecas e provedores consolidados e bem mantidos** (Better Auth, Auth.js, Supabase Auth, Firebase Auth, Clerk, Auth0, Keycloak, AWS Cognito).
2. Escolha pelo cenário e pela stack do projeto (tabela abaixo, com 8 opções) e diga em uma frase **por que** escolheu.
3. Só escreva autenticação do zero se o usuário **insistir ou pedir explicitamente** ("faz o login você mesmo", "sem biblioteca", "quero criar meu próprio sistema de autenticação"). Nesse caso, siga a seção 4: **aviso primeiro, código depois**.
4. Pedido vago ("preciso de uma área de login") **não** é pedido de sistema caseiro: recomende um provedor.

## 2. Qual provedor recomendar

**Não se limite a dois nomes.** Indique livremente a opção mais adequada à **stack, ao banco e ao nível de operação** do projeto, entre as soluções consolidadas abaixo, e diga em uma frase por que ela vence as demais naquele cenário.

| Provedor | Modelo | Melhor quando | Cuidados específicos |
|---|---|---|---|
| **Better Auth** | Biblioteca open-source (MIT), self-hosted, TypeScript; usa o seu banco (SQLite/PostgreSQL/MySQL…) | Projeto novo em TS/Node/Next/Nuxt/SvelteKit etc. que quer dono dos dados e zero custo por usuário | Você opera banco e segredos; mantenha a versão atual. **Primeira escolha em projetos novos de TypeScript.** |
| **Auth.js (NextAuth)** | Biblioteca open-source, self-hosted | Projeto que **já usa** Auth.js | Desde set/2025 mantido pela equipe do Better Auth, em modo de correções de segurança; houve avisos em jul/2026. Em projeto novo, prefira Better Auth (exceção: sessão stateless sem banco). |
| **Supabase Auth** | Open-source (self-host possível) ou gerenciado, acoplado ao Postgres do Supabase | A stack já usa **Supabase/PostgreSQL**; quer login + autorização no banco | A autorização real é **Row Level Security (RLS)**: sem políticas RLS o banco fica aberto a quem tem a chave `anon`. A chave `service_role` **nunca** vai ao front-end. |
| **Firebase Auth** | SaaS do Google (Identity Platform para SAML/OIDC e recursos corporativos) | App **mobile-first** ou stack Firebase/Google Cloud (Firestore, Functions) | A autorização é feita pelas **Security Rules** e por validação do ID token no servidor; regras mal escritas expõem dados. Para SSO corporativo veja o Identity Platform. |
| **Clerk** | SaaS gerenciado, UI pronta | Apps React/Next.js que querem velocidade, MFA e social login sem operar nada | Confira plano e limites vigentes; dados de usuários ficam no provedor (cite na Política de Privacidade). |
| **Auth0 (Okta)** | SaaS gerenciado, maior ecossistema de SSO | Corporativo: SSO (SAML/OIDC), B2B/multi-tenant, auditoria e conformidade | Confira o plano que inclui SSO; custo cresce com usuários e recursos. |
| **Keycloak** | Open-source, **self-hosted** (provedor de identidade completo: OIDC, SAML, federação, console admin) | Controle total, SSO interno, exigência de dados on-premises, sem custo de licença | Exige **operação própria** (atualizações, banco, alta disponibilidade, hardening). Console de administração **nunca** exposto à internet pública (ver rotas administrativas). |
| **AWS Cognito** | SaaS da AWS (user pools, federação, hosted UI) | Stack já na **AWS** (API Gateway, Lambda, Amplify) | Valide o JWT no servidor (ex.: biblioteca oficial de verificação), configure os planos/recursos (Lite/Essentials/Plus) conforme a necessidade e revise a política de senhas e MFA. |

Atalhos de decisão:
- **Next.js/TypeScript novo, dados próprios** → Better Auth.
- **Já tem Supabase** → Supabase Auth (e escreva as políticas RLS junto).
- **App mobile ou ecossistema Google** → Firebase Auth.
- **Quer pronto e sem operar** → Clerk (apps React) ou Auth0 (quando há SSO/B2B).
- **Exigência de self-hosted corporativo/SSO interno** → Keycloak.
- **Infra na AWS** → Cognito.
- **Projeto não-JS** → mecanismo oficial do framework (Django `django.contrib.auth`, Laravel Fortify/Sanctum, Rails `has_secure_password`/Devise, Spring Security) ou Keycloak.

O que vale para **qualquer** escolha:
1. Antes de recomendar, **confira a versão atual, o estado de manutenção e os avisos de segurança** do projeto escolhido; fixe versões e rode `npm audit` (ou equivalente). Preço e limites de plano mudam: não os cite de memória.
2. Para integrar, siga a **documentação oficial** (APIs mudam entre versões); não reproduza trechos de memória.
3. **Nunca crie autenticação caseira sem o aviso obrigatório de risco** (seção 4). Ter vários provedores bons à disposição só reforça a regra.

## 3. O que continua sendo responsabilidade sua, mesmo com provedor

- **Autorização no servidor** em toda rota/API (A01): o provedor diz *quem* é o usuário; *o que* ele pode fazer e *de quem é cada registro* é verificação sua (com Supabase, as políticas RLS; com Firebase, as Security Rules; com Cognito/Keycloak, validação do token e dos papéis no servidor).
- **Rotas administrativas:** painel e APIs de admin exigem RBAC no servidor e respondem **404** a quem não é autorizado; nada de link ou rota admin no front-end (`security-owasp-2025.md`). Vale também para o console do Keycloak e para dashboards de provedores self-hosted.
- Cookies de sessão com `HttpOnly; Secure; SameSite` (confira a configuração padrão do provedor, não assuma).
- Segredos do provedor (`CLIENT_SECRET`, chaves) só no servidor, em variáveis de ambiente.
- MFA/passkeys habilitados para áreas administrativas.
- Rate limit nas rotas de login que **você** expõe e mensagens genéricas de erro.
- LGPD: o provedor passa a ser operador de dados pessoais; cite-o na Política de Privacidade (`lgpd-privacidade.md`).

## 4. Modo caseiro (somente a pedido explícito)

### 4.1 Aviso obrigatório: sempre ANTES de qualquer código

Emita, no início da resposta, este aviso (pode ajustar o texto, mantendo o conteúdo):

> **Aviso importante:** criar um sistema de autenticação próprio, do zero, aumenta bastante o risco de falhas críticas (vazamento de senhas, sequestro de sessão, contornos de login) e **não oferece garantia de 100% de segurança**. Bibliotecas e provedores consolidados (Better Auth, Auth.js, Auth0, Clerk) existem justamente para reduzir esse risco. Como você pediu a versão própria, vou implementá-la com as proteções mínimas: Argon2id, cookies HttpOnly + Secure + SameSite=Strict, proteção CSRF e rate limiting. Recomendo revisão de segurança antes de ir para produção.

Só depois do aviso entra o código. Não pergunte "tem certeza?" em loop: avise uma vez e atenda.

### 4.2 Requisitos obrigatórios (todos, sem exceção)

| Requisito | Como |
|---|---|
| Hash de senha | **Argon2id** (preferido) ou bcrypt custo ≥ 12, salt aleatório único por usuário (nunca derivado de e-mail) e **pepper** no `.env` (ver 5.1) |
| Cookie de sessão | `HttpOnly; Secure; SameSite=Strict; Path=/` (prefixo `__Host-`), token aleatório ≥ 256 bits, **só o hash do token** é guardado no banco |
| CSRF | token por sessão em rotas que alteram estado **+** verificação de `Origin` |
| Rate limiting | por IP e por conta no login e no cadastro |
| Mensagem de login | sempre "Usuário ou senha inválidos"; tempo de resposta semelhante com usuário inexistente |
| Regeneração de sessão | novo token a cada login; logout apaga a sessão no servidor |
| Consultas | parametrizadas |
| Logs | eventos de segurança sem senha, token, cookie ou e-mail completo |
| Recuperação de senha | resposta idêntica exista ou não o e-mail; token de uso único, hash no banco, expiração curta |

### 4.3 Código de referência (Express + PostgreSQL)

Dependências: `express`, `argon2`, `express-rate-limit`, `pg` (versões fixas, atuais).

```js
// auth.js: autenticação própria (usar só com o aviso da seção 4.1)
import express from "express";
import argon2 from "argon2";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";
import pg from "pg";

const db = new pg.Pool({ connectionString: process.env.DATABASE_URL });   // conexão só no servidor
export const auth = express.Router();

const COOKIE = "__Host-sid";                                            // __Host-: exige Secure, Path=/ e sem Domain
const SESSAO_MS = 1000 * 60 * 60 * 8;
const INVALIDO = { erro: "Usuário ou senha inválidos" };
const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex");
const ARGON = { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 };
const HASH_FALSO = await argon2.hash("senha-que-ninguem-usa", ARGON);    // iguala o tempo quando o usuário não existe
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// ---- Rate limiting: por IP (rota) ----
const limiteLogin = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  handler: (_req, res) => res.status(429).json({ erro: "Muitas tentativas. Tente mais tarde." }) });

// ---- CSRF: Origin confiável em toda rota que altera estado ----
const ORIGEM_PERMITIDA = process.env.APP_ORIGIN;                         // ex.: https://www.exemplo.com.br
function exigirOrigem(req, res, next) {
  if (req.headers.origin !== ORIGEM_PERMITIDA) return res.status(403).json({ erro: "Requisição inválida" });
  next();
}

// ---- Sessão: token aleatório no cookie, só o hash no banco ----
async function criarSessao(res, usuarioId) {
  const token = crypto.randomBytes(32).toString("base64url");
  const csrf = crypto.randomBytes(32).toString("base64url");
  await db.query("INSERT INTO sessoes (token_hash, usuario_id, csrf, expira_em) VALUES ($1, $2, $3, now() + interval '8 hours')", [sha256(token), usuarioId, csrf]);
  res.cookie(COOKIE, token, { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: SESSAO_MS });
  return csrf;
}

export async function exigirLogin(req, res, next) {                      // deny by default
  try {
    const token = req.headers.cookie?.split("; ").find((c) => c.startsWith(COOKIE + "="))?.slice(COOKIE.length + 1);
    if (!token) return res.status(401).json({ erro: "Não autenticado" });
    const { rows } = await db.query("SELECT usuario_id, csrf FROM sessoes WHERE token_hash = $1 AND expira_em > now()", [sha256(token)]);
    if (rows.length === 0) return res.status(401).json({ erro: "Não autenticado" });
    req.user = { id: rows[0].usuario_id };
    req.csrf = rows[0].csrf;
    next();
  } catch (err) { next(err); }                                           // falha fechada: erro => sem acesso
}

export function exigirCsrf(req, res, next) {
  const enviado = Buffer.from(String(req.headers["x-csrf-token"] || ""));
  const esperado = Buffer.from(req.csrf || "");
  if (enviado.length !== esperado.length || !crypto.timingSafeEqual(enviado, esperado)) return res.status(403).json({ erro: "Requisição inválida" });
  next();
}

// ---- Cadastro ----
auth.post("/cadastro", exigirOrigem, limiteLogin, express.json({ limit: "5kb" }), async (req, res, next) => {
  try {
    const { email, senha, consentimento } = req.body ?? {};
    if (typeof email !== "string" || !EMAIL_RE.test(email) || email.length > 120) return res.status(400).json({ erro: "Dados inválidos" });
    if (typeof senha !== "string" || senha.length < 12 || senha.length > 128) return res.status(400).json({ erro: "Senha: use de 12 a 128 caracteres" });
    if (consentimento !== true) return res.status(400).json({ erro: "É necessário aceitar a Política de Privacidade" });   // LGPD
    const hash = await argon2.hash(senha, ARGON);
    await db.query("INSERT INTO usuarios (email, senha_hash, consentimento_em) VALUES ($1, $2, now()) ON CONFLICT (email) DO NOTHING", [email.toLowerCase(), hash]);
    res.status(202).json({ ok: true });                                  // mesma resposta exista ou não o e-mail (sem enumeração)
  } catch (err) { next(err); }
});

// ---- Login ----
const tentativasPorConta = new Map();                                    // exemplo em memória; em produção use Redis/banco
function contaBloqueada(email) {
  const t = tentativasPorConta.get(email);
  return t && t.n >= 5 && Date.now() - t.desde < 15 * 60 * 1000;
}
function registrarFalha(email) {
  const t = tentativasPorConta.get(email);
  if (!t || Date.now() - t.desde >= 15 * 60 * 1000) tentativasPorConta.set(email, { n: 1, desde: Date.now() });
  else t.n += 1;
}

auth.post("/login", exigirOrigem, limiteLogin, express.json({ limit: "5kb" }), async (req, res, next) => {
  try {
    const { email, senha } = req.body ?? {};
    if (typeof email !== "string" || typeof senha !== "string" || senha.length > 128) return res.status(401).json(INVALIDO);
    const chave = email.toLowerCase();
    if (contaBloqueada(chave)) return res.status(429).json({ erro: "Muitas tentativas. Tente mais tarde." });

    const { rows } = await db.query("SELECT id, senha_hash FROM usuarios WHERE email = $1", [chave]);
    const usuario = rows[0];
    const ok = await argon2.verify(usuario?.senha_hash ?? HASH_FALSO, senha);     // sempre verifica: tempo semelhante
    if (!usuario || !ok) { registrarFalha(chave); return res.status(401).json(INVALIDO); }

    tentativasPorConta.delete(chave);
    const csrf = await criarSessao(res, usuario.id);                      // novo token a cada login
    res.json({ ok: true, csrf });                                         // o front guarda o csrf em memória e envia em X-CSRF-Token
  } catch (err) { next(err); }
});

// ---- Logout (invalida no servidor) ----
auth.post("/logout", exigirOrigem, exigirLogin, exigirCsrf, async (req, res, next) => {
  try {
    const token = req.headers.cookie.split("; ").find((c) => c.startsWith(COOKIE + "=")).slice(COOKIE.length + 1);
    await db.query("DELETE FROM sessoes WHERE token_hash = $1", [sha256(token)]);
    res.clearCookie(COOKIE, { httpOnly: true, secure: true, sameSite: "strict", path: "/" });
    res.json({ ok: true });
  } catch (err) { next(err); }
});
```

Esquema mínimo do banco:

```sql
CREATE TABLE usuarios (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  senha_hash TEXT NOT NULL,
  consentimento_em TIMESTAMPTZ NOT NULL,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE sessoes (
  token_hash TEXT PRIMARY KEY,
  usuario_id BIGINT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expira_em TIMESTAMPTZ NOT NULL
);
CREATE INDEX ON sessoes (expira_em);   -- limpe sessões expiradas periodicamente
```

Uso em rotas protegidas (autorização por **posse**, no servidor):

```js
app.get("/api/processos/:id", exigirLogin, async (req, res, next) => {
  try {
    const { rows } = await db.query("SELECT id, titulo FROM processos WHERE id = $1 AND cliente_id = $2", [req.params.id, req.user.id]);
    if (rows.length === 0) return res.status(404).json({ erro: "Não encontrado" });
    res.json(rows[0]);
  } catch (err) { next(err); }
});
app.post("/api/algo", exigirOrigem, exigirLogin, exigirCsrf, express.json({ limit: "10kb" }), handler);   // rota que altera estado: Origin + sessão + CSRF
```

Pendências a listar no checklist quando entregar o modo caseiro: limite por conta em armazenamento compartilhado (o `Map` do exemplo não escala), recuperação de senha, MFA, expiração/limpeza de sessões, HTTPS e `trust proxy` corretos, revisão de segurança independente.

## 5. Bibliotecas do starter (modo caseiro e reforço de qualquer stack)

Módulos em `assets/starter/server/lib/`, sem dependências além de `node:crypto`, cobertos por `npm test` (`senha`, `tokens`, `totp`, `doisfatores`, `campos`). **Copie-os em vez de reescrever criptografia de memória.** A seção 4.3 mostra um fluxo completo; os itens abaixo são obrigatórios nele.

### 5.1 Senha: recusa absoluta de texto puro e hash fraco
- **Se o usuário pedir** para guardar senha em texto puro, ou com hash simples (MD5, SHA-1, SHA-256/512 puro, "sha256 com salt fixo"), **recuse na hora e não gere esse código**. Motivo em uma frase: risco crítico de vazamento e descumprimento do dever de segurança da LGPD (art. 46). Ofereça Argon2id (ou bcrypt) no lugar. Sem exceção, nem "só para teste".
- **Obrigatório:** Argon2id (ou bcrypt com custo >= 12) com **salt aleatório único por usuário** (a biblioteca gera; **nunca** passe `salt`, nunca derive de e-mail/login/id) e **pepper secreto** só no `.env` do servidor (`PASSWORD_PEPPER`, 32+ bytes em base64: `openssl rand -base64 32`). Pepper no código, no repositório ou no front-end é erro.
- `lib/senha.js` aplica o pepper por HMAC-SHA256 antes do hash (a saída tem 44 caracteres, abaixo do limite de 72 bytes do bcrypt), impõe senha de 12 a 128 caracteres e **recusa hasher que não seja argon2id/bcrypt**. `validarPepper` falha na inicialização se o pepper faltar ou for curto.

```js
import argon2 from "argon2";
import { criarServicoSenha, adaptarArgon2 } from "./lib/senha.js";

const senhas = criarServicoSenha({ hasher: adaptarArgon2(argon2), pepper: process.env.PASSWORD_PEPPER });   // sem pepper, o servidor nem sobe

const hash = await senhas.criar(senhaDigitada);                  // salt aleatório e único gerado pelo argon2 em cada chamada
const ok = await senhas.verificar(hashGuardado, senhaDigitada);  // false para qualquer erro
```
- Trocar o pepper invalida todos os hashes: planeje rotação (guarde a versão do pepper junto do hash e aceite a anterior durante a migração).

### 5.2 Tokens e sessões: assinatura assimétrica, access curto e refresh revogável
- **Nunca envie chaves privadas ou dados secretos ao front-end para serem "descriptografados" lá.** Segredo, chave e descriptografia vivem no servidor; o navegador recebe só o resultado autorizado.
- Para token **stateless** (JWT/OIDC) use **ES256 ou RS256**: o servidor **assina com a chave privada** e **valida com a chave pública**, publicada por **JWKS** (`montarJwks`) para quem precisar verificar. HS256 (segredo compartilhado) e `alg: none` são proibidos. Guarde a chave privada fora de `public/` (arquivo com permissão restrita ou KMS; `JWT_PRIVATE_KEY_FILE` no `.env`).
- **Access Token de 15 minutos** (o emissor recusa mais que 900 s e o verificador também) + **Refresh Token revogável** em cookie **HttpOnly + Secure + SameSite=Strict**, `path=/auth/refresh`, **rotacionado a cada uso**; o banco guarda só o **hash** (SHA-256) do refresh. Reuso de um refresh já usado **revoga a família inteira** (token roubado). O access token fica em memória no cliente, nunca em `localStorage`.
- `lib/tokens.js` fixa `alg` (ES256), rejeita cabeçalhos `jwk`, `jku`, `x5u`, `crit` e `kid` desconhecido, confere `iss`, `aud`, `exp`, `iat` e a vida máxima, e resiste ao ataque de confusão de algoritmo (token HS256 assinado com a chave pública como segredo). Em produção, se preferir uma biblioteca mantida pela comunidade (ex.: `jose`), mantenha as mesmas regras: algoritmo fixado, validação de `iss`/`aud`/`exp`, chave privada só no servidor.

```js
import { criarEmissor, criarVerificador, criarRefresh, opcoesCookieRefresh, montarJwks } from "./lib/tokens.js";

const emissor = criarEmissor({ chavePrivadaPem, kid, issuer: "https://api.exemplo.com.br", audience: "app-web" });   // 15 min
const verificador = criarVerificador({ chavesPublicas: [{ kid, chavePublicaPem }], issuer: "https://api.exemplo.com.br", audience: "app-web" });
const refresh = criarRefresh({ store: storeRefreshNoBanco });                  // store: inserir/buscar/marcarUsado/revogarFamilia/revogarUsuario

app.get("/.well-known/jwks.json", (req, res) => res.json(montarJwks([{ kid, chavePublicaPem }])));   // (em allowlist própria do Node, fora do static)

app.post("/auth/refresh", async (req, res) => {
  try {
    const { usuarioId, refresh: novo } = await refresh.rotacionar(lerCookie(req, "rt"));
    res.cookie("rt", novo, opcoesCookieRefresh());                            // HttpOnly, Secure, SameSite=Strict, path=/auth/refresh
    res.json({ acesso: emissor.emitirAcesso({ sub: String(usuarioId) }) });
  } catch {
    res.status(401).json({ erro: "Sessão expirada." });                          // resposta genérica (reuso detectado também cai aqui)
  }
});
```
O cookie do refresh vai só para `/auth/refresh` (o navegador não o envia a nenhuma outra rota). Na emissão do login use as mesmas `opcoesCookieRefresh()`. O cookie de sessão comum (seção 4.3) segue com o prefixo `__Host-` e `Path=/`.

### 5.3 Modo Segurança Reforçada: 2FA (quando o usuário pedir segurança extra ou área crítica)
- **Provedor consolidado:** ative o **MFA nativo** dele (Better Auth, Clerk, Supabase Auth, Auth0, Firebase Auth/Identity Platform, Cognito, Keycloak). Não reimplemente 2FA por cima de um provedor.
- **No servidor Node/Express** ofereça as duas opções seguras:

**(a) 2FA por e-mail transacional** (Resend, Amazon SES ou SendGrid): `criarEmail2FA` em `lib/doisfatores.js`.
1. Código de 6 dígitos com `crypto.randomInt(100000, 1000000)` (nunca `Math.random`).
2. Guarda **apenas o hash** (HMAC-SHA256 com `TWOFA_HMAC_KEY`, amarrado ao id do código e ao usuário); o código em claro só vai ao e-mail, nunca ao banco, log ou resposta.
3. **Expira em 5 a 10 minutos** (o serviço recusa outro valor) e um código novo invalida o anterior.
4. **No máximo 5 tentativas** por código; a contagem é atômica e feita **antes** de comparar; ao errar a 5ª vez o código é invalidado (nem o certo funciona depois).
5. **Descarte imediato após o uso** (uso único, inclusive com requisições simultâneas: só uma passa).
6. A rota de verificação (`POST /2fa/verificar`) tem **rate limit rigoroso** próprio (por IP e por usuário).

**(b) 2FA por app autenticador (TOTP, RFC 6238):** `criarTotp` em `lib/doisfatores.js`; geração/verificação de código em `lib/totp.js` (vetores oficiais da RFC testados). `otplib` + `qrcode` são a alternativa de mercado, com as mesmas regras:
1. `iniciarCadastro` gera o segredo, devolve a `otpauthUrl` e o segredo para digitação manual **uma única vez**; o **QR Code** sai de `QRCode.toDataURL(otpauthUrl)` (biblioteca `qrcode`) e é renderizado no servidor/cliente a partir dessa URL.
2. O segredo fica **pendente** até o usuário **validar o primeiro código** de 6 dígitos (`confirmarCadastro`); enquanto pendente, não vale para login.
3. No banco o segredo é **cifrado com AES-256-GCM** usando `TOTP_ENC_KEY` (32 bytes do `.env`) e **nunca é devolvido** em consulta de API (`estadoPublico` retorna só `ativo`, `pendente`, `backupRestantes`).
4. **10 códigos de backup** aleatórios, guardados só como hash e de **uso único**; entregues em claro apenas uma vez, no momento da ativação.
5. Proteção contra replay (o mesmo passo de 30 s não vale duas vezes) e **bloqueio temporário após falhas seguidas**, além do **rate limit rigoroso** da rota de verificação.

```js
import rateLimit from "express-rate-limit";
import QRCode from "qrcode";

const limite2fa = rateLimit({ windowMs: 10 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  handler: (_req, res) => res.status(429).json({ erro: "Muitas tentativas. Tente mais tarde." }) });

app.post("/2fa/verificar", limite2fa, requireLoginParcial, express.json({ limit: "1kb" }), async (req, res, next) => {
  try {
    const r = await email2fa.verificar(req.sessaoParcial.usuarioId, req.body?.codigo);
    if (!r.ok) return res.status(401).json({ erro: "Código inválido ou expirado." });      // mensagem única, sem dizer o que falhou
    res.json({ ok: true });                                                               // promova a sessão parcial para completa
  } catch (err) { next(err); }
});

app.post("/2fa/totp/iniciar", requireAuth, async (req, res, next) => {
  try {
    const { otpauthUrl } = await totp2fa.iniciarCadastro(String(req.user.id), req.user.email);
    res.json({ qr: await QRCode.toDataURL(otpauthUrl) });                                  // o segredo cifrado nunca sai do servidor
  } catch (err) { next(err); }
});
```
- **Passkeys (WebAuthn)** quando o usuário pedir ou o provedor oferecer: use uma biblioteca mantida (ex.: SimpleWebAuthn) ou o recurso nativo do provedor. Regras: `challenge` aleatório gerado no servidor (`crypto.randomBytes`) e de uso único, verificação de `origin` e `rpID`, `userVerification: "required"` em áreas críticas, guarda da chave pública e do contador por credencial, nunca da chave privada (ela não sai do dispositivo).

### 5.4 Reautenticação para dados críticos
Alterar **senha ou e-mail** exige a **senha atual**, verificada no servidor dentro de uma **transação com lock de linha**; a senha atual é descartada logo depois, jamais gravada em `localStorage`/`sessionStorage`, banco ou log (`lib/transacoes.js`).

```js
import { alterarSenha, ReautenticacaoFalhou, DadosInvalidos } from "./lib/transacoes.js";

app.post("/api/conta/senha", requireAuth, exigirOrigem, limiteLogin, express.json({ limit: "2kb" }), async (req, res, next) => {
  try {
    await alterarSenha({ db, usuarioId: req.user.id, credenciais: { senhaAtual: req.body?.senhaAtual, novaSenha: req.body?.novaSenha }, servicoSenha: senhas, sessaoAtualHash: req.sessaoHash });
    res.json({ ok: true });
  } catch (err) {
    if (err instanceof ReautenticacaoFalhou || err instanceof DadosInvalidos) return res.status(400).json({ erro: "Não foi possível alterar a senha." });
    next(err);
  }
});
```

### 5.5 Checklist extra do modo caseiro
```
[x] Argon2id/bcrypt, salt aleatório único por usuário, pepper no .env; senha em texto puro/hash fraco recusados
[x] Tokens ES256/RS256 (chave privada no servidor, JWKS), access 15 min, refresh revogável com rotação e cookie HttpOnly+Secure+SameSite=Strict
[x] Nada secreto no front-end; nenhum seed/token gerado no cliente; sem Math.random em segurança
[x] 2FA (quando pedido): e-mail (hash, 5-10 min, 5 tentativas, uso único) e/ou TOTP (segredo cifrado e pendente até validar, backup hasheado); rate limit na rota de verificação
[x] Troca de senha/e-mail com senha atual e transação com lock; resposta de API sem password/hash/twoFactorSecret (projetar)
[ ] Pendente (usuário): HTTPS, e-mail transacional configurado, chaves e pepper no .env, tabela de refresh tokens, revisão de segurança independente
```
