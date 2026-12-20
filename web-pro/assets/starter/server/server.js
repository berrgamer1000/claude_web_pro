/* ==========================================================
   server.js: starter seguro (Express)
   Cobre: A01/A02 arquivos públicos por ALLOWLIST (deny by default), A02 cabeçalhos, A05 validação, A06 limites,
   A09/A10 logs e falha fechada, LGPD (consentimento validado no servidor).
   Limites (A10/A06): corpo JSON de 10kb, timeouts de requisição e rate limit por rota. Para upload e busca de URLs externas use lib/magic-bytes.js e lib/ssrf.js.
   Estrutura: só a pasta ../public é servida. .env, server/ e backups ficam FORA dela.
   Instale com `npm ci` (gere o lockfile com `npm install` na primeira vez e commite).
   ========================================================== */
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { servirPublico } from "./bloqueio.js";
import { tratarAdmin, validarBaseAdmin } from "./admin.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");  // ÚNICA pasta exposta
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === "production";

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);                                   // atrás de 1 proxy (ajuste ao seu deploy) para o rate limit ver o IP real

/* ---------- A09: log sem dados sensíveis ---------- */
const SENSIVEIS = /^(senha|password|token|authorization|cookie|email|mensagem|nome)$/i;
const limpar = (obj = {}) =>
  Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, SENSIVEIS.test(k) ? "[redigido]" : v]));
const log = (nivel, evento, extra = {}) =>
  console.log(JSON.stringify({ t: new Date().toISOString(), nivel, evento, ...limpar(extra) }));

/* ---------- A02: cabeçalhos de segurança ---------- */
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        "default-src": ["'self'"],
        "script-src": ["'self'"],
        "style-src": ["'self'"],
        "img-src": ["'self'", "data:"],
        "font-src": ["'self'"],
        "connect-src": ["'self'"],
        "form-action": ["'self'"],
        "base-uri": ["'none'"],
        "object-src": ["'none'"],
        "frame-ancestors": ["'none'"],
        ...(IS_PROD ? { "upgrade-insecure-requests": [] } : {}),
      },
    },
    strictTransportSecurity: { maxAge: 63072000, includeSubDomains: true, preload: false }, // preload só após validar todos os subdomínios
    referrerPolicy: { policy: "strict-origin-when-cross-origin" },
    crossOriginOpenerPolicy: { policy: "same-origin" },
    xContentTypeOptions: true,
  })
);
app.use((req, res, next) => {
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  req.id = randomUUID();                                     // ID de correlação para suporte e logs
  next();
});

/* ---------- A01: painel admin isolado (ativos em server/private-admin/, nunca em public/) ---------- */
// Só existe se ADMIN_BASE_PATH estiver definido (caminho aleatório, fora do front-end). Troque usuarioDaSessao pela validação real de sessão (ver auth-providers.md).
const ADMIN_BASE = process.env.ADMIN_BASE_PATH ? validarBaseAdmin(process.env.ADMIN_BASE_PATH) : null;
const usuarioDaSessao = async () => null;
app.use(async (req, res, next) => {
  try {
    const tratou = await tratarAdmin(req, res, {
      base: ADMIN_BASE,
      diretorio: path.resolve(__dirname, "private-admin"),
      usuarioDaSessao,
      aoNegar: ({ motivo, caminho }) => log("aviso", "admin_negado", { id: req.id, ip: req.ip, motivo, caminho }),
    });
    if (!tratou) next();
  } catch (err) {
    next(err);
  }
});

/* ---------- A01/A02: arquivos públicos por ALLOWLIST (deny by default) ---------- */
// Só é servido: "/" e arquivos com extensão em EXTENSOES_PUBLICAS (.html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico).
// Tudo o mais (/.env, /%2eenv, /main.js.map, /backup.sql, .json, .md, .txt, .php, .sh...) recebe 404 com corpo idêntico.
// Rotas /api/ seguem para os handlers abaixo. Nenhuma lista de "extensões proibidas": o que não está na allowlist não existe.
app.use(async (req, res, next) => {
  try {
    const tratou = await servirPublico(req, res, {
      raiz: PUBLIC_DIR,
      prefixosApi: ["/api/"],
      aoNegar: ({ motivo, caminho }) => log("aviso", "arquivo_negado", { id: req.id, ip: req.ip, motivo, caminho }),
    });
    if (!tratou) next();
  } catch (err) {
    next(err);
  }
});

/* ---------- A05/A06: endpoint de contato ---------- */
const contatoLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,                                                  // 5 envios por IP a cada 15 min
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    log("aviso", "rate_limit_contato", { id: req.id, ip: req.ip });
    res.status(429).json({ erro: "Muitas tentativas. Tente novamente mais tarde." });
  },
});

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const temQuebraDeLinha = (s) => /[\r\n]/.test(s);            // evita header injection se o texto virar cabeçalho de e-mail

function validarContato(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const { nome, email, mensagem, website, consentimento } = body;
  if ([nome, email, mensagem].some((v) => typeof v !== "string")) return null;
  if (website !== undefined && website !== "") return { bot: true };
  if (consentimento !== true) return null;                    // LGPD: sem aceite explícito, sem tratamento do dado
  const d = { nome: nome.trim(), email: email.trim(), mensagem: mensagem.trim() };
  if (d.nome.length < 2 || d.nome.length > 80 || temQuebraDeLinha(d.nome)) return null;
  if (d.email.length > 120 || !EMAIL_RE.test(d.email) || temQuebraDeLinha(d.email)) return null;
  if (d.mensagem.length < 10 || d.mensagem.length > 600) return null;
  return d;
}

app.post("/api/contato", contatoLimiter, express.json({ limit: "10kb", strict: true }), async (req, res, next) => {
  try {
    const dados = validarContato(req.body);
    if (!dados) return res.status(400).json({ erro: "Dados inválidos." });   // deny by default
    if (dados.bot) return res.status(204).end();                              // bot: descarta sem pista

    // Guarde junto da mensagem a prova do consentimento (data/hora, versão da política aceita), conforme a LGPD.
    // TODO: entregue a mensagem (e-mail transacional, fila ou banco com consulta PARAMETRIZADA).
    // Se a entrega falhar, lance o erro: o cliente só mostra sucesso quando recebe 2xx.
    // await enviarEmail(dados);

    log("info", "contato_recebido", { id: req.id });         // sem nome, e-mail ou mensagem no log
    res.status(201).json({ ok: true });
  } catch (err) {
    next(err);
  }
});

/* ---------- A10: 404, tratador central e falha fechada ---------- */
app.use((_req, res) => res.status(404).json({ erro: "Não encontrado." }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, _next) => {
  const status = err.type === "entity.too.large" ? 413 : err.type === "entity.parse.failed" ? 400 : 500;
  log("erro", "falha_requisicao", { id: req.id, rota: req.path, status, tipo: err.type || err.name }); // sem stack nem corpo
  res.status(status).json({ erro: status === 500 ? "Erro interno. Informe o código " + req.id + " ao suporte." : "Requisição inválida." });
});

const server = app.listen(PORT, () => log("info", "servidor_iniciado", { porta: PORT }));

/* ---------- A10/A06: limites de recursos (anti-abuso) ---------- */
// Conexões lentas ou penduradas esgotam o servidor (slowloris). Ajuste conforme o seu caso.
server.headersTimeout = 15_000;      // tempo máximo para receber os cabeçalhos
server.requestTimeout = 30_000;      // tempo máximo para receber a requisição inteira
server.keepAliveTimeout = 5_000;
server.maxHeadersCount = 100;

// Estado incerto = encerrar (o orquestrador reinicia), em vez de continuar rodando quebrado
for (const evento of ["uncaughtException", "unhandledRejection"]) {
  process.on(evento, (err) => {
    log("critico", evento, { tipo: err?.name });
    server.close(() => process.exit(1));
    setTimeout(() => process.exit(1), 5000).unref();
  });
}
