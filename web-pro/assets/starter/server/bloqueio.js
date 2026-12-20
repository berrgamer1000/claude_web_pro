/* ==========================================================
   bloqueio.js: ALLOWLIST de arquivos públicos (deny by default), OWASP A01/A02
   Política: só é servido o que está EXPLICITAMENTE permitido. Todo o resto recebe 404 imediato
   (404, e não 403, para não confirmar que o arquivo existe). Não existe lista de "extensões proibidas":
   .map, .bak, .sql, .json, .md, .txt, .php, .sh, .env, .yml, .log... caem na regra geral (não estão na lista).

   Permitido:
     - a rota raiz "/" (sem extensão) → index.html
     - arquivos cuja extensão esteja em EXTENSOES_PUBLICAS (ativos do site)
     - prefixos de API explicitamente informados (ex.: "/api/"), que seguem para as rotas do servidor

   Negado SEMPRE (404), antes de olhar a extensão:
     - qualquer segmento do caminho que COMECE com ponto (/.env, /.git/config, /css/.env), inclusive depois de
       decodificação múltipla (/%2eenv, /%252eenv, /%25252eenv)
     - byte nulo (\0 / %00), barra invertida, ".." (traversal), caracteres de controle
     - codificação inválida ou excessiva (mais de 5 camadas)
     - caminho sem extensão que não seja "/", barra final (listagem de diretório) e nomes terminados em ponto/espaço
   Defesa em profundidade: o arquivo é resolvido dentro de raiz (realpath), então link simbólico para fora da pasta pública é negado.
   A defesa principal continua sendo NÃO ter segredos dentro de public/.
   ========================================================== */
import fs from "node:fs";
import path from "node:path";

// Lista estrita de ativos públicos. Qualquer outra extensão recebe 404.
export const EXTENSOES_PUBLICAS = new Set([".html", ".css", ".js", ".woff2", ".woff", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico"]);

// SVG só é seguro porque é um ativo PRÓPRIO do site (colocado por você em public/). Nunca sirva SVG enviado por usuário.
const TIPOS = {
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".woff2": "font/woff2", ".woff": "font/woff", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
  ".webp": "image/webp", ".svg": "image/svg+xml", ".ico": "image/x-icon",
};

const MAX_CAMADAS = 5;
const MAX_TAMANHO = 2048;
const CONTROLE = /[\u0000-\u001f\u007f]/;

/** Decodifica até estabilizar. Devolve todas as camadas (para checar cada uma) ou null se inválido/excessivo. */
function camadas(bruto) {
  const lista = [];
  let atual = String(bruto).split("#")[0].split("?")[0];
  if (atual.length > MAX_TAMANHO) return null;
  for (let i = 0; i <= MAX_CAMADAS; i++) {
    lista.push(atual);
    let proximo;
    try { proximo = decodeURIComponent(atual); } catch { return null; }    // %E0%A4%A e afins: nega
    if (proximo === atual) return lista;
    atual = proximo;
  }
  return null;                                                              // ainda mudando após 5 decodificações: nega
}

/**
 * Decide se o caminho pode ser servido.
 * @param {string} urlPath caminho bruto da requisição (req.originalUrl ou req.url)
 * @param {{prefixosApi?: string[]}} opcoes prefixos que NÃO são estáticos e seguem para as rotas do servidor
 * @returns {{permitido: boolean, tipo?: "raiz"|"ativo"|"api", ext?: string, caminho?: string, motivo?: string}}
 */
export function decidirCaminho(urlPath, { prefixosApi = [] } = {}) {
  const todas = camadas(urlPath);
  if (!todas) return { permitido: false, motivo: "codificacao" };

  // Regras absolutas, aplicadas a CADA camada de decodificação
  for (const c of todas) {
    if (c.includes("\0") || /%00/i.test(c)) return { permitido: false, motivo: "byte-nulo" };
    if (CONTROLE.test(c)) return { permitido: false, motivo: "controle" };
    const normal = c.replace(/\\/g, "/");
    if (normal !== c) return { permitido: false, motivo: "barra-invertida" };
    for (const seg of c.split("/")) {
      if (seg === "." || seg === "..") return { permitido: false, motivo: "traversal" };
      if (seg.startsWith(".")) return { permitido: false, motivo: "oculto" };            // /.env, /.git, /css/.env
    }
  }

  const final = todas[todas.length - 1];
  if (!final.startsWith("/")) return { permitido: false, motivo: "caminho-relativo" };
  if (final.includes("//")) return { permitido: false, motivo: "barras-duplas" };

  if (final === "/") return { permitido: true, tipo: "raiz", caminho: "/index.html", ext: ".html" };
  if (prefixosApi.some((p) => final.startsWith(p))) return { permitido: true, tipo: "api" };

  if (final.endsWith("/")) return { permitido: false, motivo: "diretorio" };
  const ultimo = final.slice(final.lastIndexOf("/") + 1);
  const ext = path.extname(ultimo).toLowerCase();
  if (!ext || ultimo.endsWith(".") || ultimo.endsWith(" ")) return { permitido: false, motivo: "sem-extensao" };
  if (!EXTENSOES_PUBLICAS.has(ext)) return { permitido: false, motivo: "extensao-nao-permitida", ext };   // .map .bak .sql .json .md .txt .php .sh ...
  return { permitido: true, tipo: "ativo", ext, caminho: final };
}

/** Compatibilidade: true = deve ser negado (404). */
export function caminhoProibido(urlPath, opcoes) {
  return !decidirCaminho(urlPath, opcoes).permitido;
}

/** Resolve o arquivo dentro de `raiz` (realpath: nega link simbólico para fora). Devolve caminho absoluto ou null. */
export async function resolverArquivoPublico(urlPath, raiz, opcoes) {
  const d = decidirCaminho(urlPath, opcoes);
  if (!d.permitido || d.tipo === "api") return null;
  try {
    const raizReal = await fs.promises.realpath(raiz);
    const alvo = path.resolve(raizReal, "." + d.caminho);
    if (alvo !== raizReal && !alvo.startsWith(raizReal + path.sep)) return null;
    const real = await fs.promises.realpath(alvo);
    if (!real.startsWith(raizReal + path.sep)) return null;                // symlink apontando para fora
    const st = await fs.promises.stat(real);
    return st.isFile() ? { arquivo: real, ext: d.ext } : null;
  } catch {
    return null;
  }
}

const NAO_ENCONTRADO = JSON.stringify({ erro: "Não encontrado." });

export function responder404(res) {
  res.statusCode = 404;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(NAO_ENCONTRADO);                                                   // corpo idêntico para TODA negação (arquivo inexistente, extensão proibida, oculto...)
}

/**
 * Handler estático sem dependências (funciona com node:http e com Express: app.use(servirPublico...)).
 * Retorna true se tratou a requisição (200 ou 404), false se é rota de API (deixe o framework seguir).
 * @param {{prefixosApi?: string[], raiz: string, aoNegar?: (info: {motivo: string, caminho: string}) => void}} cfg
 */
export async function servirPublico(req, res, { raiz, prefixosApi = ["/api/"], aoNegar, privado = false } = {}) {
  const url = req.originalUrl || req.url || "/";
  const d = decidirCaminho(url, { prefixosApi });
  if (d.permitido && d.tipo === "api") return false;

  const metodo = req.method || "GET";
  if (!d.permitido || (metodo !== "GET" && metodo !== "HEAD")) {
    if (aoNegar) aoNegar({ motivo: d.motivo || "metodo", caminho: String(url).slice(0, 200) });
    responder404(res);
    return true;
  }
  const r = await resolverArquivoPublico(url, raiz, { prefixosApi });
  if (!r) {
    if (aoNegar) aoNegar({ motivo: "inexistente", caminho: String(url).slice(0, 200) });
    responder404(res);
    return true;
  }
  res.statusCode = 200;
  res.setHeader("Content-Type", TIPOS[r.ext] || "application/octet-stream");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", privado ? "private, no-store" : r.ext === ".html" ? "no-cache" : "public, max-age=3600");
  if (privado) res.setHeader("X-Robots-Tag", "noindex, nofollow");
  if (metodo === "HEAD") { res.end(); return true; }
  await new Promise((ok, falha) => {
    const s = fs.createReadStream(r.arquivo);
    s.on("error", falha).on("end", ok);
    s.pipe(res);
  }).catch(() => { if (!res.headersSent) responder404(res); else res.destroy(); });
  return true;
}
