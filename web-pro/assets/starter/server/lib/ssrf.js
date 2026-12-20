/* ==========================================================
   ssrf.js: anti-SSRF para qualquer requisição que o SERVIDOR faça a uma URL informada por usuário
   (preview de link, importar imagem por URL, webhooks de saída, proxy). OWASP A01/A05.
   Bloqueia: loopback (127.0.0.0/8, localhost, ::1), redes privadas (10/8, 172.16/12, 192.168/16),
   link-local e metadados de nuvem (169.254.0.0/16, inclusive 169.254.169.254), CGNAT, multicast e reservados.
   Defesas: só http/https, sem credenciais na URL, portas permitidas, resolução DNS validada e FIXADA na conexão
   (evita DNS rebinding), redirecionamentos revalidados a cada salto, timeout e teto de tamanho.
   ========================================================== */
import dns from "node:dns/promises";
import net from "node:net";
import http from "node:http";
import https from "node:https";

const bloqueados = new net.BlockList();
for (const [ip, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) bloqueados.addSubnet(ip, bits, "ipv4");
for (const [ip, bits] of [
  ["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8], ["2001:db8::", 32],
  ["64:ff9b::", 96], ["2002::", 16], ["2001::", 32],
]) bloqueados.addSubnet(ip, bits, "ipv6");

export class UrlBloqueada extends Error {
  constructor(motivo) { super("URL não permitida."); this.name = "UrlBloqueada"; this.motivo = motivo; }   // `motivo` só para log interno
}

/** IPv4-mapeado em IPv6 (::ffff:127.0.0.1 ou ::ffff:7f00:1) vira o IPv4 correspondente antes da checagem.
 *  O BlockList do Node 22 já cobre isso; mantido como defesa em profundidade para versões/ambientes que não cubram. */
function desmapear(ip) {
  const m1 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (m1) return m1[1];
  const m2 = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
  if (m2) {
    const hi = parseInt(m2[1], 16), lo = parseInt(m2[2], 16);
    return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return ip;
}

/** true = endereço interno/privado/reservado (deve ser bloqueado). Entrada inválida também bloqueia (falha fechada). */
export function ipEhBloqueado(ip) {
  const limpo = desmapear(String(ip).replace(/^\[|\]$/g, "").split("%")[0]);
  const familia = net.isIP(limpo);
  if (familia === 0) return true;
  return bloqueados.check(limpo, familia === 4 ? "ipv4" : "ipv6");
}

const NOMES_INTERNOS = /(^|\.)(localhost|local|internal|intranet|lan|home|corp)$/i;

async function resolverTodos(host) {
  const r = await dns.lookup(host, { all: true, verbatim: true });
  return r.map((x) => ({ address: x.address, family: x.family }));
}

/**
 * Valida a URL e devolve os endereços já validados (para fixar na conexão).
 * @param {string} entrada
 * @param {{portas?: number[], permitirHttp?: boolean, resolver?: (host: string) => Promise<{address: string, family: number}[]>}} op
 */
export async function validarUrl(entrada, { portas = [80, 443], permitirHttp = false, resolver = resolverTodos } = {}) {
  let url;
  try { url = new URL(String(entrada)); } catch { throw new UrlBloqueada("url-invalida"); }
  if (url.protocol !== "https:" && !(permitirHttp && url.protocol === "http:")) throw new UrlBloqueada("protocolo");
  if (url.username || url.password) throw new UrlBloqueada("credenciais-na-url");
  const porta = Number(url.port || (url.protocol === "https:" ? 443 : 80));
  if (!portas.includes(porta)) throw new UrlBloqueada("porta");

  const host = url.hostname.replace(/^\[|\]$/g, "");               // WHATWG URL já normaliza 0x7f.1, 2130706433, 0177.0.0.1 para 127.0.0.1
  if (NOMES_INTERNOS.test(host)) throw new UrlBloqueada("nome-interno");

  let enderecos;
  if (net.isIP(host)) enderecos = [{ address: host, family: net.isIP(host) }];
  else {
    try { enderecos = await resolver(host); } catch { throw new UrlBloqueada("dns-falhou"); }
  }
  if (!enderecos || enderecos.length === 0) throw new UrlBloqueada("sem-endereco");
  if (enderecos.some((e) => ipEhBloqueado(e.address))) throw new UrlBloqueada("ip-interno");   // basta UM interno para negar
  return { url, enderecos };
}

function requisitarReal({ url, enderecos, timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    const cliente = url.protocol === "https:" ? https : http;
    const req = cliente.request(url, {
      method: "GET",
      agent: false,
      timeout: timeoutMs,
      headers: { "user-agent": "app-preview/1.0", accept: "text/html,application/json,image/*;q=0.8" },   // sem Accept-Encoding: evita bomba de descompressão
      // FIXA o IP já validado: a conexão usa exatamente o que foi checado (anti DNS rebinding)
      lookup: (_host, opcoes, cb) => {
        if (opcoes && opcoes.all) return cb(null, enderecos);
        cb(null, enderecos[0].address, enderecos[0].family);
      },
    }, (res) => {
      const partes = []; let total = 0;
      res.on("data", (c) => { total += c.length; if (total > maxBytes) { req.destroy(new Error("resposta-grande")); } else partes.push(c); });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, corpo: Buffer.concat(partes) }));
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end();
  });
}

/**
 * GET seguro a uma URL de origem não confiável.
 * Redirecionamentos são seguidos MANUALMENTE e cada destino passa pela mesma validação (um 302 para 169.254.169.254 é barrado).
 */
export async function buscarSeguro(entrada, {
  maxRedirects = 3, timeoutMs = 5000, maxBytes = 1_000_000, tiposPermitidos = ["text/html", "application/json", "image/png", "image/jpeg", "image/webp"],
  portas, permitirHttp, resolver, requisitar = requisitarReal,
} = {}) {
  let atual = entrada;
  for (let salto = 0; salto <= maxRedirects; salto++) {
    const { url, enderecos } = await validarUrl(atual, { portas, permitirHttp, resolver });
    const r = await requisitar({ url, enderecos, timeoutMs, maxBytes });
    if (r.status >= 300 && r.status < 400 && r.headers.location) {
      atual = new URL(r.headers.location, url).href;              // relativo vira absoluto e volta ao topo do laço: revalida
      continue;
    }
    const tipo = String(r.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
    if (!tiposPermitidos.includes(tipo)) throw new UrlBloqueada("tipo-de-conteudo");
    return { status: r.status, tipo, corpo: r.corpo, urlFinal: url.href };
  }
  throw new UrlBloqueada("redirects-demais");
}
