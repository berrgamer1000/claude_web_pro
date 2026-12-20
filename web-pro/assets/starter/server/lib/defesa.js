import { isIP } from "node:net";
import { responder404 } from "../bloqueio.js";

const MODOS = new Set([1, 2, 3]);
const MODO_PADRAO = 3;

export function lerModo(valor) {
  const texto = String(valor ?? "").trim();
  if (!/^[0-9]$/.test(texto)) return MODO_PADRAO;
  const n = Number(texto);
  return MODOS.has(n) ? n : MODO_PADRAO;
}

export const ISCAS_PADRAO = [
  /^\/\.env(\.|\/|$)/i,
  /^\/\.git(\/|$)/i,
  /^\/wp-admin(\/|$)/i,
  /^\/wp-login\.php$/i,
  /^\/xmlrpc\.php$/i,
  /^\/phpmyadmin(\/|$)/i,
  /^\/backup\.(sql|zip|tar|tgz|gz|bak)$/i,
  /^\/dump\.sql$/i,
  /^\/api\/debug(\/|$)/i,
  /^\/actuator(\/|$)/i,
  /^\/server-status$/i,
];

export function normalizarIp(ip) {
  const s = String(ip ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0];
  const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(s);
  const v = m ? m[1] : s.toLowerCase();
  return isIP(v) ? v : null;
}

export function caminhoDecodificado(url) {
  let atual = String(url ?? "").split("#")[0].split("?")[0];
  for (let i = 0; i < 4; i++) {
    let prox;
    try { prox = decodeURIComponent(atual); } catch { break; }
    if (prox === atual) break;
    atual = prox;
  }
  return atual.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
}

function esperarReal(ms) {
  let t;
  const promise = new Promise((resolve) => { t = setTimeout(resolve, ms); if (t.unref) t.unref(); });
  return { promise, cancel: () => clearTimeout(t) };
}

export function criarDefesa({
  modo = lerModo(process.env.DEFENSE_MODE),
  iscas = ISCAS_PADRAO,
  limiteReq = 120,
  janelaMs = 60_000,
  bloqueioRapidoMs = 5 * 60_000,
  bloqueioEstendidoMs = 24 * 3_600_000,
  tarpit = {},
  confiaveis = [],
  isento = null,
  maxEntradas = 10_000,
  agora = () => Date.now(),
  esperar = esperarReal,
  ipDe = (req) => normalizarIp(req.ip || (req.socket && req.socket.remoteAddress)),
  registrar = (e) => console.log(JSON.stringify({ t: new Date().toISOString(), nivel: "aviso", ...e })),
  aoAlertar = () => {},
} = {}) {
  if (!MODOS.has(modo)) throw new Error("DEFENSE_MODE deve ser 1, 2 ou 3");
  const T = { baseMs: 1000, maxMs: 30_000, maxConexoesPorIp: 5, maxConexoesGlobal: 200, ttlMs: 3_600_000, ...tarpit };
  const seguros = new Set(confiaveis.map(normalizarIp).filter(Boolean));
  const estados = new Map();
  const alertas = new Map();
  let conexoesGlobal = 0, timersAtivos = 0, tarpitados = 0, bloqueados = 0;

  const obter = (ip) => {
    let e = estados.get(ip);
    if (!e) {
      if (estados.size >= maxEntradas) {
        for (const [k, v] of estados) { if (v.bloqueadoAte <= agora() && v.tarpitAte <= agora()) { estados.delete(k); break; } }
        if (estados.size >= maxEntradas) estados.delete(estados.keys().next().value);
      }
      e = { reqs: [], ofensas: 0, bloqueadoAte: 0, tarpitAte: 0, nivel: 0, conexoes: 0 };
      estados.set(ip, e);
    }
    return e;
  };

  const log = (evento, ip, extra = {}) => registrar({ evento, ip, modo, ...extra });

  function responder429(res, ms) {
    res.statusCode = 429;
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil(ms / 1000))));
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.end(JSON.stringify({ erro: "Muitas requisições." }));
  }

  function pedirAprovacao(ip, motivo, caminho) {
    const t = agora();
    let a = alertas.get(ip);
    if (a && a.status === "rejeitado" && t < a.silenciarAte) { a.contagem += 1; a.ultimaVez = t; return; }
    if (!a || a.status !== "pendente") {
      a = { id: `${ip}@${t}`, ip, motivo, contagem: 0, primeiraVez: t, ultimaVez: t, caminhos: [], status: "pendente" };
      alertas.set(ip, a);
      a.contagem = 1; a.caminhos.push(caminho);
      log("alerta_admin", ip, { motivo, caminho });
      try { aoAlertar({ ...a, caminhos: [...a.caminhos] }); } catch { /* o alerta não pode derrubar a requisição */ }
      return;
    }
    a.contagem += 1; a.ultimaVez = t;
    if (a.caminhos.length < 5 && !a.caminhos.includes(caminho)) a.caminhos.push(caminho);
    if ([10, 100, 1000].includes(a.contagem)) { try { aoAlertar({ ...a, caminhos: [...a.caminhos] }); } catch { /* idem */ } }
  }

  function registrarOfensa(ip, e, motivo, caminho) {
    const t = agora();
    e.ofensas += 1;
    e.bloqueadoAte = t + bloqueioRapidoMs;
    log("ofensa", ip, { motivo, caminho: String(caminho).slice(0, 200) });
    if (modo === 2) e.tarpitAte = t + T.ttlMs;
    if (modo === 3) pedirAprovacao(ip, motivo, String(caminho).slice(0, 200));
  }

  async function atrasar(res, e, ip) {
    if (conexoesGlobal >= T.maxConexoesGlobal || e.conexoes >= T.maxConexoesPorIp) return "cheio";
    const ms = Math.min(T.baseMs * 2 ** e.nivel, T.maxMs);
    e.nivel = Math.min(e.nivel + 1, 30);
    e.conexoes += 1; conexoesGlobal += 1; timersAtivos += 1; tarpitados += 1;
    const w = esperar(ms);
    let fechou = false;
    const aoFechar = () => { fechou = true; w.cancel(); };
    res.once("close", aoFechar);
    try {
      await Promise.race([w.promise, new Promise((resolve) => res.once("close", resolve))]);
    } finally {
      res.removeListener("close", aoFechar);
      e.conexoes -= 1; conexoesGlobal -= 1; timersAtivos -= 1;
    }
    if (fechou) return "fechou";
    log("tarpit", ip, { atrasoMs: ms });
    return "ok";
  }

  async function tratar(req, res) {
    const ip = ipDe(req);
    const caminho = caminhoDecodificado(req.originalUrl || req.url);
    if (ip && seguros.has(ip)) return false;
    const chave = ip || "desconhecido";
    const e = obter(chave);
    const t = agora();
    e.reqs = e.reqs.filter((x) => x > t - janelaMs);
    e.reqs.push(t);

    const bloqueado = e.bloqueadoAte > t || e.tarpitAte > t;
    const isca = iscas.some((re) => re.test(caminho));
    if (!bloqueado && !isca && e.reqs.length <= limiteReq) return false;
    if (isento && (await isento(req))) return false;

    if (bloqueado) {
      bloqueados += 1;
      if (isca) { e.ofensas += 1; if (modo === 3) pedirAprovacao(chave, "isca", caminho.slice(0, 200)); }
      if (e.tarpitAte > t && ip) {
        if ((await atrasar(res, e, chave)) === "fechou") return true;
      }
      responder429(res, Math.max(e.bloqueadoAte, e.tarpitAte) - t);
      return true;
    }

    if (isca) {
      registrarOfensa(chave, e, "isca", caminho);
      responder404(res);
      return true;
    }
    registrarOfensa(chave, e, "rate-limit", caminho);
    responder429(res, bloqueioRapidoMs);
    return true;
  }

  function registrarExcesso(req, motivo = "rate-limit-rota") {
    const ip = ipDe(req) || "desconhecido";
    if (seguros.has(ip)) return;
    registrarOfensa(ip, obter(ip), motivo, caminhoDecodificado(req.originalUrl || req.url));
  }

  function aprovar(ip, { adminId } = {}) {
    const chave = normalizarIp(ip);
    const a = chave && alertas.get(chave);
    if (modo !== 3 || !a || a.status !== "pendente" || !adminId) return false;
    const t = agora();
    a.status = "aprovado"; a.decididoPor = String(adminId); a.decididoEm = t;
    const e = obter(chave);
    e.tarpitAte = t + bloqueioEstendidoMs;
    e.bloqueadoAte = Math.max(e.bloqueadoAte, t + bloqueioEstendidoMs);
    e.nivel = 0;
    log("tarpit_aprovado", chave, { adminId: String(adminId) });
    return true;
  }

  function rejeitar(ip, { adminId } = {}) {
    const chave = normalizarIp(ip);
    const a = chave && alertas.get(chave);
    if (!a || a.status !== "pendente" || !adminId) return false;
    a.status = "rejeitado"; a.decididoPor = String(adminId); a.decididoEm = agora(); a.silenciarAte = agora() + 24 * 3_600_000;
    log("tarpit_rejeitado", chave, { adminId: String(adminId) });
    return true;
  }

  function liberar(ip) {
    const chave = normalizarIp(ip);
    if (!chave || !estados.has(chave)) return false;
    estados.delete(chave);
    return true;
  }

  return {
    modo, tratar, registrarExcesso, aprovar, rejeitar, liberar,
    alertas: (status) => [...alertas.values()].filter((a) => !status || a.status === status).map((a) => ({ ...a, caminhos: [...a.caminhos] })),
    estado: (ip) => { const e = estados.get(normalizarIp(ip)); return e ? { ofensas: e.ofensas, bloqueado: e.bloqueadoAte > agora(), tarpit: e.tarpitAte > agora(), conexoes: e.conexoes } : null; },
    estatisticas: () => ({ entradas: estados.size, conexoesGlobal, timersAtivos, tarpitados, bloqueados }),
  };
}
