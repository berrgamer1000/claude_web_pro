import path from "node:path";
import { servirPublico, responder404, decidirCaminho } from "./bloqueio.js";

const OBVIOS = /^\/(admin|administrator|painel|backoffice|back-office|wp-admin|manager|manage|dashboard|cpanel|phpmyadmin|restrito|gerenciar|staff|root)([-_/.]|$)/i;

export function validarBaseAdmin(base) {
  if (typeof base !== "string" || !/^\/[a-z0-9][a-z0-9-]{10,60}$/.test(base)) throw new Error("ADMIN_BASE_PATH deve ser um caminho aleatório e longo, ex.: /gestao-9f3k2x7q1m (12 a 62 caracteres, minúsculas, números e hífen)");
  if (OBVIOS.test(base)) throw new Error("ADMIN_BASE_PATH não pode ser um caminho óbvio (/admin, /painel, /backoffice...)");
  return base;
}

export async function tratarAdmin(req, res, { base, diretorio, usuarioDaSessao, papeis = ["admin"], aoNegar } = {}) {
  if (!base) return false;
  if (typeof usuarioDaSessao !== "function" || !path.isAbsolute(String(diretorio))) throw new Error("tratarAdmin: usuarioDaSessao e diretorio absoluto são obrigatórios");
  const url = req.originalUrl || req.url || "/";
  const d = decidirCaminho(url, { prefixosApi: [base + "/api/"] });
  const bruto = String(url).split("?")[0];
  const sob = bruto === base || bruto.startsWith(base + "/");
  if (!sob) return false;

  let usuario = null;
  try { usuario = await usuarioDaSessao(req); } catch { usuario = null; }
  if (!usuario || !papeis.includes(usuario.papel)) {
    if (aoNegar) aoNegar({ motivo: "nao-autorizado", caminho: bruto.slice(0, 200) });
    responder404(res);
    return true;
  }
  if (bruto === base) { res.statusCode = 308; res.setHeader("Location", base + "/"); res.setHeader("Cache-Control", "private, no-store"); res.end(); return true; }
  if (d.permitido && d.tipo === "api") return false;
  const resto = bruto.slice(base.length) || "/";
  await servirPublico({ method: req.method, url: resto, originalUrl: resto }, res, { raiz: diretorio, prefixosApi: [], privado: true, aoNegar });
  return true;
}
