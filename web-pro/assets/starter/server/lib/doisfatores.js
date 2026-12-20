import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { codigoNumerico6 } from "./aleatorio.js";
import { gerarSegredo, uriOtpauth, verificar as verificarTotp } from "./totp.js";

const MIN_TTL_MS = 5 * 60 * 1000;
const MAX_TTL_MS = 10 * 60 * 1000;

const chave32 = (valor, nome) => {
  const k = typeof valor === "string" ? Buffer.from(valor, "base64") : null;
  if (!k || k.length !== 32) throw new Error(`${nome} deve ter exatamente 32 bytes em base64 (defina no .env do servidor)`);
  return k;
};
const hmac = (chave, ...partes) => createHmac("sha256", chave).update(partes.join("|")).digest("hex");
const igual = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };

export function criarEmail2FA({ store, enviar, chave, agora = Date.now, ttlMs = MAX_TTL_MS, maxTentativas = 5 }) {
  if (typeof enviar !== "function") throw new Error("enviar (e-mail transacional: Resend, Amazon SES ou SendGrid) é obrigatório");
  const k = chave32(chave, "TWOFA_HMAC_KEY");
  if (!Number.isInteger(ttlMs) || ttlMs < MIN_TTL_MS || ttlMs > MAX_TTL_MS) throw new Error("expiração do código deve ficar entre 5 e 10 minutos");
  if (!Number.isInteger(maxTentativas) || maxTentativas < 1 || maxTentativas > 5) throw new Error("máximo de 5 tentativas por código");
  return {
    async emitir(usuarioId, destino) {
      const codigo = codigoNumerico6();
      const id = randomBytes(12).toString("hex");
      const registro = { id, usuarioId, hash: hmac(k, id, usuarioId, codigo), expiraEm: agora() + ttlMs, tentativas: 0 };
      await store.substituir(usuarioId, registro);
      try {
        await enviar({ destino, codigo, expiraEmMin: ttlMs / 60000 });
      } catch (err) {
        await store.apagar(id);
        throw err;
      }
      return { id, expiraEm: registro.expiraEm };
    },
    async verificar(usuarioId, codigo) {
      const reg = await store.buscarAtivo(usuarioId);
      if (!reg) return { ok: false };
      if (reg.expiraEm <= agora()) { await store.apagar(reg.id); return { ok: false }; }
      const n = await store.registrarTentativa(reg.id);
      if (n === null || n > maxTentativas) { await store.apagar(reg.id); return { ok: false }; }
      const valido = typeof codigo === "string" && /^\d{6}$/.test(codigo) && igual(hmac(k, reg.id, usuarioId, codigo), reg.hash);
      if (valido) return { ok: (await store.apagar(reg.id)) === true };
      if (n >= maxTentativas) await store.apagar(reg.id);
      return { ok: false, restantes: Math.max(0, maxTentativas - n) };
    },
  };
}

export function cifrarSegredo(segredo, chave) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", chave, iv);
  const ct = Buffer.concat([c.update(segredo, "utf8"), c.final()]);
  return ["v1", iv.toString("base64url"), c.getAuthTag().toString("base64url"), ct.toString("base64url")].join(".");
}

export function decifrarSegredo(pacote, chave) {
  const [v, iv, tag, ct] = String(pacote).split(".");
  if (v !== "v1" || !iv || !tag || !ct) throw new Error("segredo cifrado inválido");
  const d = createDecipheriv("aes-256-gcm", chave, Buffer.from(iv, "base64url"));
  d.setAuthTag(Buffer.from(tag, "base64url"));
  return Buffer.concat([d.update(Buffer.from(ct, "base64url")), d.final()]).toString("utf8");
}

export function criarTotp({ store, chaveCifra, emissor, agora = Date.now, maxFalhas = 5, bloqueioMs = 15 * 60 * 1000 }) {
  const k = chave32(chaveCifra, "TOTP_ENC_KEY");
  const hashBackup = (codigo) => hmac(k, "backup", codigo.replace(/-/g, "").toLowerCase());
  const gerarBackup = () => Array.from({ length: 10 }, () => { const h = randomBytes(6).toString("hex"); return `${h.slice(0, 6)}-${h.slice(6)}`; });
  return {
    async iniciarCadastro(usuarioId, conta) {
      const segredo = gerarSegredo();
      await store.salvar(usuarioId, { status: "pendente", segredoCifrado: cifrarSegredo(segredo, k), ultimoPasso: -1, falhas: 0, backupHashes: [] });
      return { otpauthUrl: uriOtpauth({ emissor, conta, segredo }), segredo };
    },
    async confirmarCadastro(usuarioId, codigo) {
      const reg = await store.buscar(usuarioId);
      if (!reg || reg.status !== "pendente") return { ok: false };
      const r = verificarTotp(decifrarSegredo(reg.segredoCifrado, k), codigo, { tempo: agora(), ultimoPasso: reg.ultimoPasso });
      if (!r.ok) return { ok: false };
      const codigos = gerarBackup();
      await store.salvar(usuarioId, { ...reg, status: "ativo", ultimoPasso: r.passo, falhas: 0, backupHashes: codigos.map(hashBackup) });
      return { ok: true, codigosBackup: codigos };
    },
    async verificar(usuarioId, codigo) {
      const reg = await store.buscar(usuarioId);
      if (!reg || reg.status !== "ativo") return { ok: false };
      if (reg.bloqueadoAte && reg.bloqueadoAte > agora()) return { ok: false, bloqueado: true };
      const r = verificarTotp(decifrarSegredo(reg.segredoCifrado, k), codigo, { tempo: agora(), ultimoPasso: reg.ultimoPasso });
      if (r.ok) { await store.salvar(usuarioId, { ...reg, ultimoPasso: r.passo, falhas: 0, bloqueadoAte: 0 }); return { ok: true }; }
      const falhas = (reg.falhas || 0) + 1;
      await store.salvar(usuarioId, { ...reg, falhas, bloqueadoAte: falhas >= maxFalhas ? agora() + bloqueioMs : 0 });
      return { ok: false };
    },
    async usarBackup(usuarioId, codigo) {
      if (typeof codigo !== "string" || !/^[0-9a-f]{6}-?[0-9a-f]{6}$/i.test(codigo)) return { ok: false };
      return { ok: (await store.consumirBackup(usuarioId, hashBackup(codigo))) === true };
    },
    async estadoPublico(usuarioId) {
      const reg = await store.buscar(usuarioId);
      return { ativo: !!reg && reg.status === "ativo", pendente: !!reg && reg.status === "pendente", backupRestantes: reg ? reg.backupHashes.length : 0 };
    },
  };
}

export function criarStore2FAMemoria() {
  const codigos = new Map(), totps = new Map();
  return {
    async substituir(usuarioId, reg) { codigos.set(usuarioId, { ...reg }); },
    async buscarAtivo(usuarioId) { const r = codigos.get(usuarioId); return r ? { ...r } : null; },
    async registrarTentativa(id) { for (const r of codigos.values()) if (r.id === id) { r.tentativas += 1; return r.tentativas; } return null; },
    async apagar(id) { for (const [u, r] of codigos) if (r.id === id) { codigos.delete(u); return true; } return false; },
    async buscar(usuarioId) { const r = totps.get(usuarioId); return r ? structuredClone(r) : null; },
    async salvar(usuarioId, reg) { totps.set(usuarioId, structuredClone(reg)); },
    async consumirBackup(usuarioId, hash) { const r = totps.get(usuarioId); if (!r) return false; const i = r.backupHashes.indexOf(hash); if (i < 0) return false; r.backupHashes.splice(i, 1); return true; },
    dump() { return JSON.stringify([[...codigos], [...totps]]); },
  };
}
