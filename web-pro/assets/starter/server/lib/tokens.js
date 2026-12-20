import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";

const MAX_ACESSO_SEG = 900;
const HEADER_PERMITIDO = new Set(["alg", "typ", "kid"]);
const b64u = (x) => Buffer.from(x).toString("base64url");
const json = (b64) => JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));

export class TokenInvalido extends Error {
  constructor(motivo) { super("Token inválido."); this.name = "TokenInvalido"; this.motivo = motivo; }
}
export class ReusoDetectado extends Error {
  constructor() { super("Refresh token reutilizado."); this.name = "ReusoDetectado"; }
}

export function gerarParDeChaves() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  const kid = createHash("sha256").update(publicKeyPem).digest("base64url").slice(0, 16);
  return { chavePrivadaPem: privateKey.export({ type: "pkcs8", format: "pem" }), chavePublicaPem: publicKeyPem, kid };
}

export function criarEmissor({ chavePrivadaPem, kid, issuer, audience, ttlSegundos = MAX_ACESSO_SEG, agora = () => Date.now() }) {
  if (!Number.isInteger(ttlSegundos) || ttlSegundos < 60 || ttlSegundos > MAX_ACESSO_SEG) throw new Error("access token deve durar de 60 a 900 segundos (15 min)");
  const chave = createPrivateKey(chavePrivadaPem);
  if (chave.asymmetricKeyType !== "ec") throw new Error("use chave EC P-256 (ES256)");
  return {
    emitirAcesso({ sub, extra = {} }) {
      if (typeof sub !== "string" || !sub) throw new Error("sub obrigatório");
      const iat = Math.floor(agora() / 1000);
      const payload = { ...extra, iss: issuer, aud: audience, sub, iat, exp: iat + ttlSegundos, jti: randomBytes(12).toString("base64url") };
      const entrada = b64u(JSON.stringify({ alg: "ES256", typ: "JWT", kid })) + "." + b64u(JSON.stringify(payload));
      const assinatura = sign("sha256", Buffer.from(entrada), { key: chave, dsaEncoding: "ieee-p1363" });
      return entrada + "." + b64u(assinatura);
    },
  };
}

export function montarJwks(chaves) {
  return {
    keys: chaves.map(({ kid, chavePublicaPem }) => {
      const jwk = createPublicKey(chavePublicaPem).export({ format: "jwk" });
      delete jwk.d;
      return { ...jwk, kid, use: "sig", alg: "ES256" };
    }),
  };
}

export function criarVerificador({ chavesPublicas, issuer, audience, toleranciaSeg = 5, agora = () => Date.now() }) {
  const mapa = new Map(chavesPublicas.map((c) => [c.kid, createPublicKey(c.chavePublicaPem)]));
  return {
    verificarAcesso(token) {
      if (typeof token !== "string" || token.length > 4096) throw new TokenInvalido("formato");
      const partes = token.split(".");
      if (partes.length !== 3 || partes.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) throw new TokenInvalido("formato");
      let header, payload;
      try { header = json(partes[0]); payload = json(partes[1]); } catch { throw new TokenInvalido("json"); }
      if (header.alg !== "ES256") throw new TokenInvalido("algoritmo");
      if (header.typ !== "JWT") throw new TokenInvalido("typ");
      if (Object.keys(header).some((k) => !HEADER_PERMITIDO.has(k))) throw new TokenInvalido("header-extra");
      const chave = mapa.get(header.kid);
      if (!chave) throw new TokenInvalido("kid");
      const ok = verify("sha256", Buffer.from(partes[0] + "." + partes[1]), { key: chave, dsaEncoding: "ieee-p1363" }, Buffer.from(partes[2], "base64url"));
      if (!ok) throw new TokenInvalido("assinatura");
      const agoraSeg = Math.floor(agora() / 1000);
      if (payload.iss !== issuer) throw new TokenInvalido("iss");
      if (payload.aud !== audience) throw new TokenInvalido("aud");
      if (typeof payload.sub !== "string" || !payload.sub) throw new TokenInvalido("sub");
      if (!Number.isInteger(payload.exp) || !Number.isInteger(payload.iat)) throw new TokenInvalido("datas");
      if (payload.exp <= agoraSeg - toleranciaSeg) throw new TokenInvalido("expirado");
      if (payload.iat > agoraSeg + toleranciaSeg) throw new TokenInvalido("iat-futuro");
      if (payload.exp - payload.iat > MAX_ACESSO_SEG) throw new TokenInvalido("vida-longa");
      return payload;
    },
  };
}

const hashToken = (t) => createHash("sha256").update(t).digest("hex");

export function criarStoreMemoria() {
  const linhas = new Map();
  return {
    async inserir(hash, dados) { linhas.set(hash, { ...dados, usado: false, revogado: false }); },
    async buscar(hash) { const r = linhas.get(hash); return r ? { ...r } : null; },
    async marcarUsado(hash) { const r = linhas.get(hash); if (!r || r.usado) return false; r.usado = true; return true; },
    async revogarFamilia(familia) { for (const r of linhas.values()) if (r.familia === familia) r.revogado = true; },
    async revogarUsuario(usuarioId) { for (const r of linhas.values()) if (r.usuarioId === usuarioId) r.revogado = true; },
    dump() { return JSON.stringify([...linhas.entries()]); },
  };
}

export function criarRefresh({ store, ttlDias = 30, agora = () => Date.now() }) {
  const novo = async (usuarioId, familia) => {
    const token = randomBytes(32).toString("base64url");
    await store.inserir(hashToken(token), { usuarioId, familia, expiraEm: agora() + ttlDias * 86400000 });
    return token;
  };
  return {
    async emitir(usuarioId) { return novo(usuarioId, randomBytes(12).toString("hex")); },
    async rotacionar(token) {
      if (typeof token !== "string" || token.length < 32 || token.length > 200) throw new TokenInvalido("formato");
      const h = hashToken(token);
      const r = await store.buscar(h);
      if (!r) throw new TokenInvalido("desconhecido");
      if (r.revogado) throw new TokenInvalido("revogado");
      if (r.expiraEm <= agora()) throw new TokenInvalido("expirado");
      if (!(await store.marcarUsado(h))) {
        await store.revogarFamilia(r.familia);
        throw new ReusoDetectado();
      }
      return { usuarioId: r.usuarioId, refresh: await novo(r.usuarioId, r.familia) };
    },
    async revogarTodos(usuarioId) { await store.revogarUsuario(usuarioId); },
  };
}

export const opcoesCookieRefresh = ({ ttlDias = 30 } = {}) => ({
  httpOnly: true, secure: true, sameSite: "strict", path: "/auth/refresh", maxAge: ttlDias * 86400000,
});
