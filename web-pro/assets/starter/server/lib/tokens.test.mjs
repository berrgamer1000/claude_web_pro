import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, createPrivateKey, sign } from "node:crypto";
import { gerarParDeChaves, criarEmissor, criarVerificador, montarJwks, criarStoreMemoria, criarRefresh, opcoesCookieRefresh, TokenInvalido, ReusoDetectado } from "./tokens.js";

const par = gerarParDeChaves();
const ISS = "https://api.exemplo.com.br", AUD = "app-web";
let agora = Date.parse("2026-11-29T12:00:00Z");
const relogio = () => agora;
const emissor = criarEmissor({ chavePrivadaPem: par.chavePrivadaPem, kid: par.kid, issuer: ISS, audience: AUD, agora: relogio });
const ver = criarVerificador({ chavesPublicas: [par], issuer: ISS, audience: AUD, agora: relogio });
const b64u = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
const parte = (t, i) => JSON.parse(Buffer.from(t.split(".")[i], "base64url").toString());
const rejeita = (t, motivo) => assert.throws(() => ver.verificarAcesso(t), (e) => e instanceof TokenInvalido && (!motivo || e.motivo === motivo), motivo);

test("ES256: emite e verifica com a chave PÚBLICA; payload e cabeçalho esperados; vida de 15 min", () => {
  const t = emissor.emitirAcesso({ sub: "42", extra: { papel: "cliente" } });
  const p = ver.verificarAcesso(t);
  assert.equal(p.sub, "42"); assert.equal(p.papel, "cliente"); assert.equal(p.exp - p.iat, 900);
  assert.deepEqual(parte(t, 0), { alg: "ES256", typ: "JWT", kid: par.kid });
  assert.ok(!t.includes(par.chavePrivadaPem));
});

test("expiração, assinatura adulterada, payload adulterado e claims extras não sobrescrevem exp", () => {
  const t = emissor.emitirAcesso({ sub: "1", extra: { exp: 9999999999, iss: "outro" } });
  assert.equal(ver.verificarAcesso(t).exp - ver.verificarAcesso(t).iat, 900);
  agora += 904_000; ver.verificarAcesso(t); agora += 2_000; rejeita(t, "expirado"); agora -= 906_000;
  const [h, p, s] = t.split(".");
  const p2 = b64u({ ...parte(t, 1), sub: "999" });
  rejeita(`${h}.${p2}.${s}`, "assinatura");
  rejeita(`${h}.${p}.${s.slice(0, -2)}AA`, "assinatura");
  rejeita(`${h}.${p}.`, "formato"); rejeita("a.b", "formato"); rejeita("", "formato"); rejeita(null, "formato"); rejeita("x".repeat(5000), "formato");
});

test("ataque alg=none, confusão HS256 (chave pública como segredo HMAC) e outros algoritmos são recusados", () => {
  const base = parte(emissor.emitirAcesso({ sub: "1" }), 1);
  rejeita(`${b64u({ alg: "none", typ: "JWT", kid: par.kid })}.${b64u(base)}.`, "formato");
  rejeita(`${b64u({ alg: "none", typ: "JWT", kid: par.kid })}.${b64u(base)}.AAAA`, "algoritmo");
  const entrada = `${b64u({ alg: "HS256", typ: "JWT", kid: par.kid })}.${b64u(base)}`;
  const hmac = createHmac("sha256", par.chavePublicaPem).update(entrada).digest("base64url");
  rejeita(`${entrada}.${hmac}`, "algoritmo");
  for (const alg of ["RS256", "ES384", "PS256", "EdDSA", "HS512", "es256", ""]) rejeita(`${b64u({ alg, typ: "JWT", kid: par.kid })}.${b64u(base)}.AAAA`, "algoritmo");
});

test("cabeçalhos perigosos (jwk, jku, x5u, crit) e kid desconhecido são recusados", () => {
  const base = parte(emissor.emitirAcesso({ sub: "1" }), 1);
  const chave = createPrivateKey(par.chavePrivadaPem);
  const forjar = (header) => { const e = `${b64u(header)}.${b64u(base)}`; return `${e}.${sign("sha256", Buffer.from(e), { key: chave, dsaEncoding: "ieee-p1363" }).toString("base64url")}`; };
  rejeita(forjar({ alg: "ES256", typ: "JWT", kid: par.kid, jwk: { kty: "EC" } }), "header-extra");
  rejeita(forjar({ alg: "ES256", typ: "JWT", kid: par.kid, jku: "https://evil/jwks" }), "header-extra");
  rejeita(forjar({ alg: "ES256", typ: "JWT", kid: par.kid, crit: ["x"] }), "header-extra");
  rejeita(forjar({ alg: "ES256", typ: "JWT", kid: "desconhecido" }), "kid");
  rejeita(forjar({ alg: "ES256", typ: "JWT" }), "kid");
  rejeita(forjar({ alg: "ES256", typ: "JOSE", kid: par.kid }), "typ");
});

test("iss/aud errados, token com vida longa assinado por nós e sem sub são recusados; emissor não aceita ttl > 15 min", () => {
  const chave = createPrivateKey(par.chavePrivadaPem);
  const iat = Math.floor(agora / 1000);
  const forjar = (p) => { const e = `${b64u({ alg: "ES256", typ: "JWT", kid: par.kid })}.${b64u(p)}`; return `${e}.${sign("sha256", Buffer.from(e), { key: chave, dsaEncoding: "ieee-p1363" }).toString("base64url")}`; };
  const ok = { iss: ISS, aud: AUD, sub: "1", iat, exp: iat + 600 };
  assert.equal(ver.verificarAcesso(forjar(ok)).sub, "1");
  rejeita(forjar({ ...ok, iss: "x" }), "iss"); rejeita(forjar({ ...ok, aud: "x" }), "aud"); rejeita(forjar({ ...ok, sub: "" }), "sub");
  rejeita(forjar({ ...ok, exp: iat + 3600 }), "vida-longa"); rejeita(forjar({ ...ok, iat: iat + 600, exp: iat + 900 }), "iat-futuro");
  for (const ttl of [901, 3600, 86400, 30, 0, -1, 1.5]) assert.throws(() => criarEmissor({ chavePrivadaPem: par.chavePrivadaPem, kid: par.kid, issuer: ISS, audience: AUD, ttlSegundos: ttl }), /900/);
});

test("JWKS publica só a parte pública (sem 'd'); rotação com duas chaves; token de outra chave é recusado", () => {
  const novo = gerarParDeChaves();
  const jwks = montarJwks([par, novo]);
  assert.equal(jwks.keys.length, 2);
  for (const k of jwks.keys) { assert.equal(k.kty, "EC"); assert.equal(k.crv, "P-256"); assert.equal(k.alg, "ES256"); assert.equal(k.use, "sig"); assert.ok(!("d" in k)); }
  assert.ok(!JSON.stringify(jwks).includes("PRIVATE"));
  const emissorNovo = criarEmissor({ chavePrivadaPem: novo.chavePrivadaPem, kid: novo.kid, issuer: ISS, audience: AUD, agora: relogio });
  const verDuas = criarVerificador({ chavesPublicas: [par, novo], issuer: ISS, audience: AUD, agora: relogio });
  assert.equal(verDuas.verificarAcesso(emissorNovo.emitirAcesso({ sub: "7" })).sub, "7");
  assert.equal(verDuas.verificarAcesso(emissor.emitirAcesso({ sub: "8" })).sub, "8");
  const intruso = gerarParDeChaves();
  const emissorIntruso = criarEmissor({ chavePrivadaPem: intruso.chavePrivadaPem, kid: par.kid, issuer: ISS, audience: AUD, agora: relogio });
  rejeita(emissorIntruso.emitirAcesso({ sub: "9" }), "assinatura");
});

test("refresh: guarda só o hash, rotaciona a cada uso, detecta reuso e revoga a família inteira", async () => {
  const store = criarStoreMemoria();
  const ref = criarRefresh({ store, agora: relogio });
  const r1 = await ref.emitir("42");
  assert.ok(!store.dump().includes(r1), "o token puro nunca vai para o armazenamento");
  const { usuarioId, refresh: r2 } = await ref.rotacionar(r1);
  assert.equal(usuarioId, "42"); assert.notEqual(r2, r1);
  await assert.rejects(ref.rotacionar(r1), ReusoDetectado);
  await assert.rejects(ref.rotacionar(r2), (e) => e instanceof TokenInvalido && e.motivo === "revogado");
  const outra = await ref.emitir("42");
  assert.ok((await ref.rotacionar(outra)).refresh);
});

test("refresh: desconhecido, formato inválido, expirado e revogação por usuário (logout geral)", async () => {
  const store = criarStoreMemoria();
  const ref = criarRefresh({ store, ttlDias: 1, agora: relogio });
  await assert.rejects(ref.rotacionar("a".repeat(43)), (e) => e.motivo === "desconhecido");
  await assert.rejects(ref.rotacionar("curto"), (e) => e.motivo === "formato");
  await assert.rejects(ref.rotacionar(null), TokenInvalido);
  const t = await ref.emitir("1");
  agora += 2 * 86400000; await assert.rejects(ref.rotacionar(t), (e) => e.motivo === "expirado"); agora -= 2 * 86400000;
  const a = await ref.emitir("5"), b = await ref.emitir("5");
  await ref.revogarTodos("5");
  await assert.rejects(ref.rotacionar(a), (e) => e.motivo === "revogado"); await assert.rejects(ref.rotacionar(b), TokenInvalido);
});

test("cookie do refresh: HttpOnly, Secure, SameSite=Strict e caminho restrito", () => {
  const c = opcoesCookieRefresh();
  assert.deepEqual({ h: c.httpOnly, s: c.secure, ss: c.sameSite, p: c.path }, { h: true, s: true, ss: "strict", p: "/auth/refresh" });
  assert.equal(c.maxAge, 30 * 86400000);
});
