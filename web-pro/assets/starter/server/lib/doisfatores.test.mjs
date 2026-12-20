import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { criarEmail2FA, criarTotp, criarStore2FAMemoria, cifrarSegredo, decifrarSegredo } from "./doisfatores.js";
import { totp, base32Decode } from "./totp.js";

const K1 = randomBytes(32).toString("base64"), K2 = randomBytes(32).toString("base64");
let agora = Date.parse("2026-11-29T12:00:00Z");
const relogio = () => agora;

function novoEmail(opts = {}) {
  const store = criarStore2FAMemoria(); const enviados = [];
  const svc = criarEmail2FA({ store, chave: K1, agora: relogio, enviar: async (m) => { enviados.push(m); }, ...opts });
  return { store, enviados, svc };
}

test("2FA por e-mail: código de 6 dígitos (randomInt 100000-999999), enviado uma vez, nunca guardado em claro", async () => {
  const { store, enviados, svc } = novoEmail();
  const r = await svc.emitir("u1", "a@x.com");
  assert.equal(enviados.length, 1); assert.match(enviados[0].codigo, /^[1-9]\d{5}$/); assert.equal(enviados[0].destino, "a@x.com");
  assert.ok(!store.dump().includes(enviados[0].codigo), "só o hash vai para o banco");
  assert.ok(!JSON.stringify(r).includes(enviados[0].codigo));
  assert.match(store.dump(), /"hash":"[0-9a-f]{64}"/);
  assert.equal(r.expiraEm - agora, 10 * 60 * 1000);
});

test("2FA por e-mail: código certo funciona UMA vez e é descartado imediatamente", async () => {
  const { store, enviados, svc } = novoEmail();
  await svc.emitir("u1", "a@x.com");
  const c = enviados[0].codigo;
  assert.deepEqual(await svc.verificar("u1", c), { ok: true });
  assert.deepEqual(await svc.verificar("u1", c), { ok: false });
  assert.equal(await store.buscarAtivo("u1"), null);
});

test("2FA por e-mail: no máximo 5 tentativas por código; depois de errar 5 vezes nem o código certo funciona", async () => {
  const { store, enviados, svc } = novoEmail();
  await svc.emitir("u1", "a@x.com");
  const certo = enviados[0].codigo, errado = certo === "123456" ? "654321" : "123456";
  for (let i = 1; i <= 5; i++) { const r = await svc.verificar("u1", errado); assert.equal(r.ok, false); assert.equal(r.restantes, 5 - i); }
  assert.equal(await store.buscarAtivo("u1"), null);
  assert.deepEqual(await svc.verificar("u1", certo), { ok: false });
});

test("2FA por e-mail: o 5º palpite ainda pode acertar; 6 tentativas simultâneas com o código certo: só uma passa", async () => {
  const a = novoEmail(); await a.svc.emitir("u1", "a@x.com");
  const certo = a.enviados[0].codigo, errado = certo === "111111" ? "222222" : "111111";
  for (let i = 0; i < 4; i++) await a.svc.verificar("u1", errado);
  assert.deepEqual(await a.svc.verificar("u1", certo), { ok: true });
  const b = novoEmail(); await b.svc.emitir("u2", "b@x.com");
  const resultados = await Promise.all(Array.from({ length: 8 }, () => b.svc.verificar("u2", b.enviados[0].codigo)));
  assert.equal(resultados.filter((r) => r.ok).length, 1, "corrida: apenas um sucesso");
});

test("2FA por e-mail: expira, novo código invalida o anterior, formato inválido conta como tentativa", async () => {
  const { svc, enviados } = novoEmail({ ttlMs: 5 * 60 * 1000 });
  await svc.emitir("u1", "a@x.com"); const c1 = enviados[0].codigo;
  agora += 5 * 60 * 1000 + 1; assert.deepEqual(await svc.verificar("u1", c1), { ok: false }); agora -= 5 * 60 * 1000 + 1;
  await svc.emitir("u1", "a@x.com"); await svc.emitir("u1", "a@x.com");
  const c3 = enviados[2].codigo;
  assert.equal((await svc.verificar("u1", c1)).ok, c1 === c3, "só o código mais recente vale");
  const r = await svc.verificar("u1", "abc"); assert.equal(r.ok, false);
});

test("2FA por e-mail: falha no envio apaga o código; configuração insegura é erro", async () => {
  const store = criarStore2FAMemoria();
  const svc = criarEmail2FA({ store, chave: K1, agora: relogio, enviar: async () => { throw new Error("SES fora"); } });
  await assert.rejects(svc.emitir("u1", "a@x.com"), /SES fora/);
  assert.equal(await store.buscarAtivo("u1"), null);
  const base = { store, chave: K1, enviar: async () => {} };
  for (const ttl of [60_000, 4 * 60_000, 11 * 60_000, 3_600_000]) assert.throws(() => criarEmail2FA({ ...base, ttlMs: ttl }), /5 e 10 minutos/);
  for (const m of [0, 6, 10, 1.5]) assert.throws(() => criarEmail2FA({ ...base, maxTentativas: m }), /5 tentativas/);
  assert.throws(() => criarEmail2FA({ ...base, chave: "curta" }), /32 bytes/);
  assert.throws(() => criarEmail2FA({ ...base, enviar: null }), /obrigatório/);
});

test("TOTP: segredo pendente até validar o 1º código; no banco fica CIFRADO; nunca vem em consultas públicas", async () => {
  const store = criarStore2FAMemoria();
  const svc = criarTotp({ store, chaveCifra: K1, emissor: "Estúdio Vértice", agora: relogio });
  const { otpauthUrl, segredo } = await svc.iniciarCadastro("u1", "ana@x.com");
  assert.match(otpauthUrl, /^otpauth:\/\/totp\//); assert.ok(otpauthUrl.includes(segredo));
  assert.ok(!store.dump().includes(segredo), "segredo em claro não pode estar no banco");
  assert.match(JSON.stringify(await store.buscar("u1")), /"segredoCifrado":"v1\./);
  assert.deepEqual(await svc.estadoPublico("u1"), { ativo: false, pendente: true, backupRestantes: 0 });
  assert.ok(!JSON.stringify(await svc.estadoPublico("u1")).includes(segredo));
  assert.equal((await svc.verificar("u1", totp(segredo, { tempo: agora }))).ok, false, "pendente não vale para login");
  assert.equal((await svc.confirmarCadastro("u1", "000000")).ok, false);
  assert.equal((await svc.estadoPublico("u1")).ativo, false);
  const r = await svc.confirmarCadastro("u1", totp(segredo, { tempo: agora }));
  assert.equal(r.ok, true); assert.equal(r.codigosBackup.length, 10);
  for (const c of r.codigosBackup) assert.match(c, /^[0-9a-f]{6}-[0-9a-f]{6}$/);
  assert.ok(r.codigosBackup.every((c) => !store.dump().includes(c)), "códigos de backup só como hash");
  assert.deepEqual(await svc.estadoPublico("u1"), { ativo: true, pendente: false, backupRestantes: 10 });
});

test("TOTP: login válido, replay do mesmo código negado, bloqueio após falhas seguidas, códigos de backup de uso único", async () => {
  const store = criarStore2FAMemoria();
  const svc = criarTotp({ store, chaveCifra: K1, emissor: "X", agora: relogio, maxFalhas: 3, bloqueioMs: 600000 });
  const { segredo } = await svc.iniciarCadastro("u1", "a@x.com");
  const { codigosBackup } = await svc.confirmarCadastro("u1", totp(segredo, { tempo: agora }));
  agora += 30000;
  const c = totp(segredo, { tempo: agora });
  assert.equal((await svc.verificar("u1", c)).ok, true);
  assert.equal((await svc.verificar("u1", c)).ok, false, "replay");
  for (let i = 0; i < 3; i++) await svc.verificar("u1", "000000");
  agora += 30000;
  const bloqueado = await svc.verificar("u1", totp(segredo, { tempo: agora }));
  assert.deepEqual(bloqueado, { ok: false, bloqueado: true });
  agora += 600001; agora += 30000;
  assert.equal((await svc.verificar("u1", totp(segredo, { tempo: agora }))).ok, true);
  assert.equal((await svc.usarBackup("u1", codigosBackup[0])).ok, true);
  assert.equal((await svc.usarBackup("u1", codigosBackup[0])).ok, false);
  assert.equal((await svc.usarBackup("u1", codigosBackup[1].replace("-", ""))).ok, true);
  assert.equal((await svc.usarBackup("u1", "ffffff-ffffff")).ok, false);
  assert.equal((await svc.usarBackup("u1", "lixo")).ok, false);
  assert.equal((await svc.estadoPublico("u1")).backupRestantes, 8);
});

test("segredo TOTP: AES-256-GCM autenticado; chave errada ou adulteração falham; chave deve ter 32 bytes", () => {
  const k = Buffer.from(K1, "base64"), outra = Buffer.from(K2, "base64");
  const p = cifrarSegredo("JBSWY3DPEHPK3PXP", k);
  assert.ok(!p.includes("JBSWY3DPEHPK3PXP")); assert.equal(decifrarSegredo(p, k), "JBSWY3DPEHPK3PXP");
  assert.notEqual(cifrarSegredo("JBSWY3DPEHPK3PXP", k), p, "IV aleatório");
  assert.throws(() => decifrarSegredo(p, outra));
  const partes = p.split("."); partes[3] = Buffer.from("adulterado").toString("base64url");
  assert.throws(() => decifrarSegredo(partes.join("."), k));
  assert.throws(() => decifrarSegredo("lixo", k), /inválido/);
  assert.throws(() => criarTotp({ store: criarStore2FAMemoria(), chaveCifra: randomBytes(16).toString("base64"), emissor: "x" }), /32 bytes/);
  assert.equal(base32Decode("JBSWY3DPEHPK3PXP").length, 10);
});
