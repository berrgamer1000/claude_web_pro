import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { criarServicoSenha, adaptarArgon2, adaptarBcrypt, validarPepper, SenhaInvalida } from "./senha.js";

const PEPPER = randomBytes(32).toString("base64");
const falso = (nome = "argon2id") => ({
  nome,
  hash: async (p) => { const sal = randomBytes(16); return `f$${sal.toString("hex")}$${scryptSync(p, sal, 32).toString("hex")}`; },
  verify: async (guardado, p) => { const [, sal, h] = guardado.split("$"); return timingSafeEqual(scryptSync(p, Buffer.from(sal, "hex"), 32), Buffer.from(h, "hex")); },
});
const SENHA = "correct-horse-battery-staple";

test("senha: hash com sal ALEATÓRIO por usuário (mesma senha gera hashes diferentes) e verificação correta", async () => {
  const s = criarServicoSenha({ hasher: falso(), pepper: PEPPER });
  const h1 = await s.criar(SENHA), h2 = await s.criar(SENHA);
  assert.notEqual(h1, h2);
  assert.equal(await s.verificar(h1, SENHA), true);
  assert.equal(await s.verificar(h2, SENHA), true);
  assert.equal(await s.verificar(h1, SENHA + "x"), false);
  assert.equal(await s.verificar("lixo", SENHA), false);
  assert.ok(!h1.includes(SENHA));
});

test("pepper: outro pepper não verifica o mesmo hash; pepper ausente ou curto é erro de inicialização", async () => {
  const a = criarServicoSenha({ hasher: falso(), pepper: PEPPER });
  const b = criarServicoSenha({ hasher: falso(), pepper: randomBytes(32).toString("base64") });
  const h = await a.criar(SENHA);
  assert.equal(await a.verificar(h, SENHA), true);
  assert.equal(await b.verificar(h, SENHA), false);
  assert.throws(() => validarPepper(undefined), /PASSWORD_PEPPER ausente/);
  assert.throws(() => validarPepper(randomBytes(8).toString("base64")), /curto/);
  assert.throws(() => criarServicoSenha({ hasher: falso(), pepper: "" }), /curto|ausente/);
});

test("hash fraco é recusado: só argon2id ou bcrypt", () => {
  for (const nome of ["md5", "sha1", "sha256", "sha512", "plain", "pbkdf2", ""]) {
    assert.throws(() => criarServicoSenha({ hasher: falso(nome), pepper: PEPPER }), /argon2id ou bcrypt/, nome);
  }
  assert.throws(() => criarServicoSenha({ hasher: null, pepper: PEPPER }), /argon2id ou bcrypt/);
});

test("política de senha: tipo, comprimento mínimo e máximo", async () => {
  const s = criarServicoSenha({ hasher: falso(), pepper: PEPPER });
  await assert.rejects(s.criar("curta"), SenhaInvalida);
  await assert.rejects(s.criar("x".repeat(129)), SenhaInvalida);
  await assert.rejects(s.criar(12345678901234), SenhaInvalida);
  await assert.rejects(s.criar(null), SenhaInvalida);
  assert.equal(await s.verificar("qualquer", "curta"), false);
});

test("adaptador Argon2id: NÃO passa salt (a lib gera um aleatório por hash) e usa o pepper por HMAC; bcrypt exige custo >= 12", async () => {
  let opcoes = null, entrada = null;
  const lib = { argon2id: 2, hash: async (p, o) => { entrada = p; opcoes = o; return "h"; }, verify: async () => true };
  const a = adaptarArgon2(lib);
  assert.equal(a.nome, "argon2id");
  const s = criarServicoSenha({ hasher: a, pepper: PEPPER });
  await s.criar(SENHA);
  assert.ok(!("salt" in opcoes), "não pode fixar salt");
  assert.equal(opcoes.type, 2); assert.ok(opcoes.memoryCost >= 19456 && opcoes.timeCost >= 2);
  assert.notEqual(entrada, SENHA);
  assert.match(entrada, /^[A-Za-z0-9+/]{43}=$/);
  assert.throws(() => adaptarBcrypt({}, 10), />= 12/);
  assert.equal(adaptarBcrypt({}, 12).nome, "bcrypt");
});
