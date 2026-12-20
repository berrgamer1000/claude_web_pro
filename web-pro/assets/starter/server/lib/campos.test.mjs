import test from "node:test";
import assert from "node:assert/strict";
import { extrair, inteiro, projetar, CamposInvalidos } from "./campos.js";
import { tokenSeguro, codigoNumerico6, inteiroSeguro, embaralhar, sortear } from "./aleatorio.js";

test("mass assignment: só os campos da allowlist passam; role/isAdmin/saldo/plano são descartados", () => {
  const corpo = { nome: "Ana", bio: "oi", role: "admin", isAdmin: true, is_exempt: true, saldo: 99999, plano: "enterprise", __proto__x: 1 };
  assert.deepEqual(extrair(corpo, ["nome", "bio"]), { nome: "Ana", bio: "oi" });
  assert.deepEqual(extrair({ nome: "Ana" }, ["nome", "bio"]), { nome: "Ana" });
  assert.equal(extrair(null, ["nome"]), null);
  assert.equal(extrair([1], ["nome"]), null);
  assert.equal(extrair("x", ["nome"]), null);
});

test("mass assignment: modo estrito recusa a tentativa e informa quais campos", () => {
  assert.throws(() => extrair({ nome: "A", role: "admin", saldo: 1 }, ["nome"], { estrito: true }), (e) => e instanceof CamposInvalidos && e.extras.join() === "role,saldo");
});

test("allowlist de edição com campo privilegiado é erro de configuração (falha fechada)", () => {
  for (const c of ["role", "isAdmin", "is_exempt", "saldo", "plano", "user_id", "password", "twoFactorSecret"]) {
    assert.throws(() => extrair({}, ["nome", c]), /privilegiado/, c);
  }
  assert.deepEqual(extrair({ role: "editor" }, ["role"], { permitirPrivilegiados: true }), { role: "editor" });
});

test("prototype pollution não atravessa a allowlist", () => {
  const corpo = JSON.parse('{"nome":"A","__proto__":{"isAdmin":true},"constructor":{"prototype":{"x":1}}}');
  const r = extrair(corpo, ["nome"]);
  assert.deepEqual(r, { nome: "A" });
  assert.equal({}.isAdmin, undefined);
});

test("inteiro(): aceita só inteiros de verdade; 7.5, '7.5', NaN, 1e3, 0x10, ' 7', true, null são negados", () => {
  assert.equal(inteiro(7), 7); assert.equal(inteiro("7"), 7); assert.equal(inteiro(0), 0); assert.equal(inteiro("-3"), -3); assert.equal(inteiro(-0), 0);
  for (const ruim of [7.5, "7.5", 0.1, NaN, Infinity, -Infinity, "1e3", "0x10", " 7", "7 ", "", "007", "+7", true, false, null, undefined, [], [7], {}, "abc", "9".repeat(20), 2 ** 53, -(2 ** 53), "٣"]) {
    assert.equal(inteiro(ruim), null, `deveria negar ${String(ruim)}`);
  }
  assert.equal(inteiro(5, { min: 1, max: 10 }), 5);
  assert.equal(inteiro(0, { min: 1 }), null); assert.equal(inteiro(11, { max: 10 }), null);
  assert.equal(inteiro("999999999999999"), 999999999999999);
});

test("projeção estrita: devolve só campos públicos; campo sensível na lista pública é erro", () => {
  const usuario = { id: 1, nome: "Ana", email: "a@x.com", password_hash: "h", twoFactorSecret: "s", totp_secret: "t" };
  const saida = projetar(usuario, ["id", "nome", "email"]);
  assert.deepEqual(saida, { id: 1, nome: "Ana", email: "a@x.com" });
  assert.ok(!JSON.stringify(saida).includes("hash") && !JSON.stringify(saida).includes("Secret"));
  for (const c of ["password_hash", "passwordHash", "twoFactorSecret", "totp_secret", "senha", "salt", "refresh_token"]) {
    assert.throws(() => projetar(usuario, ["id", c]), /sensível/, c);
  }
  assert.equal(projetar(null, ["id"]), null);
});

test("aleatório seguro: token, código de 6 dígitos, faixa e embaralhamento", () => {
  const tokens = new Set(Array.from({ length: 5000 }, () => tokenSeguro()));
  assert.equal(tokens.size, 5000);
  for (const t of tokens) { assert.match(t, /^[A-Za-z0-9_-]{43}$/); break; }
  assert.throws(() => tokenSeguro(8), RangeError);
  for (let i = 0; i < 5000; i++) { const c = codigoNumerico6(); assert.match(c, /^[1-9]\d{5}$/); }
  const cont = Array(6).fill(0);
  for (let i = 0; i < 60000; i++) cont[inteiroSeguro(0, 6)]++;
  for (const n of cont) assert.ok(n > 9000 && n < 11000, "distribuição fora do esperado: " + cont);
  const base = [1, 2, 3, 4, 5, 6, 7, 8];
  const e = embaralhar(base);
  assert.deepEqual([...e].sort(), base); assert.deepEqual(base, [1, 2, 3, 4, 5, 6, 7, 8]);
  const diferentes = new Set(Array.from({ length: 50 }, () => embaralhar(base).join()));
  assert.ok(diferentes.size > 25);
  assert.equal(new Set(sortear(base, 3)).size, 3);
  assert.throws(() => sortear(base, 99), RangeError);
});
