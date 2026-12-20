import test from "node:test";
import assert from "node:assert/strict";
import { transacao, alterarSenha, alterarEmail, debitarSaldo, reservarEstoque, ReautenticacaoFalhou, DadosInvalidos, SaldoInsuficiente, EstoqueInsuficiente, EmailEmUso, NaoEncontrado } from "./transacoes.js";

function fakeDb({ falharEm, respostas = {} } = {}) {
  const log = []; let liberados = 0;
  return {
    log, get liberados() { return liberados; },
    async connect() {
      return {
        async query(sql, params) {
          const s = sql.replace(/\s+/g, " ").trim(); log.push({ sql: s, params });
          if (falharEm && falharEm.test(s)) { const e = new Error("falha simulada"); e.code = falharEm.codigo; throw e; }
          for (const [re, resp] of Object.entries(respostas)) if (new RegExp(re).test(s)) return typeof resp === "function" ? resp(params) : resp;
          if (/FOR UPDATE/.test(s)) return { rows: [{ id: 1, senha_hash: "HASH", saldo: 1000 }], rowCount: 1 };
          return { rows: [{ estoque: 4 }], rowCount: 1 };
        },
        release() { liberados++; },
      };
    },
  };
}
const svcSenha = (ok = true) => ({ verificar: async () => ok, criar: async () => "NOVO_HASH" });
const verbos = (db) => db.log.map((l) => l.sql.split(" ")[0] + (/FOR UPDATE/.test(l.sql) ? " FOR UPDATE" : ""));

test("trocar senha: reautentica com a senha atual DENTRO da transação com lock de linha, descarta a senha da memória e encerra as outras sessões", async () => {
  const db = fakeDb(); const cred = { senhaAtual: "senha-atual-123", novaSenha: "senha-nova-456789" };
  await alterarSenha({ db, usuarioId: 1, credenciais: cred, servicoSenha: svcSenha(), sessaoAtualHash: "SESSAO" });
  assert.deepEqual(verbos(db), ["BEGIN", "SELECT FOR UPDATE", "UPDATE", "DELETE", "COMMIT"]);
  assert.equal(cred.senhaAtual, undefined); assert.equal(cred.novaSenha, undefined);
  assert.equal(db.liberados, 1);
  assert.deepEqual(db.log[3].params, [1, "SESSAO"]);
  assert.ok(db.log.every((l) => !JSON.stringify(l).includes("senha-atual-123") && !JSON.stringify(l).includes("senha-nova-456789")), "senhas em claro nunca vão ao banco");
  assert.ok(db.log.every((l) => !/senha-|NOVO/.test(l.sql)), "valores nunca concatenados no SQL");
});

test("trocar senha: senha atual errada => ROLLBACK, nenhum UPDATE, senha descartada mesmo assim", async () => {
  const db = fakeDb(); const cred = { senhaAtual: "errada-errada-1", novaSenha: "senha-nova-456789" };
  await assert.rejects(alterarSenha({ db, usuarioId: 1, credenciais: cred, servicoSenha: svcSenha(false), sessaoAtualHash: "S" }), ReautenticacaoFalhou);
  assert.deepEqual(verbos(db), ["BEGIN", "SELECT FOR UPDATE", "ROLLBACK"]);
  assert.equal(cred.senhaAtual, undefined); assert.equal(db.liberados, 1);
});

test("trocar senha: erro no meio => ROLLBACK e conexão devolvida; entrada inválida nem abre transação", async () => {
  const falha = /^UPDATE/; falha.codigo = "XX000"; const db = fakeDb({ falharEm: falha });
  await assert.rejects(alterarSenha({ db, usuarioId: 1, credenciais: { senhaAtual: "a-senha-atual", novaSenha: "senha-nova-456789" }, servicoSenha: svcSenha(), sessaoAtualHash: "S" }), /falha simulada/);
  assert.deepEqual(verbos(db), ["BEGIN", "SELECT FOR UPDATE", "UPDATE", "ROLLBACK"]); assert.equal(db.liberados, 1);
  for (const ruim of [{ usuarioId: 1.5 }, { usuarioId: "1 OR 1=1" }, { usuarioId: 0 }, { usuarioId: 1, credenciais: null }, { usuarioId: 1, credenciais: { senhaAtual: 1, novaSenha: "x" } }]) {
    const d = fakeDb();
    await assert.rejects(alterarSenha({ db: d, credenciais: { senhaAtual: "a", novaSenha: "b" }, servicoSenha: svcSenha(), sessaoAtualHash: "S", ...ruim }), DadosInvalidos);
    assert.equal(d.log.length, 0);
  }
  const d2 = fakeDb({ respostas: { "FOR UPDATE": { rows: [], rowCount: 0 } } });
  await assert.rejects(alterarSenha({ db: d2, usuarioId: 9, credenciais: { senhaAtual: "a-senha-atual", novaSenha: "b-senha-nova-1" }, servicoSenha: svcSenha(), sessaoAtualHash: "S" }), NaoEncontrado);
});

test("trocar e-mail: exige a senha atual, valida o e-mail, e e-mail já usado vira erro genérico", async () => {
  const db = fakeDb();
  await alterarEmail({ db, usuarioId: 1, credenciais: { senhaAtual: "a-senha-atual" }, novoEmail: "Novo@Exemplo.com", servicoSenha: svcSenha() });
  assert.deepEqual(verbos(db), ["BEGIN", "SELECT FOR UPDATE", "UPDATE", "COMMIT"]);
  assert.equal(db.log[2].params[0], "novo@exemplo.com");
  const d2 = fakeDb();
  await assert.rejects(alterarEmail({ db: d2, usuarioId: 1, credenciais: { senhaAtual: "errada-errada" }, novoEmail: "a@b.com", servicoSenha: svcSenha(false) }), ReautenticacaoFalhou);
  assert.ok(!verbos(d2).includes("UPDATE"));
  for (const e of ["sem-arroba", "a@b", "x".repeat(130) + "@a.com", 42, null]) await assert.rejects(alterarEmail({ db: fakeDb(), usuarioId: 1, credenciais: { senhaAtual: "x" }, novoEmail: e, servicoSenha: svcSenha() }), DadosInvalidos);
  const dup = /^UPDATE/; dup.codigo = "23505";
  const d3 = fakeDb({ falharEm: dup });
  await assert.rejects(alterarEmail({ db: d3, usuarioId: 1, credenciais: { senhaAtual: "a-senha-atual" }, novoEmail: "a@b.com", servicoSenha: svcSenha() }), EmailEmUso);
  assert.ok(verbos(d3).includes("ROLLBACK"));
});

test("saldo: transação com lock de linha, validação de inteiro e UPDATE condicionado (saldo nunca fica negativo)", async () => {
  const db = fakeDb();
  await debitarSaldo({ db, contaId: 5, centavos: 300, motivo: "compra" });
  assert.deepEqual(verbos(db), ["BEGIN", "SELECT FOR UPDATE", "UPDATE", "INSERT", "COMMIT"]);
  assert.match(db.log[2].sql, /WHERE id = \$2 AND saldo >= \$1/);
  assert.equal(db.log[3].params[1], -300);
  for (const valor of [7.5, "7.5", 0, -5, NaN, "1e3", true, null, 200_000_000]) await assert.rejects(debitarSaldo({ db: fakeDb(), contaId: 5, centavos: valor, motivo: "x" }), DadosInvalidos, String(valor));
  await assert.rejects(debitarSaldo({ db: fakeDb({ respostas: { "FOR UPDATE": { rows: [{ saldo: 100 }], rowCount: 1 } } }), contaId: 5, centavos: 300, motivo: "x" }), SaldoInsuficiente);
  const concorrente = fakeDb({ respostas: { "^UPDATE": { rows: [], rowCount: 0 } } });
  await assert.rejects(debitarSaldo({ db: concorrente, contaId: 5, centavos: 300, motivo: "x" }), SaldoInsuficiente);
  assert.ok(verbos(concorrente).includes("ROLLBACK") && !verbos(concorrente).includes("INSERT"));
});

test("estoque: quantidade só inteira (7.5 é bloqueado); UPDATE atômico com condição; sem estoque => erro", async () => {
  const db = fakeDb();
  assert.deepEqual(await reservarEstoque({ db, produtoId: 3, quantidade: 2 }), { ok: true, restante: 4 });
  assert.match(db.log[1].sql, /estoque = estoque - \$1 WHERE id = \$2 AND estoque >= \$1 RETURNING/);
  for (const q of [7.5, "7.5", 0, -1, 1001, NaN, "abc", [], {}]) await assert.rejects(reservarEstoque({ db: fakeDb(), produtoId: 3, quantidade: q }), DadosInvalidos, String(q));
  await assert.rejects(reservarEstoque({ db: fakeDb({ respostas: { "^UPDATE": { rows: [], rowCount: 0 } } }), produtoId: 3, quantidade: 5 }), EstoqueInsuficiente);
});

test("transacao(): COMMIT no sucesso, ROLLBACK no erro, e sempre devolve a conexão (mesmo se o ROLLBACK falhar)", async () => {
  const ok = fakeDb(); assert.equal(await transacao(ok, async () => 7), 7); assert.deepEqual(verbos(ok), ["BEGIN", "COMMIT"]); assert.equal(ok.liberados, 1);
  const r = /^ROLLBACK/; const d = fakeDb({ falharEm: r });
  await assert.rejects(transacao(d, async () => { throw new Error("negócio"); }), /negócio/); assert.equal(d.liberados, 1);
});

let sqlite = null; try { sqlite = await import("node:sqlite"); } catch { /* experimental */ }
test("SQLite REAL: leitura-cálculo-escrita ingênua PERDE atualização; UPDATE atômico condicionado não", { skip: !sqlite || process.env.TESTE_SQLITE !== "1" }, () => {
  const { DatabaseSync } = sqlite; const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE contas (id INTEGER PRIMARY KEY, saldo INTEGER NOT NULL CHECK (saldo >= 0))");
  db.prepare("INSERT INTO contas VALUES (1, 100)").run();
  const lerSaldo = () => db.prepare("SELECT saldo FROM contas WHERE id = 1").get().saldo;
  const a = lerSaldo(), b = lerSaldo();
  db.prepare("UPDATE contas SET saldo = ? WHERE id = 1").run(a - 80);
  db.prepare("UPDATE contas SET saldo = ? WHERE id = 1").run(b - 80);
  assert.equal(lerSaldo(), 20, "ingênuo: dois débitos de 80 sobre 100 resultaram em 20 (devia recusar o 2º): atualização perdida");
  db.prepare("UPDATE contas SET saldo = 100 WHERE id = 1").run();
  const debitar = (v) => db.prepare("UPDATE contas SET saldo = saldo - ? WHERE id = 1 AND saldo >= ?").run(v, v).changes;
  assert.equal(debitar(80), 1); assert.equal(debitar(80), 0, "atômico: o segundo é recusado");
  assert.equal(lerSaldo(), 20);
  for (const ruim of [30, 21]) assert.equal(debitar(ruim), 0);
  assert.throws(() => db.prepare("UPDATE contas SET saldo = saldo - 999 WHERE id = 1").run(), /CHECK/);
});
