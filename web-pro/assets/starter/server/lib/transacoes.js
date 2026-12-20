import { inteiro } from "./campos.js";

export class DadosInvalidos extends Error { constructor(m = "Dados inválidos.") { super(m); this.name = "DadosInvalidos"; } }
export class ReautenticacaoFalhou extends Error { constructor() { super("Senha atual incorreta."); this.name = "ReautenticacaoFalhou"; } }
export class NaoEncontrado extends Error { constructor() { super("Não encontrado."); this.name = "NaoEncontrado"; } }
export class SaldoInsuficiente extends Error { constructor() { super("Saldo insuficiente."); this.name = "SaldoInsuficiente"; } }
export class EstoqueInsuficiente extends Error { constructor() { super("Estoque insuficiente."); this.name = "EstoqueInsuficiente"; } }
export class EmailEmUso extends Error { constructor() { super("Não foi possível alterar o e-mail."); this.name = "EmailEmUso"; } }

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export async function transacao(db, fn) {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const resultado = await fn(client);
    await client.query("COMMIT");
    return resultado;
  } catch (err) {
    try { await client.query("ROLLBACK"); } catch { /* a conexão pode já ter caído */ }
    throw err;
  } finally {
    client.release();
  }
}

async function reautenticar(client, usuarioId, credenciais, servicoSenha) {
  const { rows } = await client.query("SELECT id, senha_hash FROM usuarios WHERE id = $1 FOR UPDATE", [usuarioId]);
  if (rows.length === 0) throw new NaoEncontrado();
  try {
    if (!(await servicoSenha.verificar(rows[0].senha_hash, credenciais.senhaAtual))) throw new ReautenticacaoFalhou();
  } finally {
    credenciais.senhaAtual = undefined;
  }
}

export async function alterarSenha({ db, usuarioId, credenciais, servicoSenha, sessaoAtualHash }) {
  const id = inteiro(usuarioId, { min: 1 });
  if (id === null || !credenciais || typeof credenciais.senhaAtual !== "string" || typeof credenciais.novaSenha !== "string") throw new DadosInvalidos();
  const nova = credenciais.novaSenha;
  credenciais.novaSenha = undefined;
  return transacao(db, async (client) => {
    await reautenticar(client, id, credenciais, servicoSenha);
    const novoHash = await servicoSenha.criar(nova);
    await client.query("UPDATE usuarios SET senha_hash = $1, versao = versao + 1 WHERE id = $2", [novoHash, id]);
    await client.query("DELETE FROM sessoes WHERE usuario_id = $1 AND token_hash <> $2", [id, sessaoAtualHash]);
    return { ok: true };
  });
}

export async function alterarEmail({ db, usuarioId, credenciais, novoEmail, servicoSenha }) {
  const id = inteiro(usuarioId, { min: 1 });
  if (id === null || !credenciais || typeof credenciais.senhaAtual !== "string") throw new DadosInvalidos();
  if (typeof novoEmail !== "string" || novoEmail.length > 120 || !EMAIL_RE.test(novoEmail)) throw new DadosInvalidos();
  return transacao(db, async (client) => {
    await reautenticar(client, id, credenciais, servicoSenha);
    try {
      await client.query("UPDATE usuarios SET email = $1, email_verificado = false, versao = versao + 1 WHERE id = $2", [novoEmail.toLowerCase(), id]);
    } catch (err) {
      if (err && err.code === "23505") throw new EmailEmUso();
      throw err;
    }
    return { ok: true };
  });
}

export async function debitarSaldo({ db, contaId, centavos, motivo }) {
  const conta = inteiro(contaId, { min: 1 });
  const valor = inteiro(centavos, { min: 1, max: 100_000_000 });
  if (conta === null || valor === null || typeof motivo !== "string" || motivo.length > 80) throw new DadosInvalidos();
  return transacao(db, async (client) => {
    const { rows } = await client.query("SELECT saldo FROM contas WHERE id = $1 FOR UPDATE", [conta]);
    if (rows.length === 0) throw new NaoEncontrado();
    if (rows[0].saldo < valor) throw new SaldoInsuficiente();
    const r = await client.query("UPDATE contas SET saldo = saldo - $1 WHERE id = $2 AND saldo >= $1", [valor, conta]);
    if (r.rowCount !== 1) throw new SaldoInsuficiente();
    await client.query("INSERT INTO lancamentos (conta_id, valor, motivo) VALUES ($1, $2, $3)", [conta, -valor, motivo]);
    return { ok: true };
  });
}

export async function reservarEstoque({ db, produtoId, quantidade }) {
  const produto = inteiro(produtoId, { min: 1 });
  const qtd = inteiro(quantidade, { min: 1, max: 1000 });
  if (produto === null || qtd === null) throw new DadosInvalidos();
  return transacao(db, async (client) => {
    const r = await client.query("UPDATE produtos SET estoque = estoque - $1 WHERE id = $2 AND estoque >= $1 RETURNING estoque", [qtd, produto]);
    if (r.rowCount !== 1) throw new EstoqueInsuficiente();
    return { ok: true, restante: r.rows[0].estoque };
  });
}
