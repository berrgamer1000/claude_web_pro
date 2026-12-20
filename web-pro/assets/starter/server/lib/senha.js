import { createHmac } from "node:crypto";

const ALGORITMOS_PERMITIDOS = new Set(["argon2id", "bcrypt"]);

export class SenhaInvalida extends Error {
  constructor(motivo) { super("Senha inválida."); this.name = "SenhaInvalida"; this.motivo = motivo; }
}

export function validarPepper(valor) {
  if (typeof valor !== "string") throw new Error("PASSWORD_PEPPER ausente: defina no .env do servidor (nunca no código nem no front-end)");
  const chave = Buffer.from(valor, "base64");
  if (chave.length < 32) throw new Error("PASSWORD_PEPPER curto: use pelo menos 32 bytes aleatórios em base64");
  return chave;
}

export function criarServicoSenha({ hasher, pepper }) {
  if (!hasher || !ALGORITMOS_PERMITIDOS.has(hasher.nome)) throw new Error("hasher deve ser argon2id ou bcrypt (nunca MD5, SHA-1, SHA-256 puro)");
  const chave = validarPepper(pepper);
  const preparar = (senha) => {
    if (typeof senha !== "string") throw new SenhaInvalida("tipo");
    if (senha.length < 12) throw new SenhaInvalida("curta");
    if (senha.length > 128) throw new SenhaInvalida("longa");
    return createHmac("sha256", chave).update(senha, "utf8").digest("base64");
  };
  return {
    async criar(senha) { return hasher.hash(preparar(senha)); },
    async verificar(hashGuardado, senha) {
      try { return (await hasher.verify(hashGuardado, preparar(senha))) === true; } catch { return false; }
    },
  };
}

export function adaptarArgon2(argon2) {
  return {
    nome: "argon2id",
    hash: (entrada) => argon2.hash(entrada, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 }),
    verify: (hash, entrada) => argon2.verify(hash, entrada),
  };
}

export function adaptarBcrypt(bcrypt, custo = 12) {
  if (!Number.isInteger(custo) || custo < 12) throw new Error("custo do bcrypt deve ser >= 12");
  return {
    nome: "bcrypt",
    hash: (entrada) => bcrypt.hash(entrada, custo),
    verify: (hash, entrada) => bcrypt.compare(entrada, hash),
  };
}
