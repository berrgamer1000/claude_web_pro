import { randomBytes, randomInt } from "node:crypto";

export const tokenSeguro = (bytes = 32) => {
  if (!Number.isInteger(bytes) || bytes < 16 || bytes > 128) throw new RangeError("tamanho de token inválido (16 a 128 bytes)");
  return randomBytes(bytes).toString("base64url");
};

export const inteiroSeguro = (minInclusivo, maxExclusivo) => randomInt(minInclusivo, maxExclusivo);

export const codigoNumerico6 = () => String(randomInt(100000, 1000000));

export function embaralhar(lista) {
  const a = Array.from(lista);
  for (let i = a.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

export function sortear(lista, quantidade = 1) {
  if (!Number.isInteger(quantidade) || quantidade < 1 || quantidade > lista.length) throw new RangeError("quantidade inválida");
  return embaralhar(lista).slice(0, quantidade);
}
