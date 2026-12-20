import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf) {
  let bits = 0, valor = 0, saida = "";
  for (const byte of buf) {
    valor = (valor << 8) | byte; bits += 8;
    while (bits >= 5) { saida += B32[(valor >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) saida += B32[(valor << (5 - bits)) & 31];
  return saida;
}

export function base32Decode(texto) {
  const limpo = String(texto).replace(/=+$/, "").toUpperCase();
  let bits = 0, valor = 0; const saida = [];
  for (const c of limpo) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error("base32 inválido");
    valor = (valor << 5) | i; bits += 5;
    if (bits >= 8) { saida.push((valor >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(saida);
}

export const gerarSegredo = (bytes = 20) => base32Encode(randomBytes(bytes));

export function hotp(segredo, contador, digitos = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(contador));
  const h = createHmac("sha1", segredo).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 10 ** digitos).padStart(digitos, "0");
}

export const passoAtual = (tempoMs, passo = 30) => Math.floor(tempoMs / 1000 / passo);

export function totp(segredoBase32, { tempo = Date.now(), passo = 30, digitos = 6 } = {}) {
  return hotp(base32Decode(segredoBase32), passoAtual(tempo, passo), digitos);
}

export function verificar(segredoBase32, codigo, { tempo = Date.now(), passo = 30, janela = 1, ultimoPasso = -1 } = {}) {
  if (typeof codigo !== "string" || !/^\d{6}$/.test(codigo)) return { ok: false };
  const chave = base32Decode(segredoBase32);
  const agora = passoAtual(tempo, passo);
  const alvo = Buffer.from(codigo);
  let achado = -1;
  for (let d = -janela; d <= janela; d++) {
    const p = agora + d;
    const esperado = Buffer.from(hotp(chave, p, 6));
    if (timingSafeEqual(alvo, esperado) && p > ultimoPasso) achado = Math.max(achado, p);
  }
  return achado >= 0 ? { ok: true, passo: achado } : { ok: false };
}

export function uriOtpauth({ emissor, conta, segredo }) {
  const rotulo = encodeURIComponent(emissor) + ":" + encodeURIComponent(conta);
  return `otpauth://totp/${rotulo}?secret=${segredo}&issuer=${encodeURIComponent(emissor)}&algorithm=SHA1&digits=6&period=30`;
}
