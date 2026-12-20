import test from "node:test";
import assert from "node:assert/strict";
import { base32Encode, base32Decode, hotp, totp, verificar, gerarSegredo, uriOtpauth, passoAtual } from "./totp.js";

const SEGREDO_RFC = Buffer.from("12345678901234567890");

test("TOTP: vetores oficiais da RFC 6238 (SHA-1, 8 dígitos)", () => {
  const vetores = [[59, "94287082"], [1111111109, "07081804"], [1111111111, "14050471"], [1234567890, "89005924"], [2000000000, "69279037"], [20000000000, "65353130"]];
  for (const [t, esperado] of vetores) assert.equal(hotp(SEGREDO_RFC, passoAtual(t * 1000), 8), esperado, `t=${t}`);
});

test("TOTP: base32 vai e volta; segredo gerado tem 32 caracteres e é aleatório", () => {
  assert.equal(base32Encode(SEGREDO_RFC), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  assert.deepEqual(base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), SEGREDO_RFC);
  assert.throws(() => base32Decode("1!"), /base32/);
  const a = gerarSegredo(), b = gerarSegredo();
  assert.match(a, /^[A-Z2-7]{32}$/); assert.notEqual(a, b);
});

test("TOTP: verificação com janela de ±1 passo, formato estrito e proteção contra replay", () => {
  const seg = base32Encode(SEGREDO_RFC), t = 1111111109 * 1000;
  const c = totp(seg, { tempo: t });
  assert.equal(c, "081804");
  const r = verificar(seg, c, { tempo: t });
  assert.equal(r.ok, true);
  assert.equal(verificar(seg, c, { tempo: t, ultimoPasso: r.passo }).ok, false);
  assert.equal(verificar(seg, c, { tempo: t + 30000 }).ok, true);
  assert.equal(verificar(seg, c, { tempo: t + 90000 }).ok, false);
  for (const ruim of ["12345", "1234567", "abcdef", "", null, undefined, 123456, "081 804", "08180\n"]) assert.equal(verificar(seg, ruim, { tempo: t }).ok, false, String(ruim));
});

test("TOTP: URI otpauth para o QR Code (QRCode.toDataURL(uri))", () => {
  const uri = uriOtpauth({ emissor: "Estúdio Vértice", conta: "ana@exemplo.com", segredo: "ABC234" });
  assert.match(uri, /^otpauth:\/\/totp\/Est%C3%BAdio%20V%C3%A9rtice:ana%40exemplo\.com\?secret=ABC234&issuer=/);
  assert.match(uri, /digits=6&period=30/);
});
