// Rode com: node --test lib/   (Node 20+, sem dependências)
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { detectarTipo, salvarUpload, UploadInvalido } from "./magic-bytes.js";
import { ipEhBloqueado, validarUrl, buscarSeguro, UrlBloqueada } from "./ssrf.js";

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
const JPG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0x10]);
const WEBP = Buffer.concat([Buffer.from("RIFF"), Buffer.from([0, 0, 0, 0]), Buffer.from("WEBP")]);
const PUBLICO = async () => [{ address: "93.184.216.34", family: 4 }];

test("magic bytes: tipos reais são reconhecidos", () => {
  assert.equal(detectarTipo(PNG).tipo, "image/png");
  assert.equal(detectarTipo(JPG).tipo, "image/jpeg");
  assert.equal(detectarTipo(WEBP).tipo, "image/webp");
  assert.equal(detectarTipo(Buffer.from("%PDF-1.7"), ["application/pdf"]).tipo, "application/pdf");
});

test("magic bytes: disfarces e tipos perigosos são negados", () => {
  assert.equal(detectarTipo(Buffer.from("<?php system($_GET['x']); ?>")), null);           // PHP chamado de foto.jpg
  assert.equal(detectarTipo(Buffer.from("<html><script>alert(1)</script>")), null);
  assert.equal(detectarTipo(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>')), null);   // SVG fora da allowlist
  assert.equal(detectarTipo(Buffer.from("MZ\x90\x00")), null);                              // executável Windows
  assert.equal(detectarTipo(Buffer.alloc(0)), null);
  assert.equal(detectarTipo("não é buffer"), null);
  assert.equal(detectarTipo(PNG, ["application/pdf"]), null);                               // fora da allowlist do chamador
});

test("salvarUpload: UUID, extensão do tipo real, fora do nome original, sem sobrescrever", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "up-"));
  const r = await salvarUpload(PNG, { diretorio: dir, maxBytes: 1024 });
  assert.match(r.arquivo, /^[0-9a-f-]{36}\.png$/);
  assert.equal((await fs.stat(path.join(dir, r.arquivo))).mode & 0o111, 0);                // sem bit de execução
  const r2 = await salvarUpload(PNG, { diretorio: dir, maxBytes: 1024 });
  assert.notEqual(r.id, r2.id);
});

test("salvarUpload: tamanho, tipo, vazio e diretório relativo são negados", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "up-"));
  await assert.rejects(salvarUpload(Buffer.concat([PNG, Buffer.alloc(2000)]), { diretorio: dir, maxBytes: 1024 }), (e) => e instanceof UploadInvalido && e.codigo === "tamanho");
  await assert.rejects(salvarUpload(Buffer.from("<?php ?>"), { diretorio: dir, maxBytes: 1024 }), (e) => e.codigo === "tipo");
  await assert.rejects(salvarUpload(Buffer.alloc(0), { diretorio: dir, maxBytes: 1024 }), (e) => e.codigo === "vazio");
  await assert.rejects(salvarUpload(PNG, { diretorio: "uploads", maxBytes: 1024 }), (e) => e.codigo === "config");
  assert.deepEqual(await fs.readdir(dir), []);                                              // nada foi gravado nos casos negados
});

test("anti-SSRF: IPs internos e reservados são bloqueados", () => {
  for (const ip of ["127.0.0.1", "127.255.255.254", "10.0.0.1", "10.255.1.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.100.100",
    "169.254.169.254", "169.254.0.1", "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:a9fe:a9fe", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "lixo", ""]) {
    assert.equal(ipEhBloqueado(ip), true, `deveria bloquear ${ip}`);
  }
});

test("anti-SSRF: IPs públicos passam", () => {
  for (const ip of ["93.184.216.34", "8.8.8.8", "1.1.1.1", "172.15.0.1", "172.32.0.1", "11.0.0.1", "2606:4700:4700::1111"]) {
    assert.equal(ipEhBloqueado(ip), false, `deveria permitir ${ip}`);
  }
});

test("anti-SSRF: URLs hostis são negadas antes de qualquer conexão", async () => {
  const hostis = ["file:///etc/passwd", "ftp://example.com/x", "gopher://example.com", "javascript:alert(1)", "http://example.com/",   // http sem permitirHttp
    "https://127.0.0.1/", "https://localhost/", "https://app.localhost/", "https://[::1]/", "https://0x7f.1/", "https://2130706433/", "https://0177.0.0.1/",
    "https://169.254.169.254/latest/meta-data/", "https://10.0.0.5/", "https://192.168.1.1/", "https://[::ffff:127.0.0.1]/", "https://[::ffff:7f00:1]/",
    "https://metadata.google.internal/", "https://usuario:senha@example.com/", "https://example.com:8080/", "https://example.com:22/", "não é url", ""];
  for (const u of hostis) await assert.rejects(validarUrl(u, { resolver: PUBLICO }), UrlBloqueada, `deveria negar ${JSON.stringify(u)}`);
});

test("anti-SSRF: DNS que aponta para IP interno é negado (mesmo misturado com IP público)", async () => {
  await assert.rejects(validarUrl("https://evil.example/", { resolver: async () => [{ address: "127.0.0.1", family: 4 }] }), (e) => e.motivo === "ip-interno");
  await assert.rejects(validarUrl("https://evil.example/", { resolver: async () => [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.8", family: 4 }] }), (e) => e.motivo === "ip-interno");
  await assert.rejects(validarUrl("https://evil.example/", { resolver: async () => { throw new Error("NXDOMAIN"); } }), (e) => e.motivo === "dns-falhou");
  await assert.rejects(validarUrl("https://evil.example/", { resolver: async () => [] }), (e) => e.motivo === "sem-endereco");
});

test("anti-SSRF: URL pública válida passa e devolve o IP validado", async () => {
  const { url, enderecos } = await validarUrl("https://exemplo.com.br/pagina?x=1", { resolver: PUBLICO });
  assert.equal(url.hostname, "exemplo.com.br");
  assert.equal(enderecos[0].address, "93.184.216.34");
  await validarUrl("http://exemplo.com.br/", { resolver: PUBLICO, permitirHttp: true });
});

test("anti-SSRF: redirecionamento para metadados da nuvem é barrado no salto", async () => {
  let chamadas = 0;
  const requisitar = async ({ url }) => { chamadas++; return { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" }, corpo: Buffer.alloc(0) }; };
  await assert.rejects(buscarSeguro("https://exemplo.com.br/", { resolver: PUBLICO, requisitar, permitirHttp: true }), (e) => e.motivo === "ip-interno");
  assert.equal(chamadas, 1);                                                                // nunca chegou a conectar ao destino interno
});

test("anti-SSRF: laço de redirects, tipo de conteúdo e fluxo feliz", async () => {
  const laco = async () => ({ status: 302, headers: { location: "/de-novo" }, corpo: Buffer.alloc(0) });
  await assert.rejects(buscarSeguro("https://exemplo.com.br/", { resolver: PUBLICO, requisitar: laco }), (e) => e.motivo === "redirects-demais");
  const exe = async () => ({ status: 200, headers: { "content-type": "application/x-msdownload" }, corpo: Buffer.from("MZ") });
  await assert.rejects(buscarSeguro("https://exemplo.com.br/", { resolver: PUBLICO, requisitar: exe }), (e) => e.motivo === "tipo-de-conteudo");
  const ok = async () => ({ status: 200, headers: { "content-type": "text/html; charset=utf-8" }, corpo: Buffer.from("<title>ok</title>") });
  const r = await buscarSeguro("https://exemplo.com.br/", { resolver: PUBLICO, requisitar: ok });
  assert.equal(r.tipo, "text/html");
});

test("anti-SSRF (ponta a ponta, rede real local): servidor em 127.0.0.1 não é alcançável", async () => {
  const { default: http } = await import("node:http");
  let acessos = 0;
  const srv = http.createServer((_q, s) => { acessos++; s.end("segredo interno"); }).listen(0, "127.0.0.1");
  await new Promise((r) => srv.once("listening", r));
  const porta = srv.address().port;
  await assert.rejects(buscarSeguro(`http://127.0.0.1:${porta}/`, { permitirHttp: true, portas: [porta] }), (e) => e.motivo === "ip-interno");
  await assert.rejects(buscarSeguro(`http://localhost:${porta}/`, { permitirHttp: true, portas: [porta] }), (e) => e.motivo === "nome-interno");
  srv.close();
  assert.equal(acessos, 0);                                                                  // o servidor interno nunca recebeu uma conexão
});
