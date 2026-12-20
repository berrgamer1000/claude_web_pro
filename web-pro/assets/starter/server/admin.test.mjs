import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { tratarAdmin, validarBaseAdmin } from "./admin.js";
import { servirPublico } from "./bloqueio.js";

const AQUI = path.dirname(fileURLToPath(import.meta.url));
const BASE = "/gestao-9f3k2x7q1m";
const usuarios = { adm: { id: 1, papel: "admin" }, comum: { id: 2, papel: "usuario" } };

async function subir({ base = BASE, sessao }) {
  const publico = await fs.mkdtemp(path.join(os.tmpdir(), "pub-"));
  await fs.writeFile(path.join(publico, "index.html"), "<h1>site</h1>");
  const priv = await fs.mkdtemp(path.join(os.tmpdir(), "priv-"));
  await fs.writeFile(path.join(priv, "index.html"), "<h1>painel secreto</h1>");
  await fs.writeFile(path.join(priv, "admin.css"), "body{}"); await fs.writeFile(path.join(priv, "admin.js"), "1");
  await fs.writeFile(path.join(priv, ".env"), "X=1"); await fs.writeFile(path.join(priv, "dados.json"), "{}");
  const srv = http.createServer(async (req, res) => {
    const sessaoReq = async (r) => { const v = r.headers["x-sessao"]; if (v === "quebra") throw new Error("banco fora"); return usuarios[v] ?? null; };
    if (await tratarAdmin(req, res, { base, diretorio: priv, usuarioDaSessao: sessao || sessaoReq })) return;
    if (req.url.startsWith(base + "/api/")) { res.statusCode = 200; res.end("api-ok"); return; }
    await servirPublico(req, res, { raiz: publico, prefixosApi: [] });
  }).listen(0, "127.0.0.1");
  await new Promise((r) => srv.once("listening", r));
  return { srv, porta: srv.address().port };
}
const pedir = (porta, caminho, sessao, metodo = "GET") => new Promise((ok, falha) => {
  const h = sessao ? { "x-sessao": sessao } : {};
  const rq = http.request({ host: "127.0.0.1", port: porta, path: caminho, method: metodo, headers: h }, (rs) => {
    const p = []; rs.on("data", (c) => p.push(c)); rs.on("end", () => ok({ status: rs.statusCode, h: rs.headers, corpo: Buffer.concat(p).toString() }));
  }); rq.on("error", falha); rq.end();
});

test("sem sessão, usuário comum e erro na sessão: 404 idêntico ao de uma rota inexistente (não confirma que o painel existe)", async () => {
  const { srv, porta } = await subir({});
  try {
    const inexistente = await pedir(porta, "/nao-existe.html");
    for (const sessao of [undefined, "comum", "quebra", "desconhecido"]) {
      for (const c of [BASE, BASE + "/", BASE + "/admin.js", BASE + "/admin.css", BASE + "/api/resumo"]) {
        const r = await pedir(porta, c, sessao);
        assert.equal(r.status, 404, `${sessao} ${c}`); assert.equal(r.corpo, inexistente.corpo);
        assert.ok(!r.h.location && !/painel/i.test(r.corpo));
      }
    }
  } finally { srv.close(); }
});

test("admin autenticado: recebe os ativos privados (200, no-store, noindex, nosniff); caminho sem barra final redireciona", async () => {
  const { srv, porta } = await subir({});
  try {
    for (const [c, tipo] of [[BASE + "/", "text/html"], [BASE + "/admin.css", "text/css"], [BASE + "/admin.js", "text/javascript"]]) {
      const r = await pedir(porta, c, "adm"); assert.equal(r.status, 200, c); assert.match(r.h["content-type"], new RegExp(tipo));
      assert.equal(r.h["cache-control"], "private, no-store"); assert.match(r.h["x-robots-tag"], /noindex/); assert.equal(r.h["x-content-type-options"], "nosniff");
    }
    assert.match((await pedir(porta, BASE + "/", "adm")).corpo, /painel secreto/);
    const red = await pedir(porta, BASE, "adm"); assert.equal(red.status, 308); assert.equal(red.h.location, BASE + "/");
    assert.equal((await pedir(porta, BASE + "/api/resumo", "adm")).corpo, "api-ok", "API autenticada segue para o roteador");
    assert.equal((await pedir(porta, BASE + "/admin.js", "adm", "POST")).status, 404);
  } finally { srv.close(); }
});

test("mesmo o admin só recebe a allowlist: .env, .json, traversal e ocultos viram 404", async () => {
  const { srv, porta } = await subir({});
  try {
    for (const c of ["/.env", "/dados.json", "/%2eenv", "/%252eenv", "/../index.html", "/..%2f.env", "/x/.env", "/index.html.bak"]) assert.equal((await pedir(porta, BASE + c, "adm")).status, 404, c);
  } finally { srv.close(); }
});

test("fora do prefixo secreto o handler não interfere; sem ADMIN_BASE_PATH o painel simplesmente não existe", async () => {
  const { srv, porta } = await subir({});
  try {
    assert.equal((await pedir(porta, "/", "adm")).status, 200);
    for (const c of ["/admin", "/admin/", "/admin.html", "/admin.js", "/admin.css", "/painel", "/index.html/../admin.html"]) assert.equal((await pedir(porta, c, "adm")).status, 404, c);
  } finally { srv.close(); }
  const off = await subir({ base: null });
  try { assert.equal((await pedir(off.porta, BASE + "/", "adm")).status, 404); } finally { off.srv.close(); }
});

test("base do painel: aleatória e longa; caminhos óbvios e curtos são recusados", () => {
  assert.equal(validarBaseAdmin("/gestao-9f3k2x7q1m"), "/gestao-9f3k2x7q1m");
  for (const ruim of ["/admin", "/painel", "/admin-painel-x1y2z3", "/backoffice-9f3k2x7q1m", "/wp-admin-9f3k2x7q1m", "/gestao", "/a1b2c3", "admin", "", undefined, null, "/ADMIN-9f3k2x7q1m", "/gestao/9f3k2x7q1m"]) assert.throws(() => validarBaseAdmin(ruim), /ADMIN_BASE_PATH/, String(ruim));
});

test("starter: public/ não tem nenhum admin.*; os ativos do painel vivem em server/private-admin/", async () => {
  const lista = []; const andar = async (d) => { for (const e of await fs.readdir(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) await andar(p); else lista.push(p); } };
  await andar(path.resolve(AQUI, "..", "public"));
  assert.deepEqual(lista.filter((f) => /(^|[-_.])admin([-_.]|$)|painel|backoffice/i.test(path.basename(f))), []);
  const priv = await fs.readdir(path.join(AQUI, "private-admin"));
  assert.deepEqual(priv.sort(), ["admin.css", "admin.js", "index.html"]);
  const js = await fs.readFile(path.join(AQUI, "private-admin", "admin.js"), "utf8");
  assert.ok(!/isAdmin|role\s*[=!]==|papel\s*[=!]==/.test(js), "o front do painel nunca decide permissão");
});
