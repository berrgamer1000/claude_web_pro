// Rode com: npm test   (node --test, sem dependências)
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { decidirCaminho, caminhoProibido, servirPublico, EXTENSOES_PUBLICAS } from "./bloqueio.js";

const PUBLIC_REAL = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "public");
const API = { prefixosApi: ["/api/"] };

test("allowlist: lista estrita de extensões públicas", () => {
  assert.deepEqual([...EXTENSOES_PUBLICAS].sort(), [".css", ".html", ".ico", ".jpeg", ".jpg", ".js", ".png", ".svg", ".webp", ".woff", ".woff2"]);
});

test("PERMITE: raiz e ativos públicos legítimos (inclui os que a versão antiga parecia derrubar)", () => {
  const ok = ["/", "/index.html", "/privacidade.html", "/termos.html", "/css/base.css", "/css/layout.css", "/css/components.css", "/js/main.js",
    "/fonts/inter-var.woff2", "/fonts/x.woff", "/img/foto.png", "/img/foto.JPG", "/img/foto.jpeg", "/img/capa.webp", "/img/logo.svg", "/favicon.ico",
    "/sobre-nos.html", "/css/base.css?v=3", "/js/main.js#x", "/pasta/sub/pagina.min.js", "/img/foto.2x.png"];
  for (const p of ok) assert.equal(decidirCaminho(p).permitido, true, `deveria permitir ${p}`);
  assert.equal(decidirCaminho("/").tipo, "raiz");
  assert.equal(decidirCaminho("/api/contato", API).tipo, "api");
});

test("NEGA: caminho que começa com ponto, inclusive após decodificação múltipla", () => {
  const ruins = ["/.env", "/.git/config", "/.git", "/.GIT/HEAD", "/.htaccess", "/.htpasswd", "/css/.env", "/js/.git/x.js", "//.env",
    "/%2eenv", "/%2Eenv", "/%252eenv", "/%25252eenv", "/%2e%65nv", "/%252e%2565nv", "/.env?x=1", "/.env#a", "/css/%2e%2e/.env",
    "/.well-known/acme-challenge/x", "/.env.html", "/.html"];
  for (const p of ruins) assert.equal(decidirCaminho(p).permitido, false, `deveria negar ${p}`);
  assert.equal(decidirCaminho("/.env").motivo, "oculto");
  assert.equal(decidirCaminho("/%252eenv").motivo, "oculto");
});

test("NEGA: byte nulo, controle, barra invertida, traversal e codificação inválida/excessiva", () => {
  for (const p of ["/index.html%00.jpg", "/%00", "/a%00.css", "/%2500.js", "/x\0.js", "/css/../.env", "/css/..%2f.env", "/a/..%252f..%252f.env", "/..", "/a/./b.js",
    "/\\.env", "/css\\base.css", "/%5c.env", "/index.html%0a", "/%E0%A4%A", "/%", "/%252525252525252e", "relativo.js", ""]) {
    assert.equal(decidirCaminho(p).permitido, false, `deveria negar ${JSON.stringify(p)}`);
  }
  assert.equal(decidirCaminho("/x%00.js").motivo, "byte-nulo");
});

test("NEGA: qualquer extensão fora da allowlist (.map .bak .sql .json .md .txt .php .sh ...)", () => {
  const ruins = ["/main.js.map", "/css/base.css.map", "/backup.sql", "/dump.sql", "/index.html.bak", "/index.html.old", "/index.html~", "/index.html.orig", "/notas.md", "/README.md",
    "/dados.json", "/package.json", "/package-lock.json", "/composer.json", "/manifest.webmanifest", "/segredo.txt", "/robots.txt", "/sitemap.xml", "/shell.php", "/admin.php", "/run.sh",
    "/deploy.py", "/app.ts", "/app.jsx", "/server.mjs", "/config.yml", "/config.yaml", "/app.ini", "/app.conf", "/app.log", "/chave.pem", "/id_rsa.key", "/db.sqlite", "/db.sqlite3", "/x.db",
    "/arquivo.zip", "/arquivo.tar.gz", "/x.exe", "/x.dll", "/x.bat", "/Dockerfile", "/Makefile", "/LICENSE", "/index", "/css", "/js/", "/css/", "/privacidade", "/termos",
    "/index.html.", "/index.html ", "/main.js%20", "/main.js::$DATA", "/a.html.php", "/a.php.js.map", "/x.JS.MAP", "/font.ttf", "/font.eot", "/video.mp4", "/img/foto.gif", "/img/foto.avif"];
  for (const p of ruins) assert.equal(decidirCaminho(p).permitido, false, `deveria negar ${p}`);
  assert.equal(decidirCaminho("/main.js.map").motivo, "extensao-nao-permitida");
  assert.equal(caminhoProibido("/backup.sql"), true);
  assert.equal(caminhoProibido("/privacidade.html"), false);
});

// ---------------- ponta a ponta: servidor HTTP real ----------------
async function montarArvore() {
  const raiz = await fs.mkdtemp(path.join(os.tmpdir(), "pub-"));
  const w = async (rel, txt) => { await fs.mkdir(path.dirname(path.join(raiz, rel)), { recursive: true }); await fs.writeFile(path.join(raiz, rel), txt); };
  await w("index.html", "<h1>home</h1>");
  await w("privacidade.html", "<h1>privacidade</h1>");
  await w("css/base.css", "body{margin:0}");
  await w("js/main.js", "console.log(1)");
  await w("js/main.js.map", '{"sources":["segredo.ts"]}');
  await w("img/logo.svg", "<svg xmlns='http://www.w3.org/2000/svg'/>");
  await w(".env", "SEGREDO=1");
  await w(".git/config", "[core]");
  await w("backup.sql", "INSERT INTO clientes VALUES (1);");
  await w("index.html.bak", "velho");
  await w("notas.md", "# interno");
  await w("dados.json", "{}");
  await w("segredo.txt", "senha");
  await w("shell.php", "<?php system($_GET['c']);");
  await w("run.sh", "rm -rf /");
  await w("css/.env", "X=1");
  const fora = await fs.mkdtemp(path.join(os.tmpdir(), "fora-"));
  await fs.writeFile(path.join(fora, "segredo.js"), "VAZOU");
  try { await fs.symlink(path.join(fora, "segredo.js"), path.join(raiz, "js", "link.js")); } catch { /* sem permissão de symlink: teste pulado */ }
  return raiz;
}

function subir(raiz) {
  const negados = [];
  const srv = http.createServer(async (req, res) => {
    const tratou = await servirPublico(req, res, { raiz, aoNegar: (i) => negados.push(i) });
    if (!tratou) { res.statusCode = 200; res.end("api"); }
  }).listen(0, "127.0.0.1");
  return new Promise((ok) => srv.once("listening", () => ok({ srv, porta: srv.address().port, negados })));
}

// http.request cru: o fetch normaliza a URL (resolve ../ e %2e) e esconderia o ataque real
function pedir(porta, caminho, metodo = "GET") {
  return new Promise((ok, falha) => {
    const r = http.request({ host: "127.0.0.1", port: porta, path: caminho, method: metodo }, (res) => {
      const partes = []; res.on("data", (c) => partes.push(c)); res.on("end", () => ok({ status: res.statusCode, tipo: res.headers["content-type"], nosniff: res.headers["x-content-type-options"], corpo: Buffer.concat(partes).toString() }));
    });
    r.on("error", falha); r.end();
  });
}

test("e2e (árvore com segredos): /privacidade.html = 200; /.env, /%2eenv, /main.js.map e /backup.sql = 404", async () => {
  const raiz = await montarArvore();
  const { srv, porta, negados } = await subir(raiz);
  try {
    for (const [p, tipo] of [["/", "text/html"], ["/index.html", "text/html"], ["/privacidade.html", "text/html"], ["/css/base.css", "text/css"], ["/js/main.js", "text/javascript"], ["/img/logo.svg", "image/svg+xml"]]) {
      const r = await pedir(porta, p);
      assert.equal(r.status, 200, `${p} deveria dar 200`);
      assert.match(r.tipo, new RegExp(tipo.replace("+", "\\+")));
      assert.equal(r.nosniff, "nosniff");
    }
    assert.equal((await pedir(porta, "/privacidade.html")).corpo, "<h1>privacidade</h1>");

    const ruins = ["/.env", "/%2eenv", "/%252eenv", "/.git/config", "/css/.env", "/main.js.map", "/js/main.js.map", "/backup.sql", "/index.html.bak", "/notas.md", "/dados.json", "/segredo.txt",
      "/shell.php", "/run.sh", "/js/link.js", "/css", "/css/", "/privacidade", "/nao-existe.html", "/x%00.js", "/css/..%2f.env", "/..%2f..%2fetc%2fpasswd", "/%2e%2e/%2e%2e/etc/passwd"];
    const corpos = new Set();
    for (const p of ruins) {
      const r = await pedir(porta, p);
      assert.equal(r.status, 404, `${p} deveria dar 404 (deu ${r.status})`);
      assert.ok(!/SEGREDO|INSERT INTO|senha|VAZOU|sources|system\(/.test(r.corpo), `${p} vazou conteúdo`);
      corpos.add(r.corpo);
    }
    assert.equal(corpos.size, 1, "toda negação devolve exatamente o mesmo corpo (não revela se o arquivo existe)");
    assert.ok(negados.some((n) => n.motivo === "oculto") && negados.some((n) => n.motivo === "extensao-nao-permitida"));

    assert.equal((await pedir(porta, "/api/contato", "GET")).corpo, "api");                 // API segue para as rotas do servidor
    assert.equal((await pedir(porta, "/privacidade.html", "POST")).status, 404);              // só GET/HEAD no estático
    assert.equal((await pedir(porta, "/privacidade.html", "HEAD")).status, 200);
  } finally { srv.close(); await fs.rm(raiz, { recursive: true, force: true }); }
});

test("e2e (public/ REAL do starter): páginas e ativos 200; nada além da allowlist é servido", async () => {
  const { srv, porta } = await subir(PUBLIC_REAL);
  try {
    for (const p of ["/", "/index.html", "/privacidade.html", "/termos.html", "/css/base.css", "/css/layout.css", "/css/components.css", "/js/main.js"]) {
      assert.equal((await pedir(porta, p)).status, 200, `${p} deveria dar 200 no public/ do starter`);
    }
    for (const p of ["/.env", "/%2eenv", "/%252eenv", "/.git/config", "/main.js.map", "/js/main.js.map", "/backup.sql", "/privacidade", "/server.js", "/package.json"]) {
      assert.equal((await pedir(porta, p)).status, 404, `${p} deveria dar 404`);
    }
  } finally { srv.close(); }
});

test("starter: public/ contém somente extensões da allowlist (nada para vazar mesmo se o bloqueio falhasse)", async () => {
  const lista = [];
  const andar = async (d) => { for (const e of await fs.readdir(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) await andar(p); else lista.push(p); } };
  await andar(PUBLIC_REAL);
  for (const f of lista) {
    assert.ok(!path.basename(f).startsWith("."), `arquivo oculto em public/: ${f}`);
    assert.ok(EXTENSOES_PUBLICAS.has(path.extname(f).toLowerCase()), `extensão fora da allowlist em public/: ${f}`);
  }
});
