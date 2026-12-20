import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { EventEmitter } from "node:events";
import { criarDefesa, lerModo, normalizarIp, caminhoDecodificado, ISCAS_PADRAO } from "./defesa.js";

function relogioFalso(t0 = 1_000_000) { let t = t0; return { agora: () => t, avancar: (ms) => { t += ms; } }; }
function sleeperFalso({ auto = false } = {}) {
  const pend = []; const usados = [];
  return {
    usados, pend,
    esperar: (ms) => {
      usados.push(ms);
      let resolve; const promise = new Promise((r) => { resolve = r; });
      const item = { ms, resolve, cancelado: false }; pend.push(item);
      if (auto) resolve();
      return { promise, cancel: () => { item.cancelado = true; resolve(); } };
    },
    liberarTodos: () => pend.splice(0).forEach((i) => i.resolve()),
  };
}
function res() {
  const r = new EventEmitter(); r.headers = {}; r.statusCode = 200; r.writableEnded = false; r.destroyed = false; r.corpo = null;
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; }; r.end = (c) => { r.writableEnded = true; r.corpo = c; };
  r.fechar = () => { r.destroyed = true; r.emit("close"); };
  return r;
}
const req = (url, ip = "203.0.113.9") => ({ url, originalUrl: url, ip, method: "GET" });
function montar(extra = {}) {
  const rel = relogioFalso(), sl = sleeperFalso(), logs = [], alertas = [];
  const d = criarDefesa({ agora: rel.agora, esperar: sl.esperar, registrar: (e) => logs.push(e), aoAlertar: (a) => alertas.push(a), ...extra });
  return { d, rel, sl, logs, alertas };
}
async function pedir(d, url, ip) { const r = res(); const handled = await d.tratar(req(url, ip), r); return { handled, r }; }

test("DEFENSE_MODE: o padrão é o Modo 3; valores inválidos também caem no 3", () => {
  for (const v of [undefined, null, "", " ", "abc", "0", "4", "9", "2.5", "-1", "1e0", "03", 7, NaN, {}, []]) assert.equal(lerModo(v), 3, String(v));
  assert.equal(lerModo("1"), 1); assert.equal(lerModo("2"), 2); assert.equal(lerModo("3"), 3); assert.equal(lerModo(" 2 "), 2); assert.equal(lerModo(1), 1);
  assert.equal(criarDefesa().modo, 3);
  assert.throws(() => criarDefesa({ modo: 4 }), /DEFENSE_MODE/);
});

test("iscas: /.env, /%2eenv, /%252eenv, /wp-admin, /backup.sql, /api/debug casam; páginas e rotas reais não", () => {
  const casa = (u) => ISCAS_PADRAO.some((re) => re.test(caminhoDecodificado(u)));
  for (const u of ["/.env", "/.ENV", "/%2eenv", "/%252eenv", "/%25252eenv", "/.env.local?x=1", "/.git/config", "/wp-admin", "/wp-admin/install.php", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin/", "/backup.sql", "/backup.zip", "/api/debug", "/api/debug/vars", "//.env", "/%2e%65nv", "/actuator/env"]) assert.ok(casa(u), u);
  for (const u of ["/", "/index.html", "/privacidade.html", "/css/base.css", "/api/contato", "/api/debugger-docs", "/backup-policy.html", "/wp-content-tips.html", "/env.html"]) assert.ok(!casa(u), u);
});

test("MODO 3 (padrão): isca => 404 imediato + alerta ao admin; bloqueio 429 imediato; SEM tarpit até o admin aprovar", async () => {
  const { d, sl, alertas, rel } = montar({ modo: 3 });
  const a = await pedir(d, "/.env"); assert.equal(a.handled, true); assert.equal(a.r.statusCode, 404);
  assert.equal(alertas.length, 1); assert.equal(alertas[0].ip, "203.0.113.9"); assert.equal(alertas[0].status, "pendente"); assert.equal(alertas[0].motivo, "isca");
  for (let i = 0; i < 5; i++) { const b = await pedir(d, "/index.html"); assert.equal(b.r.statusCode, 429); assert.ok(b.r.headers["retry-after"]); }
  assert.equal(sl.usados.length, 0, "nenhum atraso sem aprovação");
  const outro = await pedir(d, "/index.html", "198.51.100.7"); assert.equal(outro.handled, false);
  assert.equal(d.alertas("pendente").length, 1);
  rel.avancar(5 * 60_000 + 1); assert.equal((await pedir(d, "/index.html")).handled, false, "bloqueio rápido expira");
});

test("MODO 3: alerta não é repetido a cada requisição (deduplicado por IP, contagem sobe)", async () => {
  const { d, alertas } = montar({ modo: 3 });
  for (let i = 0; i < 12; i++) await pedir(d, i % 2 ? "/wp-admin" : "/backup.sql");
  assert.equal(alertas.length, 2, "1 na criação + 1 no marco de 10 ocorrências");
  assert.equal(d.alertas()[0].contagem, 12);
  assert.ok(d.alertas()[0].caminhos.length <= 5);
});

test("MODO 3: aprovação explícita de um admin liga o tarpit; sem adminId ou sem alerta não aprova", async () => {
  const { d, sl } = montar({ modo: 3 });
  await pedir(d, "/wp-admin");
  assert.equal(d.aprovar("203.0.113.9"), false); assert.equal(d.aprovar("203.0.113.9", { adminId: "" }), false); assert.equal(d.aprovar("8.8.8.8", { adminId: "ana" }), false);
  assert.equal(d.aprovar("lixo", { adminId: "ana" }), false);
  assert.equal(d.estado("203.0.113.9").tarpit, false);
  assert.equal(d.aprovar("203.0.113.9", { adminId: "ana" }), true);
  assert.equal(d.alertas()[0].status, "aprovado"); assert.equal(d.alertas()[0].decididoPor, "ana");
  assert.equal(d.aprovar("203.0.113.9", { adminId: "ana" }), false, "não aprova duas vezes");
  const atrasos = [];
  for (let i = 0; i < 4; i++) { const r = res(); const p = d.tratar(req("/index.html"), r); sl.liberarTodos(); await p; assert.equal(r.statusCode, 429); atrasos.push(sl.usados[i]); }
  assert.deepEqual(atrasos, [1000, 2000, 4000, 8000], "atraso progressivo");
});

test("MODO 3: rejeitar não liga o tarpit e silencia novos alertas daquele IP por 24 h", async () => {
  const { d, sl, alertas, rel } = montar({ modo: 3 });
  await pedir(d, "/.env");
  assert.equal(d.rejeitar("203.0.113.9", { adminId: "ana" }), true);
  for (let i = 0; i < 3; i++) assert.equal((await pedir(d, "/x")).r.statusCode, 429);
  assert.equal(sl.usados.length, 0);
  rel.avancar(6 * 60_000); await pedir(d, "/wp-admin");
  assert.equal(alertas.length, 1, "sem novo alerta enquanto silenciado");
  assert.equal(d.alertas()[0].status, "rejeitado");
});

test("MODO 2 (tarpit automático): depois da isca, as respostas seguintes são atrasadas progressivamente sem aprovação, com teto", async () => {
  const { d, sl, alertas } = montar({ modo: 2, tarpit: { baseMs: 1000, maxMs: 5000 } });
  assert.equal((await pedir(d, "/wp-admin")).r.statusCode, 404);
  for (let i = 0; i < 6; i++) { const r = res(); const p = d.tratar(req("/index.html"), r); sl.liberarTodos(); await p; assert.equal(r.statusCode, 429); }
  assert.deepEqual(sl.usados, [1000, 2000, 4000, 5000, 5000, 5000]);
  assert.equal(alertas.length, 0, "no modo 2 não há aprovação nem alerta");
});

test("MODO 1 (passivo): só bloqueia (404/429) e registra; nunca atrasa", async () => {
  const { d, sl, logs, alertas } = montar({ modo: 1 });
  assert.equal((await pedir(d, "/backup.sql")).r.statusCode, 404);
  for (let i = 0; i < 5; i++) assert.equal((await pedir(d, "/")).r.statusCode, 429);
  assert.equal(sl.usados.length, 0); assert.equal(alertas.length, 0);
  assert.ok(logs.some((l) => l.evento === "ofensa" && l.motivo === "isca" && l.ip === "203.0.113.9"));
  assert.equal(d.aprovar("203.0.113.9", { adminId: "x" }), false, "aprovação só existe no modo 3");
});

test("rate limit: acima do limite na janela => 429 e ofensa; a janela desliza", async () => {
  const { d, rel, alertas } = montar({ modo: 3, limiteReq: 5, janelaMs: 10_000 });
  for (let i = 0; i < 5; i++) assert.equal((await pedir(d, "/index.html")).handled, false);
  const x = await pedir(d, "/index.html"); assert.equal(x.r.statusCode, 429);
  assert.equal(alertas.length, 1); assert.equal(alertas[0].motivo, "rate-limit");
  const d2 = montar({ modo: 1, limiteReq: 5, janelaMs: 10_000 });
  for (let i = 0; i < 5; i++) { await pedir(d2.d, "/a"); d2.rel.avancar(3000); }
  assert.equal((await pedir(d2.d, "/a")).handled, false, "requisições antigas saíram da janela");
});

test("limitador externo (ex.: express-rate-limit na rota de contato) alimenta a mesma defesa", async () => {
  const { d, alertas } = montar({ modo: 3 });
  d.registrarExcesso(req("/api/contato"), "rate-limit-contato");
  assert.equal(alertas.length, 1); assert.equal(alertas[0].motivo, "rate-limit-contato");
  assert.equal((await pedir(d, "/index.html")).r.statusCode, 429);
});

test("tarpit tem teto de conexões por IP e global: o excedente recebe 429 imediato (não segura socket)", async () => {
  const { d, sl } = montar({ modo: 2, tarpit: { maxConexoesPorIp: 3, maxConexoesGlobal: 4 } });
  await pedir(d, "/wp-admin");
  const reqs = Array.from({ length: 6 }, () => { const r = res(); return { r, p: d.tratar(req("/x"), r) }; });
  await new Promise((r) => setImmediate(r));
  assert.equal(sl.pend.length, 3, "só 3 seguradas");
  const imediatos = reqs.filter((x) => x.r.writableEnded); assert.equal(imediatos.length, 3); assert.ok(imediatos.every((x) => x.r.statusCode === 429));
  assert.equal(d.estatisticas().conexoesGlobal, 3);
  const outroIp = [1, 2].map(() => { const r = res(); return { r, p: d.tratar(req("/wp-admin", "198.51.100.1"), r) }; });
  await Promise.all(outroIp.map((x) => x.p));
  const limite = []; for (const ip of ["198.51.100.2", "198.51.100.3"]) { await pedir(d, "/wp-admin", ip); const r = res(); limite.push({ r, p: d.tratar(req("/x", ip), r) }); }
  await new Promise((r) => setImmediate(r));
  assert.ok(d.estatisticas().conexoesGlobal <= 4);
  sl.liberarTodos(); await Promise.all([...reqs.map((x) => x.p), ...limite.map((x) => x.p)]);
  assert.equal(d.estatisticas().conexoesGlobal, 0); assert.equal(d.estatisticas().timersAtivos, 0);
});

test("cliente que desiste cancela o timer do tarpit: sem vazamento e sem escrever em socket fechado", async () => {
  const { d, sl } = montar({ modo: 2 });
  await pedir(d, "/wp-admin");
  const r = res(); const p = d.tratar(req("/x"), r);
  await new Promise((x) => setImmediate(x));
  assert.equal(d.estatisticas().timersAtivos, 1);
  r.fechar(); const handled = await p;
  assert.equal(handled, true); assert.equal(r.writableEnded, false, "nada escrito em conexão fechada");
  assert.equal(sl.pend[0].cancelado, true);
  assert.equal(d.estatisticas().timersAtivos, 0); assert.equal(d.estatisticas().conexoesGlobal, 0);
  assert.equal(r.listenerCount("close"), 0);
});

test("IPs confiáveis, isento() e IP desconhecido: confiável nunca é bloqueado; desconhecido nunca sofre tarpit", async () => {
  const a = montar({ modo: 2, confiaveis: ["198.51.100.10", "::ffff:198.51.100.11"] });
  for (const ip of ["198.51.100.10", "198.51.100.11"]) { assert.equal((await pedir(a.d, "/.env", ip)).handled, false); assert.equal(a.d.estado(ip), null); }
  const b = montar({ modo: 3, isento: async (rq) => rq.admin === true });
  const rq = req("/.env"); rq.admin = true; assert.equal(await b.d.tratar(rq, res()), false);
  const c = montar({ modo: 2, ipDe: () => null });
  await pedir(c.d, "/wp-admin"); const r = res(); await c.d.tratar(req("/x"), r);
  assert.equal(r.statusCode, 429); assert.equal(c.sl.usados.length, 0);
});

test("memória limitada: número de IPs rastreados nunca passa de maxEntradas; normalização de IPv4-mapeado", async () => {
  const { d } = montar({ modo: 1, maxEntradas: 50 });
  for (let i = 0; i < 500; i++) await pedir(d, "/index.html", `10.1.${Math.floor(i / 250)}.${i % 250}`);
  assert.ok(d.estatisticas().entradas <= 50);
  assert.equal(normalizarIp("::ffff:1.2.3.4"), "1.2.3.4"); assert.equal(normalizarIp("[2001:db8::1]"), "2001:db8::1"); assert.equal(normalizarIp("lixo"), null); assert.equal(normalizarIp(undefined), null);
});

test("alerta enviado ao painel contém só IP, motivo, contagem e caminhos (sem cabeçalhos, cookies ou corpo); caminho é truncado", async () => {
  const { d, alertas } = montar({ modo: 3 });
  const r = req("/wp-admin/" + "A".repeat(5000)); r.headers = { cookie: "sid=SEGREDO", authorization: "Bearer X" }; r.body = { senha: "123" };
  await d.tratar(r, res());
  const txt = JSON.stringify(alertas[0]);
  assert.ok(!/SEGREDO|Bearer|123|cookie/.test(txt)); assert.ok(alertas[0].caminhos[0].length <= 200);
  assert.deepEqual(Object.keys(alertas[0]).sort(), ["caminhos", "contagem", "id", "ip", "motivo", "primeiraVez", "status", "ultimaVez"]);
});

// ---------------- ponta a ponta: servidor HTTP real, tempo real ----------------
function pedirHttp(porta, caminho, ip) {
  return new Promise((ok, falha) => {
    const t0 = performance.now();
    const rq = http.request({ host: "127.0.0.1", port: porta, path: caminho, headers: { "x-ip-teste": ip } }, (rs) => {
      const partes = []; rs.on("data", (c) => partes.push(c)); rs.on("end", () => ok({ status: rs.statusCode, ms: performance.now() - t0, corpo: Buffer.concat(partes).toString() }));
    });
    rq.on("error", falha); rq.end();
  });
}
async function servidor(modo) {
  const d = criarDefesa({ modo, ipDe: (q) => q.headers["x-ip-teste"], registrar: () => {}, tarpit: { baseMs: 150, maxMs: 600, maxConexoesPorIp: 5 } });
  const srv = http.createServer(async (q, s) => { if (!(await d.tratar(q, s))) { s.statusCode = 200; s.end("ok"); } }).listen(0, "127.0.0.1");
  await new Promise((r) => srv.once("listening", r));
  return { d, srv, porta: srv.address().port };
}

test("E2E real, MODO 2: o IP abusivo é atrasado enquanto outro IP continua rápido (event loop livre)", async () => {
  const { d, srv, porta } = await servidor(2);
  try {
    const isca = await pedirHttp(porta, "/%2eenv", "203.0.113.50");
    assert.equal(isca.status, 404); assert.ok(isca.ms < 120, "404 da isca é imediato");
    const lentas = Array.from({ length: 5 }, () => pedirHttp(porta, "/index.html", "203.0.113.50"));
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(d.estatisticas().conexoesGlobal >= 3, "conexões seguradas pelo tarpit");
    const rapido = await pedirHttp(porta, "/index.html", "198.51.100.77");
    assert.equal(rapido.status, 200); assert.ok(rapido.ms < 80, `outro IP respondeu em ${rapido.ms.toFixed(0)}ms`);
    const resp = await Promise.all(lentas);
    assert.ok(resp.every((x) => x.status === 429)); assert.ok(Math.max(...resp.map((x) => x.ms)) >= 140, "houve atraso real");
    assert.equal(d.estatisticas().conexoesGlobal, 0); assert.equal(d.estatisticas().timersAtivos, 0);
  } finally { srv.close(); }
});

test("E2E real, MODO 3: bloqueio imediato sem atraso até aprovar; depois da aprovação o atraso aparece", async () => {
  const { d, srv, porta } = await servidor(3);
  try {
    const ip = "203.0.113.60";
    assert.equal((await pedirHttp(porta, "/wp-admin", ip)).status, 404);
    const antes = await pedirHttp(porta, "/index.html", ip);
    assert.equal(antes.status, 429); assert.ok(antes.ms < 80, "sem aprovação: 429 imediato");
    assert.equal(d.aprovar(ip, { adminId: "ana" }), true);
    const depois = await pedirHttp(porta, "/index.html", ip);
    assert.equal(depois.status, 429); assert.ok(depois.ms >= 140, `com aprovação: atrasado (${depois.ms.toFixed(0)}ms)`);
  } finally { srv.close(); }
});
