#!/usr/bin/env python3
"""
Simulador das regras de allowlist de headers.conf (Nginx) e apache.htaccess (Apache).
LIMITE: NÃO é o Nginx/Apache de verdade. Ele lê as regexes dos próprios arquivos de configuração e aplica a ordem de
avaliação documentada de cada servidor (Nginx: if no rewrite -> exato -> ^~ -> regex na ordem -> prefixo; Apache: RewriteCond/Rule em ordem).
Serve para pegar erro de regex/ordem. Depois de publicar, confirme com `curl -I` (instruções no próprio headers.conf).
Uso: python3 simular_config.py   (sai com 1 se alguma expectativa falhar)
"""
import re, sys
from pathlib import Path
from urllib.parse import unquote

AQUI = Path(__file__).parent
EXISTEM = {"/index.html", "/privacidade.html", "/termos.html", "/css/base.css", "/js/main.js", "/img/logo.svg",
           # arquivos sensíveis EXISTEM no disco fictício: a negação tem que vir da regra, não da ausência
           "/.env", "/.git/config", "/css/.env", "/main.js.map", "/js/main.js.map", "/backup.sql", "/notas.md", "/dados.json",
           "/segredo.txt", "/shell.php", "/run.sh", "/index.html.bak", "/robots.txt", "/package.json",
           # ocultos COM extensão permitida: só a regra do ponto os barra (a allowlist sozinha deixaria passar)
           "/.env.html", "/.hidden.js", "/css/.x.css", "/.git/HEAD.html"}

# (caminho bruto, esperado)  200 = servido | 404 = negado | API = segue para o Node
CASOS = [
    ("/", 200), ("/index.html", 200), ("/privacidade.html", 200), ("/termos.html", 200), ("/css/base.css", 200), ("/js/main.js", 200), ("/img/logo.svg", 200),
    ("/css/base.css?v=3", 200), ("/privacidade.html?x=1", 200),
    ("/.env", 404), ("/%2eenv", 404), ("/%2Eenv", 404), ("/%252eenv", 404), ("/%25252eenv", 404), ("/.git/config", 404), ("/css/.env", 404), ("//.env", 404),
    ("/.env.html", 404), ("/.hidden.js", 404), ("/css/.x.css", 404), ("/.git/HEAD.html", 404), ("/%2eenv.html", 404),
    ("/main.js.map", 404), ("/js/main.js.map", 404), ("/backup.sql", 404), ("/index.html.bak", 404), ("/notas.md", 404), ("/dados.json", 404), ("/segredo.txt", 404),
    ("/robots.txt", 404), ("/package.json", 404), ("/shell.php", 404), ("/run.sh", 404), ("/privacidade", 404), ("/css/", 404), ("/css", 404),
    ("/%00.js", 404), ("/main.js%00.jpg", 404), ("/css%5cbase.css", 404), ("/nao-existe.html", 404),
    ("/api/contato", "API"),
]

def nginx(raw: str):
    txt = (AQUI / "headers.conf").read_text(encoding="utf-8")
    txt = "\n".join(l for l in txt.splitlines() if not l.lstrip().startswith("#"))
    # if ($request_uri ~* "...") { return 404; }
    for m in re.finditer(r'if\s*\(\s*\$request_uri\s*~(\*?)\s*"([^"]*)"\s*\)\s*\{\s*return\s+404;', txt):
        if re.search(m.group(2), raw, re.I if m.group(1) else 0): return 404
    caminho = unquote(raw.split("?")[0])
    caminho = re.sub(r"/{2,}", "/", caminho)                      # merge_slashes
    locs = []
    for m in re.finditer(r"location\s+(=\s+|~\*\s+|~\s+|\^~\s+)?(\S+)\s*\{([^}]*)\}", txt):
        locs.append(((m.group(1) or "").strip(), m.group(2), m.group(3)))
    def corpo_resultado(corpo):
        if re.search(r"return\s+404", corpo): return 404
        if "proxy_pass" in corpo: return "API"
        t = re.search(r"try_files\s+(\S+)\s+=404", corpo)
        if t:
            alvo = "/index.html" if t.group(1) == "/index.html" else caminho
            return 200 if alvo in EXISTEM else 404
        return 404
    for op, pad, corpo in locs:                                   # 1) exato
        if op == "=" and caminho == pad: return corpo_resultado(corpo)
    melhor = None                                                  # 2) maior prefixo
    for op, pad, corpo in locs:
        if op in ("", "^~") and caminho.startswith(pad):
            if melhor is None or len(pad) > len(melhor[1]): melhor = (op, pad, corpo)
    if melhor and melhor[0] == "^~": return corpo_resultado(melhor[2])
    for op, pad, corpo in locs:                                    # 3) regex na ordem do arquivo
        if op in ("~", "~*") and re.search(pad, caminho, re.I if op == "~*" else 0): return corpo_resultado(corpo)
    return corpo_resultado(melhor[2]) if melhor else 404

def apache(raw: str):
    linhas = [l.strip() for l in (AQUI / "apache.htaccess").read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]
    the_request = f"GET {raw} HTTP/1.1"
    request_uri = unquote(raw.split("?")[0])
    no_dir = request_uri.lstrip("/")                               # contexto .htaccess: caminho relativo ao diretório
    conds = []
    for l in linhas:
        if l.startswith("RewriteCond"):
            m = re.match(r'RewriteCond\s+(%\{\w+\})\s+("?)(!?)(.*?)\2\s*(\[[^\]]*\])?$', l)
            var, _, neg, pad, flags = m.groups()
            conds.append((var, neg == "!", pad.strip('"'), "NC" in (flags or "")))
        elif l.startswith("RewriteRule"):
            m = re.match(r"RewriteRule\s+(\S+)\s+(\S+)\s+\[([^\]]*)\]", l)
            pad, _, flags = m.groups()
            ok = re.search(pad, no_dir) is not None
            for var, neg, p, nc in conds:
                valor = {"%{THE_REQUEST}": the_request, "%{REQUEST_URI}": request_uri}[var]
                achou = re.search(p, valor, re.I if nc else 0) is not None
                ok = ok and (achou != neg)
            conds = []
            if ok and "R=404" in flags: return 404
    return "API" if request_uri.startswith("/api/") else (200 if (request_uri == "/" or request_uri in EXISTEM) else 404)

falhas = 0
for nome, fn in (("Nginx  (headers.conf)", nginx), ("Apache (apache.htaccess)", apache)):
    ruins = [(p, esp, fn(p)) for p, esp in CASOS if fn(p) != esp]
    print(f"{nome}: {len(CASOS) - len(ruins)}/{len(CASOS)} casos corretos")
    for p, esp, got in ruins: print(f"   FALHA {p!r}: esperado {esp}, simulado {got}")
    falhas += len(ruins)
sys.exit(1 if falhas else 0)
