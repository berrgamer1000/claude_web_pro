#!/usr/bin/env python3
"""
web-pro audit: verificação estática rápida de design, segurança (OWASP Top 10:2025) e LGPD.

v4: limite de payload e de campos (A10/A06), upload sem magic bytes/tamanho/UUID ou dentro de public/,
URL externa buscada sem anti-SSRF, IDOR (consulta por id sem filtro de posse) e leitura/exfiltração de .env.

Inclui: rotas/links/comentários de painel admin no front-end e em robots.txt (A01),
rota admin no servidor sem RBAC ou devolvendo 401/403 em vez de 404, e minimização de dados
(CPF, endereço, telefone etc. em formulários simples de contato/newsletter).

Cobre: XSS/injeção, CSP/SRI, cookies, segredos expostos no front-end (sk_live_, APP_USR-...),
arquivos sensíveis na raiz web (.env, .git, backups), bloqueio de dotfiles no servidor,
formulários sem Política de Privacidade/consentimento, webhooks de pagamento sem assinatura,
cartão/preço no cliente e autenticação caseira.

Uso:  python scripts/audit.py <pasta-ou-arquivo> [--json]
Saída: lista de ERRO (corrigir antes de entregar) e AVISO (corrigir ou justificar).
Código de saída: 1 se houver ERRO, 0 caso contrário.

É uma checagem por padrões (regex), não substitui revisão nem teste em execução.
"""
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "__pycache__", "vendor"}
TEXT_EXT = {".html", ".htm", ".css", ".js", ".mjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".php", ".py", ".json", ".conf", ".htaccess", ".xml", ".webmanifest", ".sh", ".yml", ".yaml"}
NAME_INCLUDE = {".htaccess", "_headers", "robots.txt", "humans.txt", "Dockerfile", "dockerfile"}

CLICHE_PHRASES = [
    "revolucione", "solução inovadora", "solucoes inovadoras", "soluções inovadoras",
    "leve seu negócio ao próximo nível", "leve seu negocio ao proximo nivel",
    "soluções sob medida", "transforme sua ideia", "o futuro é agora",
    "revolutionize your", "next level", "cutting-edge solution", "lorem ipsum",
]

# (id, severidade, regex, mensagem, extensões)
RULES = [
    ("A05", "ERRO", r"\.(innerHTML|outerHTML)\s*(\+?=)(?!\s*['\"`]\s*['\"`]?\s*;)", "innerHTML/outerHTML com atribuição: use textContent ou monte elementos (DOM). Só é aceitável com string literal fixa.", {".js", ".mjs", ".ts", ".jsx", ".tsx", ".html"}),
    ("A05", "ERRO", r"insertAdjacentHTML\s*\(|document\.write(ln)?\s*\(", "insertAdjacentHTML/document.write: risco de XSS.", {".js", ".mjs", ".ts", ".jsx", ".tsx", ".html"}),
    ("A05", "ERRO", r"\beval\s*\(|new\s+Function\s*\(|set(Timeout|Interval)\s*\(\s*['\"`]", "eval/new Function/setTimeout com string: execução dinâmica de código.", {".js", ".mjs", ".ts", ".jsx", ".tsx", ".html"}),
    ("A05", "ERRO", r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML: só com sanitização estrita (DOMPurify).", {".js", ".jsx", ".tsx"}),
    ("A05", "ERRO", r"href\s*=\s*['\"]\s*javascript:", "href javascript: é vetor de XSS.", {".html", ".htm", ".js", ".jsx", ".tsx"}),
    ("A05", "ERRO", r"""(query|execute|exec)\s*\(\s*(`[^`]*\$\{|"[^"\n]*"\s*\+|'[^'\n]*'\s*\+|f"[^"\n]*\{|f'[^'\n]*\{)""", "SQL montado por concatenação/interpolação: use consulta parametrizada.", {".js", ".mjs", ".ts", ".py", ".php"}),
    ("A05", "ERRO", r"(SELECT|INSERT|UPDATE|DELETE)\b[^\n;]*['\"]\s*\.\s*\$_(GET|POST|REQUEST)", "SQL com entrada do usuário concatenada (PHP).", {".php"}),
    ("A03", "ERRO", r"jquery|\$\(\s*['\"]", "jQuery detectado: o padrão exige JS moderno sem jQuery legado.", {".html", ".htm", ".js"}),
    ("A02", "ERRO", r"""script-src[^;"']*'unsafe-(inline|eval)'""", "CSP permite 'unsafe-inline'/'unsafe-eval' em script-src: anula a proteção contra XSS.", {".html", ".htm", ".js", ".mjs", ".conf", ".json"}),
    ("A02", "AVISO", r"""style-src[^;"']*'unsafe-inline'""", "CSP com 'unsafe-inline' em style-src: prefira CSS em arquivo.", {".html", ".htm", ".js", ".mjs", ".conf", ".json"}),
    ("A02", "ERRO", r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]?\*|origin\s*:\s*['\"]\*['\"]|cors\(\s*\)", "CORS aberto (*): restrinja às origens confiáveis.", {".js", ".mjs", ".ts", ".py", ".php", ".conf", ".json"}),
    ("A02", "ERRO", r"(\.stack\b[^\n]*res\.(send|json)|res\.(send|json)[^\n]*\.stack\b|printStackTrace|display_errors\s*=\s*(On|1))", "Stack trace/erro interno exposto ao usuário.", {".js", ".mjs", ".ts", ".php", ".py", ".ini"}),
    ("A07", "ERRO", r"""['"`][^'"`\n]*(Usu[áa]rio n[ãa]o (existe|encontrado)|User not found|Senha (incorreta|errada)|Wrong password|Invalid password|E-?mail n[ãa]o cadastrado)""", "Mensagem de login que permite enumerar contas: use \"Usuário ou senha inválidos\".", {".js", ".mjs", ".ts", ".py", ".php", ".html"}),
    ("A09", "ERRO", r"console\.(log|info|debug|error|warn)\([^\n]*(password|senha|token|authorization|cookie|secret)", "Log com dado sensível (senha/token/cookie).", {".js", ".mjs", ".ts", ".jsx", ".tsx"}),
    ("A10", "AVISO", r"catch\s*(\([^)]*\))?\s*\{\s*\}", "catch vazio: erro engolido (falha aberta). Trate ou registre e negue a operação.", {".js", ".mjs", ".ts", ".jsx", ".tsx"}),
    ("A07", "AVISO", r"(localStorage|sessionStorage)\.setItem\([^\n]*(token|jwt|session|senha|password)", "Token/sessão em storage do navegador (legível por XSS): prefira cookie HttpOnly.", {".js", ".mjs", ".ts", ".jsx", ".tsx", ".html"}),
    ("DESIGN", "ERRO", r"(#|0x)(7c3aed|8b5cf6|6d28d9|a855f7|9333ea|6366f1|4f46e5|d946ef|c026d3)\b", "Roxo/índigo neon padrão de IA: use a paleta da skill.", {".css", ".html", ".js", ".jsx", ".tsx"}),
    ("DESIGN", "ERRO", r"(linear|radial|conic)-gradient\s*\([^)]*\)[^;]*;?[^}]*(\.btn|button)|(\.btn|button)[^{}]*\{[^}]*(linear|radial)-gradient", "Gradiente em botão: use cor sólida.", {".css", ".html"}),
    ("DESIGN", "AVISO", r"box-shadow\s*:[^;}]*\b\d+(px)?\s+\d+(px)?\s+(2[4-9]|[3-9]\d|\d{3})px", "Sombra difusa grande (glow): use borda 1px ou sombra neutra sutil.", {".css", ".html"}),
    ("DESIGN", "AVISO", r"backdrop-filter\s*:", "backdrop-filter (glassmorphism): evite como padrão estético.", {".css", ".html"}),
    ("A11Y", "AVISO", r"outline\s*:\s*(none|0)\b(?![^}]*focus-visible)", "outline removido sem alternativa de foco visível.", {".css"}),
]


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if p.is_file() and (p.suffix.lower() in TEXT_EXT or p.name in NAME_INCLUDE) and not (SKIP_DIRS & set(p.parts)):
            yield p


def add(findings, sev, code, path, line, msg):
    findings.append({"sev": sev, "code": code, "file": str(path), "line": line, "msg": msg})


def check_html(path: Path, text: str, findings):
    low = text.lower()
    if "<html" in low:
        if not re.search(r"<html[^>]*\blang=", low):
            add(findings, "ERRO", "A11Y", path, 1, "<html> sem atributo lang.")
        if "name=\"viewport\"" not in low and "name='viewport'" not in low:
            add(findings, "ERRO", "RESP", path, 1, "Falta <meta name=\"viewport\"> (mobile-first).")
        if "<main" not in low:
            add(findings, "AVISO", "A11Y", path, 1, "Sem <main>: use HTML5 semântico.")
        if len(re.findall(r"<h1[\s>]", low)) != 1:
            add(findings, "AVISO", "A11Y", path, 1, "Deve haver exatamente um <h1> por página.")
        if "content-security-policy" not in low:
            add(findings, "AVISO", "A02", path, 1, "Sem meta CSP (ok se a CSP vier por cabeçalho HTTP; confirme no servidor).")
        if re.search(r"<style[\s>]", low) and "unsafe-inline" not in low:
            add(findings, "AVISO", "A02", path, 1, "<style> inline com CSP sem 'unsafe-inline' será bloqueado; mova para arquivo .css.")
        # scripts inline (com corpo) conflitam com CSP estrita
        for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>\s*\S", text, re.I):
            if "application/ld+json" in m.group(0).lower():
                continue
            ln = text.count("\n", 0, m.start()) + 1
            add(findings, "AVISO", "A02", path, ln, "<script> inline: exige 'unsafe-inline' na CSP (ou nonce/hash). Prefira arquivo .js.")
        for m in re.finditer(r"\son(click|load|error|submit|change|mouseover)\s*=", text, re.I):
            ln = text.count("\n", 0, m.start()) + 1
            add(findings, "ERRO", "A05", path, ln, "Manipulador inline (onclick etc.): incompatível com CSP estrita.")
        if re.search(r"<form[^>]*>", low) and not re.search(r"<label[\s>]", low):
            add(findings, "ERRO", "A11Y", path, 1, "Formulário sem <label>.")
        for m in re.finditer(r"<img(?![^>]*\balt=)[^>]*>", text, re.I):
            ln = text.count("\n", 0, m.start()) + 1
            add(findings, "ERRO", "A11Y", path, ln, "<img> sem alt.")

    # Recursos externos: HTTPS + SRI + crossorigin
    for m in re.finditer(r"<(script|link)\b[^>]*>", text, re.I):
        tag = m.group(0)
        ln = text.count("\n", 0, m.start()) + 1
        urlm = re.search(r"(?:src|href)\s*=\s*['\"]((?:https?:)?//[^'\"]+)['\"]", tag, re.I)
        if not urlm:
            continue
        if "rel=" in tag.lower() and not re.search(r"rel\s*=\s*['\"][^'\"]*(stylesheet|preload|modulepreload)", tag, re.I):
            continue  # ex.: rel=canonical, icon, preconnect
        url = urlm.group(1)
        if url.startswith("http://"):
            add(findings, "ERRO", "A04", path, ln, f"Recurso externo via HTTP: {url}")
        if "fonts.googleapis.com" in url:
            add(findings, "AVISO", "A03", path, ln, "Google Fonts via CDN: o CSS não aceita SRI estável. Hospede as fontes localmente.")
            continue
        if "integrity=" not in tag.lower():
            add(findings, "ERRO", "A03/A08", path, ln, f"Recurso externo sem integrity (SRI): {url}")
        if "crossorigin" not in tag.lower():
            add(findings, "ERRO", "A03/A08", path, ln, f'Recurso externo sem crossorigin="anonymous": {url}')

    for m in re.finditer(r"<a\b[^>]*target\s*=\s*['\"]_blank['\"][^>]*>", text, re.I):
        if "noopener" not in m.group(0).lower():
            ln = text.count("\n", 0, m.start()) + 1
            add(findings, "ERRO", "A02", path, ln, 'target="_blank" sem rel="noopener noreferrer".')


def check_server(path: Path, text: str, findings):
    if re.search(r"res\.cookie\(|Set-Cookie|setcookie\(|set_cookie\(", text, re.I):
        for flag, label in (("httponly", "HttpOnly"), ("secure", "Secure"), ("samesite", "SameSite")):
            if flag not in text.lower():
                add(findings, "ERRO", "A04/A07", path, 1, f"Cookie sem flag {label} (esperado: HttpOnly; Secure; SameSite=Strict).")
    if re.search(r"express\(\)", text) and "helmet" not in text and "Content-Security-Policy" not in text:
        add(findings, "AVISO", "A02", path, 1, "Servidor Express sem helmet/CSP: configure cabeçalhos de segurança.")
    if re.search(r"""\.(?:post|get|put|all|use)\s*\(\s*[`'"]/[^`'"]*(?:login|signin|entrar|auth)""", text, re.I) and not re.search(r"rate.?limit|throttle|slowDown", text, re.I):
        add(findings, "AVISO", "A07", path, 1, "Rota de autenticação sem rate limiting aparente.")
    if re.search(r"app\.(get|post|put|delete|patch)\(", text) and not re.search(r"app\.use\([^)]*err", text) and "err, req, res" not in text:
        add(findings, "AVISO", "A10", path, 1, "Rotas sem tratador central de erros aparente (err, req, res, next).")


# ==========================================================
# v2: fronteira front/back, segredos, arquivos sensíveis, pagamentos, autenticação e LGPD
# ==========================================================
WEBROOT_NAMES = {"public", "www", "htdocs", "html", "wwwroot", "public_html", "dist", "web"}
SERVER_DIRS = {"server", "api", "backend", "routes", "controllers", "middleware", "functions", "netlify"}
PLACEHOLDER = re.compile(r"your[_-]|example|changeme|placeholder|xxxx|\*{3,}|<[^>]+>|\$\{|process\.env|os\.environ|getenv|\[PREENCHER", re.I)

SENSITIVE_NAME = re.compile(
    r"(^\.env($|\.(?!example$|sample$|template$|dist$))|^\.git$|^\.svn$|^\.hg$|^\.htpasswd$|^\.npmrc$|^\.aws$|^\.ssh$|"
    r"\.(bak|backup|old|orig|save|swp|swo|sql|sqlite3?|db|dump|pem|key|p12|pfx)$|~$|"
    r"^(id_rsa|id_ed25519|wp-config\.php|config\.php|docker-compose.*|dockerfile|web\.config)$)", re.I)

# (regex, mensagem, severidade no front-end, severidade no servidor)
SECRET_RULES = [
    (r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{10,}", "Chave secreta do Stripe (sk_/rk_) no código. Fica só no servidor, em variável de ambiente.", "ERRO", "ERRO"),
    (r"\bwhsec_[A-Za-z0-9]{16,}", "Segredo de webhook (whsec_) no código: use variável de ambiente no servidor.", "ERRO", "ERRO"),
    (r"\bAPP_USR-[A-Za-z0-9-]{16,}", "Access token do Mercado Pago (APP_USR-) no código: só no servidor, via variável de ambiente.", "ERRO", "ERRO"),
    (r"\bTEST-\d{10,}-\d{6}-[a-f0-9]{20,}", "Access token de teste do Mercado Pago no código.", "ERRO", "ERRO"),
    (r"\$aact_[A-Za-z0-9_\-]{20,}", "Chave de API do Asaas ($aact_) no código: só no servidor.", "ERRO", "ERRO"),
    (r"\bAKIA[0-9A-Z]{16}\b", "Chave de acesso AWS no código.", "ERRO", "ERRO"),
    (r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Chave privada no código.", "ERRO", "ERRO"),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}", "Token do GitHub no código.", "ERRO", "ERRO"),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "Token do Slack no código.", "ERRO", "ERRO"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "Chave de API do Google: se for pública (Maps), restrinja por domínio e cota; se for privada, mova para o servidor.", "AVISO", "AVISO"),
    (r"(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|amqp)://[^\s:'\"/@]+:[^\s'\"@]+@", "String de conexão com usuário e senha no código: conexão com banco só no servidor, via variável de ambiente.", "ERRO", "ERRO"),
    (r"(NEXT_PUBLIC|NUXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|SERVICE_ROLE)", "Variável com prefixo público (vai para o navegador) carregando segredo.", "ERRO", "ERRO"),
    (r"\bservice_role\b", "Chave service_role (acesso total ao banco) não pode existir no front-end.", "ERRO", "AVISO"),
    (r"""\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|senha)\b['"]?\s*[:=]\s*['"]([^'"\s]{8,})['"]""",
     "Senha/segredo literal no código: nunca no front-end; no servidor, use variável de ambiente.", "ERRO", "AVISO"),
]

DB_CLIENT_IMPORT = re.compile(r"""(from\s+['"]|require\(\s*['"])(pg|mysql2?|mongodb|mongoose|sequelize|@prisma/client|knex|typeorm|better-sqlite3|redis|ioredis)['"]""")
SIG_PATTERNS = re.compile(
    r"constructEvent|constructEventAsync|stripe-signature|paddle-signature|webhooks\.unmarshal|x-signature|x-hub-signature|"
    r"WebhookSignatureValidator|createHmac|hmac\.new|hash_hmac|compare_digest|hash_equals|timingSafeEqual|"
    r"asaas-access-token|Webhook\.construct_event|Webhook\.construct|verifyWebhook|verify_signature|verifySignature", re.I)
CONST_TIME = re.compile(r"timingSafeEqual|compare_digest|hash_equals|secure_compare|constructEvent|unmarshal|WebhookSignatureValidator|Webhook\.construct", re.I)
WEBHOOK_ROUTE = re.compile(
    r"""(\.(post|all|put)\s*\(\s*[`'"][^`'"]*(webhook|notific|ipn|callback|retorno)[^`'"]*[`'"]|@\w+\.(route|post)\s*\(\s*['"][^'"]*(webhook|notific|ipn)[^'"]*['"]|Route::(post|any)\s*\(\s*['"][^'"]*(webhook|notific|ipn))""", re.I)
PAYMENT_SDK = re.compile(r"stripe\.(checkout|paymentIntents|subscriptions)|new\s+MercadoPago|mercadopago|api\.asaas\.com|pagar\.me|paddle|lemonsqueezy|checkout/sessions", re.I)
DOT_DENY = re.compile(
    r"""RewriteRule\s+\(\^\|/\)\\\.|dotfiles\s*:\s*['"]deny|starts?[Ww]ith\(\s*['"]\.['"]\s*\)|str_starts_with\([^)]*['"]\.['"]\)|"""
    r"""location\s*~\*?\s*/\\\.|RedirectMatch\s+\d+\s+["']?\(\^\|/\)\\\.|FilesMatch\s+["']\^\\\.|<Files\s+["']?\.|"""
    r"""rewrite\s+.*\\\.(git|env)""", re.I)
STATIC_SERVE = re.compile(r"express\.static|\.sendFile\(|serve-static|send_from_directory|StaticFiles\(|ServeFile|createReadStream", re.I)
PRIV_LINK = re.compile(r"""href\s*=\s*['"][^'"]*(privacidade|privacy|lgpd|politica-de-priv)[^'"]*['"]""", re.I)
TERMS_LINK = re.compile(r"""href\s*=\s*['"][^'"]*(termos|terms)[^'"]*['"]""", re.I)
TRACKERS = re.compile(r"googletagmanager\.com|google-analytics\.com|gtag\(|fbq\(|connect\.facebook\.net|hotjar|clarity\.ms|static\.cloudflareinsights|plausible\.io|matomo|mixpanel|segment\.com/analytics|_ga\b", re.I)
PERSONAL_FIELD = re.compile(
    r"""<input[^>]*(type\s*=\s*['"](email|tel|password)['"]|name\s*=\s*['"][^'"]*(nome|name|email|e-mail|telefone|phone|cpf|cnpj|endereco|address|cep|nascimento|birth)[^'"]*['"]|autocomplete\s*=\s*['"](name|email|tel|street-address|new-password|bday))""", re.I)
AUTH_LIBS = re.compile(r"better-auth|next-auth|@auth/core|auth0|@clerk|clerk|passport|keycloak|lucia|supabase\.auth|@supabase/|firebase/auth|firebase-admin|amazon-cognito|@aws-sdk/client-cognito|aws-amplify|aws-jwt-verify|cognito|devise|django\.contrib\.auth|fortify|sanctum", re.I)


def is_server_file(path: Path, text: str) -> bool:
    if path.suffix.lower() in {".py", ".php"}:
        return True
    if SERVER_DIRS & {p.lower() for p in path.parts}:
        return True
    if path.suffix.lower() in {".html", ".htm", ".css"}:
        return False
    return bool(re.search(r"from\s+['\"](express|fastify|koa|hono|@hapi/hapi)['\"]|require\(\s*['\"](express|fastify|koa)['\"]|http\.createServer|createServer\(", text))


def check_secrets_and_boundary(path: Path, text: str, findings):
    ext = path.suffix.lower()
    if ext in {".md", ".conf", ".json"} and path.name != "package.json":
        pass  # ainda procura segredos literais em .conf/.json
    server = is_server_file(path, text)
    for rx, msg, sev_front, sev_srv in SECRET_RULES:
        for m in re.finditer(rx, text):
            snippet = text[max(0, m.start() - 60): m.end() + 40]
            if PLACEHOLDER.search(m.group(0)) or (rx.startswith("(postgres") and PLACEHOLDER.search(snippet)):
                continue
            if "senha" in rx and m.group(0).lower().startswith("senha") and ext == ".html":
                continue  # rótulos de formulário
            sev = sev_srv if server else sev_front
            where = "servidor" if server else "front-end"
            add(findings, sev, "A01/A02", path, text.count("\n", 0, m.start()) + 1, f"[{where}] {msg}")
    if not server and ext in {".js", ".mjs", ".ts", ".jsx", ".tsx", ".html", ".htm", ".vue", ".svelte"}:
        for m in DB_CLIENT_IMPORT.finditer(text):
            add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1,
                f"Driver de banco ({m.group(2)}) no front-end: conexão direta com banco só no servidor/API.")
        for m in re.finditer(r"(status|collection_status|payment_status)\s*={1,3}\s*['\"](approved|paid|success|succeeded)['\"]", text):
            add(findings, "AVISO", "A06", path, text.count("\n", 0, m.start()) + 1,
                "Front-end decidindo que o pagamento deu certo (status/redirect). Confirmação só por webhook assinado no servidor.")
        for m in re.finditer(r"JSON\.stringify\(\s*\{[^}]*\b(preco|price|valor|total|desconto|discount|amount)\b", text, re.I):
            add(findings, "AVISO", "A06", path, text.count("\n", 0, m.start()) + 1,
                "Front-end enviando preço/valor/desconto: o servidor deve calcular a partir do catálogo (envie só o ID do produto e a quantidade).")
    if ext in {".html", ".htm"}:
        for m in re.finditer(r"""<input[^>]*type\s*=\s*['"]hidden['"][^>]*name\s*=\s*['"](price|preco|valor|total|amount|desconto|discount)['"]""", text, re.I):
            add(findings, "ERRO", "A06", path, text.count("\n", 0, m.start()) + 1,
                "Campo oculto com preço/valor/desconto: o cliente controla esse valor. Calcule no servidor.")
        for m in re.finditer(r"""autocomplete\s*=\s*['"]cc-(number|csc|exp)|name\s*=\s*['"](card_?number|numero_?cartao|cvv|cvc|cartao)['"]""", text, re.I):
            add(findings, "ERRO", "PCI-DSS", path, text.count("\n", 0, m.start()) + 1,
                "Campo de cartão no HTML próprio: use Checkout hospedado ou campos tokenizados do gateway (iframe/SDK oficial).")
    if server and ext in {".js", ".mjs", ".ts", ".py", ".php"}:
        for m in re.finditer(r"req\.body\.(card|cartao|cvv|cvc|cardNumber|numeroCartao|numero_cartao|card_number)\b|request\.(form|json)\[['\"](card|cartao|cvv|cvc|card_number)['\"]\]|\$_POST\[['\"](card|cartao|cvv|cvc|card_number)['\"]\]", text, re.I):
            add(findings, "ERRO", "PCI-DSS", path, text.count("\n", 0, m.start()) + 1,
                "Servidor recebendo dados brutos de cartão: proibido. Use token/checkout hospedado do gateway.")
        for m in re.finditer(r"\b(amount|unit_amount|price|preco|valor|total|desconto|discount)\s*[:=]\s*(Number\(|parseFloat\(|parseInt\(|\+)?\s*(req\.(body|query|params)|request\.(json|form|args)|\$_(POST|GET|REQUEST))", text, re.I):
            add(findings, "ERRO", "A06", path, text.count("\n", 0, m.start()) + 1,
                "Preço/valor/desconto vindo do cliente: calcule no servidor a partir do catálogo e valide o cupom lá.")
        # Webhooks de pagamento: assinatura obrigatória
        if WEBHOOK_ROUTE.search(text) or re.search(r"webhook", path.stem, re.I):
            if not SIG_PATTERNS.search(text):
                m = WEBHOOK_ROUTE.search(text)
                ln = text.count("\n", 0, m.start()) + 1 if m else 1
                add(findings, "ERRO", "A08/PCI", path, ln,
                    "Rota de webhook sem verificação de assinatura (ex.: stripe.webhooks.constructEvent, HMAC do gateway ou token do cabeçalho). Qualquer um pode forjar um 'pagamento aprovado'.")
            elif re.search(r"createHmac|hmac\.new|hash_hmac", text) and not CONST_TIME.search(text):
                add(findings, "AVISO", "A08", path, 1, "HMAC comparado sem tempo constante: use crypto.timingSafeEqual / hmac.compare_digest / hash_equals.")
            if re.search(r"asaas-access-token", text, re.I) and not CONST_TIME.search(text):
                add(findings, "AVISO", "A08", path, 1, "Token do webhook comparado com ==/===: use comparação em tempo constante e confirme o pagamento consultando a API do gateway.")
            if re.search(r"createHmac[^\n]*\n?[^\n]*JSON\.stringify\(\s*req\.body", text):
                add(findings, "AVISO", "A08", path, 1, "HMAC calculado sobre JSON.stringify(req.body): use o corpo CRU (express.raw), senão a assinatura não confere.")
        # Autenticação caseira
        if re.search(r"['\"`]/(api/)?(auth/)?(login|signin|entrar|register|cadastro|signup)['\"`]", text, re.I) and not AUTH_LIBS.search(text):
            add(findings, "AVISO", "A07", path, 1,
                "Autenticação própria detectada. Prefira Better Auth/Auth.js (self-hosted) ou Auth0/Clerk (gerenciado). Se for caseira (a pedido do usuário), exige aviso prévio, Argon2id/bcrypt, cookie HttpOnly+Secure+SameSite=Strict, CSRF e rate limit.")
            if not re.search(r"csrf|xsrf|csurf|x-csrf|sec-fetch-site|origin\b", text, re.I):
                add(findings, "ERRO", "A01/A07", path, 1, "Autenticação própria sem proteção CSRF aparente (token anti-CSRF ou verificação de Origin).")


def check_privacy_html(path: Path, text: str, root: Path, findings):
    if "<html" not in text.lower():
        return
    low = text.lower()
    page_has_priv = bool(PRIV_LINK.search(text))
    page_has_terms = bool(TERMS_LINK.search(text))
    forms = list(re.finditer(r"<form\b[^>]*>.*?</form>", text, re.I | re.S))
    collects = False
    for f in forms:
        block = f.group(0)
        if re.search(r"role\s*=\s*['\"]search['\"]", block, re.I):
            continue
        if not PERSONAL_FIELD.search(block):
            continue
        collects = True
        ln = text.count("\n", 0, f.start()) + 1
        if not PRIV_LINK.search(block):
            add(findings, "ERRO", "LGPD", path, ln, "Formulário com dado pessoal sem link para a Política de Privacidade dentro do formulário (LGPD art. 9º).")
        is_login = bool(re.search(r"type\s*=\s*['\"]password['\"]", block, re.I)) and not re.search(r"new-password|confirm|cadastr|signup|registr", block, re.I)
        if not is_login:
            ck = re.search(r"<input[^>]*type\s*=\s*['\"]checkbox['\"][^>]*>", block, re.I)
            ok = bool(ck) and re.search(r"consent|aceit|lgpd|privacid|termos|accept", ck.group(0), re.I) and re.search(r"\brequired\b", ck.group(0), re.I)
            if not ok:
                add(findings, "ERRO", "LGPD", path, ln, "Formulário com dado pessoal sem checkbox de consentimento obrigatório (required, não pré-marcado) antes do envio.")
            elif re.search(r"\bchecked\b", ck.group(0), re.I):
                add(findings, "ERRO", "LGPD", path, ln, "Checkbox de consentimento já vem marcado: o aceite precisa ser ativo do usuário (LGPD art. 8º).")
    tracker = TRACKERS.search(text)
    if tracker:
        add(findings, "AVISO", "LGPD", path, text.count("\n", 0, tracker.start()) + 1,
            "Ferramenta de rastreamento/analytics: carregue só após consentimento (banner com 'recusar' tão fácil quanto 'aceitar') e descreva na Política de Privacidade.")
    if (collects or tracker) and "<footer" in low:
        foot = re.search(r"<footer\b.*?</footer>", text, re.I | re.S)
        if foot and not PRIV_LINK.search(foot.group(0)):
            add(findings, "ERRO", "LGPD", path, text.count("\n", 0, foot.start()) + 1, "Rodapé sem link para a Política de Privacidade.")
        if foot and not TERMS_LINK.search(foot.group(0)):
            add(findings, "AVISO", "LGPD", path, text.count("\n", 0, foot.start()) + 1, "Rodapé sem link para os Termos de Uso.")
    elif (collects or tracker) and "<footer" not in low:
        add(findings, "ERRO", "LGPD", path, 1, "Página coleta dados pessoais mas não tem <footer> com links de Política de Privacidade e Termos de Uso.")
    if (collects or tracker) and not (page_has_priv and page_has_terms):
        if not page_has_terms:
            add(findings, "AVISO", "LGPD", path, 1, "Sem link para Termos de Uso nesta página.")
    # link local quebrado
    for rx in (PRIV_LINK, TERMS_LINK):
        for m in rx.finditer(text):
            href = re.search(r"href\s*=\s*['\"]([^'\"#?]*)", m.group(0), re.I).group(1)
            if href and not re.match(r"(https?:)?//|mailto:|/$", href) and not (path.parent / href).exists() and not (root / href.lstrip("/")).exists():
                add(findings, "ERRO", "LGPD", path, text.count("\n", 0, m.start()) + 1, f"Link legal aponta para arquivo que não existe: {href}")


def looks_like_webroot(root: Path) -> bool:
    return root.name.lower() in WEBROOT_NAMES or any((root / n).exists() for n in ("index.html", "index.htm", "index.php"))


def check_project(root: Path, texts: dict, findings):
    """Checagens que olham o projeto inteiro (precisa de uma pasta, não um arquivo)."""
    import os
    # 1. Arquivos sensíveis dentro da raiz web
    for dirpath, dirnames, filenames in os.walk(root):
        parts = {p.lower() for p in Path(dirpath).relative_to(root).parts} | {root.name.lower()}
        in_webroot = bool(WEBROOT_NAMES & parts) or looks_like_webroot(root)
        for name in dirnames + filenames:
            if in_webroot and SENSITIVE_NAME.search(name):
                rel = Path(dirpath, name).relative_to(root)
                kind = "diretório" if name in dirnames else "arquivo"
                add(findings, "ERRO", "A01/A02", rel, 0, f"{kind} sensível dentro da raiz web ({name}): .env, .git, backups, bancos e chaves não podem ficar em public/ ou www/. Mova para fora dela.")
        if in_webroot:
            for name in filenames:
                if name in PUBLIC_EXEMPT_NAMES or SENSITIVE_NAME.search(name):
                    continue                                              # já tratados (ou exigidos) por outras regras
                ex = Path(name).suffix.lower()
                rel = Path(dirpath, name).relative_to(root)
                if name.startswith("."):
                    add(findings, "ERRO", "A01/A02", rel, 0, f"Arquivo oculto dentro da raiz web ({name}): nada que comece com ponto pode ficar em public/ (a allowlist nunca o serve, e ele não tem função no site).")
                elif ex == ".map":
                    add(findings, "ERRO", "A02", rel, 0, f"Source Map exposto ({name}): entrega o código-fonte original, comentários e a estrutura do projeto. Não publique arquivos .map (build de produção sem source maps).")
                elif ex in SEVERE_PUBLIC_EXT:
                    add(findings, "ERRO", "A01/A02", rel, 0, f"Arquivo '{ex}' dentro da raiz web ({name}): fora da allowlist de ativos públicos (.html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico). Mova para fora de public/.")
                elif ex not in PUBLIC_ALLOW_EXT:
                    add(findings, "AVISO", "A01/A02", rel, 0, f"Arquivo '{ex or 'sem extensão'}' em public/ ({name}) fora da allowlist: a política deny by default responde 404 a ele. Remova de public/ ou, se for ativo legítimo, inclua a extensão na allowlist de forma consciente.")
            for name in dirnames + filenames:
                if re.search(r"(^|[-_.])(admin\w*|painel[-_]?admin\w*|backoffice|wp-admin|phpmyadmin|cpanel)([-_.]|$)", name, re.I) or re.match(r"^(admin\w*|painel\w*|backoffice|wp-admin|phpmyadmin|cpanel)(\.\w+)?$", name, re.I):
                    rel = Path(dirpath, name).relative_to(root)
                    add(findings, "ERRO", "A01", rel, 0, f"Arquivo/pasta de admin dentro de public/ ({name}): admin.html, admin.css e admin.js ficam em server/private-admin/ e só saem por rota autenticada com RBAC no servidor (404 para os demais).")
        dirnames[:] = [d for d in dirnames if d.lower() not in {"node_modules", "__pycache__", ".git"}]
    # 2. Bloqueio de dotfiles no servidor
    serves_static, deny_found, has_conf = False, False, False
    for p, t in texts.items():
        if DOT_DENY.search(t):
            deny_found = True
        if p.suffix.lower() in {".js", ".mjs", ".ts", ".py", ".php"} and STATIC_SERVE.search(t) and is_server_file(p, t):
            serves_static = True
        if p.suffix.lower() in {".conf", ".htaccess"} or p.name in {".htaccess", "_headers"}:
            if re.search(r"\broot\s+|DocumentRoot|location\s", t):
                has_conf = True
    check_allowlist_project(root, texts, serves_static, has_conf, deny_found, findings)
    if not (serves_static or has_conf) and any(p.suffix.lower() in {".html", ".htm"} for p in texts):
        add(findings, "AVISO", "A01/A02", root, 0, "Site estático sem configuração de servidor no projeto: confirme no host que /.env, /.git e backups respondem 404 (curl -I https://seu-site/.env) e que só public/ é publicado.")
    css_txt = [t for p, t in texts.items() if p.suffix.lower() == ".css"]
    if css_txt and any(re.search(r"@keyframes|animation\s*:|transition\s*:[^;]*transform", t) for t in css_txt) and not any("prefers-reduced-motion" in t for t in css_txt):
        add(findings, "AVISO", "MOTION", root, 0, "CSS com animação/transição de transform e nenhum @media (prefers-reduced-motion: reduce): remova deslocamentos nesse modo e preserve só transições suaves de opacidade/cor.")
    # 3. Pagamento sem webhook
    uses_pay = any(PAYMENT_SDK.search(t) for p, t in texts.items() if p.suffix.lower() in {".js", ".mjs", ".ts", ".py", ".php"} and is_server_file(p, t))
    has_hook = any(WEBHOOK_ROUTE.search(t) or re.search(r"webhook", p.stem, re.I) for p, t in texts.items() if p.suffix.lower() in {".js", ".mjs", ".ts", ".py", ".php"})
    if uses_pay and not has_hook:
        add(findings, "AVISO", "A08/PCI", root, 0, "Integração de pagamento sem rota de webhook: a confirmação do pedido deve vir de webhook com assinatura verificada, não do redirecionamento do front-end.")


# ==========================================================
# v3: rotas administrativas ocultas (A01) e minimização de dados (LGPD)
# ==========================================================
ADMIN_TERMS = r"(?:admin\w*|painel[\w-]*|backoffice|back-office|wp-admin|wp-login(?:\.php)?|cpanel|phpmyadmin|restrito|superuser)"
# caminho absoluto: /admin, /painel, /api/admin/..., /wp-admin
ADMIN_ABS_PATH = re.compile(r"""(?<![\w:.\-])/(?:api/(?:v\d+/)?)?""" + ADMIN_TERMS + r"""(?=[/"'`?#\s)\]},;]|$)""", re.I)
# caminho relativo em atributos/strings: href="admin/", src='./painel'
ADMIN_REL_PATH = re.compile(r"""\b(?:href|src|action|to|path|url|route)\s*[=:]\s*["'`](?:\./|\.\./)*""" + ADMIN_TERMS + r"""(?=[/"'`?#])""", re.I)
# elemento oculto que carrega admin/painel no id, classe, href ou data-*
HIDDEN_MARK = r"""(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden|aria-hidden\s*=\s*["']true["']|class\s*=\s*["'][^"']*\b(?:hidden|d-none|invisible|sr-only)\b)"""
# "painel" sozinho é palavra comum de UI (painel lateral): só conta quando combinado com admin/controle
ADMIN_UI = r"(?:admin\w*|backoffice|back-office|painel-?(?:admin\w*|de-?controle|de-?gest\w*)|wp-admin|phpmyadmin|cpanel)"
ADMIN_HIDDEN_EL = re.compile(r"<[a-zA-Z][^>]*" + ADMIN_UI + r"[^>]*>", re.I)
CSS_ADMIN_SELECTOR = re.compile(r"""[.#\[][\w\-"'=\[\]]*""" + ADMIN_UI + r"""[\w\-"'=\]]*[^{}]*\{([^}]*)\}""", re.I)
JS_ADMIN_DOM = re.compile(r"""(?:getElementById|querySelector(?:All)?|classList\.\w+|getElementsByClassName)\(\s*["'`][^"'`]*""" + ADMIN_UI + r"""[^"'`]*["'`]""", re.I)
RESTRICT_WORDS = r"(?:restrit|internal|interno|private|privad|secret|somente|apenas|only|staff|equipe|gest[aã]o|manager)"
COMMENT_ADMIN = re.compile(r"\b" + ADMIN_UI + r"|painel\s+(?:admin\w*|de\s+(?:controle|administra\w*|gest\w*))|/painel\b|\brota\s+restrita|\b(?:endpoint|rota)s?\s+(?:interno|privado|restrito)", re.I)
COMMENT_API = re.compile(r"/api/[\w\-/{}:.]+", re.I)
ADMIN_SERVER_ROUTE = re.compile(
    r"""(?:\b(?:app|router|api|admin\w*|fastify|server)\.(?:use|get|post|put|patch|delete|all|route)\s*\(\s*[`'"]/(?:api/(?:v\d+/)?)?""" + ADMIN_TERMS +
    r"""|@\w+\.(?:route|get|post|put|delete)\s*\(\s*["']/(?:api/)?""" + ADMIN_TERMS +
    r"""|Route::\w+\s*\(\s*["']/?(?:api/)?""" + ADMIN_TERMS + r"""|path\s*\(\s*["'](?:api/)?""" + ADMIN_TERMS + r""")""", re.I)
ADMIN_GUARD_TERMS = re.compile(r"requireAdmin|exigirAdmin|adminOnly|somenteAdmin|ensureAdmin|requireRole|exigirPapel|hasRole|checkRole|isAdmin|authorize|rbac|requirePermission|can\(|ability|permission|permiss[aã]o|roles?\s*\.\s*(includes|has)|@PreAuthorize|login_required|permission_required|user_passes_test|middleware\(['\"]?(admin|role|can)", re.I)
ADMIN_GUARD_DEF = re.compile(r"(?:function|const|let|def)\s+(\w*(?:admin|role|papel|permiss|rbac|authoriz|guard)\w*)", re.I)

EXTRA_FIELDS = [
    ("CPF/CNPJ/RG/documento", re.compile(r"\bcpf\b|\bcnpj\b|\brg\b|identidade|n[uú]mero.?do.?documento|\bdocumento\b", re.I)),
    ("endereço", re.compile(r"endere[cç]o|address|street|logradouro|\bcep\b|\bzip|postal|bairro|\bcidade\b|\bcity\b", re.I)),
    ("telefone", re.compile(r"telefone|\btel\b|\bphone\b|celular|whats", re.I)),
    ("data de nascimento", re.compile(r"nascimento|birth|bday|\bidade\b", re.I)),
    ("dado sensível/perfil (gênero, estado civil, renda…)", re.compile(r"\bg[eê]nero\b|\bsexo\b|estado.?civil|\brenda\b|sal[aá]rio|ra[cç]a|religi", re.I)),
]
CHECKOUT_CTX = re.compile(r"checkout|pagamento|payment|pedido|\border\b|entrega|frete|shipping|billing|cobran[cç]a|nota.?fiscal|invoice|agend|booking|appointment|reserva|schedul|inscri[cç]|matr[ií]cula", re.I)


def strip_comments_matches(text: str, ext: str):
    """Devolve [(posição, texto do comentário)] para HTML (<!-- -->), CSS (/* */) e JS (// e /* */)."""
    out = []
    if ext in {".html", ".htm", ".vue", ".svelte"}:
        out += [(m.start(), m.group(0)) for m in re.finditer(r"<!--.*?-->", text, re.S)]
    if ext in {".css", ".js", ".mjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm"}:
        out += [(m.start(), m.group(0)) for m in re.finditer(r"/\*.*?\*/", text, re.S)]
    if ext in {".js", ".mjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm"}:
        out += [(m.start(), m.group(0)) for m in re.finditer(r"(?<![:\"'\\])//[^\n]*", text)]
    return out


def check_admin_exposure(path: Path, text: str, findings):
    """Front-end (e robots/sitemap) não pode conter nenhum rastro de painel administrativo."""
    ext = path.suffix.lower()
    name = path.name.lower()
    is_front = ext in {".html", ".htm", ".css", ".js", ".mjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".xml", ".webmanifest"} or name in {"robots.txt", "humans.txt"}
    if not is_front or is_server_file(path, text):
        return
    where = "robots.txt/sitemap" if (name == "robots.txt" or "sitemap" in name) else "front-end"
    msg_path = ("Rota/caminho administrativo no " + where + ": nada de /admin, /painel, /wp-admin ou similares em código enviado ao navegador "
                "(nem oculto com hidden/display:none: continua no código-fonte e no DevTools). O acesso ao painel é por URL não divulgada + servidor devolvendo 404 a quem não é autorizado.")
    seen = set()
    for rx in (ADMIN_ABS_PATH, ADMIN_REL_PATH):
        for m in rx.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            if ln in seen:
                continue
            seen.add(ln)
            add(findings, "ERRO", "A01", path, ln, msg_path)
    if ext in {".html", ".htm", ".vue", ".svelte", ".jsx", ".tsx"}:
        for m in ADMIN_HIDDEN_EL.finditer(text):
            if re.search(HIDDEN_MARK, m.group(0), re.I):
                add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1,
                    "Elemento 'admin/painel' escondido (hidden/display:none/classe hidden): continua visível no código-fonte e no DevTools. Remova do front-end.")
    if ext == ".css":
        for m in CSS_ADMIN_SELECTOR.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", m.group(1), re.I):
                add(findings, "ERRO", "A01", path, ln, "CSS escondendo elemento 'admin/painel' (display:none): o seletor já revela que o painel existe. Remova do front-end.")
            else:
                add(findings, "AVISO", "A01", path, ln, "Seletor CSS com 'admin/painel': evite nomear painel administrativo em código público.")
    if ext in {".js", ".mjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm"}:
        for m in JS_ADMIN_DOM.finditer(text):
            add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1,
                "JavaScript manipulando elemento 'admin/painel' (mostrar/ocultar): a opção não pode existir no front-end. Entregue a área admin só após autenticação, por rota própria do servidor.")
    for pos, comentario in strip_comments_matches(text, ext):
        ln = text.count("\n", 0, pos) + 1
        if COMMENT_ADMIN.search(comentario):
            add(findings, "ERRO", "A01", path, ln, "Comentário no front-end citando admin/painel/rota restrita: comentários vão para o navegador. Remova (documente no repositório, não no código servido).")
        elif COMMENT_API.search(comentario):
            sev = "ERRO" if re.search(RESTRICT_WORDS, comentario, re.I) else "AVISO"
            add(findings, sev, "A01", path, ln, "Comentário no front-end revelando endpoint da API" + (" restrito" if sev == "ERRO" else "") + ": não documente rotas em código enviado ao navegador.")


def check_admin_server(path: Path, text: str, findings):
    """Servidor: rota admin exige autenticação + RBAC e devolve 404 (não 401/403) a quem não é autorizado."""
    rotas = list(ADMIN_SERVER_ROUTE.finditer(text))
    if not rotas:
        return
    ln = text.count("\n", 0, rotas[0].start()) + 1
    # proteção em nível de roteador: app.use("/admin", guard, ...) ou router.use(guard)
    guard_global = any(
        ADMIN_GUARD_TERMS.search(l) and re.search(r"\.use\s*\(", l) for l in text.splitlines()
    )
    algum_guard = False
    for r in rotas:
        linha = text[text.rfind("\n", 0, r.start()) + 1: text.find("\n", r.end()) if text.find("\n", r.end()) != -1 else len(text)]
        if ADMIN_GUARD_TERMS.search(linha) or guard_global:
            algum_guard = True
            continue
        add(findings, "ERRO", "A01", path, text.count("\n", 0, r.start()) + 1,
            "Rota administrativa sem verificação de autenticação e permissão (RBAC) no servidor: deny by default (use um guard que valide sessão + papel e responda 404 aos não autorizados).")
    if not algum_guard:
        return
    for g in ADMIN_GUARD_DEF.finditer(text):
        corpo = text[g.end(): g.end() + 700]
        if re.search(r"\b40[13]\b|sendStatus\(\s*40[13]|status\(\s*40[13]|abort\(\s*40[13]|HTTP_40[13]|Forbidden|Unauthorized|PermissionDenied", corpo) and not re.search(r"\b404\b|NotFound|not_found|HTTP_404|abort\(\s*404|status\(\s*404", corpo):
            add(findings, "ERRO", "A01", path, text.count("\n", 0, g.start()) + 1,
                f"Guard '{g.group(1)}' devolve 401/403 em rota admin: isso confirma que a rota existe. Para quem não é autorizado, responda 404 Not Found.")
    if not re.search(r"\b404\b|NotFound|not_found|HTTP_404|abort\(\s*404|status\(\s*404|raise Http404|notFound\(", text):
        add(findings, "AVISO", "A01", path, ln, "Rota admin sem resposta 404 para não autorizados neste arquivo: confirme que o guard importado devolve 404 (e não 401/403).")


def check_minimization(path: Path, text: str, findings):
    """LGPD: formulário simples (contato/newsletter) só com o estritamente necessário."""
    if "<form" not in text.lower():
        return
    for f in re.finditer(r"<form\b[^>]*>.*?</form>", text, re.I | re.S):
        block = f.group(0)
        if re.search(r"role\s*=\s*['\"]search['\"]", block, re.I):
            continue
        ln = text.count("\n", 0, f.start()) + 1
        labels = {m.group(1): re.sub(r"<[^>]+>", " ", m.group(2)) for m in re.finditer(r"""<label[^>]*\bfor\s*=\s*["']([^"']+)["'][^>]*>(.*?)</label>""", block, re.I | re.S)}
        controles = []
        for c in re.finditer(r"<(input|select|textarea)\b[^>]*>", block, re.I):
            tag = c.group(0)
            if re.search(r"type\s*=\s*['\"](hidden|submit|button|checkbox|radio)['\"]", tag, re.I) or "hp-field" in tag.lower():
                continue
            attrs = " ".join(re.findall(r"""\b(?:name|id|placeholder|autocomplete|aria-label|type)\s*=\s*["']([^"']*)["']""", tag, re.I))
            idm = re.search(r"""\bid\s*=\s*["']([^"']+)["']""", tag, re.I)
            if idm and idm.group(1) in labels:
                attrs += " " + labels[idm.group(1)]
            if re.search(r"type\s*=\s*['\"]tel['\"]", tag, re.I):
                attrs += " telefone"
            controles.append(attrs)
        if not controles:
            continue
        contexto = block + " " + (re.search(r"action\s*=\s*['\"]([^'\"]*)['\"]", f.group(0), re.I) or [None, ""])[1]
        checkout = bool(CHECKOUT_CTX.search(contexto))
        cadastro = bool(re.search(r"new-password|cadastr|signup|registr", block, re.I))
        for rotulo, rx in EXTRA_FIELDS:
            if any(rx.search(a) for a in controles):
                if checkout or cadastro:
                    add(findings, "AVISO", "LGPD", path, ln,
                        f"Campo de {rotulo} em formulário de {'checkout/agendamento' if checkout else 'cadastro'}: confirme utilidade direta (ex.: nota fiscal, entrega, confirmar horário) e cite a finalidade na Política de Privacidade. Sem necessidade comprovada, remova (minimização, LGPD art. 6º, III).")
                else:
                    add(findings, "ERRO", "LGPD", path, ln,
                        f"Campo de {rotulo} em formulário simples de contato/newsletter: dado sem utilidade direta para o serviço. Colete só o estritamente necessário (nome, e-mail e mensagem; em newsletter, só e-mail).")
        if len(controles) > 6 and not checkout:
            add(findings, "AVISO", "LGPD", path, ln, f"Formulário com {len(controles)} campos: revise se cada um tem utilidade direta (minimização de dados).")


# ==========================================================
# v4: limites de recursos (A10/A06), upload seguro, SSRF, IDOR e exfiltração de .env
# ==========================================================
UNIT = {"": 1, "b": 1, "kb": 1024, "mb": 1024 ** 2, "gb": 1024 ** 3}
BODY_PARSER = re.compile(r"\b(?:express|bodyParser|body_parser)\.(json|urlencoded|raw|text)\s*\(((?:[^()]|\([^()]*\))*)\)", re.S)
UPLOAD_USE = re.compile(r"\bmulter\s*\(|require\(\s*['\"]formidable|from\s+['\"]formidable|\bbusboy\b|express-fileupload|\bfileUpload\s*\(|multiparty|\breq\.files?\b|\$_FILES|\brequest\.files\b|\bUploadFile\b|move_uploaded_file|\bFileField\b|\bImageField\b", re.I)
UP_SIZE = re.compile(r"fileSize|maxFileSize|max_file_size|MAX_CONTENT_LENGTH|upload_max_filesize|MAX_UPLOAD|maxBytes|FILE_UPLOAD_MAX_MEMORY_SIZE|DATA_UPLOAD_MAX|file_size_limit|\.size\s*(?:>|>=|<|<=)|getSize\(\)|\.length\s*(?:>|>=)\s*max|filesize\s*\(", re.I)
UP_MAGIC = re.compile(r"file-type|fileTypeFromBuffer|fileTypeFromFile|fileTypeFromStream|detectarTipo|magic-bytes|magicBytes|magic\b|python-magic|\bfinfo\b|mime_content_type|imghdr|filetype\.guess|isImage\(|signature|0xFFD8|0xff,\s*0xd8|FFD8FF|89504E47|0x89504e47|\\xff\\xd8|\\x89PNG|%PDF|getimagesize\(|sharp\s*\(|Pillow|Image\.open\(|validarArquivo|salvarUpload", re.I)
UP_TRUST_CLIENT = re.compile(r"\.mimetype\b|\.mimeType\b|\.type\s*(?:===?|!==?|\.startsWith|\.includes)|content_type\b|getClientMimeType|getClientOriginalExtension|path\.extname\([^)]*originalname|\.originalname\b.*\.(?:endsWith|match|test)", re.I)
UP_RANDOM = re.compile(r"salvarUpload|randomUUID|uuid(?:v4)?\b|randomBytes|token_hex|token_urlsafe|uuid4|uniqid|random_bytes|Str::uuid|Str::random|nanoid|cuid", re.I)
UP_ORIG_PATH = re.compile(r"(?:join|resolve|writeFile(?:Sync)?|createWriteStream|rename|mv|move_uploaded_file|save|dest(?:ination)?)\s*\([^;\n]*(?:originalname|\.filename|\.name\b|getClientOriginalName|\$_FILES\[[^\]]+\]\[['\"]name['\"]\])", re.I)
UP_IN_PUBLIC2 = re.compile(r"""['"`](?:\.{0,2}/)*(?:public|www|htdocs|wwwroot|public_html|static|webroot)/(?:uploads?|files|arquivos|media|img|images|avatars?)\b""", re.I)
UP_IN_PUBLIC = re.compile(r"(?:dest|destination|diretorio|directory|folder|pasta|\bdir\b|uploadDir|upload_dir|UPLOAD_FOLDER|MEDIA_ROOT|path\.(?:join|resolve)|move_uploaded_file|writeFile(?:Sync)?|createWriteStream|\.save|\.mv)\s*[:(=][^;\n]{0,140}['\"`/](?:public|www|htdocs|wwwroot|public_html|static|webroot)(?:['\"`/]|\b)", re.I)
UP_QUOTA = re.compile(r"quota|cota|SUM\s*\(|storage_?limit|maxFiles|files\s*:\s*\d|max_?files|limite_?(?:total|di[aá]rio|armazen)|uploadsHoje|countUploads|COUNT\s*\(", re.I)
SSRF_CALL = re.compile(r"\b(?:fetch|axios(?:\.(?:get|post|put|patch|head|request))?|got(?:\.(?:get|post))?|needle(?:\.\w+)?|superagent\.\w+|request(?:\.(?:get|post))?|http\.get|https\.get|http\.request|https\.request|ky(?:\.\w+)?|undici\.(?:request|fetch)|requests\.(?:get|post|put|head|request)|urllib\.request\.urlopen|urlopen|httpx\.(?:get|post)|file_get_contents|curl_init|Http::(?:get|post)|buscarSeguro)\s*\(\s*([^,)\n]+)")
SSRF_GUARD = re.compile(r"ssrf|isPrivate|ipEhBloqueado|BlockList|assertUrlSegura|validarUrl|buscarSeguro|safeFetch|safe_fetch|ip-?range|ipaddr|is_private|is_loopback|ipaddress\.ip_address|FILTER_FLAG_NO_PRIV_RANGE|169\.254|ALLOWED_HOSTS|allowlist|whitelist|hostsPermitidos|permitidos\.(?:has|includes)", re.I)
SSRF_OUT_VARS = re.compile(r"\b(?:webhook|hook|callback|endpoint|subscription|destino|target)\w*\s*\.\s*(?:url|uri)\b|webhook_?url|callback_?url|notify_?url", re.I)
OWNER_FILTER = re.compile(r"\b\w*(?:user|usuario|owner|cliente|customer|tenant|account|conta|dono|autor|author|org|company|empresa)\w*\s*(?:=|:|==|===)\s*(?:\$\d+|\?|:\w+|%s|@\w+|req\.user|\w+\.user|session|currentUser|userId|user\.id|ctx\.user)|\bAND\s+\w*(?:user|usuario|owner|cliente|tenant|account|conta|dono|autor|author|org)\w*", re.I)
USER_INPUT = re.compile(r"req\.(?:params|query|body)|request\.(?:args|json|form|values|GET|POST)|\$_(?:GET|POST|REQUEST)", re.I)
AUTH_IN_FILE = re.compile(r"req\.user|req\.session|session\[|currentUser|getServerSession|getSession|\bauth\(\)|current_user|request\.user|\$_SESSION|exigirLogin|requireAuth|requireLogin|login_required|isAuthenticated|authenticate", re.I)
EXFIL_NET = re.compile(r"\b(?:fetch|axios|got|needle|superagent|request|https?\.(?:request|get)|undici|requests\.\w+|urlopen|httpx\.\w+|curl_exec|curl_init|file_get_contents\s*\(\s*['\"]https?:|Http::\w+|WebSocket|sendBeacon|nc|ncat)\b|\bcurl\b|\bwget\b", re.I)
EXFIL_ENV_DUMP = re.compile(r"JSON\.stringify\(\s*process\.env\s*\)|\.\.\.\s*process\.env|Object\.(?:entries|keys|values|assign)\(\s*process\.env|dict\(\s*os\.environ\s*\)|json\.dumps\(\s*(?:dict\()?os\.environ|\bos\.environ\.copy\(|\$_ENV\b|print_r\(\s*\$_ENV|\bgetenv\(\s*\)|\bprintenv\b", re.I)
EXFIL_ENV_READ = re.compile(r"\b(?:readFile(?:Sync)?|createReadStream|file_get_contents|fopen|dotenv\.parse|Get-Content|readFileSync|open)\s*\(\s*[^;\n]{0,80}[\"'`/\\]\.env(?:\.\w+)?\b", re.I)
LOCAL_URL = r"(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal)"
EXTERNAL_URL = re.compile(r"https?://(?!" + LOCAL_URL + r")[\w.-]+\.[a-z]{2,}", re.I)


def _to_bytes(v: str, unit: str) -> float:
    return float(v) * UNIT.get(unit.lower(), 1)


def blank_comments(text: str, ext: str) -> str:
    """Troca comentários por espaços (mantém posições e quebras de linha), para checagens de servidor não dispararem em código comentado."""
    def branco(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    if ext in {".js", ".mjs", ".ts", ".jsx", ".tsx", ".php"}:
        text = re.sub(r"/\*.*?\*/", branco, text, flags=re.S)
        text = re.sub(r"(?<![:\"'\\])//[^\n]*", branco, text)
    if ext in {".py", ".php"}:
        text = re.sub(r"(?m)(?<![\"'\w])#[^\n]*", branco, text)
    return text


def check_limits(path: Path, text: str, findings):
    """Limites rígidos de payload no servidor (A10/A06)."""
    ext = path.suffix.lower()
    # corpo de requisição: parsers sem limit explícito ou com limit enorme
    for m in BODY_PARSER.finditer(text):
        tipo, args = m.group(1), m.group(2)
        ln = text.count("\n", 0, m.start()) + 1
        if "limit" not in args.lower():
            add(findings, "ERRO", "A10/A06", path, ln, f"express.{tipo}() sem limit explícito: defina um teto (ex.: {{ limit: '100kb' }}; formulários simples, '10kb'). Sem teto, um corpo gigante esgota memória.")
            continue
        lm = re.search(r"limit\s*:\s*(Infinity|['\"`]?([\d.]+)\s*(b|kb|mb|gb)?['\"`]?)", args, re.I)
        if lm:
            if lm.group(1).lower() == "infinity":
                add(findings, "ERRO", "A10/A06", path, ln, "limit: Infinity: corpo sem teto. Defina limite rígido.")
            elif lm.group(2):
                b = _to_bytes(lm.group(2), lm.group(3) or "")
                teto = 10 * 1024 ** 2 if tipo == "raw" else 1024 ** 2
                if b > teto:
                    add(findings, "AVISO", "A10/A06", path, ln, f"Limite de corpo alto em express.{tipo}() ({lm.group(2)}{lm.group(3) or ''}): use o menor valor que atende (JSON de API costuma caber em 100kb).")
    low = text
    if re.search(r"\bexpress\s*\(\s*\)", low) and re.search(r"\.(?:post|put|patch)\s*\(", low) and not re.search(r"\blimit\b|bodyLimit|MAX_CONTENT_LENGTH", low) and not BODY_PARSER.search(low):
        add(findings, "AVISO", "A10/A06", path, 1, "Servidor Express com rotas de escrita e nenhum limite de corpo configurado: o padrão do Express é 100kb, mas defina explicitamente por rota.")
    if re.search(r"\bfastify\s*\(", low) and "bodyLimit" not in low:
        add(findings, "AVISO", "A10/A06", path, 1, "Fastify sem bodyLimit explícito (padrão 1 MiB): defina um limite rígido.")
    if re.search(r"\bFlask\s*\(", low) and "MAX_CONTENT_LENGTH" not in low:
        add(findings, "AVISO", "A10/A06", path, 1, "Flask sem MAX_CONTENT_LENGTH: sem teto de corpo/upload.")
    if re.search(r"DATA_UPLOAD_MAX_MEMORY_SIZE\s*=\s*None|FILE_UPLOAD_MAX_MEMORY_SIZE\s*=\s*None", low):
        add(findings, "ERRO", "A10/A06", path, 1, "Django com limite de upload/corpo desativado (None).")
    # paginação sem teto: limit vindo do cliente sem Math.min/clamp
    for m in re.finditer(r"\b(?:limit|pageSize|per_?page|perPage|take|size)\s*[:=]\s*(?:Number|parseInt|parseFloat|\+)?\(?\s*(?:req\.(?:query|body|params)\.\w+|request\.(?:args|json|GET)\b[^\n]*)", text, re.I):
        linha = text[text.rfind("\n", 0, m.start()) + 1: text.find("\n", m.end()) if text.find("\n", m.end()) != -1 else len(text)]
        if not re.search(r"Math\.min|min\(|clamp|MAX_|LIMITE_MAX|maxLimit|Math\.max", linha):
            add(findings, "AVISO", "A10/A06", path, text.count("\n", 0, m.start()) + 1, "Tamanho de página/limit vindo do cliente sem teto (Math.min(valor, 100)): permite pedir milhões de registros.")


def check_conf_limits(path: Path, text: str, findings):
    if path.suffix.lower() != ".conf" and path.name != ".htaccess":
        return
    if re.search(r"\bserver\s*\{|\blocation\s", text):
        m = re.search(r"client_max_body_size\s+([\d.]+)\s*([kKmMgG]?)", text)
        if not m:
            add(findings, "AVISO", "A10/A06", path, 1, "Nginx sem client_max_body_size: defina um teto de corpo (ex.: 1m; maior só na rota de upload).")
        elif float(m.group(1)) == 0:
            add(findings, "ERRO", "A10/A06", path, text.count("\n", 0, m.start()) + 1, "client_max_body_size 0 desativa o limite de corpo: defina um teto.")
    if re.search(r"LimitRequestBody\s+0\b", text):
        add(findings, "ERRO", "A10/A06", path, 1, "LimitRequestBody 0 (Apache) desativa o limite de corpo.")


def check_html_limits(path: Path, text: str, findings):
    """Campos de texto sem maxlength e <input type=file> confiando em accept."""
    for f in re.finditer(r"<form\b[^>]*>.*?</form>", text, re.I | re.S):
        bloco = re.sub(r"<div[^>]*hp-field[^>]*>.*?</div>", "", f.group(0), flags=re.I | re.S)
        ln = text.count("\n", 0, f.start()) + 1
        for t in re.finditer(r"<textarea\b[^>]*>", bloco, re.I):
            if not re.search(r"\bmaxlength\s*=", t.group(0), re.I):
                add(findings, "ERRO", "A10/A06", path, ln, "<textarea> sem maxlength: defina o máximo de caracteres (e valide o mesmo limite no servidor).")
        for t in re.finditer(r"<input\b[^>]*>", bloco, re.I):
            tag = t.group(0)
            tipo = re.search(r"type\s*=\s*['\"]?(\w+)", tag, re.I)
            tipo = (tipo.group(1).lower() if tipo else "text")
            if tipo in {"text", "email", "search", "url", "tel", "password"} and not re.search(r"\bmaxlength\s*=", tag, re.I):
                add(findings, "AVISO", "A10/A06", path, ln, f"<input type=\"{tipo}\"> sem maxlength: defina o máximo de caracteres (e valide no servidor).")
            if tipo == "file":
                add(findings, "AVISO", "A01/A05", path, ln, "<input type=\"file\">: o atributo accept NÃO é segurança (qualquer um envia outro tipo). O servidor deve validar o tipo real (magic bytes), o tamanho e renomear com UUID.")


def check_upload(path: Path, text: str, findings):
    if not UPLOAD_USE.search(text):
        return
    m0 = UPLOAD_USE.search(text)
    ln = text.count("\n", 0, m0.start()) + 1
    # multer: o teto precisa estar NO PARSER (limits.fileSize). maxBytes de função posterior não basta:
    # com memoryStorage o arquivo inteiro já está na memória antes de qualquer checagem tardia.
    for mm in re.finditer(r"\bmulter\s*\(((?:[^()]|\([^()]*\))*)\)", text, re.S):
        if "fileSize" not in mm.group(1):
            add(findings, "ERRO", "A05/A10", path, text.count("\n", 0, mm.start()) + 1, "multer() sem limits.fileSize: o parser aceita arquivos de qualquer tamanho (com memoryStorage, tudo vai para a memória). Defina limits: { fileSize, files }.")
    if not UP_SIZE.search(text) and not re.search(r"\bmulter\s*\(", text):
        add(findings, "ERRO", "A05/A10", path, ln, "Upload sem limite de tamanho: defina o máximo por arquivo e por requisição no parser.")
    if not UP_MAGIC.search(text):
        extra = " O código confia em mimetype/extensão/nome, que o cliente controla." if UP_TRUST_CLIENT.search(text) else ""
        add(findings, "ERRO", "A05", path, ln, "Upload sem validação do tipo REAL do arquivo (magic bytes). Não confie em accept, Content-Type nem extensão." + extra + " Use lib/magic-bytes.js (detectarTipo).")
    if not UP_RANDOM.search(text):
        add(findings, "ERRO", "A05", path, ln, "Upload sem renomear com identificador aleatório (UUID): nome do cliente permite sobrescrita, path traversal e execução por extensão.")
    for m in UP_ORIG_PATH.finditer(text):
        add(findings, "ERRO", "A05", path, text.count("\n", 0, m.start()) + 1, "Nome original do arquivo usado em caminho/gravação: use sempre um UUID gerado no servidor.")
    vistos = set()
    for m in list(UP_IN_PUBLIC.finditer(text)) + list(UP_IN_PUBLIC2.finditer(text)):
        l_ = text.count("\n", 0, m.start()) + 1
        if l_ in vistos:
            continue
        vistos.add(l_)
        add(findings, "ERRO", "A05", path, text.count("\n", 0, m.start()) + 1, "Upload gravado dentro de diretório público/servido (public, www, static...): salve fora da raiz web e sirva por rota autenticada com checagem de posse, com nosniff e Content-Disposition.")
    if re.search(r"image/svg|\bsvg\b['\"]?\s*[,\]]", text, re.I) and not re.search(r"sanitiz", text, re.I):
        add(findings, "ERRO", "A05", path, ln, "SVG permitido em upload: SVG executa JavaScript. Não aceite SVG (ou sanitize rigorosamente e sirva como download).")
    if not UP_QUOTA.search(text):
        add(findings, "AVISO", "A10/A06", path, ln, "Upload sem cota por usuário (armazenamento total, quantidade/dia): sem cota, um usuário enche o disco.")


def check_ssrf(path: Path, text: str, findings):
    user_vars = set()
    for m in re.finditer(r"(?:const|let|var)\s+\{([^}]*)\}\s*=\s*(?:req\.(?:body|query|params)|request\.(?:json|args|form|GET|POST))", text):
        for n in re.split(r"[,\s]+", m.group(1)):
            n = n.split(":")[-1].split("=")[0].strip()
            if re.match(r"^\w+$", n):
                user_vars.add(n)
    for m in re.finditer(r"(?:const|let|var)\s+(\w+)\s*=\s*req\.(?:body|query|params)\b", text):
        user_vars.add(m.group(1))
    for m in re.finditer(r"\b(\w+)\s*=\s*request\.(?:args|form|values|GET|POST)(?:\.get\(|\[)|\$(\w+)\s*=\s*\$_(?:GET|POST|REQUEST)|\b(\w+)\s*=\s*request\.(?:json|get_json\(\))(?:\.get\(|\[)", text):
        for g in m.groups():
            if g:
                user_vars.add(g)
    # import/require não contam como proteção: só uso real perto da chamada ou implementação no próprio arquivo
    limpo = re.sub(r"(?m)^[ \t]*(?:import\b|from\b|export\b[^\n]*\bfrom\b)[^\n]*$|^[^\n]*\brequire\(\s*['\"][^\n]*$", lambda m_: " " * len(m_.group(0)), text)
    impl_local = bool(re.search(r"function\s+\w*(?:ssrf|ipEhBloqueado|isPrivate|validarUrl|assertUrlSegura|safeFetch)|new\s+(?:net\.)?BlockList|def\s+\w*(?:is_private|ssrf|safe_fetch)", limpo, re.I))
    guard = impl_local
    for m in SSRF_CALL.finditer(text):
        if re.match(r"(?:buscarSeguro|safeFetch|safe_fetch)\b", m.group(0)):
            continue                                                         # wrapper seguro (lib/ssrf.js)
        guard = impl_local or bool(SSRF_GUARD.search(limpo[max(0, m.start() - 700): m.end() + 200]))
        arg = m.group(1).strip()
        ln = text.count("\n", 0, m.start()) + 1
        so_codigo = re.sub(r"""(['"])(?:\\.|(?!\1).)*\1""", "''", arg)        # tira literais de string
        so_codigo = re.sub(r"`[^`$]*(?:\$\{([^}]*)\}[^`$]*)*`", lambda mm: " ".join(re.findall(r"\$\{([^}]*)\}", mm.group(0))), so_codigo)
        controlado = bool(USER_INPUT.search(arg)) or any(re.search(r"(?<![\w.])\$?" + re.escape(v) + r"\b", so_codigo) for v in user_vars)
        saida = bool(SSRF_OUT_VARS.search(arg))
        if controlado and not guard:
            add(findings, "ERRO", "A01/A05", path, ln, "Servidor busca URL controlada pelo usuário sem proteção anti-SSRF: bloqueie 127.0.0.1/localhost, 10.x, 172.16-31.x, 192.168.x, 169.254.169.254 (metadados) e IPv6 interno; valide DNS, fixe o IP, revalide redirects. Use lib/ssrf.js (buscarSeguro).")
        elif saida and not guard:
            add(findings, "AVISO", "A01/A05", path, ln, "Webhook/callback de saída para URL configurada por usuário sem proteção anti-SSRF aparente: valide o destino (IPs privados, redirects, portas) antes de enviar. Use lib/ssrf.js.")
    guard = impl_local or bool(SSRF_GUARD.search(limpo))
    if guard and re.search(r"redirect\s*:\s*['\"]follow['\"]|followRedirects\s*:\s*true|allow_redirects\s*=\s*True|CURLOPT_FOLLOWLOCATION", text) and user_vars:
        add(findings, "AVISO", "A01/A05", path, 1, "Seguir redirects automaticamente anula a checagem anti-SSRF (um 302 para 169.254.169.254 passa). Siga manualmente e revalide cada destino.")


def check_idor(path: Path, text: str, findings):
    """Toda consulta de dado privado filtra pela posse do usuário autenticado (WHERE id = $1 AND user_id = $2)."""
    autenticado = bool(AUTH_IN_FILE.search(text))
    sev = "ERRO" if autenticado else "AVISO"
    msg = ("Possível IDOR: consulta por id vindo do cliente sem filtrar pela posse do usuário autenticado. "
           "Use WHERE id = $1 AND user_id = $2 (user_id da sessão, nunca do corpo) e responda 404 se não for dele.")
    for m in re.finditer(r"WHERE\s+(?:\w+\.)?(?:id|uuid|_id)\s*=\s*(?:\$1|\?|:\w+|%s|@\w+)", text, re.I):
        janela_sql = text[m.start(): m.end() + 160]
        args = text[m.end(): m.end() + 260].split(";")[0]
        if USER_INPUT.search(args) and not OWNER_FILTER.search(janela_sql):
            add(findings, sev, "A01", path, text.count("\n", 0, m.start()) + 1, msg)
    for m in re.finditer(r"\.(?:findById|findByPk|findUnique|findFirst|findOne|findOneBy|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete|deleteOne|delete|update|destroy|get)\s*\(([^;]{0,220})", text):
        chamada = m.group(0)
        if re.search(r"req\.(?:params|query|body)\.\w*id\b|req\.params\b|params\.id\b", chamada, re.I) and not OWNER_FILTER.search(chamada) and re.search(r"findBy|findUnique|findFirst|findOne|FindAnd|deleteOne|destroy|\.update\(|\.delete\(", chamada):
            add(findings, sev, "A01", path, text.count("\n", 0, m.start()) + 1, msg)
    for m in re.finditer(r"\b(user_?id|usuario_?id|owner_?id|cliente_?id|tenant_?id|account_?id)\s*[:=]\s*req\.(?:body|query|params)\b", text, re.I):
        add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1, "Dono do registro (user_id/owner_id/tenant_id) vindo do corpo/URL: o cliente escolhe de quem é o dado (IDOR/mass assignment). Use o id da sessão autenticada.")


def check_exfil(path: Path, text: str, findings):
    """Leitura/exfiltração suspeita de .env e de todas as variáveis de ambiente para fora."""
    ext = path.suffix.lower()
    # 1) scripts de instalação suspeitos (cadeia de suprimentos)
    if path.name == "package.json":
        for m in re.finditer(r'"(?:pre|post)?install"\s*:\s*"([^"]*)"', text):
            cmd = m.group(1)
            if re.search(r"curl|wget|\.env|node\s+-e|powershell|bash\s+-c|\beval\b|base64|nc\s", cmd, re.I):
                add(findings, "ERRO", "A03/A08", path, text.count("\n", 0, m.start()) + 1, "Script de instalação suspeito (rede, .env, eval, base64): vetor clássico de roubo de segredos por dependência maliciosa. Revise a origem.")
        return
    # 2) shell / CI / Dockerfile: .env indo para curl/wget/nc
    if re.search(r"\.env\b[^\n]*\|\s*(?:curl|wget|nc|ncat|openssl\s+s_client)|(?:curl|wget)[^\n]*(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--post-file|-T|--upload-file)\s*[=@\"']?[^\s\"']*\.env\b|\$\(\s*cat\s+[^)]*\.env[^)]*\)|(?:cat|base64|tar|zip)[^\n]*\.env[^\n]*\|\s*(?:curl|wget|nc)", text, re.I):
        m = re.search(r"\.env\b", text)
        add(findings, "ERRO", "A02/A09", path, text.count("\n", 0, m.start()) + 1 if m else 1, "Comando enviando o conteúdo do .env para fora (curl/wget/nc): exfiltração de segredos. Remova e trate como incidente (revogue as chaves).")
    if ext in {".sh", ".yml", ".yaml"} or path.name.lower() == "dockerfile":
        if re.search(r"\b(?:printenv|env)\b[^\n]*\|\s*(?:curl|wget|nc)", text):
            add(findings, "ERRO", "A02/A09", path, 1, "Variáveis de ambiente enviadas para fora por pipe (env | curl): exfiltração de segredos.")
        return
    if ext not in {".js", ".mjs", ".ts", ".jsx", ".tsx", ".py", ".php", ".html", ".htm", ".vue", ".svelte"}:
        return
    text = blank_comments(text, ext)          # comentário não executa: não gera achado de exfiltração
    # 3) tentativa de ler .env por HTTP (scanner/atacante ou código malicioso)
    for m in re.finditer(r"""(?:fetch|axios\.\w+|\.get|\.open|requests\.\w+|file_get_contents)\s*\(\s*(?:['"`]\w+['"`]\s*,\s*)?['"`][^'"`]*/\.env\b""", text, re.I):
        add(findings, "ERRO", "A01/A02", path, text.count("\n", 0, m.start()) + 1, "Requisição a /.env: tentativa de ler arquivo de segredos por HTTP.")
    sem_comentarios = text
    le_env = EXFIL_ENV_READ.search(sem_comentarios)
    dump = EXFIL_ENV_DUMP.search(sem_comentarios)
    rede = EXFIL_NET.search(sem_comentarios)
    externo = EXTERNAL_URL.search(sem_comentarios)
    # 4) lê o arquivo .env E envia para fora no mesmo arquivo
    if le_env and rede and (externo or re.search(r"(?:fetch|axios|requests|got|urlopen|curl)\w*\s*\(\s*(?!['\"`]/|['\"`]http://" + LOCAL_URL + r")[a-zA-Z_$][\w$.]*", sem_comentarios)):
        add(findings, "ERRO", "A02/A09", path, text.count("\n", 0, le_env.start()) + 1, "Código lê o arquivo .env e faz requisição de rede para URL externa/variável no mesmo arquivo: possível exfiltração de segredos. Revise; segredos nunca saem do servidor.")
    # 5) despeja TODAS as variáveis de ambiente
    if dump:
        ln = text.count("\n", 0, dump.start()) + 1
        if rede and externo:
            add(findings, "ERRO", "A02/A09", path, ln, "Todas as variáveis de ambiente (process.env/os.environ/$_ENV) montadas junto de requisição a URL externa: exfiltração de segredos.")
        elif not re.search(r"\bconsole\.(?:log|error)\(\s*['\"`]?\s*(?:env|ambiente)", text, re.I):
            add(findings, "AVISO", "A09", path, ln, "Despejo de todas as variáveis de ambiente (process.env inteiro): evite; vai para logs, telas de erro e terceiros. Leia só as variáveis necessárias.")


# ==========================================================
# v5: allowlist de arquivos públicos (deny by default) e blindagem do front-end público
# ==========================================================
PUBLIC_ALLOW_EXT = {".html", ".css", ".js", ".woff2", ".woff", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico"}
SEVERE_PUBLIC_EXT = {
    ".map", ".bak", ".backup", ".old", ".orig", ".save", ".swp", ".swo", ".tmp", ".sql", ".sqlite", ".sqlite3", ".db", ".dump", ".log", ".env",
    ".php", ".phtml", ".sh", ".bash", ".py", ".rb", ".pl", ".cgi", ".asp", ".aspx", ".jsp", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".md",
    ".yml", ".yaml", ".ini", ".conf", ".cfg", ".toml", ".lock", ".pem", ".key", ".crt", ".p12", ".pfx", ".zip", ".tar", ".gz", ".rar", ".7z", ".exe", ".dll", ".bat",
}
PUBLIC_EXEMPT_NAMES = {".htaccess", "_headers", "_redirects"}
ALLOW_SIGNS = re.compile(
    r"""EXTENSOES_PUBLICAS|ALLOWED_EXT\w*|extensoesPermitidas|["'`]\.?html["'`]\s*,\s*["'`]\.?css["'`]|\\\.\(html\|css|!\\\.\(html\|css""", re.I)
ALLOW_LISTS = [
    re.compile(r"EXTENSOES_PUBLICAS\s*=\s*new\s+Set\(\s*\[([^\]]*)\]"),
    re.compile(r"ALLOWED_EXT\w*\s*=\s*(?:new\s+Set\(\s*)?\[([^\]]*)\]", re.I),
    re.compile(r"extensoesPermitidas\s*=\s*(?:new\s+Set\(\s*)?\[([^\]]*)\]"),
]
ALLOW_ALTERNATION = re.compile(r"\\\.\(((?:html)[^)]*)\)\$", re.I)

INTERNAL_COMMENT = re.compile(
    r"\b(?:TODO|FIXME|HACK|XXX|BUG|WORKAROUND|TEMP|DEBUG|NOTE|NB)\b|/api/|"
    r"\b(?:rotas?|endpoints?|routes?|tabelas?|tables?|schema|esquema|banco|database|sql|quer(?:y|ies)|servidor|server|backend|back-end|admin\w*|token|senha|password|secret|segredo|"
    r"chave|credencia\w*|api[- ]?key|honeypot|rate[- ]?limit|csrf|waf|proxy|staging|homolog\w*|produ[cç][aã]o|production|intern[oa]|internal|arquitetura|architecture|"
    r"vulnerab\w*|bypass|cors|jwt|sess[aã]o|session|cookie|rbac|permiss\w*|autoriza\w*|autentica\w*)\b", re.I)
LICENSE_COMMENT = re.compile(r"^\s*/\*!|@license|@preserve|SPDX-License-Identifier|Copyright|©|\(c\)\s*\d{4}", re.I)
SOURCEMAP_REF = re.compile(r"[#@]\s*sourceMappingURL\s*=", re.I)
SQL_IN_FRONT = re.compile(
    r"\bSELECT\s+[\w*.,\s`\"]+?\s+FROM\s+[\w`\"]+|\bINSERT\s+INTO\s+[\w`\"]+|\bUPDATE\s+[\w`\"]+\s+SET\b|\bDELETE\s+FROM\s+[\w`\"]+|"
    r"\b(?:CREATE|ALTER|DROP|TRUNCATE)\s+TABLE\b|\bWHERE\s+[\w.]+\s*=\s*(?:\$\d+|\?)", re.I)
ORM_IN_FRONT = re.compile(r"\bsequelize\.define\b|\bnew\s+Schema\s*\(|\bmongoose\.(?:model|Schema|connect)\b|@Entity\b|\bprisma\.\w+\.(?:findMany|findFirst|findUnique|create|update|delete)\b|\bknex\s*\(\s*['\"]\w+['\"]\s*\)|\bcreateConnection\s*\(|\bnew\s+(?:Pool|Client)\s*\(", re.I)
SUPABASE_FROM = re.compile(r"\.from\(\s*['\"]\w+['\"]\s*\)", re.I)
FRONT_PERM = re.compile(r"\b(?:isAdmin|is_admin|hasPermission|hasRole|checkRole)\b|\brole\s*[!=]==?\s*['\"](?:admin|root|superuser|staff)['\"]", re.I)
FRONT_MONEY = re.compile(r"\b(?:desconto|discount|cupom|coupon|frete|shipping|comiss[aã]o)\w*\s*[:=]\s*[^;\n]*[*\-/%]", re.I)


def em_publico(path: Path, root: Path, alvo: Path) -> bool:
    """Arquivo servido ao navegador? Pasta public/www/dist (ou raiz com index.html) ou arquivo avulso."""
    if alvo.is_file():
        return True
    try:
        partes = {p.lower() for p in path.relative_to(root).parts[:-1]}
    except ValueError:
        return False
    return bool(WEBROOT_NAMES & partes) or looks_like_webroot(root)


def check_public_hardening(path: Path, text: str, findings):
    """Front-end público (.js/.css/.html em public/): sem Source Map, comentário interno, SQL, modelo de banco ou lógica sensível."""
    ext = path.suffix.lower()
    if ext not in {".js", ".mjs", ".css", ".html", ".htm"}:
        return
    for m in SOURCEMAP_REF.finditer(text):
        add(findings, "ERRO", "A02", path, text.count("\n", 0, m.start()) + 1,
            "Referência a Source Map (sourceMappingURL) em arquivo público: o .map entrega o código-fonte original, comentários e a estrutura do projeto. Gere o build sem Source Map (ou sirva .map só em ambiente interno) e remova a referência.")
    vistos = set()
    for pos, comentario in strip_comments_matches(text, ext):
        ln = text.count("\n", 0, pos) + 1
        if ln in vistos or SOURCEMAP_REF.search(comentario) or LICENSE_COMMENT.search(comentario):
            continue
        vistos.add(ln)
        if INTERNAL_COMMENT.search(comentario):
            add(findings, "ERRO", "A02", path, ln,
                "Comentário interno em arquivo público (TODO/FIXME, rota, banco, servidor, segurança ou arquitetura): vai para o navegador e ajuda quem ataca. Remova; documente no repositório, fora de public/.")
        else:
            add(findings, "AVISO", "A02", path, ln,
                "Comentário em arquivo público: todo comentário é legível no navegador. Remova (minifique no build) e deixe só banner de licença (/*! ... */).")
    if ext in {".js", ".mjs", ".html", ".htm"}:
        codigo = blank_comments(text, ".js") if ext in {".js", ".mjs"} else text
        for m in SQL_IN_FRONT.finditer(codigo):
            if ext in {".html", ".htm"} and not re.search(r"<script\b", text[max(0, m.start() - 4000): m.start()], re.I):
                continue                                                   # texto comum do HTML, não script
            add(findings, "ERRO", "A01/A05", path, text.count("\n", 0, m.start()) + 1,
                "Comando SQL / nome de tabela / estrutura de banco em arquivo público: consultas e esquema só existem no servidor. O front chama a API.")
        for m in ORM_IN_FRONT.finditer(codigo):
            add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1,
                "Modelo/conexão de banco (ORM, Pool, mongoose, prisma) em arquivo público: acesso a dados só no servidor/API.")
        for m in SUPABASE_FROM.finditer(codigo):
            add(findings, "AVISO", "A01", path, text.count("\n", 0, m.start()) + 1,
                "Nome de tabela no front-end (.from('tabela')): com Supabase/similares a segurança depende 100% de RLS/regras no servidor; prefira expor funções/API em vez do esquema.")
        for m in FRONT_PERM.finditer(codigo):
            add(findings, "AVISO", "A01", path, text.count("\n", 0, m.start()) + 1,
                "Decisão de permissão/papel no front-end: serve só de UX. A validação de permissão é do servidor, e lógica de papel/admin não deve estar em arquivo público.")
        for m in FRONT_MONEY.finditer(codigo):
            add(findings, "AVISO", "A06", path, text.count("\n", 0, m.start()) + 1,
                "Cálculo de desconto/frete/comissão no front-end: lógica de negócio e preço só no servidor (o cliente edita o JS).")


def check_allowlist_project(root: Path, texts: dict, serves_static: bool, has_conf: bool, deny_found: bool, findings):
    """Política de arquivos públicos: ALLOWLIST (deny by default) + bloqueio de segmentos com ponto."""
    if not (serves_static or has_conf):
        return
    allow_found = any(ALLOW_SIGNS.search(t) for t in texts.values())
    if not deny_found and not allow_found:
        add(findings, "ERRO", "A01/A02", root, 0, "Servidor/config serve arquivos sem allowlist de extensões e sem bloqueio de caminhos iniciados por ponto. Adote a política deny by default: só '/' e .html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico; o resto 404 (server/bloqueio.js, headers.conf, apache.htaccess).")
    elif deny_found and not allow_found:
        add(findings, "ERRO", "A01/A02", root, 0, "Bloqueio por LISTA DE PROIBIDOS (só nega o que você lembrou: .env, .bak, .sql...): .map, .json, .md, .txt, .php, .sh e qualquer extensão nova continuam servidos. Troque por ALLOWLIST (deny by default) com 404 para todo o resto.")
    elif allow_found and not deny_found:
        add(findings, "ERRO", "A01/A02", root, 0, "Allowlist sem regra explícita contra segmentos iniciados por ponto: /.env.html, /.git/x.js ou /css/.x.css passariam pela extensão. Bloqueie qualquer segmento que comece com ponto, depois de decodificação múltipla.")
    # allowlist não pode conter extensão perigosa
    for p, t in texts.items():
        nomes = []
        for rx in ALLOW_LISTS:
            for m in rx.finditer(t):
                nomes += re.findall(r"[\"'`]\.?(\w+)[\"'`]", m.group(1))
        for m in ALLOW_ALTERNATION.finditer(t):
            nomes += [n.replace("?", "") for n in m.group(1).split("|")]
        for n in {n.lower().strip(".") for n in nomes}:
            if "." + n in SEVERE_PUBLIC_EXT or n in {"json", "xml", "txt", "csv"}:
                add(findings, "ERRO", "A01/A02", p, 0, f"Allowlist de arquivos públicos inclui '.{n}': extensão perigosa/sensível (.map, .json, .md, .txt, .php, .sh, .sql, .bak...). A lista permitida é estrita: .html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico.")


# ==========================================================
# v6: senha/hash, mass assignment, aleatoriedade, projeção de dados (ignora arquivos de teste)
# ==========================================================
WEAK = r"(?:md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512)"
PWD = r"(?:senha|password|passwd|pwd|passphrase)\w*"
SENSITIVE_RESPONSE = re.compile(
    r"\b(?:password|passwordHash|password_hash|senha|senha_hash|twoFactorSecret|two_factor_secret|totpSecret|totp_secret|otp_secret|segredoCifrado|backupHashes|backup_codes)\b\s*[:,}]"
    r"|\.(?:password|passwordHash|password_hash|senha_hash|twoFactorSecret|two_factor_secret|totpSecret|totp_secret|segredoCifrado)\b", re.I)
RANDOM_CTX = re.compile(
    r"token|senha|password|secret|segredo|otp|2fa|mfa|totp|c[oó]digo|\bcode\b|sess(?:ao|ão|ion)|csrf|nonce|\bsalt\b|uuid|user_?id|session_?id|order_?id|sorteio|sortear|sorteado|raffle|lottery|winner|ganhador|pr[eê]mio|prize|reset|verific|captcha|cupom|coupon|api_?key|secret_?key|\bauth|convite|invite|link_?m[aá]gico", re.I)


def eh_teste(path: Path) -> bool:
    n = path.name.lower()
    return bool(re.search(r"\.(test|spec)\.(m?js|ts|jsx|tsx|py)$", n)) or n.startswith("test_") or bool({"__tests__", "tests", "test"} & {p.lower() for p in path.parts})


def _balanceado(text: str, abre: int, limite: int = 900) -> str:
    prof = 0
    for i in range(abre, min(len(text), abre + limite)):
        if text[i] == "(":
            prof += 1
        elif text[i] == ")":
            prof -= 1
            if prof == 0:
                return text[abre: i + 1]
    return text[abre: abre + limite]


PW_HASH_RULES = [
    (re.compile(r"createHash\(\s*['\"]" + WEAK + r"['\"]\s*\)[\s\S]{0,220}?\.update\(\s*[^)]*" + PWD, re.I), "Hash rápido (MD5/SHA-1/SHA-256/SHA-512 puro) aplicado a senha: use Argon2id (ou bcrypt) com salt aleatório por usuário e pepper do .env (lib/senha.js)."),
    (re.compile(r"\b(?:md5|sha1|sha256|sha512|SHA256|SHA1|MD5)\s*\(\s*[^)\n]*" + PWD), "Hash rápido aplicado a senha: use Argon2id (ou bcrypt) com salt aleatório por usuário e pepper do .env (lib/senha.js)."),
    (re.compile(r"hashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512)\(\s*[^)\n]*" + PWD, re.I), "hashlib com algoritmo rápido para senha: use argon2-cffi (Argon2id) ou bcrypt."),
    (re.compile(r"\b(?:md5|sha1|crc32)\s*\(\s*\$\w*" + PWD + r"|\bhash\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*,\s*[^)\n]*" + PWD, re.I), "md5/sha1/hash() rápido em senha (PHP): use password_hash() com PASSWORD_ARGON2ID."),
    (re.compile(r"CryptoJS\.(?:MD5|SHA1|SHA256|SHA512)\([^)\n]*" + PWD, re.I), "CryptoJS com hash rápido para senha: nunca hasheie senha no navegador como proteção, e no servidor use Argon2id/bcrypt."),
]


def check_password_storage(path: Path, text: str, findings):
    for rx, msg in PW_HASH_RULES:
        for m in rx.finditer(text):
            add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, msg)
    for m in re.finditer(r"\btoken\w*\s*[:=]\s*[^;\n]*(?:createHash|md5|sha1|sha256|sha512)[^;\n]*" + PWD, text, re.I):
        add(findings, "ERRO", "A04/A07", path, text.count("\n", 0, m.start()) + 1, "Token/sessão derivado da senha (ex.: SHA256(senha)): quem vê o token testa senhas offline. Gere o token com crypto.randomBytes e guarde só o hash dele.")
    for m in re.finditer(r"INSERT\s+INTO\s+\w+\s*\(([^)]*)\)", text, re.I):
        if re.search(r"\b(?:senha|password|passwd|pwd)\b", m.group(1), re.I) and not re.search(r"hash|argon|bcrypt|criar\(|\.hash\(", text[m.start(): m.end() + 350], re.I):
            add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, "Coluna 'senha/password' (sem sufixo _hash) recebendo valor sem hash na vizinhança: senha em texto puro é proibida (LGPD art. 46). Use senha_hash gerado por Argon2id/bcrypt.")
    for m in re.finditer(r"UPDATE\s+\w+\s+SET\s+[^;]*?\b(?:senha|password|passwd|pwd)\s*=", text, re.I):
        if not re.search(r"hash|argon|bcrypt|criar\(", text[m.start(): m.end() + 350], re.I):
            add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, "UPDATE gravando senha em coluna 'senha/password' sem hash: texto puro é proibido. Use senha_hash gerado por Argon2id/bcrypt.")
    for m in re.finditer(r"WHERE[^;\n]*\b(?:senha|password|passwd)\s*=\s*(?:\$\d+|\?|:\w+|%s)", text, re.I):
        add(findings, "ERRO", "A04/A07", path, text.count("\n", 0, m.start()) + 1, "Comparação de senha dentro do SQL (WHERE senha = ?): implica senha em texto puro ou hash fraco. Busque pelo e-mail e verifique com argon2.verify/bcrypt.compare.")
    for m in re.finditer(r"\b\w+\.(?:senha|password)\s*={2,3}\s*(?:req\.|\w*(?:senha|password))", text, re.I):
        add(findings, "ERRO", "A04/A07", path, text.count("\n", 0, m.start()) + 1, "Comparação direta de senha (user.senha === senha): texto puro. Use verificação de hash em tempo constante.")
    for m in re.finditer(r"pbkdf2(?:Sync)?\s*\(|pbkdf2_hmac\s*\(", text, re.I):
        add(findings, "AVISO", "A04", path, text.count("\n", 0, m.start()) + 1, "PBKDF2 para senha: aceitável só com muitas iterações; a skill exige Argon2id (ou bcrypt).")
    for m in re.finditer(r"bcrypt\w*\.(?:hash|hashSync)\(\s*[^,)]+,\s*(\d+)\s*\)", text):
        if int(m.group(1)) < 12:
            add(findings, "AVISO", "A04", path, text.count("\n", 0, m.start()) + 1, f"bcrypt com custo {m.group(1)}: use >= 12.")
    for m in re.finditer(r"\bsalt\s*[:=]\s*(?:['\"][^'\"]+['\"]|[^;\n]*(?:email|username|usuario|login|user\.id)\b)", text, re.I):
        add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, "Salt fixo ou derivado de dado do usuário (e-mail/login): o salt deve ser aleatório e único por usuário (gerado pela própria biblioteca, sem passar 'salt').")
    for m in re.finditer(r"\bpepper\s*[:=]\s*['\"][^'\"\s]{3,}['\"]", text, re.I):
        add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, "Pepper no código: ele só pode vir de variável de ambiente (PASSWORD_PEPPER no .env do servidor).")


MASS_RULES = [
    (re.compile(r"\.(?:update|create|insert|set|save|upsert|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|insertOne|insertMany|bulkCreate|findOneAndReplace|replaceOne)\s*\(\s*(?:[^()]{0,90},\s*)?req\.body\s*[,)]"), "Mass Assignment: req.body passado direto ao banco/ORM. Extraia só os campos permitidos (extrair(req.body, [...]) em lib/campos.js); role, isAdmin, is_exempt, saldo e plano não podem vir do corpo."),
    (re.compile(r"Object\.assign\(\s*[^,)]+,\s*req\.body"), "Mass Assignment: Object.assign(obj, req.body) copia qualquer campo enviado (inclusive role/isAdmin). Use allowlist de campos."),
    (re.compile(r"\.\.\.\s*req\.body\b"), "Mass Assignment: spread de req.body em objeto que vai ao banco. Use allowlist de campos."),
    (re.compile(r"\$set\s*:\s*req\.body\b|\bnew\s+[A-Z]\w*\(\s*req\.body\s*\)"), "Mass Assignment: modelo/atualização construído com req.body inteiro."),
    (re.compile(r"Object\.(?:keys|entries)\(\s*req\.body\s*\)"), "Colunas/campos montados a partir das chaves de req.body (Object.keys/entries): o cliente escolhe o que gravar. Use allowlist de campos."),
    (re.compile(r"\*\*\s*request\.(?:json|form|data|get_json\(\))|\.update\(\s*request\.(?:json|form|data)\b"), "Mass Assignment (Python): **request.json/form direto no modelo. Use lista de campos permitidos."),
    (re.compile(r"->(?:update|create|fill|forceFill)\(\s*\$request->all\(\)"), "Mass Assignment (PHP/Laravel): $request->all() direto no modelo. Use $request->only([...]) ou validated()."),
]
PRIV_FROM_BODY = re.compile(r"\b(?:role|roles|isAdmin|is_admin|is_exempt|isExempt|saldo|balance|plano|plan|credits|permissions)\s*[:=]\s*req\.body\.\w+|const\s*\{[^}]*\b(?:role|isAdmin|is_admin|is_exempt|isExempt|saldo|balance|plano)\b[^}]*\}\s*=\s*req\.body", re.I)


def check_mass_assignment(path: Path, text: str, findings):
    for rx, msg in MASS_RULES:
        for m in rx.finditer(text):
            add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1, msg)
    for m in PRIV_FROM_BODY.finditer(text):
        add(findings, "ERRO", "A01", path, text.count("\n", 0, m.start()) + 1, "Campo privilegiado (role/isAdmin/is_exempt/saldo/plano) lido do corpo da requisição: escalação de privilégio por PATCH/PUT. Esses valores só mudam por rota administrativa própria, com RBAC no servidor.")


def _janela_linhas(text: str, pos: int, antes: int = 2, depois: int = 1) -> str:
    ini = pos
    for _ in range(antes + 1):
        ini = text.rfind("\n", 0, ini)
        if ini == -1:
            ini = 0
            break
    fim = pos
    for _ in range(depois + 1):
        j = text.find("\n", fim + 1)
        if j == -1:
            fim = len(text)
            break
        fim = j
    return text[ini:fim]


def check_insecure_random(path: Path, text: str, findings):
    for m in re.finditer(r"Math\.random\s*\(\s*\)", text):
        janela = _janela_linhas(text, m.start())
        inline = re.match(r"Math\.random\s*\(\s*\)\s*\.toString\(\s*(?:36|16)\s*\)", text[m.start(): m.start() + 60])
        if inline or RANDOM_CTX.search(janela):
            add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, "Math.random() em contexto de segurança/sorteio (token, código, senha, sessão, 2FA, id, cupom, sorteio): é previsível. Use crypto.randomBytes / crypto.randomInt (lib/aleatorio.js) no servidor.")
    for m in re.finditer(r"\brandom\.(?:random|randint|randrange|choice|choices|shuffle|sample|getrandbits)\s*\(|\b(?:mt_rand|rand|uniqid|lcg_value|array_rand|shuffle)\s*\(", text):
        if RANDOM_CTX.search(_janela_linhas(text, m.start())):
            add(findings, "ERRO", "A04", path, text.count("\n", 0, m.start()) + 1, "Gerador pseudoaleatório comum (random/rand/mt_rand/uniqid) em contexto de segurança: use secrets (Python) ou random_int/random_bytes (PHP).")
    for m in re.finditer(r"\b(?:seed|nonce|salt|iv|sessionId|session_id|csrfToken|resetToken|verificationToken|token2fa|otp|codigo2fa)\s*[:=]\s*req\.(?:body|query|params|headers)\b", text):
        add(findings, "ERRO", "A04/A07", path, text.count("\n", 0, m.start()) + 1, "Seed/token/nonce/salt/código vindo do cliente: valor de segurança é gerado só no servidor (crypto.randomBytes/randomInt), nunca aceito do navegador.")
    for m in re.finditer(r"\btoken\w*\s*[:=]\s*[^;\n]*Date\.now\(\)", text, re.I):
        add(findings, "AVISO", "A04", path, text.count("\n", 0, m.start()) + 1, "Token baseado em Date.now(): previsível. Use crypto.randomBytes.")


def _sem_mensagens(corpo: str) -> str:
    return re.sub(r"""(["'`])(?:(?!\1)[^\n\\])*\s(?:(?!\1)[^\n\\])*\1""", '""', corpo)


def check_projection(path: Path, text: str, findings):
    for m in re.finditer(r"\bSELECT\s+(?:DISTINCT\s+)?\*|\bRETURNING\s+\*|\.select\(\s*['\"]\*['\"]\s*\)|\.select\(\s*['\"]\+(?:password|senha|twoFactorSecret|totp\w*)", text, re.I):
        add(findings, "ERRO", "A01/A02", path, text.count("\n", 0, m.start()) + 1, "SELECT * / RETURNING * / select('+password'): traz colunas sensíveis (hash, twoFactorSecret...). Liste as colunas e devolva ao cliente só a projeção pública (projetar() em lib/campos.js).")
    for m in re.finditer(r"\bres\s*\.\s*(?:status\(\s*\d+\s*\)\s*\.\s*)?(?:json|send)\s*\(", text):
        corpo = _sem_mensagens(_balanceado(text, m.end() - 1))
        if SENSITIVE_RESPONSE.search(corpo):
            add(findings, "ERRO", "A01/A02", path, text.count("\n", 0, m.start()) + 1, "Resposta da API contém password/passwordHash/senha_hash/twoFactorSecret/totpSecret: segredo e hash nunca saem do servidor. Devolva só campos públicos (projetar()).")
    for m in re.finditer(r"\b(?:jsonify|JsonResponse|response\(\)->json|json_encode)\s*\(", text):
        if SENSITIVE_RESPONSE.search(_sem_mensagens(_balanceado(text, m.end() - 1))):
            add(findings, "ERRO", "A01/A02", path, text.count("\n", 0, m.start()) + 1, "Resposta da API contém campo de senha/2FA: segredo e hash nunca saem do servidor.")


# ==========================================================
# v7: orçamento de movimento, rigor tipográfico e layout limpo (CSS/HTML)
# Princípios inspirados em emilkowalski/skills (MIT) e Leonxlnx/taste-skill (MIT)
# ==========================================================
CSS_COMENTARIO = re.compile(r"/\*.*?\*/", re.S)
MODAL_SEL = re.compile(r"modal|drawer|dialog|sheet|offcanvas|overlay|backdrop", re.I)
HEX = re.compile(r"^#(?:[0-9a-f]{3}|[0-9a-f]{6})$", re.I)
TEXTOS_SEC = ["--text-secondary", "--muted", "--text-muted", "--fg-muted"]
TEXTOS_PRI = ["--text-primary", "--fg", "--text"]
FUNDOS = ["--bg-page", "--bg", "--background", "--bg-surface", "--surface", "--bg-alt"]
CREDITO_RODAPE = re.compile(
    r"(?:foto|fotografia|imagem|imagens|ilustra[cç][aã]o|photo|image|illustration)s?\s+(?:por|de|by|via)\s|unsplash|pexels|pixabay|freepik|shutterstock|"
    r"cr[eé]ditos?\s+(?:das?\s+)?(?:imagens|fotos)|image\s+credits|photo\s+credits", re.I)


def _luz(hexcor: str) -> float:
    h = hexcor.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    canais = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(canais[0]) + 0.7152 * f(canais[1]) + 0.0722 * f(canais[2])


def razao_contraste(a: str, b: str) -> float:
    x, y = sorted([_luz(a), _luz(b)], reverse=True)
    return (x + 0.05) / (y + 0.05)


def _tokens_css(css: str) -> dict:
    brutos = {}
    for m in re.finditer(r"(--[\w-]+)\s*:\s*([^;{}]+);", css):
        brutos.setdefault(m.group(1), m.group(2).strip())
    resolvidos = {}
    for nome, valor in brutos.items():
        for _ in range(3):
            v = re.fullmatch(r"var\(\s*(--[\w-]+)\s*\)", valor)
            if not v:
                break
            valor = brutos.get(v.group(1), valor)
        resolvidos[nome] = valor
    return resolvidos


def _spans_media_hover(css: str):
    spans = []
    for m in re.finditer(r"@media[^{]*hover\s*:\s*hover[^{]*\{", css, re.I):
        prof, i = 1, m.end()
        while i < len(css) and prof:
            prof += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
        spans.append((m.start(), i))
    return spans


def check_css_design(path: Path, text: str, findings):
    css = CSS_COMENTARIO.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    tokens = _tokens_css(css)
    ln = lambda pos: css.count("\n", 0, pos) + 1
    for m in re.finditer(r"\btransition(?:-property)?\s*:[^;{}]*\ball\b", css, re.I):
        add(findings, "AVISO", "MOTION", path, ln(m.start()), "transition: all anima propriedades de layout/pintura e custa desempenho: liste só transform, opacity ou clip-path (e cor/sombra quando necessário).")
    for m in re.finditer(r"\bscale(?:3d|X|Y|Z)?\(\s*0(?:\.0+)?\s*(?:,\s*0(?:\.0+)?\s*){0,2}\)|\bscale\s*:\s*0(?:\.0+)?\s*[;}]", css, re.I):
        add(findings, "AVISO", "MOTION", path, ln(m.start()), "scale(0) em animação de interface: nada nasce do zero. Use scale(0.95 a 0.97) com opacity: 0 e anime para o estado final.")
    for m in re.finditer(r"\b(?:transition|animation)(?:-timing-function)?\s*:[^;{}]*\bease-in\b(?!-)", css, re.I):
        add(findings, "AVISO", "MOTION", path, ln(m.start()), "ease-in em UI parece lento e travado: entradas e respostas usam ease-out (--ease-out: cubic-bezier(0.23, 1, 0.32, 1)); ease-in-out só para movimento que já está na tela.")
    spans = _spans_media_hover(css)
    for m in re.finditer(r"[^{}@;]*:hover[^{}]*\{", css):
        if not any(a <= m.start() < b for a, b in spans):
            add(findings, "AVISO", "MOTION", path, ln(m.start() + len(m.group(0)) - len(m.group(0).lstrip())), "Regra :hover fora de @media (hover: hover) and (pointer: fine): em telas de toque o hover gruda após o toque. Envolva os hovers nessa mídia (foco visível fica fora).")
    for m in re.finditer(r"([^{}@;]+)\{([^{}]*)\}", css):
        corpo = m.group(2)
        for d in re.finditer(r"\btransition\s*:\s*([^;]+)", corpo, re.I):
            for camada in d.group(1).split(","):
                camada = re.sub(r"var\(\s*(--[\w-]+)\s*\)", lambda x: tokens.get(x.group(1), x.group(0)), camada)
                t = re.search(r"(?<![\w.-])(\d*\.?\d+)(ms|s)\b", camada)
                if not t:
                    continue
                ms = float(t.group(1)) * (1000 if t.group(2) == "s" else 1)
                limite = 500 if MODAL_SEL.search(m.group(1)) else 300
                if ms > limite:
                    add(findings, "AVISO", "MOTION", path, ln(m.start(2)), f"Transição de {ms:.0f} ms: UI fica abaixo de 300 ms (botões ~160 ms, dropdowns 150 a 250 ms, modais/drawers 200 a 500 ms).")
    pesos = [(int(w) if w.isdigit() else 700, m.start()) for m in re.finditer(r"font-weight\s*:\s*(\d{3}|bold|bolder)\b", css, re.I) for w in [m.group(1).lower() if m.group(1).isdigit() else "bold"]]
    pesados = [p for p in pesos if p[0] >= 700]
    if any(p[0] >= 800 for p in pesos) or len(pesados) > 3:
        add(findings, "AVISO", "TIPOGRAFIA", path, ln(pesados[0][1]), "Excesso de peso 700/800: use 400 para corpo e títulos editoriais e 500 para botões, rótulos e interface técnica.")
    def tk(nome):
        v = tokens.get(nome)
        return v if v and HEX.match(v) else None
    pares = [(t, f, "texto secundário") for t in TEXTOS_SEC for f in FUNDOS] + [(t, f, "texto principal") for t in TEXTOS_PRI for f in FUNDOS]
    pares += [("--text-on-dark-secondary", "--bg-dark", "texto secundário sobre o escuro"), ("--text-on-dark", "--bg-dark", "texto sobre o escuro"), ("--on-accent", "--accent", "texto do botão"), ("--on-accent", "--accent-hover", "texto do botão (hover)")]
    vistos = set()
    for a, b, rotulo in pares:
        ca, cb = tk(a), tk(b)
        if ca and cb and (ca, cb) not in vistos:
            vistos.add((ca, cb))
            r = razao_contraste(ca, cb)
            if r < 4.5:
                add(findings, "ERRO", "A11Y", path, 1, f"Contraste insuficiente ({rotulo}): {a} {ca} sobre {b} {cb} = {r:.2f}:1 (mínimo AA 4,5:1), inclusive para o texto secundário sobre o fundo base e sobre os cards.")


def check_html_layout(path: Path, text: str, findings):
    for f in re.finditer(r"<figure\b[^>]*>.*?</figure>", text, re.I | re.S):
        alt = re.search(r"<img\b[^>]*\balt\s*=\s*['\"]([^'\"]*)['\"]", f.group(0), re.I)
        cap = re.search(r"<figcaption\b[^>]*>(.*?)</figcaption>", f.group(0), re.I | re.S)
        if alt and cap:
            n = lambda s: re.sub(r"[^a-z0-9à-ú ]", "", re.sub(r"<[^>]+>", " ", s).lower()).split()
            a, c = " ".join(n(alt.group(1))), " ".join(n(cap.group(1)))
            if a and c and (a == c or (len(a) >= 8 and (a in c or c in a))):
                add(findings, "AVISO", "LAYOUT", path, text.count("\n", 0, f.start()) + 1, "Legenda redundante sob a imagem (repete o alt): remova a <figcaption>. Legenda só quando acrescenta informação.")
    for f in re.finditer(r"<footer\b[^>]*>.*?</footer>", text, re.I | re.S):
        ln = text.count("\n", 0, f.start()) + 1
        if len(re.findall(r"<a\b", f.group(0), re.I)) > 8:
            add(findings, "AVISO", "LAYOUT", path, ln, "Rodapé com parede de links (mais de 8): enxugue para o essencial (contato, Privacidade, Termos).")
        if CREDITO_RODAPE.search(re.sub(r"<[^>]+>", " ", f.group(0))):
            add(findings, "AVISO", "LAYOUT", path, ln, "Créditos de imagem no rodapé: não faça parede de créditos. Se a licença exigir, uma única linha discreta (ou página de créditos) é suficiente.")


def audit(target: Path):
    findings = []
    texts = {}
    files = list(iter_files(target))
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        ext = path.suffix.lower()
        if path.name == "audit.py":
            continue
        for code, sev, rx, msg, exts in RULES:
            if ext not in exts or eh_teste(path):
                continue
            for m in re.finditer(rx, text, re.I | re.S if code == "DESIGN" and "gradient" in rx else re.I):
                if "enumerar contas" in msg:  # ignora a frase quando ela está num comentário
                    linha = text[text.rfind("\n", 0, m.start()) + 1: m.end()]
                    if re.search(r"(?<!:)//|(?<![\w&])#", linha):
                        continue
                ln = text.count("\n", 0, m.start()) + 1
                add(findings, sev, code, path, ln, msg)
        if ext in {".html", ".htm"}:
            check_html(path, text, findings)
            low = text.lower()
            for ph in CLICHE_PHRASES:
                i = low.find(ph)
                if i >= 0:
                    add(findings, "AVISO", "COPY", path, text.count("\n", 0, i) + 1, f'Copy genérico/clichê: "{ph}". Escreva algo concreto.')
        if ext in {".js", ".mjs", ".ts", ".py", ".php"}:
            check_server(path, text, findings)
            if is_server_file(path, text):
                check_admin_server(path, text, findings)
                sem_com = blank_comments(text, ext)
                check_limits(path, sem_com, findings)
                check_upload(path, sem_com, findings)
                check_ssrf(path, sem_com, findings)
                check_idor(path, sem_com, findings)
                if not eh_teste(path):
                    check_password_storage(path, sem_com, findings)
                    check_mass_assignment(path, sem_com, findings)
                    check_projection(path, sem_com, findings)
        if ext in {".js", ".mjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".py", ".php"} and not eh_teste(path):
            check_insecure_random(path, blank_comments(text, ext), findings)
        check_admin_exposure(path, text, findings)
        if not is_server_file(path, text) and em_publico(path, target if target.is_dir() else target.parent, target):
            check_public_hardening(path, text, findings)
        if ext == ".css":
            check_css_design(path, text, findings)
        if ext in {".html", ".htm"}:
            check_html_layout(path, text, findings)
            check_minimization(path, text, findings)
            check_html_limits(path, text, findings)
        check_conf_limits(path, text, findings)
        check_exfil(path, text, findings)
        if path.name != "package-lock.json" and ext not in {".sh", ".yml", ".yaml"} and path.name.lower() != "dockerfile":
            check_secrets_and_boundary(path, text, findings)
        if ext in {".html", ".htm"}:
            check_privacy_html(path, text, target if target.is_dir() else target.parent, findings)
        texts[path] = text
    if target.is_dir():
        check_project(target, texts, findings)
    return files, findings


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv
    if not args:
        print(__doc__)
        sys.exit(2)
    target = Path(args[0])
    if not target.exists():
        print(f"Caminho não encontrado: {target}")
        sys.exit(2)

    files, findings = audit(target)
    # remove duplicatas idênticas
    seen, unique = set(), []
    for f in findings:
        k = (f["sev"], f["code"], f["file"], f["line"], f["msg"])
        if k not in seen:
            seen.add(k)
            unique.append(f)
    unique.sort(key=lambda f: (f["sev"] != "ERRO", f["file"], f["line"]))
    errs = sum(1 for f in unique if f["sev"] == "ERRO")
    warns = len(unique) - errs

    if as_json:
        print(json.dumps({"arquivos": len(files), "erros": errs, "avisos": warns, "achados": unique}, ensure_ascii=False, indent=2))
    else:
        print(f"web-pro audit: {len(files)} arquivo(s) analisado(s)\n")
        for f in unique:
            print(f"[{f['sev']}] {f['code']:<8} {f['file']}:{f['line']}  {f['msg']}")
        print(f"\nResumo: {errs} erro(s), {warns} aviso(s)")
        if errs == 0:
            print("Sem erros. Revise os avisos e confirme cabeçalhos HTTP, HTTPS e rate limit no ambiente real.")
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
