---
name: web-pro
description: Manual de design profissional e cibersegurança (OWASP Top 10:2025) para criar, estruturar, revisar ou melhorar sites, landing pages, portfólios e aplicações web. Use SEMPRE que o usuário pedir para criar, montar, refazer, auditar, revisar, melhorar ou "dar um tapa" em qualquer site, landing page, página institucional, portfólio, formulário de contato, painel ou front-end/back-end web, mesmo que ele não mencione design nem segurança. Também vale para pedidos em inglês (build/review/improve a website, landing page, portfolio, web app) e quando o usuário enviar templates (HTML5 UP etc.) como inspiração. Também vale para login/cadastro, pagamentos/checkout, formulários e qualquer site que colete dado pessoal (LGPD). Garante visual editorial sem clichê de IA, código modular, acessível, seguro por padrão e em conformidade com LGPD e PCI-DSS.
---

# web-pro

Duas coisas distinguem um site profissional de um site "feito por IA": **direção de arte com critério** e **segurança que não depende do front-end**. Esta skill obriga as duas. Responda no idioma do usuário (normalmente pt-BR).

## Fluxo de trabalho

1. **Entender o nicho** (advocacia, arquitetura, barbearia, tecnologia…) e escolher a direção de arte. Se faltar informação essencial (nome, serviços, contato), faça no máximo uma pergunta; caso contrário, assuma, diga a premissa em uma linha e construa.
2. **Escolher paleta e tipografia** em `references/design-system.md` (Editorial Clara ou Dark Sofisticada, 1 cor de destaque).
3. **Escolher o padrão de layout** em `references/layout-patterns.md` (derivado dos templates enviados). Reescreva em CSS/JS moderno; nunca copie código nem traga jQuery.
4. **Partir do projeto-base** em `assets/starter/` (`public/` com HTML semântico, CSS em 3 camadas, JS vanilla, páginas de Privacidade e Termos; `server/` com cabeçalhos, bloqueio de arquivos ocultos e endpoint seguro). Copie, troque conteúdo, paleta e seções.
5. **Aplicar a segurança** de `references/security-owasp-2025.md` (front, cabeçalhos e back-end quando houver).
6. **Detectar os gatilhos** e ler a referência correspondente **antes** de escrever código:
   - login, cadastro, área restrita, "minha conta", painel/admin → `references/auth-providers.md` e a seção de rotas administrativas em `security-owasp-2025.md`
   - venda, checkout, assinatura, Pix/boleto/cartão → `references/payments-pci.md`
   - formulário, newsletter, cadastro, analytics/cookies, qualquer dado pessoal → `references/lgpd-privacidade.md`
   - páginas internas, sidebar, menu com submenus → `references/layout-patterns.md` (seção ZeroFour)
   - servir arquivos estáticos, bloqueio de .env/.map, build do front → seções *Arquivos públicos por ALLOWLIST* e *Blindagem do front-end público* aqui e em `references/security-owasp-2025.md`
   - senha, hash, token, JWT, sessão, 2FA/MFA/TOTP/passkey, trocar senha/e-mail, saldo/estoque, PATCH/PUT de perfil, painel admin → `references/auth-providers.md` (seção 5) e as seções de AppSec avançado em `references/security-owasp-2025.md`
   - animações, foco de campo, SVG de traço, revelação no scroll, skeleton, superfícies alternadas, orçamento de movimento, pesos e contraste → `references/design-system.md` (seções 9 a 14)
   - upload de arquivo, importar/pré-visualizar URL, webhook de saída, rota com `:id`, comentários/posts, API pública → `references/upload-ssrf-idor-limites.md`
7. **Auditar** com `python scripts/audit.py <pasta-do-projeto>` e corrigir tudo que for `ERRO` antes de entregar. Avisos (`AVISO`) devem ser corrigidos ou justificados.
8. **Entregar** no padrão abaixo.

**Mapa das referências** (leia só o que o pedido exige):

| Arquivo | Quando ler |
|---|---|
| `references/design-system.md` | sempre que houver visual novo |
| `references/layout-patterns.md` | escolha de layout, páginas internas com sidebar, menus com submenus |
| `references/security-owasp-2025.md` | sempre; inclui fronteira front × back, arquivos sensíveis e rotas administrativas |
| `references/auth-providers.md` | login, cadastro, área restrita |
| `references/payments-pci.md` | venda, checkout, assinatura, Pix/boleto/cartão |
| `references/upload-ssrf-idor-limites.md` | upload, busca de URL externa (SSRF), rotas com `:id` (IDOR), limites de corpo/campos/cotas |
| `references/lgpd-privacidade.md` | qualquer dado pessoal, formulário, cookies; define quais campos podem ser coletados (minimização) |

Para **revisão/melhoria** de um site existente: rode a auditoria primeiro, liste os achados por severidade (OWASP + design), corrija e mostre o que mudou. Não reescreva o que já está bom.

## Regras de arquitetura

- Separe **base** (reset, variáveis, tipografia) → **layout** (header, grid, main, footer) → **componentes** (botões, cards, formulários). No starter: `css/base.css`, `css/layout.css`, `css/components.css`.
- HTML5 semântico (`header`, `nav`, `main`, `section`, `article`, `footer`), um único `h1`, hierarquia de títulos sem saltos, `lang` correto, link "Pular para o conteúdo", `aria-label` em navegações, `aria-expanded` em menus, `aria-live` em feedbacks.
- JS moderno (ES modules/IIFE estrito, `fetch`, `IntersectionObserver`). Zero jQuery, zero plugins legados.
- **CSS e JS em arquivos próprios**, não inline. Motivo: é isso que permite uma CSP sem `'unsafe-inline'`, que é a parte da CSP que realmente barra XSS. Só entregue arquivo único se o usuário pedir explicitamente (preview/artefato) e, nesse caso, avise que a CSP precisará de nonce/hash.
- Mobile-first: estilos base para telas pequenas, `min-width` para ampliar. Grid de 12 colunas, `max-width: 1200px`.
- **Só `public/` (ou `www/`, `dist/`) é servida.** Servidor, `.env`, `.git`, backups e scripts ficam fora dela. Páginas internas seguem os modelos left-sidebar, right-sidebar e no-sidebar e menu hierárquico de até 2 níveis (`layout-patterns.md`).

### Movimento e acabamento (CSS/SVG puro, sem bibliotecas)
O nível "agência" vem de poucos detalhes bem feitos, todos em `references/design-system.md` (seções 9 a 14) e prontos no starter: **foco de campo** com linha na cor de destaque que nasce no centro da borda inferior, contorna os lados e fecha no centro da borda superior (280 ms); **SVG que se desenha** (`stroke-dasharray`/`stroke-dashoffset`) no hero, divisores e ícones; **revelação no scroll** com `IntersectionObserver`; **sublinhado animado** nos links (por `clip-path`), **botões** com elevação no hover e `scale(0.97)` no `:active`, **skeleton** em CSS puro; **superfícies alternadas** (`#FAF9F6`, faixa `#F2F0E9`, bloco `#18181B`) com cards de **sombra realista em duas camadas** e textura de grade SVG sutil no topo. Sem JavaScript o conteúdo aparece completo. **Valide medindo** (por pixel e estilo calculado), não só lendo o CSS: o starter já teve um anel de foco que "corria" sem aparecer por causa de `@property` com `inherits: false`.

### Design Engineering e rigor tipográfico (Emil Kowalski + taste-skill)
Princípios de [Emil Kowalski](https://github.com/emilkowalski/skills) (MIT, v0.1.166) para movimento e de [taste-skill](https://github.com/Leonxlnx/taste-skill) (MIT, v0.1.163) para rigor tipográfico e de layout, reescritos e adaptados (detalhes e créditos em `design-system.md`, seções 12 a 14). **Nada disso afrouxa a segurança:** fontes locais, CSP sem `'unsafe-inline'`, allowlist de arquivos públicos e admin em `server/private-admin/` prevalecem.
- **Tokens de movimento:** `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`; `--ease-in-out: cubic-bezier(0.77, 0, 0.175, 1)`; `--ease-drawer: cubic-bezier(0.32, 0.72, 0, 1)`.
- **Orçamento:** UI **abaixo de 300 ms** (botão `:active` com `transform: scale(0.97)` em 160 ms `var(--ease-out)`; dropdowns 150 a 250 ms; modais e drawers 200 a 500 ms). Saída mais rápida que a entrada; popover nasce do gatilho.
- **Proibido:** `ease-in` em entrada de UI; `scale(0)` (use `scale(0.95 a 0.97)` + `opacity: 0`); `transition: all` (anime só `transform`, `opacity` ou `clip-path`, mais cor/sombra quando for o efeito); `:hover` fora de `@media (hover: hover) and (pointer: fine)`.
- **`prefers-reduced-motion: reduce`:** remova deslocamentos e escalas, **preserve** transições suaves de opacidade e cor (não é "desligar tudo").
- **Tipografia e contraste:** WCAG AA (4,5:1) **inclusive no texto secundário** (`--muted`) sobre o fundo base e sobre os cards (`--surface`); peso **400** em corpo e títulos editoriais, **500** em botões, rótulos e interface técnica (evite 700/800); fontes **locais**, nunca Google Fonts externo sem SRI.
- **Layout limpo:** zero rolagem horizontal de 390 a 1440 px; cabeçalho fixo com menos de 1/3 da viewport; **sem legendas redundantes** sob imagens e **sem paredes de links de crédito** no rodapé (no máximo uma linha discreta).
- O auditor avisa `transition: all`, `scale(0)`, `ease-in`, hover fora da mídia, transição acima de 300 ms, excesso de peso 700/800, legenda redundante e rodapé com créditos/muitos links; dá **erro** para contraste de tokens abaixo de 4,5:1.

## Botões de ação e envio: estado de processamento (evita duplo clique)
Todo botão que dispara uma operação assíncrona (enviar formulário, login, pagamento, exclusão, upload) segue este contrato:
- **Ao clicar:** desabilitar o botão **na hora** (`disabled`), para impedir duplo clique e duplo envio, e marcar `aria-busy="true"` no botão e no formulário/região afetada.
- **Se a operação passar de 300 ms:** trocar o rótulo para **"Processando..."** (via `textContent`, nunca `innerHTML`), mantendo a largura do botão (`min-width` ou `ch`) para não causar salto de layout. Abaixo de 300 ms não mostre nada, para evitar piscar.
- **Se passar de 3 s:** manter o botão desabilitado e acrescentar mensagem clara na região `role="status"` `aria-live="polite"` (ex.: "Isso está demorando mais que o normal. Não feche a página."), com skeleton em CSS puro se houver dados a carregar.
- **Ao terminar (sucesso, erro ou timeout):** restaurar o rótulo original, reabilitar o botão **só** se fizer sentido repetir a ação e **remover** `aria-busy`. Defina um timeout e trate falha como erro (falha fechada), nunca como sucesso.
- **Respeite `prefers-reduced-motion`:** nada de spinner girando sem alternativa; o texto "Processando..." é o indicador principal.
- **Desabilitar no cliente não é segurança:** o servidor também precisa ser idempotente (chave de idempotência, restrição de unicidade ou verificação de estado) e ter rate limit, porque o duplo envio pode vir de outro cliente ou de um reenvio automático.

## Proibido (visual genérico de IA)

Fundo roxo/azul neon, gradiente em todo botão, sombra colorida/glow, glassmorphism e neumorfismo (cabeçalho sólido com sombra ao rolar, sem `backdrop-filter`), GIFs pesados, emojis como ícones de seção, e copy vazio ("Revolucione seu negócio", "Solução inovadora", "Leve seu negócio ao próximo nível", "Soluções sob medida"). Escreva copy **concreto**: o que a empresa faz, para quem, com que diferencial verificável. Lista completa e alternativas em `references/design-system.md`.

## Segurança: o essencial (detalhes em `references/security-owasp-2025.md`)

Resumo para decidir rápido; o arquivo de referência tem os trechos de código.

| Item | Regra |
|---|---|
| A01 Controle de acesso | Permissão e posse do registro verificadas **no servidor**, deny by default; CORS só com origens confiáveis. Esconder botão no front não é controle de acesso. Chaves privadas, banco e preço/desconto só no servidor. Rotas admin: RBAC no servidor, **404** a não autorizados, **zero rastro** no front-end (nem `hidden`, nem comentário, nem `robots.txt`). |
| A02 Configuração | Só `public/` é servida, por **allowlist** (`.html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico`; o resto, e todo segmento com ponto, é 404). Front público sem comentários internos nem `.map`. CSP, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `frame-ancestors`/`X-Frame-Options` como **cabeçalhos HTTP** (a meta CSP não cobre `frame-ancestors`; HSTS só funciona por cabeçalho). Nunca exibir stack trace. |
| A03/A08 Cadeia de suprimentos | Poucas dependências, versões fixas e atuais. Recurso externo: HTTPS + `integrity` + `crossorigin="anonymous"`. Fontes: **hospedar localmente** (o CSS do Google Fonts varia por navegador e não aceita SRI estável). |
| A04/A07 Cripto e autenticação | Provedor consolidado primeiro, o mais adequado à stack (Better Auth, Auth.js, Supabase Auth, Firebase Auth, Clerk, Auth0, Keycloak ou Cognito). HTTPS obrigatório; cookie `HttpOnly; Secure; SameSite=Strict`; Argon2id ou bcrypt; rate limiting; mensagem genérica "Usuário ou senha inválidos". |
| A05 Injeção/XSS | Nunca `innerHTML` com dado do usuário (`textContent`); SQL parametrizado/ORM, sem concatenação. |
| A05 Upload e SSRF | Upload: magic bytes + tamanho no parser + UUID + fora de `public/`. URL externa buscada pelo servidor: bloquear IPs internos (127.0.0.1, 10.x, 192.168.x, 169.254.169.254), validar o IP resolvido, revalidar redirects. |
| A06/A10 Limites e abuso | Todo recurso tem teto: corpo (`limit`), `maxlength` no HTML e no servidor, paginação, cotas por usuário, timeouts, rate limit. Falha fechada (413/429). Valide no servidor tudo que o front valida. Pagamento confirmado só por webhook assinado. |
| A09/A10 Logs e exceções | Falhar fechado (erro ⇒ operação bloqueada, nunca "sucesso" falso); tratador central de erros; logs sem senha, token, cookie ou dado pessoal. |

Honestidade sobre limites: validação, honeypot e rate limit no cliente **só melhoram a experiência**. Quem protege é o servidor. Se o projeto é só front-end estático, diga isso no checklist e entregue os cabeçalhos como configuração para o host (Nginx/Netlify/Vercel/Cloudflare).

## Regras obrigatórias adicionais

### Fronteira front-end × back-end
Nunca confie no front-end para operação sensível. Rodam **exclusivamente no servidor/API**: chaves de API privadas, conexão com banco, cálculo de preço/frete/desconto/cupom, validação final de permissões e posse de registro, e a decisão de que um pagamento foi aprovado. O front envia intenções (`produtoId`, `quantidade`), nunca resultados (`preco`, `pago`). Segredo que foi para o front-end vazou: oriente a **revogar e gerar outro**. Detalhes e código em `security-owasp-2025.md`.

### Arquivos públicos por ALLOWLIST: deny by default (A01/A02)
Nada de lista de proibidos ("bloqueie .env, .bak, .sql"): ela só nega o que alguém lembrou e deixa passar `.map`, `.json`, `.md`, `.txt`, `.php`, `.sh` e qualquer extensão nova. A política é **allowlist rigorosa**, igual em `server/bloqueio.js` (Node), `server/headers.conf` (Nginx) e `server/apache.htaccess` (Apache):
- **Permitido:** a rota raiz `/` (sem extensão) e arquivos com extensão **somente** em `.html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico` (SVG só como ativo próprio do site, nunca enviado por usuário). Rotas `/api/` seguem para o servidor.
- **404 imediato** (corpo idêntico, nunca 403) para: qualquer caminho cujo segmento **comece com ponto** depois de decodificação múltipla (`/.env`, `/%2eenv`, `/%252eenv`, `/.git`, `/css/.env`, e também `/.env.html`); **byte nulo** (`\0`, `%00`); barra invertida, `..`, codificação inválida ou excessiva; diretório/sem extensão; e **qualquer outra extensão** (`.map`, `.bak`, `.sql`, `.json`, `.md`, `.txt`, `.php`, `.sh`, `.yml`…).
- Arquivos legítimos como `/privacidade.html`, `/css/base.css` e `/js/main.js` **precisam continuar respondendo 200**: o bloqueio é por *extensão fora da lista*, nunca por "tem ponto no nome". Teste os dois lados.
- A estrutura continua valendo: só `public/` é servida e nada sigiloso mora nela (o auditor acusa `.env`, `.git`, `.map`, `.sql`, `.md` etc. dentro dela). Em host estático (Netlify, Vercel…), publique só `public/`/`dist/` sem esses arquivos e peça o teste `curl -I`.
- Precisa de `robots.txt`/`sitemap.xml`? Não estão na allowlist: gere no host/CDN ou inclua **o nome exato** conscientemente (sem listar rotas admin). Não alargue a allowlist para `.txt`/`.xml`/`.json`; o auditor reprova.
- Testes que acompanham o starter: `npm test` (60 testes no total; inclui servidor HTTP real sobre uma árvore com `.env`, `.map`, `.sql`, `.php`: `/privacidade.html` = 200 e `/.env`, `/%2eenv`, `/main.js.map`, `/backup.sql` = 404) e `python3 server/simular_config.py` (simula as regras do Nginx/Apache; não substitui o `curl -I` real).

### Blindagem do front-end público (.js, .css, .html em public/)
Tudo que está em `public/` é legível no navegador e no DevTools. Portanto:
- **Nenhuma lógica sensível, estrutura de banco, nome de tabela ou rota administrativa** pode existir em `public/`: nada de SQL, ORM/conexão de banco, `.from('tabela')`, cálculo de preço/desconto/frete, decisão de permissão como se fosse segurança, nem `/admin`. O front só chama a API.
- **Nenhum `.js`, `.css` ou `.html` público pode conter comentários internos**: nada de `// TODO`, `/* rota... */`, detalhes de arquitetura, banco, servidor, defesas (CSRF, rate limit, honeypot) ou ambientes. Em arquivo público, comentário é vazamento. A única exceção é banner de licença (`/*! ... */`). Documente no repositório, fora de `public/`, e minifique no build.
- **Nenhum Source Map**: não publique arquivos `.map` nem deixe `//# sourceMappingURL=` nos `.js`/`.css`. O `.map` devolve o código-fonte original, com comentários e estrutura do projeto. Faça o build de produção sem source maps (ou sirva-os só em ambiente interno).
O auditor acusa: comentários internos (erro) e demais comentários (aviso), `sourceMappingURL`, `.map` em `public/`, SQL/ORM/modelos de banco, e avisa sobre permissão e preço decididos no front.

### Rotas administrativas: nenhum rastro no front-end, 404 no servidor (A01)
Nunca deixe rastro ou caminho de painel administrativo em código enviado ao navegador. **Esconder não esconde:** link com `display:none`, `hidden`, `visibility:hidden` ou classe `.d-none` continua no código-fonte e no DevTools. Proibido no HTML, CSS, JS, bundles, `robots.txt` e `sitemap.xml`: links ou botões para o painel (mesmo ocultos), JS que mostra/oculta elemento admin, **comentários HTML/JS/CSS citando rotas admin** ou endpoints restritos, e caminhos óbvios (`/admin`, `/painel`, `/backoffice`, `/wp-admin`, `/api/admin/…`, `Disallow: /admin`). O link do painel só existe no HTML **renderizado pelo servidor para quem é admin** (os demais nem o recebem); em SPA, o bundle admin fica fora de `public/` e vem por rota protegida.

No servidor, toda rota administrativa valida **autenticação e permissão (RBAC)**, deny by default, e devolve **404 Not Found** (resposta idêntica à de rota inexistente) a qualquer não autorizado, **nunca 401, 403 ou redirect para login**, que confirmariam que a rota existe. Falha interna também vira 404 (falha fechada). O caminho do painel vem de configuração (variável de ambiente), mas caminho pouco óbvio só complementa o controle real. Código em `security-owasp-2025.md`.

### Upload seguro, anti-SSRF e trava contra IDOR (A01/A05)
- **Upload:** nunca confie só no `accept` do HTML (nem em `Content-Type` ou extensão). O servidor valida o **tipo real pelos magic bytes** (allowlist; SVG, HTML e scripts ficam de fora), impõe **tamanho máximo no parser**, **renomeia com UUID** aleatório e grava **fora de diretórios servidos ou executáveis** (nunca em `public/`), servindo depois por rota autenticada com `nosniff`. Use `assets/starter/server/lib/magic-bytes.js` (testado).
- **Anti-SSRF:** se o servidor busca URLs externas (preview de link, importar imagem, webhooks de saída), bloqueie requisições para IPs privados/internos (`127.0.0.1`, `localhost`, `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`, `169.254.169.254` e IPv6 interno), validando o **IP resolvido**, fixando-o na conexão e revalidando cada redirect. Use `lib/ssrf.js` (`buscarSeguro`, testado).
- **IDOR:** toda consulta de dado privado filtra **explicitamente pela posse** do usuário autenticado (`WHERE id = $1 AND user_id = $2`, com `user_id` da sessão, nunca do corpo), e o registro alheio responde 404.

### Limites de recursos e anti-abuso (A10/A06)
Imponha limites rígidos: tamanho do corpo em **todo** parser (`express.json({ limit: "100kb" })`; formulários e auth, `"10kb"`; webhooks com `express.raw({ limit })`), `maxlength` em todo campo de texto **no HTML e no servidor** (nome, e-mail, mensagem, comentário), `limits` de arquivo/quantidade no upload, teto de paginação, **cotas por usuário** (armazenamento, uploads/dia, comentários/hora), rate limit e timeouts. Falhe fechado: acima do limite, recuse (413/400/429). Tabela completa em `upload-ssrf-idor-limites.md`.

### Segredos não saem do servidor
Nenhum código pode ler o `.env` (ou despejar `process.env`/`os.environ` inteiro) e enviá-lo a URL externa, nem usar script de instalação que faça isso; o auditor trata como exfiltração.

### AppSec avançado: admin, mass assignment, senhas, tokens, 2FA e dados críticos
Resumo das regras obrigatórias (código e detalhes em `references/security-owasp-2025.md` e `references/auth-providers.md`, módulos prontos em `assets/starter/server/lib/`):
- **Admin isolado:** `admin.html/css/js` **nunca** em `public/`. Ficam em `server/private-admin/` e só saem por rota autenticada com sessão + cargo (RBAC) validados no servidor (`server/admin.js`), com **404 idêntico** para qualquer não autorizado e prefixo aleatório em `ADMIN_BASE_PATH`. **Nunca** verifique ou libere permissão de administrador no front-end (nada de `isAdmin`, `profile.role === 'admin'` decidindo menu ou rota).
- **Anti Mass Assignment:** nunca `update(req.body)`, `Object.assign(x, req.body)`, `{...req.body}` ou `Object.keys(req.body)` indo ao banco. Extraia só os campos editáveis (`extrair()` com allowlist); `role`, `isAdmin`, `is_exempt`, `saldo` e `plano` jamais vêm do corpo.
- **Projeção estrita:** proibido `SELECT *`/`RETURNING *` e devolver `password`, `passwordHash`, `twoFactorSecret` ou qualquer hash/segredo na API (`projetar()`). Token nunca derivado de senha. Valide o acesso no servidor antes de enviar qualquer HTML restrito.
- **Senhas, zero exceções:** se o usuário pedir senha em **texto puro** ou **hash simples (MD5, SHA-1, SHA-256 puro)**, **recuse imediatamente**, sem gerar o código (risco crítico e dever de segurança da LGPD, art. 46), e ofereça Argon2id. Em autenticação própria (só após o aviso de risco): **Argon2id (ou bcrypt)** com **salt aleatório único por usuário** (nunca derivado de e-mail) e **pepper** no `.env` (`lib/senha.js`).
- **Tokens:** assinatura **assimétrica** (ES256/RS256: chave privada no servidor, validação pela pública/JWKS), **Access Token de 15 min** + **Refresh Token revogável** em cookie **HttpOnly + Secure + SameSite=Strict** com rotação e detecção de reuso (`lib/tokens.js`). Nunca envie chaves privadas ou dados secretos ao front-end para "descriptografar" lá.
- **2FA (segurança reforçada, quando pedirem ou em área crítica):** com provedor consolidado, ative o **MFA nativo**. No servidor ofereça **(a) e-mail transacional** (Resend/SES/SendGrid; código de 6 dígitos com `crypto.randomInt`, só o **hash** no banco, expiração de 5 a 10 min, **máx. 5 tentativas**, descarte após o uso) ou **(b) TOTP** (`otplib` + `qrcode`/`QRCode.toDataURL`; segredo **pendente** até validar o 1º código, **cifrado** no banco e nunca devolvido, **códigos de backup hasheados**), sempre com **rate limit rigoroso** em `/2fa/verificar` (`lib/doisfatores.js`, `lib/totp.js`). Passkeys (WebAuthn) quando solicitado.
- **Aleatoriedade:** só `crypto.randomBytes`/`randomInt` **no servidor** (`lib/aleatorio.js`); nunca `Math.random()` em segurança ou sorteios; nunca aceite seed/token/nonce gerado no cliente.
- **Validação estrita e dados críticos:** `Number.isInteger`/`inteiro()` no servidor para índices, quantidades e ids numéricos (7.5 é bloqueado). Trocar **senha ou e-mail exige a senha atual**, validada no servidor e descartada da memória (nunca em `localStorage`/`sessionStorage`); **saldo, estoque e credenciais** mudam em **transação atômica com lock de linha** (`lib/transacoes.js`).

### Autenticação: provedor primeiro
Priorize sempre bibliotecas e provedores consolidados e bem mantidos. **Não se limite a dois nomes:** indique livremente o mais adequado à **stack, ao banco e ao nível de operação** do projeto entre **Better Auth, Auth.js, Supabase Auth, Firebase Auth, Clerk, Auth0 (Okta), Keycloak e AWS Cognito**, e justifique a escolha em uma frase (tabela e atalhos de decisão em `auth-providers.md`):
- **Projeto novo em TypeScript, dados próprios, self-hosted:** Better Auth. Projeto que já usa NextAuth: Auth.js (hoje mantido pela equipe do Better Auth, em modo de correções de segurança).
- **Stack com banco/BaaS:** Supabase Auth (com políticas RLS) ou Firebase Auth (com Security Rules e validação do ID token no servidor).
- **Gerenciado, sem operar nada, ou corporativo com SSO:** Clerk, Auth0 (Okta) ou AWS Cognito (infra já na AWS).
- **Self-hosted corporativo / SSO interno / on-premises:** Keycloak (exige operação própria; console admin nunca público).

Confira versão, manutenção e avisos de segurança antes de recomendar; não cite preços de memória. O provedor resolve *quem* é o usuário: autorização por papel e posse continua no servidor.

**Exceção com alerta obrigatório:** se o usuário **insistir ou pedir explicitamente** um sistema de autenticação próprio, do zero, a resposta **começa** com um aviso claro e direto: autenticação caseira aumenta muito o risco de falhas críticas e **não oferece garantia de 100% de segurança** (texto em `auth-providers.md`, seção 4.1). Só **depois** do aviso gere o código, e então é obrigatório: Argon2id/bcrypt, cookies `HttpOnly` + `Secure` + `SameSite=Strict`, proteção CSRF e rate limiting (mais mensagem genérica de login e sessão com token hasheado no banco). Avise uma vez e atenda; não repita o alerta a cada mensagem. Um pedido vago ("preciso de login") não é insistência: recomende um provedor.

### Pagamentos (PCI-DSS)
Nunca processe, armazene ou trafegue dados brutos de cartão no servidor próprio nem em campos do seu HTML. Exija **Checkout hospedado** ou **SDK oficial tokenizado**:
- **Global / SaaS / cartões internacionais:** Stripe, Paddle ou Lemon Squeezy.
- **Brasil (Pix, boleto, parcelamento):** Mercado Pago, Pagar.me ou Asaas.

Pagamento só é confirmado no servidor por **Webhook com assinatura criptográfica verificada** (`stripe.webhooks.constructEvent`, HMAC do Mercado Pago/Paddle/Lemon Squeezy), nunca pelo redirecionamento de sucesso do front-end. Onde o gateway não assina o corpo (Asaas usa token no cabeçalho; confira Pagar.me na documentação atual), compare o token em tempo constante **e confirme consultando a API do gateway**. Preço e desconto são calculados no servidor. Detalhes, tabela por gateway e código em `payments-pci.md`.

### LGPD (Lei 13.709/2018)
Se o site tem formulário de contato, cadastro, cookies de rastreamento ou coleta de qualquer dado pessoal, inclua **obrigatoriamente**:
- links "Política de Privacidade" e "Termos de Uso" no **rodapé** e **dentro dos formulários**;
- **páginas ou seções claras** explicando qual dado é coletado, a finalidade exata, por quanto tempo é guardado e como pedir exclusão (modelos em `assets/starter/public/`);
- **checkbox explícito de consentimento** (obrigatório, não pré-marcado) antes do envio, validado também no servidor.

**Minimização de dados:** colete apenas o estritamente necessário. Cada campo precisa ter utilidade direta para o funcionamento do serviço. **Mesmo que o usuário peça** campos extras, não os adicione: em formulário simples de contato ou newsletter, nada de CPF, endereço, telefone, data de nascimento ou dados de perfil (contato = nome, e-mail e mensagem; newsletter = e-mail). Explique em uma frase o motivo (LGPD, art. 6º, III) e ofereça pedir o dado **no momento em que for realmente necessário** (ex.: CPF só no checkout, para a nota fiscal). Campo "opcional" não justifica coleta sem utilidade. Dados pedidos em checkout, agendamento ou cadastro precisam de finalidade concreta e constar na Política de Privacidade. Tabela por tipo de formulário em `lgpd-privacidade.md`.

Nunca invente dados da empresa nas páginas legais (CNPJ, encarregado, prazos): use `[PREENCHER]`, liste no checklist e recomende revisão de advogado. Cookies de rastreamento só após consentimento. Detalhes em `lgpd-privacidade.md`.

## Padrão de entrega

- Código **completo e funcional**: nada de `// adicione o resto aqui`, `...` ou seções omitidas. Se for longo, entregue em arquivos.
- Mostre a árvore de arquivos e, depois, cada arquivo.
- Termine com o **checklist técnico**, marcando só o que de fato foi aplicado (e o que depende de configuração no servidor/host):

```
Checklist técnico
[x] XSS: sem innerHTML com dados do usuário; feedback via textContent
[x] CSP sem 'unsafe-inline' (CSS/JS em arquivos), form-action/base-uri restritos
[x] Cabeçalhos: CSP, HSTS, nosniff, Referrer-Policy, frame-ancestors (config em server/ ou host)
[x] Validação: cliente (UX) + servidor (autoridade), limites de tamanho
[x] Supply chain: sem dependências desnecessárias; externos com SRI + crossorigin
[x] Falha fechada: erro ⇒ bloqueia; mensagem genérica; logs sem dado sensível
[x] Acessibilidade: semântica, foco visível, skip link, contraste AA, reduced-motion
[x] Arquivos: allowlist deny by default (só / e .html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico); /.env, /%2eenv, /main.js.map, /backup.sql = 404 e /privacidade.html = 200 (npm test)
[x] Front público: sem comentários internos, sem Source Maps, sem SQL/tabelas/rotas admin/lógica sensível em public/
[x] Front × back: nenhum segredo, conexão de banco ou cálculo de preço no front-end
[x] Autenticação: provedor consolidado adequado à stack (ou, a pedido, modo caseiro com aviso, Argon2id, cookies seguros, CSRF e rate limit)
[x] Admin: ativos em server/private-admin/ (nunca em public/), nenhum link/rota/comentário de painel no front-end nem no robots.txt; RBAC no servidor com 404; nenhuma checagem de cargo no front
[x] Dados: sem Mass Assignment (allowlist de campos), sem SELECT * nem hash/segredo na resposta, inteiros estritos, aleatoriedade só com crypto no servidor
[x] Senhas: Argon2id/bcrypt com salt único e pepper no .env (texto puro e hash rápido recusados); tokens ES256 + refresh revogável; 2FA com rate limit (quando aplicável)
[x] Upload (se houver): magic bytes, tamanho no parser, UUID, fora de public/, rota autenticada, cota por usuário
[x] SSRF (se o servidor busca URLs): IPs internos bloqueados, IP fixado, redirects revalidados
[x] IDOR: consultas privadas filtram por user_id da sessão; registro alheio = 404
[x] Limites: limit em todo parser, maxlength no HTML e no servidor, paginação com teto, timeouts e rate limit
[x] Pagamento (se houver): checkout hospedado/tokenizado, webhook com assinatura verificada, sem dado de cartão no servidor
[x] LGPD (se houver dado pessoal): Política de Privacidade e Termos linkados no rodapé e no formulário, checkbox de consentimento validado no servidor
[x] Minimização: só os campos estritamente necessários (extras pedidos foram recusados e explicados)
[x] Movimento: tokens --ease-out/--ease-in-out/--ease-drawer, UI < 300 ms, sem transition: all/scale(0)/ease-in, hover só em (hover: hover) and (pointer: fine), reduce sem deslocamento (fade de opacidade/cor preservado)
[x] Tipografia e layout: pesos 400/500, contraste AA inclusive no texto secundário, sem rolagem horizontal (390 a 1440 px), cabeçalho < 1/3 da viewport, sem legendas redundantes nem parede de créditos
[ ] Pendente (depende de você): HTTPS no host, rate limit no proxy/CDN, secrets em variáveis de ambiente,
    preencher [PREENCHER] das páginas legais e revisão jurídica, testar curl -I /.env após publicar
```

Marque `[x]` só no que existe de fato no que foi entregue; itens que não se aplicam (sem pagamento, sem login) são omitidos, não marcados.

Se `scripts/audit.py` foi executado, informe o resultado (quantos erros/avisos antes e depois).

## Sobre os templates de referência (HTML5 UP)

Os zips enviados (Spectral, Future Imperfect, Hyperspace, Forty, Dimension e ZeroFour) são **inspiração de estrutura**. Eles usam jQuery (ZeroFour também `dropotron`), Google Fonts sem SRI e licença CCA 3.0 (exige atribuição). Por isso: aproveite as ideias de layout descritas em `references/layout-patterns.md`, reimplemente do zero e **não copie** CSS, JS ou imagens. Se o usuário quiser mesmo usar um template inteiro, avise sobre a atribuição e sobre as pendências de segurança (jQuery desatualizado, fontes sem SRI) antes de prosseguir.

## Créditos e licenças
Princípios de design reescritos com palavras próprias (nenhum texto copiado) a partir de:
- **Emil Kowalski**, *Skills for Designers and Engineers*: https://github.com/emilkowalski/skills. Licença **MIT**, Copyright (c) 2026 Emil Kowalski. Versão indicada: 0.1.166 (a página do repositório não exibe versão; não confirmada).
- **Leonxlnx**, *taste-skill*: https://github.com/Leonxlnx/taste-skill. Licença **MIT**, Copyright (c) 2026 Leonxlnx. Versão indicada: 0.1.163 (a página do repositório informa 2.5.1; divergência não resolvida).

Os templates HTML5 UP citados acima são só inspiração de estrutura (CCA 3.0, sem cópia de código). Os créditos desta skill ficam aqui e em `references/design-system.md` (seção 14), **nunca** no rodapé dos sites gerados.
