# Projeto-base web-pro

Estúdio Vértice (arquitetura), paleta Editorial Clara. Copie, troque conteúdo/paleta/seções.

```
.gitignore              ignora .env, backups, chaves
public/                 ÚNICA pasta servida ao público
  index.html            HTML semântico (CSP meta como fallback), formulário com consentimento LGPD
  privacidade.html      Política de Privacidade (modelo com [PREENCHER])
  termos.html           Termos de Uso (modelo com [PREENCHER])
  css/base.css          reset, variáveis, tipografia
  css/layout.css        container, grid 12 col., header, seções, footer
  css/components.css    botões, cards, formulário, consentimento, páginas legais
  js/main.js            menu móvel + formulário (textContent, falha fechada)
server/                 FORA da pasta pública
  server.js             Express: helmet, bloqueio de dotfiles, rate limit, validação, erros centralizados
  lib/magic-bytes.js    upload seguro: tipo real por magic bytes, tamanho, UUID, grava fora da raiz web, sem execução
  lib/ssrf.js           anti-SSRF: bloqueia IPs internos/metadados, valida e FIXA o IP, revalida redirects
  lib/seguranca.test.mjs 12 testes das duas bibliotecas (rode: cd server && npm test)
  bloqueio.js           ALLOWLIST deny by default: serve só / e .html .css .js .woff2 .woff .png .jpg .jpeg .webp .svg .ico; o resto = 404
  bloqueio.test.mjs     8 testes (unitários + servidor HTTP real): /privacidade.html = 200; /.env, /%2eenv, /main.js.map, /backup.sql = 404
  headers.conf          Nginx: cabeçalhos + allowlist (location / { return 404; }) + bloqueio de segmentos com ponto
  apache.htaccess       Apache: o mesmo, com RewriteRule/RewriteCond
  admin.js              painel admin isolado: serve server/private-admin/ só a quem tem sessão e cargo; 404 idêntico aos demais
  private-admin/        index.html, admin.css, admin.js do painel (FORA de public/)
  lib/campos.js         extrair() (allowlist anti Mass Assignment), inteiro() estrito e projetar() (nunca devolve hash/segredo)
  lib/aleatorio.js      tokenSeguro, codigoNumerico6 (randomInt), inteiroSeguro, embaralhar/sortear
  lib/senha.js          Argon2id/bcrypt + salt único por usuário + pepper (recusa hash fraco)
  lib/tokens.js         JWT ES256 (15 min) + JWKS + refresh com rotação e detecção de reuso
  lib/totp.js           TOTP RFC 6238 (vetores oficiais testados)
  lib/doisfatores.js    2FA por e-mail (hash, 5-10 min, 5 tentativas) e TOTP (segredo cifrado, backup hasheado)
  lib/transacoes.js     reautenticação + transação com FOR UPDATE (senha, e-mail, saldo, estoque)
  lib/defesa.js         PROTÓTIPO NÃO VALIDADO (defesa ativa/tarpit): os testes dele travam. Não use em produção
  simular_config.py     simula as regras do Nginx/Apache a partir dos arquivos (41 casos; não é o servidor real)
  .env.example          modelo de variáveis (o .env real NUNCA vai para public/ nem para o git)
```

Rodar localmente (Node 20+ e rede para instalar): `cd server && npm install && npm start`, depois abra http://localhost:3000.
Testes (sem dependências): `cd server && npm test` (allowlist, upload, anti-SSRF, campos, aleatoriedade, senha, TOTP, tokens, 2FA e painel admin) e `python3 simular_config.py`. A demonstração com SQLite real em `lib/transacoes.test.mjs` é opcional: `TESTE_SQLITE=1 node --test lib/transacoes.test.mjs`. `lib/defesa.test.mjs` não está no `npm test` (testes 11 a 17 travam; módulo em revisão).

Antes de produção:
- gere e commite o lockfile e confira se as versões do `package.json` ainda são as atuais (`npm outdated`, `npm audit`);
- publique em HTTPS, aponte o `root`/`DocumentRoot` **somente** para `public/` e hospede as fontes `.woff2` em `public/fonts`;
- teste depois de publicar: `curl -sI https://SEU-SITE/.env`, `/.git/config`, `/index.html.bak` devem dar **404**;
- preencha os `[PREENCHER]` de `privacidade.html` e `termos.html` e peça revisão de um advogado; o prazo de 12 meses citado no formulário é só um padrão do modelo: ajuste ao seu caso.

O endpoint `/api/contato` valida (inclusive `consentimento === true`) e responde, mas **não entrega a mensagem**: conecte e-mail/fila/banco no `TODO` (consulta parametrizada) e guarde a prova do consentimento. Até lá, o formulário não envia nada de fato.

## Política de `public/` (por que não há comentários nos arquivos)
Tudo em `public/` é legível no navegador. Por isso `index.html`, `css/*.css` e `js/main.js` **não têm comentários** e `public/` só contém extensões da allowlist (sem `.map`, `.json`, `.md`, `.txt`). Documentação fica aqui e no repositório. Notas que antes eram comentários:
- **CSP:** o `<meta http-equiv="Content-Security-Policy">` é só fallback; a política de verdade deve vir por cabeçalho HTTP (`server.js` e `headers.conf`). Sem `'unsafe-inline'`: CSS e JS ficam em arquivos.
- **Honeypot:** o campo `website` só filtra robôs simples. A defesa real é validação, rate limit e consentimento conferidos no servidor.
- **`js/main.js`:** menu móvel e formulário. Feedback só por `textContent`; sucesso só quando o servidor confirma (falha fechada). Toda validação do cliente é conveniência: o servidor revalida tudo.
- **CSS:** `css/base.css` (reset, variáveis, tipografia), `css/layout.css` (container, grid de 12 colunas, header, seções), `css/components.css` (botões, cards, formulário). Para a paleta Dark, troque o bloco `:root` de `base.css`.
Se você usa bundler, gere o build de produção **sem Source Maps** e com comentários removidos.

## Movimento e tipografia (design-system.md, seções 12 e 13)
`css/base.css` define os tokens `--ease-out`, `--ease-in-out`, `--ease-drawer` e as durações (UI abaixo de 300 ms). Todo `:hover` está em `@media (hover: hover) and (pointer: fine)`; botões usam `:active` com `scale(0.97)`; sublinhados e menu animam só `transform`, `opacity` e `clip-path`; em `prefers-reduced-motion: reduce` saem os deslocamentos e ficam as transições de opacidade e cor. Pesos 400 (corpo e títulos) e 500 (botões, rótulos). Princípios de Emil Kowalski (MIT) e taste-skill (MIT); créditos em `references/design-system.md`, seção 14.
