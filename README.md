# 🛡️ web-pro — Manual de Design Engineering e Cibersegurança (OWASP Top 10:2025)

Skill profissional para **Claude** projetada para criar, estruturar, auditar e blindar sites institucionais, landing pages, portfólios e aplicações web completas com padrão editorial de agência e **segurança ofensiva/defensiva por padrão**.

> **"Segurança em primeiro lugar."** — Nenhuma decisão crítica confia no navegador, nenhum segredo toca o front-end e toda a arquitetura foi validada contra testes automatizados e interceptação real.

---

## 📊 Estudo de Caso Real: Antes vs. Depois

Para comprovar a eficácia da Skill antes da publicação, ela foi aplicada na migração completa de uma aplicação web real com autenticação, painel administrativo e checkout Stripe:

| Critério | Aplicação Original (Sem Skill) | Aplicação Blindada (`web-pro`) |
| :--- | :--- | :--- |
| **Arquitetura & CSP** | HTML monolítico com 24 KB de CSS/JS inline e fontes externas sem SRI | **69 arquivos modulares** (CSS em 3 camadas, fontes `.woff2` locais, zero inline e CSP estrita) |
| **Identidade & Movimento** | Fundo escuro roxo neon genérico de IA | **Design Engineering sob medida** (temas editoriais curados via `data-theme`, curvas `--ease-out` e anel de foco de `280ms`) |
| **Allowlist & Arquivos Ocultos** | Exposição de framework (`X-Powered-By`) e ausência de cabeçalhos de segurança | **Allowlist *deny by default*** (`/.env`, `/%2eenv`, `.map`, `.sql` retornam `404` idêntico; CSP, HSTS e `nosniff` ativos) |
| **Painel Administrativo** | Rota `/admin` fixa e logs imprimindo e-mails em texto claro | **Diretório isolado (`server/private-admin/`)**, rota configurável via `.env`, RBAC no servidor (`404` para não autorizados) e logs anônimos |
| **Autenticação & 2FA** | Senha simples sem segundo fator | **2FA completo (TOTP + E-mail)**, senhas com *Pepper*, tokens assimétricos (`ES256`) e rotação de sessão |
| **Pagamentos & Concorrência** | Gravação em arquivo vulnerável a requisições paralelas | **Checkout tokenizado + Webhook HMAC assinado** com trava (`mutex`) contra *Race Condition* |
| **Conformidade LGPD** | Sem páginas legais nem consentimento explícito | **`privacidade.html` e `termos.html` integrados**, minimização de dados e consentimento validado no servidor |
| **Verificação Automatizada** | Zero testes | **6 suítes de testes automatizados (`.test.mjs`)** + auditoria estática (`scripts/audit.py`) aprovada com **0 erros** |

---

## ✨ Pilares da Skill

### 1. Design Engineering & Micro-interações
* **Direção de Arte Anti-Clichê:** Contraste **WCAG AA (mínimo 4.5:1)** garantido inclusive em textos secundários, hierarquia tipográfica limpa e zero clichês visuais de IA.
* **Física Natural:** Curvas de movimento calibradas (`--ease-out`, `--ease-in-out`, `--ease-drawer`), orçamento de tempo `< 300ms`, feedback de carregamento (`Processando...` após `300ms` com `aria-busy="true"`) e suporte a `prefers-reduced-motion`.

### 2. Cibersegurança (OWASP Top 10:2025) & LGPD
* **Fronteira Front-end × Back-end:** Preços, descontos, permissões e validação de inteiros (`Number.isInteger`) rodam exclusivamente no servidor.
* **Defesas Completas:** Proteção contra *Mass Assignment* (*allowlist* de campos), *IDOR* (filtro explícito por posse), *SSRF* (bloqueio de IPs internos), *Upload malicioso* (*magic bytes*) e limites rígidos de payload (`413` / `429`).

---

## 🚀 Como Instalar e Explorar

* **Importação rápida (Recomendado):** Baixe o arquivo **`web-pro.skill`** na raiz deste repositório, vá no Claude em **Personalizar > Habilidades > Adicionar habilidade** e envie o arquivo.
* **Inspeção do código-fonte:** Navegue pela pasta **`web-pro/`** neste repositório para ler o `SKILL.md`, revisar os guias em `references/`, inspecionar o auditor `scripts/audit.py` ou usar o projeto-base em `assets/starter/`.


---

## 🙏 Créditos e Inspirações

* **Design Engineering & Motion Tokens:** Inspirado nos guias e pesquisas de [Emil Kowalski (`emilkowalski/skills`)](https://github.com) — *MIT License*.
* **Rigor Tipográfico, Contraste & Anti-Clichê:** Inspirado nas diretrizes de [Leonxlnx (`taste-skill`)](https://github.com) — *MIT License*.
* **Segurança Ofensiva & AppSec:** Baseado no **OWASP Top 10:2025**, **LGPD (Lei 13.709/2018)** e análises práticas de segurança web.

---

## 📄 Licença

Distribuído sob a licença **MIT**.
