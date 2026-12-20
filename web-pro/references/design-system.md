# Design system web-pro

Conteúdo: 1. Escolha de direção · 2. Paletas · 3. Tipografia · 4. Ritmo e grid · 5. Componentes · 6. Copy · 7. Acessibilidade · 8. Anti-clichê · 9. Ritmo de superfícies e profundidade · 10. Movimento e micro-interações · 11. Estado de processamento · 12. Design Engineering: orçamento de movimento · 13. Rigor tipográfico, contraste e layout limpo · 14. Créditos e licenças

## 1. Escolha de direção

| Nicho | Paleta | Destaque sugerido | Títulos |
|---|---|---|---|
| Advocacia, saúde, arquitetura, consultoria, educação | Editorial Clara | `#0F766E` (verde-petróleo) ou `#B45309` (âmbar queimado) | Fraunces (serifada, personalidade) |
| Estúdio criativo, tecnologia, barbearia, restaurante noturno | Dark Sofisticada | `#EAB308` (amarelo) ou `#EA580C` (laranja) | Plus Jakarta Sans |

Use **uma** cor de destaque. Ela aparece em: botão primário, link ativo, tag pequena, foco. Nada mais.

## 2. Paletas (copie como variáveis em `:root`)

### Editorial Clara
```css
:root {
  --bg-page: #FAF9F6;
  --bg-surface: #FFFFFF;
  --text-primary: #18181B;
  --text-secondary: #52525B;
  --border-subtle: #E4E4E7;
  --accent: #0F766E;        /* alternativa: #B45309 */
  --accent-hover: #115E59;  /* alternativa: #92400E */
  --on-accent: #FFFFFF;
  --danger: #B91C1C;
}
```

### Dark Sofisticada
```css
:root {
  --bg-page: #09090B;
  --bg-surface: #121215;
  --text-primary: #F4F4F5;
  --text-secondary: #A1A1AA;
  --border-subtle: #27272A;
  --accent: #EAB308;        /* alternativa: #EA580C */
  --accent-hover: #CA8A04;  /* alternativa (laranja): #FB923C, mais claro: texto escuro precisa de contraste */
  --on-accent: #09090B;     /* texto escuro sobre amarelo/laranja: contraste AA */
  --danger: #F87171;
}
```

Contrastes WCAG calculados (mínimo AA = 4.5:1 para texto normal):

| Par | Razão |
|---|---|
| Clara: `#52525B` / `#FAF9F6` | 7,3 |
| Clara: branco / `#0F766E` (hover `#115E59`) | 5,5 (7,6) |
| Clara: branco / `#B45309` (hover `#92400E`) | 5,0 (7,1) |
| Clara: `#0F766E` ou `#B45309` como texto sobre `#FAF9F6` | 5,2 / 4,8 |
| Dark: `#A1A1AA` / `#09090B` | 7,8 |
| Dark: `#09090B` / `#EAB308` (hover `#CA8A04`) | 10,4 (6,8) |
| Dark: `#09090B` / `#EA580C` | 5,6 |
| Dark: **branco / `#EA580C`** | **3,6: reprovado**, por isso `--on-accent` é escuro |

Regras: sobre o destaque use sempre `--on-accent`. Se trocar o destaque ou o hover, recalcule o contraste antes de entregar; o hover do laranja Dark deve ser mais claro (`#FB923C`), nunca `#C2410C` com texto escuro (3,8:1).

## 3. Tipografia

- **Título**: Fraunces (editorial/serifada) ou Plus Jakarta Sans (moderna). **Leitura**: Inter ou Geist.
- Pesos: **400** no corpo e nos títulos editoriais, **500** em botões, rótulos, navegação e interface técnica; evite 700/800 (o auditor avisa). Mantém `text-wrap: balance` nos títulos e `pretty` nos parágrafos.
- Títulos grandes, `letter-spacing: -0.03em`, `line-height: 1.05–1.15`, `max-width: 18–22ch` no h1.
- Corpo 16–18px, `line-height: 1.6`, linhas de 60–70 caracteres (`max-width: 65ch`).
- Escala fluida: `h1: clamp(2.25rem, 5vw, 3.75rem)`, `h2: clamp(1.75rem, 3vw, 2.5rem)`.

**Como carregar sem quebrar A03/A08:** o CSS do Google Fonts muda conforme o navegador, então não existe hash SRI estável para ele. Rota segura: baixar os `.woff2` (subset latin) e hospedar em `/fonts/`.

```css
@font-face {
  font-family: "Inter";
  src: url("/fonts/inter-var-latin.woff2") format("woff2");
  font-weight: 100 900;
  font-display: swap;
}
```
```css
:root {
  --font-display: "Fraunces", Georgia, "Times New Roman", serif;
  --font-body: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
```
Sem rede para baixar as fontes, deixe as variáveis com a pilha de fallback (já fica bom) e avise o usuário de onde pôr os `.woff2`. Se o usuário insistir em CDN: HTTPS, `crossorigin="anonymous"` e `<link rel="preconnect">`, e registre no checklist que o SRI não é aplicável ao CSS de fontes.

## 4. Ritmo e grid

- Container: `max-width: 1200px; padding-inline: 1.5rem` (mobile) → `2rem` (≥768px).
- Seções: `padding-block: clamp(3.5rem, 8vw, 7rem)` (cai no intervalo 5–7rem em desktop). Separe seções por borda sutil, não por sombras.
- Grid de 12 colunas: `display:grid; grid-template-columns: repeat(12, 1fr); gap: 1.5rem`. Blocos de texto ocupam 5–7 colunas; deixe respiro assimétrico em vez de tudo centralizado.
- Raios: 6px ou 8px, um só valor no site. Sombras: nenhuma ou `0 1px 2px rgb(0 0 0 / .06)`; nunca coloridas.

## 5. Componentes

- **Botão primário**: fundo sólido `--accent`, texto `--on-accent`, borda 1px, raio 6–8px, `padding: .85rem 1.75rem`, hover só troca para `--accent-hover`. **Secundário**: transparente, borda `--border-subtle`. Sem gradiente, sem glow, sem animação de "pulsar".
- **Card**: `--bg-surface`, borda 1px `--border-subtle`, raio padrão, padding 1.5–2rem, título + 1–2 linhas. Sem ícone decorativo genérico.
- **Formulário**: `label` visível acima de cada campo, `autocomplete` correto, `maxlength`, foco com `outline` de 2px no destaque, mensagens de erro em texto (não só cor).
- **Header**: sticky, borda inferior sutil, nome à esquerda, 3–5 links, um CTA. No mobile, menu com `<button aria-expanded aria-controls>`.
- **Imagens**: `width/height` definidos (evita CLS), `loading="lazy"` abaixo da dobra, `alt` descritivo. Sem imagem de banco genérica de "pessoas apertando mãos".

## 6. Copy

Escreva o que é verificável: serviço, público, prazo, método, região. Compare:

- Ruim: "Revolucione seu negócio com soluções inovadoras."
- Bom: "Projetos residenciais em Belo Horizonte, do estudo de viabilidade à entrega da obra."

Botões dizem a ação ("Solicitar orçamento", "Agendar conversa"), não "Saiba mais". Se não houver dado real (depoimentos, números), **não invente**: deixe a seção de fora ou marque claramente como conteúdo a preencher.

## 7. Acessibilidade (mínimo)

Contraste AA · `:focus-visible` visível · skip link · navegação por teclado completa · `prefers-reduced-motion` respeitado · alvos de toque ≥ 44px · `lang="pt-BR"` · `alt` em imagens · formulários com `label` · `role="status"` + `aria-live="polite"` para feedback.

## 8. Anti-clichê: sinais de alerta e o que fazer

| Sinal de "feito por IA" | Alternativa |
|---|---|
| Fundo escuro com roxo/azul neon | Paletas acima |
| `linear-gradient` em botões e títulos | Cor sólida |
| `box-shadow` colorido, glow | Borda 1px |
| Hero centralizado com 2 botões e badge "✨ Novo" | Hero alinhado à esquerda, h1 com `max-width`, 1 CTA |
| Três cards iguais com emoji | Lista numerada, ou cards com conteúdo distinto |
| Seção "Por que nos escolher" com 4 ícones | Processo em etapas reais ou projetos com resultado |
| Glassmorphism, neumorfismo, blobs, partículas, GIFs pesados | Tipografia, espaço em branco, superfícies alternadas e sombra realista; cabeçalho **sólido** com sombra ao rolar (sem `backdrop-filter`) |
| Lorem ipsum ou frases de efeito | Texto específico do negócio |

## 9. Ritmo de superfícies e profundidade

Página chapada cansa. Alterne **superfícies contrastantes** ao longo da página, sem gradiente: página `#FAF9F6` → faixa `#F2F0E9` → bloco escuro `#18181B` → rodapé na cor da página.

```css
:root {
  --bg-page: #FAF9F6;   --bg-alt: #F2F0E9;   --bg-surface: #FFFFFF;   --bg-dark: #18181B;
  --text-on-dark: #F4F4F5;   --text-on-dark-secondary: #A1A1AA;
  --sombra-card: 0 1px 2px rgb(24 24 27 / 0.05), 0 14px 28px -14px rgb(24 24 27 / 0.16);
  --sombra-card-hover: 0 2px 4px rgb(24 24 27 / 0.06), 0 22px 36px -16px rgb(24 24 27 / 0.22);
  --sombra-header: 0 1px 0 var(--border-subtle), 0 12px 24px -18px rgb(24 24 27 / 0.3);
}
.section--alt  { background: var(--bg-alt); }
.section--dark { background: var(--bg-dark); color: var(--text-on-dark); }
.section--dark .muted { color: var(--text-on-dark-secondary); }
```
- **Cards:** sombra **realista em duas camadas** (uma curta e nítida, uma longa e difusa), sempre neutra (nunca colorida). No hover, só intensifica a sombra.
- **Cabeçalho:** sólido; ao rolar (`scrollY > 8`, listener passivo + `requestAnimationFrame`) ganha `--sombra-header`. Sem desfoque translúcido: `backdrop-filter` fica fora (glassmorfismo).
- **Bloco escuro:** o formulário/card dentro dele continua **branco** com sombra funda (`0 1px 2px rgb(0 0 0 / .25), 0 28px 48px -24px rgb(0 0 0 / .55)`).
- **Textura geométrica sutil no topo:** SVG de grade com cruzes (`public/img/grade.svg`, traço `#18181B` a 7%), aplicado em `.hero::before` com `mask-image` que a dissolve para baixo. Nada de imagem pesada ou GIF.

Contrastes calculados (mínimo 4,5:1 para texto): `#52525B` sobre faixa `#F2F0E9` = 6,8; `#0F766E` como texto sobre faixa = 4,8; `#F4F4F5` sobre `#18181B` = 16,1; `#A1A1AA` sobre `#18181B` = 6,9. **O destaque `#0F766E` sobre o bloco escuro dá só 3,2:1: não use como texto** ali (só em elementos gráficos, mínimo 3:1); rótulos sobre o escuro usam `--text-on-dark-secondary`.

## 10. Movimento e micro-interações (CSS/SVG puro, sem bibliotecas)

Todo movimento segue o orçamento da seção 12 (tokens `--ease-out`, `--ease-in-out`, `--ease-drawer`, UI abaixo de 300 ms), **sempre dentro de `@media (prefers-reduced-motion: no-preference)` ou convertido em fade de opacidade em `reduce`**. Proibido: GIF animado, parallax pesado, neumorfismo, glassmorfismo, neon, animação em loop que distraia. Receitas completas no starter (`public/css/*.css`, `public/js/main.js`).

**Foco de campo: linha de destaque que nasce no centro da borda inferior, contorna os lados e fecha no centro da borda superior (280 ms).** Um `conic-gradient` por metade, mascarado para virar só a borda, controlado por uma propriedade registrada:

```css
@property --anel { syntax: "<angle>"; inherits: true; initial-value: 0deg; }

.control { --cor-anel: var(--accent); position: relative; border-radius: var(--radius); transition: --anel 280ms var(--ease-foco); }
.control::after {
  content: ""; position: absolute; inset: 0; padding: 2px; border-radius: inherit; pointer-events: none;
  background:
    conic-gradient(from 180deg, var(--cor-anel) var(--anel), transparent 0%),
    conic-gradient(from 180deg, transparent calc(360deg - var(--anel)), var(--cor-anel) 0%);
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  -webkit-mask-composite: xor;
  mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  mask-composite: exclude;
}
.control:focus-within { --anel: 180deg; }
.control:has([aria-invalid="true"]) { --cor-anel: var(--danger); }
.control input:focus, .control textarea:focus { outline: 2px solid transparent; outline-offset: -1px; }
@media (forced-colors: active) { .control::after { background: Highlight; } }
```
```html
<div class="control"><input id="nome" name="nome" maxlength="80"></div>
```
Armadilhas encontradas ao medir no Chromium 157 (cada uma fazia o anel **não aparecer**, apesar de a transição "correr"):
- `@property --anel` com **`inherits: true`**. Com `false`, o `::after` não herda o valor animado do `.control` e fica em `0deg`.
- Parada final dos gradientes cônicos como **`0%`**, não `0` sem unidade (ângulo inválido descarta o gradiente inteiro).
- Valide por **pixel** (fotografe o campo em 0, 10, 25, 50, 75 e 100% da transição), não só lendo `--anel`. Em navegadores sem `@property`, o anel aparece completo e instantâneo (continua visível).

**Self-drawing SVG (traço que se desenha).** Linhas finas (`stroke-width` 1,25–1,75), `fill: none`, cada forma com `pathLength="1"`:
```css
.trace { fill: none; stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; }
@keyframes desenhar { to { stroke-dashoffset: 0; } }
@media (prefers-reduced-motion: no-preference) {
  .js [data-reveal] .trace > *, .js .trace[data-reveal] > * { stroke-dasharray: 1; stroke-dashoffset: 1; }
  .js [data-reveal].is-visible .trace > *, .js .trace[data-reveal].is-visible > * { animation: desenhar var(--dur-traco) var(--ease-out) forwards; }
  .js [data-reveal].is-visible .trace > :nth-child(2) { animation-delay: 140ms; }
}
```
- **Não use o seletor de atributo `[pathLength]`** nessas regras: no Chromium 157 elas casavam, mas os traços **não eram reestilizados** quando a classe `.is-visible` mudava no ancestral (a animação nunca disparava). Use `.trace > *`.
- Não use `vector-effect: non-scaling-stroke` junto com `pathLength` (quebra a normalização do tracejado). Mantenha o `viewBox` com proporção fixa.
- Uso: planta/ilustração do hero, divisor `.rule` sob títulos e ícones de 24×24 nos cards. Ícones decorativos levam `aria-hidden="true" focusable="false"`.

**Scrollytelling (revelação progressiva).** `IntersectionObserver` adiciona `.is-visible` a `[data-reveal]` (limiar 0,15; `unobserve` após revelar); o escalonamento vem de `el.style.setProperty("--i", n)` (via CSSOM, compatível com CSP `style-src 'self'`).
```css
@keyframes revelar { from { opacity: 0; transform: translateY(8px); } }
@media (prefers-reduced-motion: no-preference) {
  .js [data-reveal]:not(.is-visible) { opacity: 0; }
  .js [data-reveal].is-visible { animation: revelar var(--dur-reveal) var(--ease-out) backwards; animation-delay: calc(var(--i, 0) * 60ms); }
}
```
- **Use `animation ... backwards`, não `transition`, para revelar.** Com `transition`, o `transform` e o `transition` do estado revelado sobrescrevem o hover do botão/card e o `transition-delay` do escalonamento continua valendo depois (hover atrasado em até 480 ms). Com `animation` e preenchimento `backwards`, o elemento volta ao estilo normal ao terminar.
- Sem JavaScript, ou com `prefers-reduced-motion: reduce`, ou sem `IntersectionObserver`: tudo visível na hora (o estado oculto só existe sob `.js` e `no-preference`).

**Links e botões.**
- Menu: sublinhado que cresce da esquerda para a direita no hover/foco/`aria-current`, por **`clip-path`** (`inset(0 100% 0 0)` → `inset(0 0 0 0)`, 200 ms, `--ease-out`). Não use `scaleX(0)` (nada nasce de escala zero) nem `background-size`.
- Links de texto: sublinhado sempre visível e discreto (`text-decoration-color` a 45%), que vira cor cheia no hover/foco (transição só de cor, 160 ms). O sublinhado permanente mantém o link distinguível sem depender só de cor (WCAG 1.4.1).
- Botões: no hover, elevação `translateY(-1px)` + sombra neutra mais funda; no **`:active`, `transform: scale(0.97)` em 160 ms `--ease-out`**. Os hovers vivem em `@media (hover: hover) and (pointer: fine)`; em `reduce`, sem deslocamento nem escala.
- Menu móvel: painel que **não aumenta o cabeçalho** (`position: absolute` sob ele), abre em 200 ms e fecha em 150 ms (saída mais rápida que a entrada), `opacity` + `translateY(-6px) scale(0.97)` com `transform-origin: top right` (nasce do botão), `visibility` para tirar do foco quando fechado.

**Skeleton em CSS puro** para dados assíncronos: bloco cinza com brilho num `::after` que desliza só por `transform: translateX` (1,4 s linear, só em `no-preference`; em `reduce` o brilho some e o bloco pulsa em opacidade), `aria-hidden="true"` e um texto `sr-only` ("Enviando mensagem") na região `role="status"`. Classes: `.skeleton`, `--titulo`, `--linha`, `--linha-curta`, `--bloco`.

**`prefers-reduced-motion: reduce` não é "sem animação"**: remova deslocamentos e escalas (translate, scale, traço que percorre, brilho que desliza), mas **preserve transições suaves de opacidade e cor** (hover de cor, foco, fade de entrada). No starter: o reveal vira fade de opacidade, o anel de foco aparece por opacidade, o menu móvel só faz fade, o sublinhado do menu aparece por opacidade, o skeleton pulsa em opacidade e o SVG fica já desenhado. Só `scroll-behavior` volta a `auto`.

Verificado no Chromium 157 (animação de foco por pixel em 6 instantes, hover, reveal escalonado, SVG se desenhando, `:active`, menu móvel, `reduce` e sem JavaScript). **Não** testado em Firefox e Safari. Teste os dois antes de ir a produção.

## 11. Estado de processamento (botões de ação e envio)

Ao clicar: botão `disabled` na hora e `aria-busy="true"`; depois de **300 ms** o rótulo vira **"Processando..."** (via `textContent`, com `min-width` fixado para não saltar o layout); depois de **3 s** surge uma mensagem de demora na região `role="status"` `aria-live="polite"`; ao terminar, o rótulo original volta, o `aria-busy` sai e o botão é reabilitado. Implementação em `public/js/main.js` (`PROCESSANDO_MS`, `LENTO_MS`, `showSlowNotice`). Regra completa no `SKILL.md`.

## 12. Design Engineering: orçamento de movimento (princípios de Emil Kowalski)

Princípios de *design engineering* de Emil Kowalski (créditos na seção 14), reescritos aqui e aplicados ao starter. Regra de fundo: animação existe para dar **resposta e continuidade**, não para enfeitar; quanto mais frequente a interação, mais curta ou inexistente a animação.

```css
:root {
  --ease-out: cubic-bezier(0.23, 1, 0.32, 1);       /* entradas e respostas: começa rápido, assenta suave */
  --ease-in-out: cubic-bezier(0.77, 0, 0.175, 1);   /* movimento de algo que já está na tela */
  --ease-drawer: cubic-bezier(0.32, 0.72, 0, 1);    /* drawers e sheets */
  --ease-foco: cubic-bezier(0.22, 1, 0.36, 1);      /* só o anel de foco dos campos (curva do briefing original) */
  --dur-press: 160ms;  --dur-hover: 160ms;  --dur-menu: 200ms;  --dur-menu-saida: 150ms;
  --dur-foco: 280ms;   --dur-reveal: 280ms; --dur-traco: 900ms; --dur-drawer: 400ms;
}
```

| Interação | Duração | Curva |
|---|---|---|
| Botão `:active` (`transform: scale(0.97)`), hover de cor/sombra | 160 ms | `--ease-out` |
| Tooltip, popover, dropdown, menu | 150 a 250 ms (entrada 200, saída 150) | `--ease-out` |
| Anel de foco de campo | 280 ms | `--ease-foco` |
| Reveal no scroll (uma vez) | 280 ms, escalonado a cada 60 ms (faixa útil: 30 a 80 ms) | `--ease-out` |
| Modal, drawer, sheet | 200 a 500 ms (starter: 400 ms) | `--ease-drawer` (drawer) / `--ease-out` |
| Ilustração SVG que se desenha (decorativa, uma vez) | até ~1 s | `--ease-out` |

Regras (o auditor avisa as marcadas com *):
- **UI abaixo de 300 ms.** Qualquer transição acima disso em elemento de interface é suspeita* (modal/drawer até 500 ms). Marketing e ilustração decorativa podem durar mais, mas nunca em resposta a clique.
- **Nunca `ease-in` em entrada ou resposta de UI*:** começa devagar e parece travado. `ease-out` para entrar e responder; `ease-in-out` só para algo que já está visível e se move.
- **Nada nasce de `scale(0)`*.** Entrada: `scale(0.95 a 0.97)` + `opacity: 0` → `scale(1)` + `opacity: 1`.
- **Nunca `transition: all`*.** Anime só `transform`, `opacity` ou `clip-path` (mais `color`, `background-color` e `box-shadow` quando for o efeito). Reveals e sublinhados por `clip-path`, não por largura ou `background-size`.
- **`:hover` só dentro de `@media (hover: hover) and (pointer: fine)`***, para o hover não "grudar" após o toque. O foco por teclado (`:focus-visible`) fica fora da mídia e é sempre visível.
- **Saída mais rápida que a entrada** (menu abre em 200 ms, fecha em 150 ms) e **origem coerente**: popover/menu escala a partir do gatilho (`transform-origin` no canto do botão), nunca do centro.
- **Interrompível:** estados de interação usam `transition` (se o usuário reverte no meio, o movimento reverte do ponto atual); `@keyframes` ficam para entradas de uma vez e loops de carregamento.
- **`prefers-reduced-motion: reduce`:** remova deslocamento e escala, mantenha opacidade e cor (ver seção 10). Sem JavaScript o conteúdo aparece completo.
- Pergunta antes de animar: isso acontece dezenas de vezes por dia? Se sim, encurte ou não anime.

## 13. Rigor tipográfico, contraste e layout limpo (inspirado em taste-skill)

Regras selecionadas, inspiradas em taste-skill (créditos na seção 14) e adaptadas às restrições desta skill (fontes locais, CSP estrita, sem bibliotecas):
- **Contraste WCAG AA (mínimo 4,5:1) em tudo que é texto, inclusive o secundário (`--muted`/`--text-secondary`) sobre o fundo base e sobre os cards (`--surface`/`--bg-surface`).** Medidos no navegador (cores calculadas) no starter: texto secundário `#52525B` sobre o fundo base = 7,3; sobre o card branco = 7,7; sobre a faixa `#F2F0E9` = 6,8; `#A1A1AA` sobre o bloco escuro `#18181B` = 6,9 (e sobre `#09090B` = 7,8 / `#121215` = 7,3 na paleta Dark). O auditor lê os tokens do `:root` e dá **erro** abaixo de 4,5:1 (texto secundário e principal sobre cada fundo, texto do botão sobre o destaque).
- **Hierarquia por peso e tamanho, não por negrito:** 400 no corpo e em títulos editoriais, 500 em botões, rótulos e interface técnica; 700/800 só em exceção justificada. Uma família de títulos e uma de leitura, **hospedadas localmente** (nunca Google Fonts externo sem SRI; ver seção 3).
- **Zero rolagem horizontal de 390 a 1440 px** (e em qualquer largura intermediária): conteúdo largo rola dentro do próprio contêiner (`overflow-x: auto`), imagens com `max-width: 100%`, decoração com `overflow: hidden`. Verificado no starter em 6 larguras e 3 páginas (0 px de excesso).
- **Cabeçalho fixo ocupa menos de 1/3 da viewport** (starter: 73 px, de 8% a 19% da altura, também em paisagem). O menu móvel abre como painel sobreposto, sem empurrar o cabeçalho.
- **Sem legendas redundantes sob imagens:** a `<figcaption>` só existe se acrescentar informação que o `alt` e a página não dão. **Sem parede de links** (mais de 8) nem de **créditos de imagem no rodapé**: no máximo uma linha discreta, se a licença exigir. O rodapé do starter tem só Privacidade e Termos. Os créditos desta skill ficam na documentação, não nos sites gerados.
- Margens laterais iguais, uma única medida de leitura (`max-width: 65 a 70ch`), um só sistema de espaçamento e um só raio (6 ou 8 px).

O que o auditor checa (`scripts/audit.py`): aviso para `transition: all`, `scale(0)`, `ease-in`, `:hover` fora da mídia de ponteiro fino, transição acima de 300 ms (500 ms em modal/drawer), peso 700/800 em excesso, `<figcaption>` que repete o `alt`, rodapé com mais de 8 links ou créditos de imagem e CSS com animação sem `prefers-reduced-motion`; **erro** para contraste de tokens abaixo de 4,5:1.

## 14. Créditos e licenças

Os princípios das seções 12 e 13 foram reescritos com palavras próprias e aplicados ao starter; nenhum trecho de texto foi copiado. Os valores numéricos dos tokens de easing foram conferidos contra cópias públicas da skill de design engineering do autor.

- **Emil Kowalski**, *Skills for Designers and Engineers* (princípios de design engineering e de animação). https://github.com/emilkowalski/skills. **Licença MIT**, Copyright (c) 2026 Emil Kowalski. Versão indicada neste trabalho: **0.1.166** (a página do repositório não exibe número de versão; não foi possível confirmá-la).
- **Leonxlnx**, *taste-skill* (direção de arte, rigor tipográfico e de layout para agentes de código). https://github.com/Leonxlnx/taste-skill. **Licença MIT**, Copyright (c) 2026 Leonxlnx. Versão indicada neste trabalho: **0.1.163**. A página do repositório informa a versão **2.5.1**; a divergência não foi resolvida, então trate a numeração como a do pedido original.

Divergências deliberadas: esta skill mantém fontes locais, CSP sem `'unsafe-inline'`, allowlist de arquivos públicos e o isolamento do admin em `server/private-admin/`, que prevalecem sobre qualquer recomendação visual. Termos completos da licença MIT: no `LICENSE` de cada repositório.
