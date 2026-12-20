# Padrões de layout (inspirados nos templates HTML5 UP enviados)

Aviso: os templates originais usam jQuery (`jquery.min.js`, `scrollex`, `scrolly`, `dropotron`), Google Fonts sem SRI e licença **CCA 3.0** (atribuição obrigatória). Aqui só ficam as **ideias de estrutura**, para reimplementar do zero com CSS moderno e JS vanilla, sem copiar código ou imagens, e sem o estilo original (que é colorido e saturado, fora da direção de arte da skill).

Conteúdo: Spectral · Hyperspace · Forty · Dimension · Future Imperfect · **ZeroFour (páginas internas e navegação hierárquica)** · Como escolher · Equivalentes modernos do jQuery

## Spectral → "Landing com spotlights"
- **Estrutura**: banner de abertura → bloco de intro com 3 destaques → *spotlights* (imagem de um lado, texto do outro, alternando) → grade de recursos → CTA final → footer.
- **Quando usar**: serviços/produto com 3–4 diferenciais e prova visual. Bom para arquitetura, clínica, consultoria.
- **Reimplementar**: `section.spotlight { display:grid; grid-template-columns: repeat(12,1fr) }`, imagem em 5 colunas e texto em 6; `.spotlight:nth-child(even)` inverte com `order`. Menu em overlay → `<dialog>` ou painel com `aria-expanded`.

## Hyperspace → "Navegação lateral com seções em tela cheia"
- **Estrutura**: barra lateral fixa com âncoras, seções `min-height: 100vh` (intro, quem somos, o que fazemos, contato), destaque do item ativo ao rolar.
- **Quando usar**: portfólio pessoal ou site curto de uma página, tom autoral.
- **Reimplementar**: `nav` fixo à esquerda ≥ 1024px, vira barra superior no mobile; item ativo com `IntersectionObserver` + `aria-current="true"`. Evite a animação `fade-up` em tudo (se usar, só em títulos e com `prefers-reduced-motion`).

## Forty → "Mosaico de projetos (tiles)"
- **Estrutura**: banner, grade de *tiles* grandes com imagem, título e link; seção de texto; formulário e contatos; footer.
- **Quando usar**: portfólio de fotografia, arquitetura, design; muitos projetos com imagem forte.
- **Reimplementar**: `grid-template-columns: repeat(auto-fill, minmax(280px, 1fr))` com `aspect-ratio: 4/3`; legenda sobre a imagem com overlay **escuro sólido translúcido** (não gradiente colorido), `<a>` cobrindo o tile inteiro com `aria-label`. Sem JS para o hover.

## Dimension → "Página única com painéis (artigos) sobre fundo fixo"
- **Estrutura**: cabeçalho central com logo/slogan e menu; cada item abre um painel (intro, trabalhos, sobre, contato) que substitui o conteúdo; fundo de imagem fixo.
- **Quando usar**: cartão de visita digital, microsite de evento, artista/estúdio. Evite em sites com SEO relevante por seção.
- **Reimplementar**: painéis como `<section id="...">` com `:target` ou `hidden`; foco movido para o título do painel ao abrir (`tabindex="-1"` + `.focus()`), `Esc` fecha, atualiza `location.hash`. Preferir a paleta Dark.

## Future Imperfect → "Blog/editorial com barra lateral"
- **Estrutura**: cabeçalho com links, lista de *posts* (`article.post` com cabeçalho, imagem, resumo, rodapé de meta), barra lateral com busca, posts recentes e sobre; página `single` do artigo.
- **Quando usar**: blog, notícias, base de conhecimento, conteúdo de autoridade (advocacia, saúde).
- **Reimplementar**: `main` em grid 8/4 colunas ≥ 960px, barra lateral abaixo no mobile; `<time datetime>` nas datas; `<article>` com `h2` linkado; busca `<form role="search" method="get">` validada no servidor (A05).

## ZeroFour → "Páginas internas: left-sidebar, right-sidebar e no-sidebar" + navegação hierárquica

O template tem uma home e três modelos de página interna. A estrutura, sem o código original (jQuery + `dropotron`), é esta:

| Modelo | Estrutura original | Quando usar |
|---|---|---|
| **left-sidebar** | coluna lateral de 4/12 à esquerda, conteúdo de 8/12; no celular o **conteúdo vem antes** da lateral | páginas de serviço/seção com menu local (ex.: "Serviços" com subpáginas), documentação, institucional |
| **right-sidebar** | conteúdo 8/12 à esquerda, lateral 4/12 à direita | artigos e posts: a lateral complementa (contato, posts recentes, CTA) |
| **no-sidebar** | conteúdo em largura única; abaixo, lista de resumos (`article-list`) em 8/12 | texto longo, página legal (Privacidade/Termos), sobre, listagens |

### Layout com CSS Grid (um único componente, três variações)

```html
<div class="container page page--left">     <!-- page--left | page--right | page--none -->
  <main id="conteudo" class="page__content">
    <article>
      <h1>Título da página</h1>
      <p>…</p>
    </article>
  </main>
  <aside class="page__aside" aria-label="Neste assunto">
    <section class="widget">
      <h2 class="widget__title">Neste assunto</h2>
      <ul class="widget__list"><li><a href="…" aria-current="page">Item atual</a></li><li><a href="…">Outro item</a></li></ul>
    </section>
  </aside>
</div>
```

```css
/* Mobile-first: uma coluna, conteúdo ANTES da lateral (ordem do HTML) */
.page { display: grid; gap: 2.5rem; padding-block: var(--section-space); }
.page__content { min-width: 0; }                    /* evita estouro de tabelas/código */
.page--none .page__content { max-width: 70ch; }     /* medida de leitura confortável */

@media (min-width: 992px) {
  .page--left  { grid-template-columns: 4fr 8fr; }
  .page--left  .page__aside   { order: -1; }        /* lateral visualmente à esquerda; no HTML ela vem depois */
  .page--right { grid-template-columns: 8fr 4fr; }
  .page__aside { position: sticky; top: 5.5rem; align-self: start; }   /* acompanha a rolagem */
}
.widget { background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: var(--radius); padding: 1.5rem; }
.widget + .widget { margin-top: 1.5rem; }
.widget__title { font-size: 1rem; margin-bottom: .75rem; }
.widget__list a { display: block; padding: .4rem 0; color: var(--text-secondary); text-decoration: none; }
.widget__list a[aria-current="page"] { color: var(--text-primary); font-weight: 600; }
```

Regras:
- O conteúdo principal vem **primeiro no HTML** (leitores de tela e SEO); a lateral é movida só por CSS (`order`). A original usa uma classe `imp-medium` para isso; aqui basta a ordem do DOM.
- Use `<aside aria-label="…">` na lateral e `aria-current="page"` no item atual (no lugar da classe `current_page_item`).
- Lateral não é lugar de segredo nem de ação sensível: tudo que ela mostrar é público (A01). Menus "por perfil" precisam de checagem no servidor.
- Em páginas **no-sidebar** com lista de resumos: `display:grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr))`, cada resumo é um `<article>` com `<h2><a>` e `<time datetime>`.
- Migalhas (breadcrumb) em páginas internas: `<nav aria-label="Você está aqui"><ol class="crumbs"><li><a href="/">Início</a></li><li><a href="/servicos">Serviços</a></li><li aria-current="page">Projeto executivo</li></ol></nav>`.

### Navegação hierárquica limpa (substitui o `dropotron`)

Princípios: **no máximo 2 níveis** (o demo do template tem 3; no terceiro nível, vire uma página de índice ou use a lateral), item pai que é **botão** quando só abre submenu, funciona por teclado e sem JS os links continuam acessíveis.

```html
<nav id="menu-principal" class="nav" aria-label="Navegação principal">
  <ul class="nav__list">
    <li><a href="/" aria-current="page">Início</a></li>
    <li class="has-sub">
      <button type="button" class="nav__parent" aria-expanded="false" aria-controls="sub-servicos">Serviços</button>
      <ul id="sub-servicos" class="nav__sub">
        <li><a href="/servicos/viabilidade">Estudo de viabilidade</a></li>
        <li><a href="/servicos/executivo">Projeto executivo</a></li>
      </ul>
    </li>
    <li><a href="/contato">Contato</a></li>
  </ul>
</nav>
```

```css
.nav__sub { display: none; }
.has-sub.is-open > .nav__sub { display: block; }
.nav__parent { background: none; border: 0; font: inherit; color: var(--text-secondary); cursor: pointer; padding: .5rem 0; min-height: 44px; }
.nav__parent::after { content: " ▾"; font-size: .75em; }
.nav__sub a { display: block; padding: .5rem 1rem; }          /* mobile: acordeão em fluxo normal */

@media (min-width: 768px) {                                    /* desktop: painel flutuante */
  .has-sub { position: relative; }
  .nav__sub { position: absolute; top: 100%; left: 0; min-width: 14rem; z-index: 20;
              background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: var(--radius); padding: .5rem 0; }
}
```

```js
// Menu hierárquico: abre por clique/Enter/Espaço, fecha com Esc, clique fora ou foco que sai. Sem dependências.
(() => {
  "use strict";
  const itens = document.querySelectorAll(".has-sub");
  const fechar = (li, devolverFoco = false) => {
    li.classList.remove("is-open");
    const b = li.querySelector(".nav__parent");
    b.setAttribute("aria-expanded", "false");
    if (devolverFoco) b.focus();
  };
  itens.forEach((li) => {
    const botao = li.querySelector(".nav__parent");
    botao.addEventListener("click", () => {
      const abrir = !li.classList.contains("is-open");
      itens.forEach((o) => fechar(o));
      li.classList.toggle("is-open", abrir);
      botao.setAttribute("aria-expanded", String(abrir));
    });
    li.addEventListener("keydown", (e) => { if (e.key === "Escape") fechar(li, true); });
    li.addEventListener("focusout", (e) => { if (!li.contains(e.relatedTarget)) fechar(li); });
  });
  document.addEventListener("click", (e) => { itens.forEach((li) => { if (!li.contains(e.target)) fechar(li); }); });
})();
```

Observações:
- Não abra submenu só em `:hover` (inacessível em toque e teclado). Se quiser hover no desktop, **adicione** a ele, não troque o clique.
- Cada item de primeiro nível que for apenas agrupador deve ter uma página-índice (SEO e usuário sem JS).
- Links externos no menu: `target="_blank"` sempre com `rel="noopener noreferrer"`.

## Como escolher

| Objetivo do site | Padrão |
|---|---|
| Captar contatos de serviço (arquitetura, advocacia, clínica) | Spectral (spotlights) + formulário |
| Mostrar trabalhos visuais | Forty (tiles) |
| Perfil pessoal/portfólio curto | Hyperspace (sidebar) ou Dimension (painéis) |
| Conteúdo recorrente/SEO | Future Imperfect (editorial) |
| Site institucional com várias páginas internas e subpáginas | ZeroFour: left-sidebar (seção com menu local), right-sidebar (artigo + apoio), no-sidebar (texto longo, páginas legais) + menu de 2 níveis |

O projeto-base `assets/starter/public/` implementa uma variante enxuta de Spectral (hero + processo + contato) e já traz páginas no-sidebar para Privacidade e Termos. Parta dele e troque as seções conforme o padrão escolhido.

## Equivalentes modernos do jQuery (nunca trazer o original)

| Plugin/uso antigo | Substituto |
|---|---|
| `$(...)` seletores | `document.querySelector(All)` |
| `scrolly` (rolagem suave) | `html { scroll-behavior: smooth }` dentro de `@media (prefers-reduced-motion: no-preference)` |
| `dropotron` (menus suspensos multinível) | `<button aria-expanded>` + CSS + ~20 linhas de JS (seção ZeroFour); no máximo 2 níveis |
| `scrollex` (efeitos ao rolar) | `IntersectionObserver` |
| `breakpoints.js` | CSS `@media` / `matchMedia()` |
| classe `is-preload` | desnecessária; carregue CSS no `<head>` |
| ícones Font Awesome via CDN | SVG inline pequeno, ou conjunto hospedado localmente |
