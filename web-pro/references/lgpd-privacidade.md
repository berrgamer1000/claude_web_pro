# Conformidade legal e privacidade (LGPD, Lei 13.709/2018)

Conteúdo: 1. Quando se aplica · 2. O que incluir (obrigatório) · **2.1 Minimização de dados** · 3. Checkbox de consentimento · 4. Páginas Política de Privacidade e Termos de Uso · 5. Cookies e rastreamento · 6. Lado do servidor · 7. O que avisar ao usuário

Isto é orientação técnica de implementação, **não aconselhamento jurídico**. Termine sempre recomendando revisão por advogado/encarregado antes de publicar.

## 1. Quando se aplica

Sempre que o site tiver **qualquer** coleta de dado pessoal: formulário de contato, cadastro/login, newsletter, checkout, comentários, upload, mapa/geolocalização, chat, **cookies de rastreamento** ou ferramentas de análise (Google Analytics, Meta Pixel, Hotjar, Clarity…), ou logs que guardem IP. Dado pessoal = qualquer informação que identifique ou possa identificar uma pessoa (nome, e-mail, telefone, IP, cookie identificador).

## 2. O que incluir, obrigatoriamente

1. **Link "Política de Privacidade" e link "Termos de Uso" no rodapé** de todas as páginas.
2. **Link para a Política de Privacidade dentro de cada formulário** que colete dado pessoal.
3. **Checkbox explícito de aceite** antes do envio (seção 3).
4. **Página (ou seção) Política de Privacidade** com o conteúdo da seção 4.
5. **Página (ou seção) Termos de Uso.**
6. Quando houver cookies não essenciais/rastreamento: **banner de consentimento** (seção 5).

Modelos prontos em `assets/starter/public/privacidade.html` e `termos.html` (páginas *no-sidebar*, com os campos a preencher marcados `[PREENCHER]`).

## 2.1 Minimização de dados (obrigatório, LGPD art. 6º, III: necessidade)

**Colete apenas o estritamente necessário.** Cada campo de um formulário ou cadastro precisa ter **utilidade direta para o funcionamento do serviço descrito**. Dado pedido "por precaução", "para o futuro" ou "para marketing" não passa.

Isso vale **mesmo que o usuário peça** campos extras. Nesse caso, a skill não os adiciona, explica em uma frase por que (LGPD: coletar só o necessário reduz risco e obrigações) e sugere a alternativa de pedir o dado **no momento em que ele for realmente necessário** (ex.: CPF só no checkout, para a nota fiscal).

| Tipo de formulário | Campos permitidos | Não adicionar |
|---|---|---|
| Contato | nome, e-mail, mensagem | CPF, RG, endereço, telefone, data de nascimento, gênero, empresa, cargo |
| Newsletter | e-mail (nome, só se for usado na saudação do e-mail) | tudo o mais (telefone, nascimento, endereço, CPF) |
| Cadastro / login | e-mail e senha (nome, se o serviço o exibe) | CPF, endereço, telefone sem uso concreto |
| Agendamento | nome, e-mail, serviço, data/horário (telefone **se** a confirmação for por telefone/WhatsApp) | CPF, endereço, nascimento |
| Checkout | o que a entrega e a nota fiscal exigem (endereço para produto físico; CPF/CNPJ se a nota fiscal exigir) | telefone sem uso, nascimento, gênero |

Regras:
- **Campo "opcional" não resolve:** se não tem utilidade direta, não entra. Opcional só vale para dado com finalidade real que o usuário pode dispensar (ex.: telefone para lembrete de consulta).
- Nada de dados **sensíveis** (saúde, religião, raça, orientação, biometria) sem necessidade comprovada e base legal específica; quando o serviço os exige (clínica), trate com revisão jurídica.
- Cada campo coletado aparece na Política de Privacidade com sua **finalidade exata**. Campo sem finalidade escrita é campo a remover.
- O servidor também aplica a minimização: aceita **só os campos esperados** (lista de permitidos) e ignora o resto; não grava o corpo inteiro da requisição.
- Retenção também é minimização: prazo definido e eliminação depois dele.
- O auditor acusa `ERRO` para CPF/RG, endereço, telefone, nascimento e dados de perfil em formulários simples de contato/newsletter, e `AVISO` (confirmar utilidade) em checkout, agendamento e cadastro.

## 3. Checkbox de consentimento (art. 8º)

Requisitos: **ativo** (nunca pré-marcado), **específico** (diz para que os dados serão usados), **obrigatório para enviar** quando o consentimento é a base legal, com **link** para a política, e registrado.

```html
<div class="field field--check">
  <input type="checkbox" id="consentimento" name="consentimento" value="sim" required>
  <label for="consentimento">Li e concordo com a <a href="privacidade.html">Política de Privacidade</a> e os <a href="termos.html">Termos de Uso</a>. Autorizo o uso do meu nome, e-mail e mensagem para responder a este contato.</label>
</div>
<p class="form-note">Seus dados são usados apenas para responder ao seu contato e ficam guardados por até [PRAZO]. Para pedir exclusão: <a href="privacidade.html#direitos">como exercer seus direitos</a>.</p>
```

- Texto sempre com a **finalidade real** daquele formulário (contato, newsletter, cadastro). Newsletter/marketing exige consentimento **separado** do aceite de contato ou compra.
- Login de quem já tem conta não precisa do checkbox, mas precisa do link da política.
- Se houver **menores de idade** como público, a LGPD (art. 14) exige consentimento específico de um responsável: avise o usuário que isso exige revisão jurídica.

## 4. Conteúdo mínimo das páginas

**Política de Privacidade** deve explicar, em linguagem clara e fácil de achar (art. 9º):

| Item | O que escrever |
|---|---|
| Quem é o controlador | Razão social, CNPJ/CPF, endereço, contato do encarregado (DPO) ou responsável por privacidade |
| **Qual dado é coletado** | Lista exata, campo a campo (nome, e-mail, mensagem, IP…), de onde vêm |
| **Finalidade exata** | Para que cada dado é usado. Nada de "melhorar nossos serviços" genérico |
| Base legal | Consentimento, execução de contrato, obrigação legal, legítimo interesse… (art. 7º) |
| **Por quanto tempo guarda** | Prazo concreto por tipo de dado, e o que acontece depois (eliminação/anonimização) |
| Compartilhamento | Operadores e terceiros por nome (e-mail transacional, hospedagem, gateway, analytics) e país; se não há, dizer "não compartilhamos" |
| **Direitos do titular** (art. 18) | Confirmação, acesso, correção, anonimização/bloqueio/eliminação, portabilidade, informação sobre compartilhamento, **revogação do consentimento** |
| **Como pedir exclusão** | Canal real (e-mail dedicado ou formulário), prazo de resposta, possibilidade de reclamar à ANPD |
| Segurança | Medidas em linguagem simples (HTTPS, acesso restrito); aviso de incidente |
| Cookies | Quais, para quê, duração, como recusar |
| Data da última atualização | Obrigatória, com histórico de versões quando mudar |

**Termos de Uso**: o que é o site/serviço, regras de uso aceitável, propriedade intelectual, limitação de responsabilidade, pagamento/reembolso (se houver), lei aplicável e foro, contato.

Regras de geração:
- **Não invente fatos da empresa** (CNPJ, endereço, DPO, prazos, operadores). Use `[PREENCHER: …]` e liste o que falta no checklist.
- O prazo de guarda e os operadores devem **bater com o que o código realmente faz** (ex.: se o servidor registra IP, a política diz isso; se usa serviço de e-mail X, ele aparece em "Compartilhamento").
- Linguagem do dia a dia, sem juridiquês desnecessário; links âncora (`#direitos`).

## 5. Cookies e rastreamento

- **Essenciais** (sessão, segurança, carrinho): não exigem consentimento, mas devem ser descritos.
- **Analytics, publicidade, pixels, mapas/vídeos embutidos que setam cookies**: só carregue **depois** do consentimento; "recusar" tão fácil quanto "aceitar"; permitir mudar a escolha depois (link "Preferências de cookies" no rodapé).
- Com a CSP estrita, scripts de terceiros precisam ser liberados explicitamente (`script-src` + `connect-src`) e, se externos, com SRI (A03/A08). Cada ferramenta de rastreamento aumenta a superfície de ataque e a obrigação legal: pergunte se é realmente necessária. **Alternativa**: analytics sem cookies e sem dado pessoal (ex.: Plausible, Umami self-hosted), que reduz (não elimina) a obrigação; ainda assim descreva na política.
- Sem rastreamento? Escreva explicitamente na política "este site não usa cookies de rastreamento" **e mantenha isso verdadeiro**.

## 6. Lado do servidor

- Valide `consentimento === true` **no servidor** (o checkbox do front é contornável). Ver `server.js` do starter.
- **Registre a prova**: data/hora, versão da política aceita e identificador do titular (sem expor em logs de aplicação).
- Implemente a **exclusão**: um caminho real para apagar/anonimizar os dados quando solicitado (script, endpoint administrativo ou processo documentado) e eliminação automática após o prazo declarado.
- Minimização: colete só o necessário (se não precisa de telefone, não peça).
- Logs sem dado pessoal (A09): nada de e-mail, nome ou mensagem em logs.

## 7. O que avisar ao usuário na entrega

Inclua no checklist:
```
[x] Política de Privacidade e Termos de Uso criados e linkados no rodapé e no formulário
[x] Checkbox de consentimento obrigatório, não pré-marcado, validado também no servidor
[x] Minimização: formulários só com os campos estritamente necessários (campos extras pedidos foram recusados e explicados)
[ ] Pendente (usuário): preencher os campos [PREENCHER] (CNPJ, endereço, encarregado, prazos, operadores),
    implementar o processo de exclusão a pedido do titular e revisar os textos com advogado
```
