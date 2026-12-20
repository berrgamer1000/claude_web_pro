(async () => {
  "use strict";
  const estado = document.getElementById("estado");
  const lista = document.getElementById("lista");
  try {
    const res = await fetch("api/resumo", { credentials: "same-origin", headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error("status " + res.status);
    const dados = await res.json();
    estado.textContent = "Dados carregados.";
    (Array.isArray(dados.itens) ? dados.itens : []).forEach((item) => {
      const li = document.createElement("li");
      li.textContent = String(item);
      lista.appendChild(li);
    });
  } catch {
    estado.textContent = "Não foi possível carregar.";
  }
})();
