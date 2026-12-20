(() => {
  "use strict";

  document.documentElement.classList.add("js");

  function iniciarMenu() {
    const toggle = document.querySelector(".nav-toggle");
    const nav = document.getElementById("menu-principal");
    if (!toggle || !nav) return;
    const setOpen = (open) => {
      toggle.setAttribute("aria-expanded", String(open));
      nav.classList.toggle("is-open", open);
    };
    toggle.addEventListener("click", () => setOpen(toggle.getAttribute("aria-expanded") !== "true"));
    nav.addEventListener("click", (e) => { if (e.target.closest("a")) setOpen(false); });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") { setOpen(false); toggle.focus(); }
    });
  }

  function iniciarCabecalho() {
    const cabecalho = document.querySelector(".site-header");
    if (!cabecalho) return;
    let agendado = false;
    const atualizar = () => {
      agendado = false;
      cabecalho.classList.toggle("is-scrolled", window.scrollY > 8);
    };
    window.addEventListener("scroll", () => {
      if (!agendado) { agendado = true; window.requestAnimationFrame(atualizar); }
    }, { passive: true });
    atualizar();
  }

  function iniciarRevelacao() {
    const itens = Array.from(document.querySelectorAll("[data-reveal]"));
    if (itens.length === 0) return;
    const mostrarTudo = () => itens.forEach((el) => el.classList.add("is-visible"));
    if (!("IntersectionObserver" in window)) { mostrarTudo(); return; }

    itens.forEach((el) => {
      const irmaos = el.parentElement ? Array.from(el.parentElement.children).filter((n) => n.hasAttribute("data-reveal")) : [el];
      el.style.setProperty("--i", String(Math.min(irmaos.indexOf(el), 6)));
    });

    const observador = new IntersectionObserver((entradas) => {
      entradas.forEach((entrada) => {
        if (!entrada.isIntersecting) return;
        entrada.target.classList.add("is-visible");
        observador.unobserve(entrada.target);
      });
    }, { threshold: 0.15, rootMargin: "0px 0px -6% 0px" });
    itens.forEach((el) => observador.observe(el));

  }

  function iniciarFormulario() {
    const form = document.getElementById("contactForm");
    const feedback = document.getElementById("formFeedback");
    if (!form || !feedback) return;

    const MIN_INTERVAL_MS = 5000;
    const TIMEOUT_MS = 10000;
    const PROCESSANDO_MS = 300;
    const LENTO_MS = 3000;
    const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    let lastSubmit = 0;

    function showMessage(text, type) {
      feedback.textContent = text;
      feedback.className = "feedback " + type;
      form.removeAttribute("aria-busy");
    }

    function showSlowNotice() {
      if (!feedback.classList.contains("is-loading")) return;
      const aviso = document.createElement("span");
      aviso.className = "feedback__lento";
      aviso.textContent = "Isso está demorando mais que o normal. Não feche a página.";
      feedback.appendChild(aviso);
    }

    function showLoading() {
      feedback.className = "feedback is-loading";
      feedback.textContent = "";
      const aviso = document.createElement("span");
      aviso.className = "sr-only";
      aviso.textContent = "Enviando mensagem";
      feedback.appendChild(aviso);
      ["skeleton skeleton--linha", "skeleton skeleton--linha-curta"].forEach((classe) => {
        const barra = document.createElement("span");
        barra.className = classe;
        barra.setAttribute("aria-hidden", "true");
        feedback.appendChild(barra);
      });
      form.setAttribute("aria-busy", "true");
    }

    function validate(data) {
      const errors = [];
      if (data.nome.length < 2 || data.nome.length > 80) errors.push(["nome", "Informe seu nome (2 a 80 caracteres)."]);
      if (!EMAIL_RE.test(data.email) || data.email.length > 120) errors.push(["email", "Informe um e-mail válido."]);
      if (data.mensagem.length < 10 || data.mensagem.length > 600) errors.push(["mensagem", "Descreva o projeto em 10 a 600 caracteres."]);
      if (!data.consentimento) errors.push(["consentimento", "Para enviar, marque o aceite da Política de Privacidade."]);
      return errors;
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      const submitBtn = form.querySelector('button[type="submit"]');
      const fd = new FormData(form);

      if ((fd.get("website") || "").toString().trim() !== "") {
        showMessage("Mensagem enviada. Obrigado!", "success");
        form.reset();
        return;
      }

      const now = Date.now();
      if (now - lastSubmit < MIN_INTERVAL_MS) {
        showMessage("Aguarde alguns segundos antes de enviar novamente.", "error");
        return;
      }

      const data = {
        nome: (fd.get("nome") || "").toString().trim(),
        email: (fd.get("email") || "").toString().trim(),
        mensagem: (fd.get("mensagem") || "").toString().trim(),
        consentimento: fd.get("consentimento") === "sim",
      };

      form.querySelectorAll("[aria-invalid]").forEach((el) => el.removeAttribute("aria-invalid"));
      const errors = validate(data);
      if (errors.length > 0) {
        errors.forEach(([name]) => form.elements[name].setAttribute("aria-invalid", "true"));
        showMessage(errors[0][1], "error");
        form.elements[errors[0][0]].focus();
        return;
      }

      lastSubmit = now;
      const rotuloOriginal = submitBtn.textContent;
      submitBtn.style.minWidth = submitBtn.offsetWidth + "px";
      submitBtn.disabled = true;
      submitBtn.setAttribute("aria-busy", "true");
      showLoading();
      const timerProcessando = setTimeout(() => { submitBtn.textContent = "Processando..."; }, PROCESSANDO_MS);
      const timerLento = setTimeout(showSlowNotice, LENTO_MS);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

      try {
        const res = await fetch(form.action, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(data),
          credentials: "same-origin",
          signal: controller.signal,
        });

        if (!res.ok) throw new Error("status " + res.status);
        showMessage("Mensagem enviada. Respondemos em até um dia útil.", "success");
        form.reset();
      } catch {
        showMessage("Não foi possível enviar agora. Tente novamente em instantes.", "error");
      } finally {
        clearTimeout(timer);
        clearTimeout(timerProcessando);
        clearTimeout(timerLento);
        submitBtn.textContent = rotuloOriginal;
        submitBtn.style.minWidth = "";
        submitBtn.removeAttribute("aria-busy");
        submitBtn.disabled = false;
      }
    });
  }

  iniciarMenu();
  iniciarCabecalho();
  iniciarRevelacao();
  iniciarFormulario();
})();
