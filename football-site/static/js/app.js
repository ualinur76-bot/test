/* Публичный скрипт сайта. Никаких inline-скриптов: это позволяет держать строгую CSP. */
(function () {
  "use strict";
  var csrf = document.querySelector('meta[name="csrf-token"]').content;
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  /* Плавная прокрутка к блокам (без нативных переходов по #якорю) */
  function scrollToId(id) {
    var el = document.getElementById(id);
    if (!el) return false;
    var top = el.getBoundingClientRect().top + window.pageYOffset - (window.innerWidth <= 860 ? 64 : 76);
    window.scrollTo({ top: top, behavior: "smooth" });
    return true;
  }
  $$("[data-scroll]").forEach(function (a) {
    a.addEventListener("click", function (e) {
      if (a.dataset.age) presetAge(a.dataset.age);
      if (scrollToId(a.dataset.scroll)) { e.preventDefault(); closeMenu(); }
    });
  });
  if (location.hash && location.hash.length > 1) setTimeout(function () { scrollToId(location.hash.slice(1)); }, 50);

  /* Бургер-меню: сдвигает страницу вниз, а не перекрывает её */
  var burger = $(".burger"), menu = $("#mmenu");
  function closeMenu() { if (!burger) return; burger.setAttribute("aria-expanded", "false"); menu.classList.remove("open"); }
  if (burger) burger.addEventListener("click", function () {
    var open = burger.getAttribute("aria-expanded") === "true";
    burger.setAttribute("aria-expanded", String(!open));
    menu.classList.toggle("open", !open);
  });

  /* Меню аккаунта в шапке */
  var accBtn = $("button.acc-btn"), accDrop = $("#acc-drop");
  if (accBtn && accDrop) {
    var setAcc = function (open) { accBtn.setAttribute("aria-expanded", String(open)); accDrop.hidden = !open; };
    accBtn.addEventListener("click", function (e) { e.stopPropagation(); setAcc(accDrop.hidden); });
    document.addEventListener("click", function (e) { if (!accDrop.contains(e.target)) setAcc(false); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") setAcc(false); });
  }

  /* Кнопка быстрой связи */
  var fab = $("#fab");
  if (fab) {
    var fb = $(".fab-btn", fab);
    fb.addEventListener("click", function () {
      var open = fab.classList.toggle("open");
      fb.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", function (e) { if (!fab.contains(e.target)) fab.classList.remove("open"); });
  }

  /* Слайдер фото */
  $$("[data-slider]").forEach(function (s) {
    var track = $(".slides", s);
    $$(".arrow", s).forEach(function (b) {
      b.addEventListener("click", function () {
        var w = track.querySelector(".slide").getBoundingClientRect().width + 16;
        track.scrollBy({ left: w * Number(b.dataset.dir), behavior: "smooth" });
      });
    });
  });

  /* Маска телефона +7 (___) ___-__-__ */
  function formatPhone(v) {
    var d = v.replace(/\D/g, "");
    if (d[0] === "8") d = "7" + d.slice(1);
    if (d && d[0] !== "7") d = "7" + d;
    d = d.slice(0, 11);
    var out = "+7";
    if (d.length > 1) out += " (" + d.slice(1, 4);
    if (d.length >= 4) out += ")";
    if (d.length > 4) out += " " + d.slice(4, 7);
    if (d.length > 7) out += "-" + d.slice(7, 9);
    if (d.length > 9) out += "-" + d.slice(9, 11);
    return out;
  }
  $$("[data-mask]").forEach(function (inp) {
    inp.addEventListener("focus", function () { if (!inp.value) inp.value = "+7 ("; });
    inp.addEventListener("blur", function () { if (inp.value.replace(/\D/g, "").length <= 1) inp.value = ""; });
    inp.addEventListener("input", function () { inp.value = formatPhone(inp.value); });
  });
  function phoneOk(v) { return v.replace(/\D/g, "").length === 11; }

  /* Отправка заявки */
  function send(payload) {
    return fetch("/api/apply", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(payload)
    }).then(function (r) { return r.json().catch(function () { return { ok: false }; }); });
  }
  function submitForm(form, payload, btn) {
    var msg = $(".form-msg", form);
    msg.textContent = "";
    if (!phoneOk(payload.phone || "")) { msg.textContent = "Введите номер полностью"; return; }
    if (!payload.consent) { msg.textContent = "Отметьте согласие на обработку данных"; return; }
    btn.disabled = true;
    send(payload).then(function (res) {
      btn.disabled = false;
      if (res.ok) {
        $$(".q-step, .field, .consent, .tabs, .q-progress, button[type=submit], .form-msg", form).forEach(function (el) { el.hidden = true; el.classList.remove("on"); });
        $("[data-done]", form).classList.add("on");
      } else {
        msg.textContent = res.error || "Не получилось отправить. Позвоните нам";
      }
    }).catch(function () { btn.disabled = false; msg.textContent = "Нет связи. Попробуйте ещё раз"; });
  }

  /* Квиз: 3 шага, переход дальше сразу по выбору ответа */
  var quiz = $("#quiz-form"), source = "quiz";
  function presetAge(age) {
    if (!quiz) return;
    var r = quiz.querySelector('input[name=age][value="' + age + '"]');
    if (r) { r.checked = true; go(2); }
  }
  function go(n) {
    $$(".q-step", quiz).forEach(function (s) { s.classList.toggle("on", s.dataset.step === String(n)); });
    $$(".q-progress i", quiz).forEach(function (i, k) { i.classList.toggle("on", k < n); });
  }
  if (quiz) {
    $$("[data-source]").forEach(function (a) { a.addEventListener("click", function () { source = a.dataset.source; }); });
    $$('input[name=age]', quiz).forEach(function (r) { r.addEventListener("change", function () { setTimeout(function () { go(2); }, 180); }); });
    $$('input[name=experience]', quiz).forEach(function (r) { r.addEventListener("change", function () { setTimeout(function () { go(3); $("#q-phone").focus({ preventScroll: true }); }, 180); }); });
    $$("[data-back]", quiz).forEach(function (b) {
      b.addEventListener("click", function () { var cur = Number($(".q-step.on", quiz).dataset.step); go(Math.max(1, cur - 1)); });
    });
    quiz.addEventListener("submit", function (e) {
      e.preventDefault();
      var f = new FormData(quiz);
      submitForm(quiz, {
        age: f.get("age"), experience: f.get("experience"), child_name: f.get("child_name"),
        phone: f.get("phone"), channel: f.get("channel"), consent: !!f.get("consent"),
        website: f.get("website"), source: source === "card" ? "card" : "quiz"
      }, $("button[type=submit]", quiz));
    });
  }
  var fin = $("#final-form");
  if (fin) fin.addEventListener("submit", function (e) {
    e.preventDefault();
    var f = new FormData(fin);
    submitForm(fin, { phone: f.get("phone"), consent: !!f.get("consent"), website: f.get("website"), source: "final" }, $("button[type=submit]", fin));
  });

  /* Показать или скрыть пароль */
  $$("[data-pw-toggle]").forEach(function (b) {
    b.addEventListener("click", function () {
      var i = document.getElementById(b.dataset.pwToggle);
      var show = i.type === "password";
      i.type = show ? "text" : "password";
      b.textContent = show ? "Скрыть" : "Показать";
    });
  });

  /* Сигнал «я на сайте» раз в минуту, пока вкладка открыта: для счётчика онлайн в панели */
  setInterval(function () {
    if (document.visibilityState !== "visible") return;
    fetch("/api/ping", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf } }).catch(function () {});
  }, 60000);

  /* Подтверждение удаления аккаунта */
  $$("[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); });
  });
})();
