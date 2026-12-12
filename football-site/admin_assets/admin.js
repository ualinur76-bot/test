/* Скрипт панели. Отдаётся только администратору */
(function () {
  "use strict";
  var csrf = document.querySelector('meta[name="csrf-token"]').content;
  var toast = document.getElementById("toast"), t;
  function say(msg) { toast.textContent = msg; toast.classList.add("on"); clearTimeout(t); t = setTimeout(function () { toast.classList.remove("on"); }, 1800); }
  var base = location.pathname.replace(/\/(applications|users|audit|stats|team)?\/?$/, "");
  function save(id, payload, el) {
    fetch(base + "/applications/" + id, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(payload)
    }).then(function (r) {
      if (!r.ok) throw new Error();
      el.classList.add("saved"); setTimeout(function () { el.classList.remove("saved"); }, 900);
      say("Сохранено");
    }).catch(function () { say("Не сохранилось. Обновите страницу"); });
  }
  document.querySelectorAll(".row[data-id]").forEach(function (row) {
    var id = row.dataset.id;
    var sel = row.querySelector('[data-field="status"]');
    sel.addEventListener("change", function () {
      sel.className = "inp sel st-" + sel.value;
      save(id, { status: sel.value }, sel);
    });
    var note = row.querySelector('[data-field="note"]'), old = note.value;
    function commit() { if (note.value !== old) { old = note.value; save(id, { note: note.value }, note); } }
    note.addEventListener("blur", commit);
    note.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); note.blur(); } });
  });
  /* Готовые наборы прав: ставят галочки одним нажатием */
  document.querySelectorAll("[data-preset]").forEach(function (b) {
    b.addEventListener("click", function () {
      var want = b.dataset.preset.split(","), form = b.closest("form");
      form.querySelectorAll("input[type=checkbox]").forEach(function (c) { c.checked = want.indexOf(c.name.slice(2)) !== -1; });
    });
  });
  /* Подтверждение опасных действий */
  document.querySelectorAll("[data-confirm]").forEach(function (b) {
    b.addEventListener("click", function (e) { if (!window.confirm(b.dataset.confirm)) e.preventDefault(); });
  });
  /* Счётчик «сейчас на сайте» обновляется сам */
  var online = document.querySelectorAll("[data-online]");
  if (online.length) setInterval(function () {
    if (document.visibilityState !== "visible") return;
    fetch(base + "/stats/online", { credentials: "same-origin" }).then(function (r) { return r.json(); })
      .then(function (d) { online.forEach(function (el) { el.textContent = d.online; }); }).catch(function () {});
  }, 30000);
  document.querySelectorAll("[data-busy]").forEach(function (b) {
    b.closest("form").addEventListener("submit", function () { b.textContent = b.dataset.busy; b.disabled = true; });
  });
  var copy = document.querySelector("[data-copy-btn]");
  if (copy) copy.addEventListener("click", function () {
    navigator.clipboard.writeText(copy.parentNode.dataset.copy).then(function () { say("Ключ скопирован"); });
  });

  /* Обратный отсчёт до повторной отправки кода */
  Array.prototype.slice.call(document.querySelectorAll("[data-wait]")).forEach(function (b) {
    var left = Number(b.dataset.wait) || 0;
    if (!left) return;
    var lower = b.dataset.label.charAt(0) === b.dataset.label.charAt(0).toLowerCase();
    var t = setInterval(function () {
      left -= 1;
      if (left <= 0) { clearInterval(t); b.disabled = false; b.textContent = b.dataset.label; return; }
      b.textContent = (lower ? "отправить ещё раз можно через " : "Отправить ещё раз через ") + left + "\u00a0сек";
    }, 1000);
  });
})();
