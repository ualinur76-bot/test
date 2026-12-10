/* Скрипт панели. Отдаётся только администратору */
(function () {
  "use strict";
  var csrf = document.querySelector('meta[name="csrf-token"]').content;
  var toast = document.getElementById("toast"), t;
  function say(msg) { toast.textContent = msg; toast.classList.add("on"); clearTimeout(t); t = setTimeout(function () { toast.classList.remove("on"); }, 1800); }
  var base = location.pathname.replace(/\/(applications|users|audit)?\/?$/, "");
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
  var copy = document.querySelector("[data-copy-btn]");
  if (copy) copy.addEventListener("click", function () {
    navigator.clipboard.writeText(copy.parentNode.dataset.copy).then(function () { say("Ключ скопирован"); });
  });
})();
