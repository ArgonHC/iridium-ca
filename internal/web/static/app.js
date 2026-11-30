// Iridium admin UI: progressive enhancement only. Everything works without JS.
(function () {
  "use strict";
  var root = document.documentElement;
  function storedTheme() { try { return localStorage.getItem("iridium-theme"); } catch (e) { return null; } }
  function applyTheme(t) { if (t === "light" || t === "dark") { root.setAttribute("data-theme", t); } else { root.removeAttribute("data-theme"); } }
  applyTheme(storedTheme());

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
      b.addEventListener("click", function () {
        var cur = root.getAttribute("data-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
        var next = cur === "dark" ? "light" : "dark";
        applyTheme(next);
        try { localStorage.setItem("iridium-theme", next); } catch (e) {}
      });
    });
    document.querySelectorAll("form[data-confirm]").forEach(function (f) {
      f.addEventListener("submit", function (ev) { if (!window.confirm(f.getAttribute("data-confirm"))) { ev.preventDefault(); } });
    });
    document.querySelectorAll("select[data-autosubmit]").forEach(function (s) {
      s.addEventListener("change", function () { s.form.submit(); });
    });
    document.querySelectorAll("[data-copy]").forEach(function (b) {
      b.addEventListener("click", function () {
        var el = document.querySelector(b.getAttribute("data-copy"));
        if (!el || !navigator.clipboard) { return; }
        navigator.clipboard.writeText(el.textContent.trim()).then(function () {
          var old = b.textContent; b.textContent = "Copied"; setTimeout(function () { b.textContent = old; }, 1500);
        });
      });
    });
    var preset = document.querySelector("select[data-preset]");
    if (preset) {
      preset.addEventListener("change", function () {
        var o = preset.selectedOptions[0];
        var notes = document.querySelector("[data-preset-notes]");
        if (notes) { notes.textContent = o ? (o.getAttribute("data-notes") || "") : ""; }
        if (!o || !o.value) { return; }
        var prof = document.querySelector("select[data-profile-select]");
        if (prof) { prof.value = o.getAttribute("data-profile"); }
        var kt = document.querySelector("select[data-keytype]");
        if (kt) { kt.value = o.getAttribute("data-keytype"); }
        var fmt = document.querySelector("select[data-format]");
        if (fmt) { fmt.value = o.getAttribute("data-format") === "p12" ? "p12" : "pem-zip"; }
      });
    }
  });
})();

// v0.2: timeline bar heights (CSP forbids inline style attributes) and "select all".
(function () {
  document.querySelectorAll(".timeline .bar[data-h]").forEach(function (b) {
    b.style.height = Math.max(2, parseInt(b.getAttribute("data-h"), 10) || 0) + "%";
  });
  var all = document.querySelector("input[data-checkall]");
  if (all) {
    all.addEventListener("change", function () {
      document.querySelectorAll("input[type=checkbox][name=ids]").forEach(function (c) { c.checked = all.checked; });
    });
  }
})();
