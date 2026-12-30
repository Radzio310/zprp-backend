/* Motyw i marginesy z aplikacji: /certyfikat#token&theme=dark&top=32&bottom=16. Działa przed pierwszą klatką,
   dlatego to zwykły skrypt w <head>, nie moduł. W przeglądarce motyw idzie za systemem. */
(function () {
  var q = new URLSearchParams(location.hash.slice(1).split("&").slice(1).join("&")), root = document.documentElement, app = Boolean(window.ReactNativeWebView), sys = matchMedia("(prefers-color-scheme:dark)");
  var asked = q.get("theme");
  function paint() {
    var dark = asked ? asked === "dark" : !app && sys.matches; root.dataset.theme = dark ? "dark" : "light";
    document.querySelector("meta[name=theme-color]").content = dark ? "#06080E" : "#F4EFE9";
  }
  function edge(name, v) { if (v !== null && v !== "" && isFinite(v)) root.style.setProperty(name, Math.max(0, Math.min(120, +v)) + "px"); else if (app) root.style.setProperty(name, "0px"); }
  paint(); if (sys.addEventListener) sys.addEventListener("change", paint);
  edge("--st", q.get("top")); edge("--sb", q.get("bottom"));
  /** Aplikacja: klawiatura zasłania dolny pasek, więc margines pod nim znika. */
  window.__certBottom = function (v) { edge("--sb", v); };
})();
