/* Edytor certyfikatów kursu: ekran startowy, stan projektu, zapis i eksport. */
import { api, hasToken } from "./api.js";
import { h, icon, btn, ibtn, field, toast, clearToasts, dialog, confirmBox, closeTop, debounce, plural } from "./ui.js";
import { DESIGNS, laid, voiced, format, newScene, districtPalette, make, roster, personData, fill, uid } from "./scena.js";
import { drawScene, measurer, ready, whenImageLoads, image } from "./rysuj.js";
import { png, pdf, deliver, native, post, safeName, pixels } from "./plik.js";
import { stage } from "./stol.js";
import * as Panels from "./panele.js";
import { between, reformat, heal } from "./ulepsz.js";
import { signFor } from "./podpis.js";
import { allowVoice, stopVoice } from "./glos.js";

const app = document.getElementById("app"), phone = () => matchMedia("(max-width:820px)").matches;
const TABS = [["fix", "Ulepsz", "spark", Panels.fixPanel], ["look", "Wygląd", "look", Panels.lookPanel], ["bg", "Tło", "bg", Panels.bgPanel], ["add", "Dodaj", "plus", Panels.addPanel], ["content", "Treść", "form", Panels.contentPanel], ["people", "Osoby", "people", Panels.peoplePanel], ["layers", "Warstwy", "layers", Panels.layersPanel]];
let boot = null;

// ── start ──────────────────────────────────────────────────────────────────
async function start() {
  if (!hasToken()) return dead("Ten adres jest niepełny", "Otwórz edytor z aplikacji BAZA albo skopiuj cały link.");
  try { boot = await api("/boot"); } catch (e) { return dead(e.status === 401 ? "Link już nie działa" : "Nie udało się otworzyć edytora", e.message, e.status !== 401); }
  allowVoice(boot.speech); boot.palette = districtPalette(boot.province.colors);
  document.documentElement.style.setProperty("--c1", boot.province.colors[0]); document.documentElement.style.setProperty("--c2", boot.province.colors[1]);
  if (boot.project_id && boot.projects.some((p) => p.id === boot.project_id)) await openProject(boot.project_id); else home();
  // Aplikacja zdejmuje swoją zasłonę dopiero z gotowego ekranu: kroje i herb już są.
  await Promise.race([Promise.all([document.fonts.ready, ...[...document.querySelectorAll(".hh img")].map((i) => i.decode().catch(() => {}))]), wait(1500)]); post({ type: "ready" });
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
/** Zmiana ekranu, w której `from` (miniatura) rośnie w kartkę edytora albo kartka wraca do `to()`. */
function morph(from, change, to) {
  if (!document.startViewTransition || matchMedia("(prefers-reduced-motion:reduce)").matches || !(from || to)) return change();
  if (from) from.style.viewTransitionName = "cert"; let back = null;
  const t = document.startViewTransition(async () => { if (from) from.style.viewTransitionName = ""; await change(); back = to ? to() : null; if (back) back.style.viewTransitionName = "cert"; });
  t.finished.finally(() => { if (back) back.style.viewTransitionName = ""; }); t.ready.catch(() => {}); return t.updateCallbackDone.catch(() => {});
}
function dead(title, text, again) { post({ type: "ready" }); app.replaceChildren(h("main", { class: "dead" }, h("div", { class: "arcs" }, h("i"), h("i"), h("i")), h("h1", null, title), h("p", null, text), again && btn("Spróbuj ponownie", () => location.reload(), { kind: "main" }), native() && btn("Wróć do aplikacji", () => post({ type: "close" })))); }

const defaults = () => ({ kurs: "kurs na sędziego piłki ręcznej", edycja: "", organizator: boot.province.key === "SLASKIE" ? "Śląski Związek Piłki Ręcznej" : "", miejsce: "", od: "", do: "", data: "", numer: "{nr}/{rok}", own: [] });
const envFor = (scene, who, preview = true) => ({ vars: scene.vars, who: personData(who), crest: boot.province.crest, preview });
function paintThumb(canvas, scene, width = 320) { const W = width, Hh = Math.round((width * scene.h) / scene.w); canvas.width = W; canvas.height = Hh; const env = envFor(scene, roster(scene, boot.people)[0]); return ready(scene, env, W).then(() => { drawScene(canvas.getContext("2d"), scene, env, W, Hh, false); canvas.classList.add("in"); canvas.parentNode?.classList.remove("wait"); }); }

/** Żywy nagłówek listy: zwija się z przewijaniem, a pigułki minionych sekcji zapalają się pod paskiem. */
let onScroll = null, homeY = 0;
window.addEventListener("scroll", () => onScroll && onScroll(), { passive: true });
function liveHeader(sub, sections) {
  const pills = sections.map((s) => h("button", { type: "button", onClick: () => window.scrollTo({ top: s.getBoundingClientRect().top + scrollY - pad() - 108, behavior: "smooth" }) }, s.dataset.name)), rail = h("nav", { class: "hh-rail", "aria-label": "Sekcje" }, pills), pad = () => el.querySelector("h1").offsetTop - 15;
  const el = h("header", { class: "hh" }, h("div", { class: "hh-bg" }), h("div", { class: "hh-in" }, h("img", { src: boot.province.crest, alt: "" }), h("h1", null, "Certyfikaty kursu"), h("p", null, sub), pills.length > 1 && rail, native() && ibtn("close", "Zamknij", () => post({ type: "close" }), { class: "round" })));
  let last = -2;
  onScroll = () => {
    if (!el.isConnected) return; el.style.setProperty("--k", String(Math.max(0, Math.min(1, scrollY / 56)))); if (pills.length < 2) return;
    const edge = pad() + 60; let at = -1; sections.forEach((s, i) => { if (s.firstChild.getBoundingClientRect().bottom < edge + (i ? 44 : 0)) at = i; }); if (at === last) return; last = at;
    el.classList.toggle("railed", at >= 0); pills.forEach((b, i) => { b.classList.toggle("lit", i <= at); b.classList.toggle("now", i === at); }); if (at >= 0) rail.scrollTo({ left: pills[at].offsetLeft - 60, behavior: "smooth" });
  };
  requestAnimationFrame(() => onScroll && onScroll()); return el;
}

async function home() {
  window.onbeforeunload = null; ed.scene = null;
  const main = h("main", { class: "home" }); app.replaceChildren(main); let list = boot.projects;
  const render = () => {
    const mine = list.filter((p) => p.kind === "project"), tpl = list.filter((p) => p.kind === "template"), seasons = [...new Set(tpl.map((p) => p.season || ""))].sort().reverse();
    const card = (p) => h("article", { class: "proj", "data-id": p.id }, h("button", { type: "button", class: "proj-o", onClick: (e) => pick(e, (el) => (p.kind === "template" ? fromTemplate(p, el) : openProject(p.id, el))) }, h("div", { class: "proj-t" }, p.thumb ? h("img", { src: p.thumb, alt: "" }) : icon("bg", 34)), h("b", null, p.name), h("small", null, p.kind === "template" ? "Użyj szablonu" : ago(p.updated_at))), ibtn("more", `Więcej: ${p.name}`, () => menu(p)));
    const parts = [
      mine.length ? h("section", { "data-name": "Twoje" }, h("h2", null, "Twoje certyfikaty"), h("div", { class: "projs" }, mine.map(card))) : null,
      seasons.map((s) => h("section", { "data-name": s ? `Szablony ${s}` : "Szablony" }, h("h2", null, s ? `Szablony ${s}` : "Szablony okręgu"), h("div", { class: "projs" }, tpl.filter((p) => (p.season || "") === s).map(card)))),
      h("section", { "data-name": "Wzory" }, h("h2", null, mine.length || tpl.length ? "Zacznij od nowa" : "Wybierz pierwszy certyfikat"), h("p", { class: "note" }, "Każdy projekt możesz potem zmienić w całości: format, barwy, tło i każdy napis."), h("div", { class: "projs" }, DESIGNS.map((d, i) => { const c = h("canvas"); setTimeout(() => c.isConnected && paintThumb(c, newScene({ design: d.id, palette: boot.palette, vars: defaults() })), 60 + i * 70); return h("article", { class: "proj" }, h("button", { type: "button", class: "proj-o", onClick: (e) => pick(e, (el) => create(d, el)) }, h("div", { class: "proj-t wait" }, c), h("b", null, d.name))); }))),
    ].flat().filter(Boolean);
    main.replaceChildren(h("div", { class: "wash" }), liveHeader(`${cap(boot.province.name)} · ${plural(boot.people.filter((p) => p.course).length, "osoba", "osoby", "osób")} na kursie`, parts), ...parts);
  };
  let held = false;
  const pick = async (e, go) => { if (held) return; held = true; const box = e.currentTarget.closest(".proj"); box.classList.add("busy"); await go(box.querySelector(".proj-t img,.proj-t canvas")); held = false; box.classList.remove("busy"); };
  const reload = async () => { try { const next = (await api("/projects")).projects, same = JSON.stringify(next) === JSON.stringify(list); boot.projects = list = next; if (main.isConnected && !same) render(); } catch (e) { toast(e.message); } };
  const menu = (p) => dialog(p.name, (d) => h("div", { class: "menu" },
    btn(p.kind === "template" ? "Nowy certyfikat z szablonu" : "Otwórz", () => { d.close(); if (p.kind === "template") fromTemplate(p); else openProject(p.id); }, { ico: "next" }), p.kind === "template" && btn("Edytuj szablon", () => { d.close(); openProject(p.id); }, { ico: "edit" }),
    btn("Zmień nazwę", () => { d.close(); rename(p); }, { ico: "edit" }), btn("Zrób kopię", async () => { d.close(); await run(() => api("/projects", { method: "POST", json: { copy_of: p.id, kind: p.kind, name: `${p.name} (kopia)` } })); reload(); }, { ico: "copy" }),
    p.kind === "project" && btn("Zapisz jako szablon", () => { d.close(); saveTemplate(p.id, p.name, reload); }, { ico: "star" }), btn("Usuń", async () => { d.close(); if (await run(() => api(`/projects/${p.id}`, { method: "DELETE" }))) toast("Usunięto.", { label: "Cofnij", run: async () => { await run(() => api(`/projects/${p.id}/restore`, { method: "POST" })); reload(); } }); reload(); }, { ico: "trash", kind: "danger" })));
  const rename = (p) => dialog("Zmień nazwę", (d) => { let n = p.name, s = p.season || ""; return h("form", { onSubmit: async (e) => { e.preventDefault(); d.close(); await run(() => api(`/projects/${p.id}`, { method: "PUT", json: { rev: p.rev, name: n, season: s } })); reload(); } }, field("Nazwa", n, (v) => { n = v; }), p.kind === "template" && field("Rok albo edycja", s, (v) => { s = v; }), h("div", { class: "row end" }, h("button", { class: "btn main", type: "submit" }, "Zapisz"))); });
  render(); reload();
}
const cap = (s) => s.charAt(0) + s.slice(1).toLowerCase();
function ago(iso) { const m = Math.round((Date.now() - new Date(iso)) / 60000); if (m < 2) return "przed chwilą"; if (m < 60) return `${m} min temu`; if (m < 1440) return `${Math.round(m / 60)} godz. temu`; return new Date(iso).toLocaleDateString("pl-PL", { day: "numeric", month: "long", year: "numeric" }); }
async function run(fn) { try { return await fn(); } catch (e) { toast(e.message); return null; } }
const year = () => String(new Date().getFullYear());
async function create(d, el) { const scene = newScene({ design: d.id, palette: boot.palette, vars: defaults() }); const p = await run(() => api("/projects", { method: "POST", json: { name: `Certyfikat ${d.name}`, scene } })); if (p) await enter(p, el); }
const clean = (scene) => ({ ...scene, people: { all: true, off: [], over: {}, guests: [], first: 1 } });
async function fromTemplate(t, el) { const src = await run(() => api(`/projects/${t.id}`)); if (!src) return; const p = await run(() => api("/projects", { method: "POST", json: { name: `${t.name} – certyfikaty`, scene: clean(src.scene), thumb: src.thumb } })); if (p) await enter(p, el); }
function saveTemplate(id, name, done) { dialog("Zapisz jako szablon", (d) => { let n = name, s = year(); return h("form", { onSubmit: async (e) => { e.preventDefault(); d.close(); if (ed.project && ed.project.id === id) await ed.save(); const src = await run(() => api(`/projects/${id}`)); if (src && (await run(() => api("/projects", { method: "POST", json: { kind: "template", name: n, season: s, scene: clean(src.scene), thumb: src.thumb } })))) toast("Szablon jest gotowy. Znajdziesz go na liście certyfikatów."); if (done) done(); } }, h("p", { class: "note" }, "Szablon zapamięta wygląd i treść, bez nazwisk uczestników."), field("Nazwa", n, (v) => { n = v; }), field("Rok albo edycja", s, (v) => { s = v; }), h("div", { class: "row end" }, h("button", { class: "btn main", type: "submit" }, "Zapisz szablon"))); }); }
async function openProject(id, el) { const p = await run(() => api(`/projects/${id}`)); if (p) await enter(p, el); else if (!el) home(); }

// ── edytor ─────────────────────────────────────────────────────────────────
let flight = null; const glide = (from) => { if (from && from.format === ed.scene.format && !matchMedia("(prefers-reduced-motion:reduce)").matches) flight = { from, to: ed.scene, at: performance.now() }; table.redraw(); };
const undo = [], redo = []; let lastKey = "", lastAt = 0, before = null;
const draftKey = (id) => `cert-draft:${id}`;
const ed = {
  get boot() { return boot; }, scene: null, project: null, sel: new Set(), jobs: new Map(), tab: "", person: "", tokOpen: false, clip: [],
  env() { const list = roster(ed.scene, boot.people), who = list.find((p) => p.id === ed.person) || list[0] || boot.people.find((p) => p.id === ed.person); return envFor(ed.scene, who); },
  selected: () => (ed.scene ? ed.scene.elements.filter((e) => ed.sel.has(e.id)) : []),
  select(ids) { ed.sel = new Set(ids); paintInspector(); if (ed.tab === "layers") paintPanel(); table.redraw(); },
  /** Zmiana układu w locie: elementy jadą na nowe miejsca, a w projekcie od razu jest wynik. */
  fly(next) { const from = ed.view(); ed.sel = new Set(); ed.commit(next); glide(from); paintInspector(); },
  view() { if (!flight) return ed.scene; const t = (performance.now() - flight.at) / 560; if (flight.to !== ed.scene || t >= 1) { flight = null; return ed.scene; } requestAnimationFrame(() => table.redraw()); return between(flight.from, ed.scene, Math.max(0, t)); },
  sceneThumb: (c, sc) => paintThumb(c, sc, 260), sampleEnv: () => envFor(ed.scene, { first: "Anna", last: "Kowalska", nr: "1", over: {} }),
  /** Jedyna droga zmiany sceny. `key` skleja kolejne drobne zmiany w jeden krok cofania. */
  commit(next, key = "") {
    const now = Date.now(); if (!(key && key === lastKey && (key === "drag" || now - lastAt < 900))) { undo.push(ed.scene); if (undo.length > 120) undo.shift(); if (key === "drag") before = ed.scene; } redo.length = 0; lastKey = key; lastAt = now; ed.scene = next; changed();
  },
  patchMany(list, key) { const by = new Map(list); ed.commit({ ...ed.scene, touched: true, elements: ed.scene.elements.map((e) => (by.has(e.id) ? { ...e, ...by.get(e.id) } : e)) }, key); },
  patch: (id, p, key) => ed.patchMany([[id, p]], key),
  settle() { lastKey = ""; paintInspector(); }, revert() { if (before && lastKey === "drag") { ed.scene = undo.pop(); lastKey = ""; changed(); } },
  refresh: () => { paintPanel(); paintInspector(); }, onZoom: (z) => { const b = document.getElementById("zoom"); if (b) b.textContent = `${Math.round(z * 100)}%`; },
  open: (t) => setTab(t), show(id) { ed.person = id; paintPerson(); table.redraw(); },
  add(e) { const top = { ...e }; ed.commit({ ...ed.scene, touched: true, elements: [...ed.scene.elements, top] }); if (phone()) setTab(""); ed.select([top.id]); },
  addAsset(a) { const k = Math.min(ed.scene.w, ed.scene.h) * 0.3, r = a.width / a.height, w = r >= 1 ? k * 1.2 : k * r, hh = w / r; ed.add(make.image(a.url, (ed.scene.w - w) / 2, (ed.scene.h - hh) / 2, w, hh, { name: a.kind === "signature" ? "Skan podpisu" : "Obraz" })); },
  remove() { const n = ed.selected().filter((e) => !e.locked); if (!n.length) return toast("Ten element jest zablokowany."); const s = new Set(n.map((e) => e.id)); ed.commit({ ...ed.scene, touched: true, elements: ed.scene.elements.filter((e) => !s.has(e.id)) }); ed.select([]); toast("Usunięto.", { label: "Cofnij", run: () => step(undo, redo) }); },
  duplicate(from = ed.selected()) { if (!from.length) return; const c = from.map((e) => ({ ...e, id: uid(), x: e.x + 5, y: e.y + 5, locked: false })); ed.commit({ ...ed.scene, touched: true, elements: [...ed.scene.elements, ...c] }); ed.select(c.map((e) => e.id)); },
  reorder(d) { const els = [...ed.scene.elements], idx = els.map((e, i) => (ed.sel.has(e.id) ? i : -1)).filter((i) => i >= 0); if (d > 0) idx.reverse(); for (const i of idx) { const j = i + d; if (j >= 0 && j < els.length && !ed.sel.has(els[j].id)) [els[i], els[j]] = [els[j], els[i]]; } ed.commit({ ...ed.scene, touched: true, elements: els }); if (ed.tab === "layers") paintPanel(); },
  align(to) { const s = ed.selected(), one = s.length === 1, b = one ? { x: 0, y: 0, w: ed.scene.w, h: ed.scene.h } : table.box(s); ed.patchMany(s.map((e) => { const hh = table.height(e); return [e.id, { al: { x: b.x }, ac: { x: b.x + (b.w - e.w) / 2 }, ar: { x: b.x + b.w - e.w }, at: { y: b.y }, am: { y: b.y + (b.h - hh) / 2 }, ab: { y: b.y + b.h - hh } }[to]]; })); paintInspector(); },
  distribute(ax) { const s = ed.selected(), len = (e) => (ax === "x" ? e.w : table.height(e)), l = [...s].sort((a, b) => a[ax] - b[ax]), a = l[0][ax], z = l[l.length - 1], room = z[ax] + len(z) - a - l.reduce((q, e) => q + len(e), 0), gap = room / (l.length - 1); let at = a; ed.patchMany(l.map((e) => { const r = [e.id, { [ax]: at }]; at += len(e) + gap; return r; })); },
  setFormat(id) { ed.commit(reformat(ed.scene, id, measurer(ed.env()))); ed.sel = new Set(); table.zoom(0); table.layout(); ed.refresh(); },
  setVoice(id) { ed.commit({ ...ed.scene, voice: id, elements: voiced(ed.scene.elements, id, ed.scene.design) }); ed.refresh(); ready(ed.scene, ed.env()).then(() => table.redraw()); },
  setDesign(id) { const d = DESIGNS.find((x) => x.id === id), touched = ed.scene.touched; ed.commit({ ...ed.scene, design: id, touched: false, elements: laid(d, ed.scene.w, ed.scene.h, ed.scene.voice), bg: { ...ed.scene.bg, type: "pattern", id: d.bg, veil: 0, opacity: 1, zoom: 1, dx: 0, dy: 0 } }); ed.sel = new Set(); ed.refresh(); if (touched) toast("Układ złożony od nowa.", { label: "Cofnij", run: () => step(undo, redo) }); },
  bgThumb(c, id) { setTimeout(() => c.isConnected && paintThumb(c, { ...ed.scene, elements: [], bg: { ...ed.scene.bg, type: "pattern", id, veil: 0, opacity: 1, zoom: 1, dx: 0, dy: 0 } }, 260), 20); },
  designThumb(c, id) { const d = DESIGNS.find((x) => x.id === id), sc = { ...ed.scene, elements: laid(d, ed.scene.w, ed.scene.h, ed.scene.voice), bg: { ...ed.scene.bg, type: "pattern", id: d.bg, veil: 0, opacity: 1 } }; setTimeout(() => c.isConnected && paintThumb(c, sc, 260), 30 + DESIGNS.indexOf(d) * 45); },
  elementThumb(c, e) { const k = Math.min(130 / e.w, 74 / e.h), x = c.getContext("2d"), one = { ...ed.scene, elements: [{ ...e, x: (150 / k - e.w) / 2, y: (90 / k - e.h) / 2 }] }; import("./rysuj.js").then((m) => m.drawElements(x, one, ed.env(), k)); },
  setImageBg(a) { const it = image(a.url); it.ready.then(() => { let dark = false; try { const c = document.createElement("canvas"); c.width = c.height = 24; const x = c.getContext("2d"); x.drawImage(it.img, 0, 0, 24, 24); const d = x.getImageData(6, 6, 12, 12).data; let s = 0; for (let i = 0; i < d.length; i += 4) s += 0.21 * d[i] + 0.72 * d[i + 1] + 0.07 * d[i + 2]; dark = s / (d.length / 4) < 105; } catch { /* zostaje jasne */ } ed.commit({ ...ed.scene, bg: { ...ed.scene.bg, type: "image", src: a.url, dark, zoom: 1, dx: 0, dy: 0, opacity: 1 } }); ed.refresh(); }); },
  upload(kind, replace) { const i = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp" }); i.addEventListener("change", async () => { const f = i.files[0]; if (!f) return; if (f.size > 15 * 1048576) return toast("Plik ma ponad 15 MB. Zmniejsz go i spróbuj ponownie."); toast("Wgrywam obraz…"); const a = await run(() => api(`/assets?kind=${kind}`, { method: "POST", body: f })); if (!a) return; boot.assets.unshift(a); if (kind === "background") ed.setImageBg(a); else if (replace) ed.patch(replace, { src: a.url }); else ed.addAsset(a); ed.refresh(); toast("Obraz jest na miejscu."); }); i.click(); },
  sign: (id) => signFor(ed, id),
  watchJob(id) {
    if (ed.jobs.has(id)) return; ed.jobs.set(id, { progress: 0.03 }); if (ed.tab === "bg") paintPanel(true); let miss = 0;
    const tick = async () => { let j; try { j = await api(`/jobs/${id}`); miss = 0; } catch { if (++miss > 8) { ed.jobs.delete(id); return; } setTimeout(tick, 4000); return; }
      if (j.status === "painting") { ed.jobs.set(id, j); const bars = document.querySelectorAll(".job .bar i"), n = [...ed.jobs.keys()].indexOf(id); if (bars[n]) bars[n].style.width = `${Math.round(j.progress * 100)}%`; setTimeout(tick, 2500); return; }
      ed.jobs.delete(id); if (j.status === "done" && j.asset) { boot.assets.unshift(j.asset); if (ed.scene) { ed.setImageBg(j.asset); toast("Tło jest gotowe.", { label: "Cofnij", run: () => step(undo, redo) }); } } else { boot.paint.used = Math.max(0, boot.paint.used - 1); toast(j.error || "Nie udało się namalować tła."); } if (ed.scene) ed.refresh(); };
    setTimeout(tick, 1500);
  },
  editText() { const e = ed.selected()[0]; if (!e) return; if (phone()) setTab("ins"); const t = document.getElementById("ins-text"); if (t) { t.focus(); if (!phone()) t.select(); } },
  save: () => save(),
};
const table = stage(ed); whenImageLoads(() => table.redraw());
function step(from, to) { if (!from.length) return; to.push(ed.scene); const was = ed.view(); ed.scene = from.pop(); glide(was); lastKey = ""; ed.sel = new Set([...ed.sel].filter((i) => ed.scene.elements.some((e) => e.id === i))); changed(true); table.layout(); ed.refresh(); }
function changed(skip) { table.redraw(); marks(); setSave("edit"); try { localStorage.setItem(draftKey(ed.project.id), JSON.stringify({ rev: ed.project.rev, scene: ed.scene })); } catch { /* pamięć przeglądarki pełna */ } if (!skip && ed.tab === "layers" && !table.busy()) lazyPanel(); lazySave(); }
const lazyPanel = debounce(() => ed.tab === "layers" && paintPanel(), 250);
function marks() { const u = document.getElementById("undo"), r = document.getElementById("redo"); if (u) u.disabled = !undo.length; if (r) r.disabled = !redo.length; paintPerson(); }

// ── zapis ──────────────────────────────────────────────────────────────────
let saving = null, again = false, retry = 0;
const lazySave = debounce(() => save(), 1300);
function setSave(s) { const el = document.getElementById("saved"); if (!el) return; el.dataset.s = s; el.textContent = { ok: "Zapisano", edit: "Zapisuję…", off: "Brak sieci, zmiany czekają", bad: "Konflikt zmian" }[s]; }
function thumbData() { const c = document.createElement("canvas"), W = ed.scene.w >= ed.scene.h ? 440 : 300; c.width = W; c.height = Math.round((W * ed.scene.h) / ed.scene.w); drawScene(c.getContext("2d"), ed.scene, ed.env(), c.width, c.height, false); return c.toDataURL("image/jpeg", 0.8); }
async function save() {
  if (saving) { again = true; await saving; return; } if (!ed.project) return; clearTimeout(retry);
  const p = ed.project, scene = ed.scene; let thumb; try { thumb = thumbData(); } catch { /* bez miniatury */ }
  saving = (async () => {
    try { const r = await api(`/projects/${p.id}`, { method: "PUT", json: { rev: p.rev, scene, thumb, name: p.name } }); p.rev = r.rev; if (ed.scene === scene) { localStorage.removeItem(draftKey(p.id)); setSave("ok"); } else again = true; }
    catch (e) { if (e.status === 409) { setSave("bad"); conflict(p); } else if (e.status === 0 || e.status >= 500) { setSave("off"); retry = setTimeout(() => save(), 7000); } else { setSave("off"); toast(e.message); } }
  })();
  await saving; saving = null; if (again) { again = false; await save(); }
}
let asked = false;
function conflict(p) { if (asked) return; asked = true; const mine = ed.scene; dialog("Ktoś zmienił ten projekt", (d) => [h("p", { class: "lead" }, "Otwarto go też na innym urządzeniu i tam zapisano nowszą wersję. Co zrobić z Twoimi zmianami?"), h("div", { class: "menu" }, btn("Zapisz moje jako kopię", async () => { d.close(); const c = await run(() => api("/projects", { method: "POST", json: { name: `${p.name} (moja wersja)`, scene: mine } })); if (c) enter(c); }, { kind: "main" }), btn("Wczytaj nowszą wersję", () => { d.close(); localStorage.removeItem(draftKey(p.id)); openProject(p.id); }))], { onClose: () => { asked = false; } }); }
window.addEventListener("online", () => ed.project && save());
document.addEventListener("visibilitychange", () => { if (document.hidden && ed.project && document.getElementById("saved")?.dataset.s === "edit") save(); });

// ── ekran edytora ──────────────────────────────────────────────────────────
/** Otwiera projekt; `from` to miniatura, z której wyrasta kartka. */
function enter(p, from) {
  homeY = scrollY; return morph(from, async () => { mount(p); await Promise.race([ready(ed.scene, ed.env()), wait(1200)]); if (ed.project === p) table.flush(); });
}
function mount(p) {
  onScroll = null; window.scrollTo(0, 0);
  ed.project = p; ed.scene = p.scene; ed.sel = new Set(); ed.person = ""; undo.length = redo.length = 0; lastKey = "";
  let pending = null; try { pending = JSON.parse(localStorage.getItem(draftKey(p.id)) || "null"); } catch { /* uszkodzony szkic */ }
  const title = h("input", { class: "title", "aria-label": "Nazwa certyfikatu", maxlength: "120" }); title.value = p.name; title.addEventListener("input", () => { p.name = title.value; setSave("edit"); lazySave(); });
  app.replaceChildren(h("div", { class: "ed", id: "ed" },
    h("header", { class: "top" }, ibtn("back", "Lista certyfikatów", leave, { class: "round" }), title, h("span", { id: "saved", "data-s": "ok" }, "Zapisano"), h("div", { class: "hist" }, ibtn("undo", "Cofnij (Ctrl+Z)", () => step(undo, redo), { id: "undo", disabled: true }), ibtn("redo", "Ponów (Ctrl+Y)", () => step(redo, undo), { id: "redo", disabled: true })), ibtn("star", "Zapisz jako szablon", () => saveTemplate(p.id, p.name)), btn("Pobierz", exportBox, { kind: "main", ico: "save", "aria-label": "Pobierz certyfikaty" })),
    h("nav", { class: "rail", "aria-label": "Narzędzia" }, TABS.map(([id, n, ic]) => h("button", { type: "button", "data-t": id, onClick: () => setTab(ed.tab === id && phone() ? "" : id) }, icon(ic, 22), h("span", null, n)))),
    h("aside", { class: "panel", id: "panel" }), h("div", { class: "desk" }, table.root, h("div", { class: "who", id: "who" }), h("div", { class: "zoomer" }, ibtn("down", "Pomniejsz", () => table.zoom(1 / 1.3), { class: "zm" }), h("button", { type: "button", id: "zoom", "data-tip": "Dopasuj do okna", onClick: () => table.zoom(0) }, "100%"), ibtn("up", "Powiększ", () => table.zoom(1.3), { class: "zp" })), h("div", { class: "quick", id: "quick" })), h("aside", { class: "ins", id: "ins" })));
  ed.tab = ""; setTab(phone() ? "" : "look"); paintInspector(); marks(); table.layout(); ready(ed.scene, ed.env()).then(() => { table.redraw(); if (!p.thumb) lazySave(); });
  document.fonts.ready.then(() => { if (ed.project !== p) return; const next = heal(ed.scene, measurer(ed.env())); if (next === ed.scene) return; ed.commit(next); table.layout(); ed.refresh(); toast("Przywróciłem wielkość napisów.", { label: "Cofnij", run: () => step(undo, redo) }); });
  for (const id of boot.paint.jobs || []) ed.watchJob(id); boot.paint.jobs = [];
  if (pending && JSON.stringify(pending.scene) !== JSON.stringify(p.scene)) { if (pending.rev === p.rev) { undo.push(ed.scene); ed.scene = pending.scene; changed(); table.layout(); ed.refresh(); toast("Odzyskałem niezapisane zmiany.", { label: "Odrzuć", run: () => step(undo, redo) }); } else confirmBox("Są niezapisane zmiany", "Na tym urządzeniu została wersja, która nie dotarła na serwer, a projekt zmienił się od tego czasu. Zapisać ją jako kopię?", "Zapisz kopię", async () => { localStorage.removeItem(draftKey(p.id)); const c = await run(() => api("/projects", { method: "POST", json: { name: `${p.name} (odzyskane)`, scene: pending.scene } })); if (c) enter(c); }); }
}
async function leave() { if (!ed.project || ed.leaving) return; ed.leaving = true; try { await exit(); } finally { ed.leaving = false; } }
async function exit() { if (document.getElementById("saved").dataset.s !== "ok") await save(); const id = ed.project.id, hit = boot.projects.find((p) => p.id === id); try { if (hit) hit.thumb = thumbData(); } catch { /* zostaje stara miniatura */ } clearToasts(); const y = homeY; await morph(null, () => { ed.project = null; ed.sel = new Set(); home(); window.scrollTo(0, y); }, () => document.querySelector(`.proj[data-id="${id}"] img`)); }
function setTab(t) {
  ed.tab = t; const root = document.getElementById("ed"); if (!root) return; root.dataset.tab = t; root.querySelectorAll(".rail button").forEach((b) => { b.classList.toggle("on", b.dataset.t === t); b.setAttribute("aria-pressed", String(b.dataset.t === t)); });
  paintPanel(true); paintInspector(); requestAnimationFrame(() => table.layout());
}
function swap(box, kids, top) { const y = top ? 0 : box.scrollTop, a = document.activeElement, id = box.contains(a) && a.id; box.replaceChildren(...(kids || []).flat(9).filter(Boolean)); box.scrollTop = y; if (id) document.getElementById(id)?.focus({ preventScroll: true }); }
function paintPanel(top) {
  const box = document.getElementById("panel"); if (!box) return; const t = TABS.find((x) => x[0] === ed.tab);
  if (ed.tab === "ins") swap(box, [handle("Element"), ...(Panels.inspector(ed) || [])], top); else swap(box, t ? [handle(t[1]), ...t[3](ed)] : [], top);
}
const handle = (name) => h("header", { class: "p-h" }, h("h2", null, name), ibtn("close", "Zwiń panel", () => setTab(""), { class: "only-m round" }));
function paintInspector() {
  const box = document.getElementById("ins"), q = document.getElementById("quick"); if (!box) return; const sel = ed.selected(); document.getElementById("ed").classList.toggle("has-sel", sel.length > 0);
  if (phone()) { box.replaceChildren(); if (ed.tab === "ins") { if (!sel.length) setTab(""); else paintPanel(); } q.replaceChildren(...[sel.length && ed.tab !== "ins" ? [sel.length === 1 && sel[0].type === "sign" ? [btn("Podpisz", () => ed.sign(sel[0].id), { ico: "edit", kind: "main" }), ibtn("form", "Edytuj", () => ed.editText())] : [btn("Edytuj", () => ed.editText(), { ico: "edit", kind: "main" })], ibtn("copy", "Powiel", () => ed.duplicate()), ibtn("up", "Wyżej", () => ed.reorder(1)), ibtn("down", "Niżej", () => ed.reorder(-1)), ibtn("trash", "Usuń", () => ed.remove(), { class: "red" })] : []].flat(3)); }
  else { q.replaceChildren(); swap(box, Panels.inspector(ed)); }
}
function paintPerson() {
  const box = document.getElementById("who"); if (!box) return; const list = roster(ed.scene, boot.people), i = Math.max(0, list.findIndex((p) => p.id === ed.person)), go = (d) => ed.show(list[(i + d + list.length) % list.length].id);
  if (!list.length) return box.replaceChildren(h("button", { type: "button", class: "nobody", onClick: () => setTab("people") }, icon("people", 18), "Dodaj osoby"));
  box.replaceChildren(ibtn("back", "Poprzednia osoba", () => go(-1), { disabled: list.length < 2 }), h("button", { type: "button", onClick: () => setTab("people") }, h("b", null, personData(list[i]).full.m || "Bez nazwiska"), h("small", null, `${i + 1} z ${list.length}`)), ibtn("next", "Następna osoba", () => go(1), { disabled: list.length < 2 }));
}

// ── pobieranie ─────────────────────────────────────────────────────────────
function check(list) {
  const out = [], names = new Set(); for (const e of ed.scene.elements) if (!e.hidden) for (const t of [e.text, e.person, e.role, e.top, e.bottom]) if (t) fill(t, ed.scene.vars, personData(list[0]) || { g: "m", full: { m: "x", d: "x", c: "x", b: "x", n: "x" }, first: { m: "x" }, last: { m: "x" }, nr: "1" }).missing.forEach((m) => names.add(m));
  if (names.size) out.push([`Puste pola: ${[...names].join(", ")}.`, "Uzupełnij", "content"]); const un = list.filter((p) => !personData(p).sure); if (un.length) out.push([`Sprawdź odmianę: ${un.map((p) => personData(p).full.m).join(", ")}.`, "Sprawdź", "people"]); return out;
}
function exportBox() {
  const sc = ed.scene, list = roster(sc, boot.people), cur = list.find((p) => p.id === ed.person) || list[0], file = safeName(ed.project.name), f = format(sc.format), small = phone(), [W, Hh] = pixels(sc, small);
  dialog("Pobierz", (d) => {
    const go = (fn) => async () => {
      const note = h("p", { class: "lead" }, "Przygotowuję plik…"), bar = h("i", { style: "width:4%" }); d.body.replaceChildren(h("div", { class: "making" }, note, h("div", { class: "bar" }, bar)));
      try { const bad = await ready(sc, ed.env()); if (bad.length) throw new Error("Nie udało się wczytać jednego z obrazów. Sprawdź połączenie i spróbuj ponownie."); await new Promise((r) => setTimeout(r, 40)); await fn((i, n) => { note.textContent = n > 1 && i < n ? `Certyfikat ${i + 1} z ${n}` : "Składam plik…"; bar.style.width = `${Math.round(6 + (94 * i) / n)}%`; }); d.close(); toast(native() ? "Plik jest gotowy." : "Plik jest na dysku."); }
      catch (e) { d.body.replaceChildren(h("p", { class: "lead" }, e.message || "Nie udało się przygotować pliku."), h("div", { class: "row end" }, btn("Wróć", d.render, { kind: "main" }))); }
    };
    const envs = (l) => l.map((p) => envFor(sc, p, false)), one = cur && personData(cur).full.m, warn = check(list);
    return [warn.map(([t, l, tab]) => h("div", { class: "warnp" }, icon("warn", 18), h("span", null, t), btn(l, () => { d.close(); setTab(tab); }))),
      h("div", { class: "menu big" }, list.length > 1 && btn(`PDF dla wszystkich (${list.length})`, go(async (s) => deliver(await pdf(sc, envs(list), small, s, ed.project.name), `${file}.pdf`)), { kind: "main", ico: "save" }),
        cur && btn(`PDF: ${one}`, go(async (s) => deliver(await pdf(sc, envs([cur]), small, s, one), `${file}_${safeName(one)}.pdf`)), { ico: "save", kind: list.length > 1 ? "" : "main" }), btn(cur ? `Obraz PNG: ${one}` : "Obraz PNG", go(async () => deliver(await png(sc, envFor(sc, cur, false), small), `${file}${cur ? `_${safeName(one)}` : ""}.png`)), { ico: "bg" }),
        btn("Pusty wzór PDF, bez nazwiska", go(async (s) => deliver(await pdf(sc, [envFor(sc, null, false)], small, s, ed.project.name), `${file}_wzor.pdf`)), { ico: "form" })), h("small", { class: "note" }, `${f.name}, ${W} × ${Hh} pikseli${f.print ? `, ${Math.round(W / (f.w / 25.4))} dpi` : ""}.`)];
  });
}

// ── klawiatura i przycisk wstecz ───────────────────────────────────────────
window.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { if (closeTop() || stopVoice()) return; if (ed.scene) { if (ed.sel.size) ed.select([]); document.activeElement?.blur?.(); } return; } if (!ed.scene || document.querySelector(".veil:not(.bye)")) return;
  const typing = /^(INPUT|TEXTAREA)$/.test(e.target.tagName) && e.target.type !== "range" && e.target.type !== "color", mod = e.ctrlKey || e.metaKey, k = e.key.toLowerCase();
  if (mod && k === "s") { e.preventDefault(); save(); return; } if (typing) return;
  if (mod && k === "z") { e.preventDefault(); if (e.shiftKey) step(redo, undo); else step(undo, redo); } else if (mod && k === "y") { e.preventDefault(); step(redo, undo); }
  else if (mod && k === "a") { e.preventDefault(); ed.select(ed.scene.elements.filter((x) => !x.locked && !x.hidden).map((x) => x.id)); } else if (mod && k === "d") { e.preventDefault(); ed.duplicate(); }
  else if (mod && k === "c") ed.clip = ed.selected(); else if (mod && k === "x") { ed.clip = ed.selected(); ed.remove(); } else if (mod && k === "v") ed.duplicate(ed.clip); else if (e.key === "Delete" || e.key === "Backspace") { if (ed.sel.size) { e.preventDefault(); ed.remove(); } }
  else if (e.key.startsWith("Arrow") && ed.sel.size && e.target.type !== "range") { e.preventDefault(); const s = e.shiftKey ? 5 : 0.5, dx = { ArrowLeft: -s, ArrowRight: s }[e.key] || 0, dy = { ArrowUp: -s, ArrowDown: s }[e.key] || 0; ed.patchMany(ed.selected().filter((x) => !x.locked).map((x) => [x.id, { x: x.x + dx, y: x.y + dy }]), "nudge"); }
  else if (mod && (k === "=" || k === "+")) { e.preventDefault(); table.zoom(1.3); } else if (mod && k === "-") { e.preventDefault(); table.zoom(1 / 1.3); } else if (mod && k === "0") { e.preventDefault(); table.zoom(0); } else if (k === "]") ed.reorder(1); else if (k === "[") ed.reorder(-1);
});
let wide = phone(); window.addEventListener("resize", () => { if (phone() !== wide && ed.scene) { wide = phone(); setTab(wide ? "" : "look"); } });
/** Wstecz z aplikacji: zamyka to, co na wierzchu; na liście oddaje sterowanie aplikacji. */
window.__certBack = () => { if (closeTop() || stopVoice()) return; if (ed.scene && ed.project) { if (phone() && ed.tab) setTab(""); else if (ed.sel.size) ed.select([]); else leave(); } else post({ type: "close" }); };
start();

