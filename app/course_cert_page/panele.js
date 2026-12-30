/* Panele edytora: wygląd, tło, dodawanie, treść, osoby, warstwy i ustawienia elementu. */
import { h, icon, btn, ibtn, chip, section, field, slider, toggle, segmented, toast, dialog, confirmBox, plural } from "./ui.js";
import { FORMATS, FONTS, VOICES, font, FIELDS, TOKENS, PALETTES, DESIGNS, districtPalette, make, color, fill, isDark, personData, roster, format, uid } from "./scena.js";
import { CASES } from "./odmiana.js";
import { TLA, GRAFIKI, tlo, drawPattern, mix } from "./tla.js";
import { ORNAMENTS } from "./rysuj.js";
import { api } from "./api.js";
import { voice } from "./glos.js";
export { fixPanel } from "./poprawki.js";

// Miniatury wzorów liczone raz na paletę i kształt.
const thumbs = new Map(); const later = []; let working = false;
function pump() { if (working) return; working = true; const step = () => { const job = later.shift(); if (!job) { working = false; return; } job(); requestAnimationFrame(step); }; requestAnimationFrame(step); }
export function patternThumb(id, pal, ratio, size = 220) {
  const w = ratio >= 1 ? size : Math.round(size * ratio), hh = ratio >= 1 ? Math.round(size / ratio) : size, key = [id, pal.c1, pal.c2, pal.gold, pal.paper, w, hh].join(), out = h("canvas", { width: w, height: hh }), put = (c) => out.getContext("2d").drawImage(c, 0, 0);
  const hit = thumbs.get(key); if (hit) put(hit); else later.push(() => { let c = thumbs.get(key); if (!c) { c = document.createElement("canvas"); c.width = w; c.height = hh; const def = TLA.find((t) => t.id === id); drawPattern(c.getContext("2d"), w, hh, { id, paper: def.dark ? undefined : def.paper || pal.paper, gold: pal.gold, c1: pal.c1, c2: pal.c2 }); thumbs.set(key, c); } put(c); out.classList.add("in"); });
  if (hit) out.classList.add("in"); pump(); return out;
}

// ── wygląd: format, barwy, gotowe układy ───────────────────────────────────
export function lookPanel(ed) {
  const sc = ed.scene, own = districtPalette(ed.boot.province.colors), pal = sc.palette, set = (p) => ed.commit({ ...sc, palette: { ...p } });
  return [
    section("Format", h("div", { class: "formats" }, FORMATS.map((f) => h("button", { type: "button", class: `fmt ${f.id === sc.format ? "on" : ""}`, "aria-pressed": String(f.id === sc.format), onClick: () => ed.setFormat(f.id) }, h("i", { style: `aspect-ratio:${f.w}/${f.h};${f.w >= f.h ? "width:30px" : "height:30px"}` }), h("span", null, f.name))))),
    section("Pismo", h("p", { class: "note" }, "Tytuł, nazwisko i treść naraz. Pojedynczy napis zmienisz po stuknięciu w niego."), h("div", { class: "voices" }, VOICES.map((v) => { const on = v.id === (sc.voice || "wzor"), own = (name) => DESIGNS.find((d) => d.id === sc.design)?.build(297, 210).find((e) => e.name === name)?.font || "cormorant", t = font(v.t || own("Tytuł")), n = font(v.n || own("Imię i nazwisko")); return h("button", { type: "button", class: on ? "on" : "", "aria-pressed": String(on), onClick: () => ed.setVoice(v.id) }, h("em", { style: `font-family:'${t.css}'` }, "Certyfikat"), h("i", { style: `font-family:'${n.css}'` }, "Anna Kowalska"), h("small", null, v.name)); }))),
    section("Barwy", h("div", { class: "pals" }, [own, ...PALETTES].map((p) => h("button", { type: "button", class: `pal ${p.id === pal.id ? "on" : ""}`, onClick: () => set(p) }, h("i", null, [p.paper, p.c1, p.c2, p.gold].map((c) => h("b", { style: `background:${c}` }))), h("span", null, p.name)))),
      h("div", { class: "swrow" }, [["c1", "Barwa 1"], ["c2", "Barwa 2"], ["accent", "Tytuły"], ["ink", "Tekst"], ["gold", "Folia"], ["paper", "Papier"]].map(([k, n]) => pick(n, pal[k], (v) => ed.commit({ ...ed.scene, palette: { ...ed.scene.palette, id: "own", name: "Własne", [k]: v } }, `pal-${k}`))))),
    section("Układ", h("p", { class: "note" }, "Zmienia tło i rozstawienie. Treść, osoby i barwy zostają."), h("div", { class: "grid2" }, DESIGNS.map((d) => { const c = h("canvas", { class: "in" }); ed.designThumb(c, d.id); return h("button", { type: "button", class: `card ${sc.design === d.id ? "on" : ""}`, onClick: () => ed.setDesign(d.id) }, c, h("span", null, d.name)); }))),
  ];
}
const pick = (name, value, onChange) => { const i = h("input", { type: "color", "aria-label": name }); i.value = value; const b = h("i", { style: `background:${value}` }); i.addEventListener("input", () => { b.style.background = i.value; onChange(i.value.toUpperCase()); }); return h("label", { class: "pick" }, b, i, h("span", null, name)); };

// ── tło ────────────────────────────────────────────────────────────────────
const STYLES = [["paper_gold", "Papier i złoto"], ["relief", "Wycinanka"], ["engraving", "Grawiura"], ["watercolour", "Akwarela"], ["photo_luxury", "Zdjęcie"], ["modern", "Nowoczesny"]];
const SPACES = [["center", "Środek"], ["top", "Góra"], ["left", "Lewa"], ["right", "Prawa"]];
const draft = { prompt: "", style: "paper_gold", space: "center", colors: true };
export function bgPanel(ed) {
  const sc = ed.scene, b = sc.bg, ratio = sc.w / sc.h, set = (p, key) => ed.commit({ ...ed.scene, bg: { ...ed.scene.bg, ...p } }, key), images = ed.boot.assets.filter((a) => a.kind === "background"), P = ed.boot.paint, left = Math.max(0, P.limit - P.used), current = b.type === "image" && images.find((a) => a.url === b.src);
  const paint = async (base) => {
    const wish = draft.prompt.trim(); if (base && !wish) { toast("Napisz, co poprawić na tym tle."); return; }
    try { const j = await api("/paint", { method: "POST", json: { prompt: wish, style: draft.style, space: draft.space, shape: ratio > 1.15 ? "landscape" : ratio < 0.87 ? "portrait" : "square", colors: draft.colors ? [sc.palette.c1, sc.palette.c2, sc.palette.gold] : [], base: base || null } }); P.used++; ed.watchJob(j.id); } catch (e) { toast(e.message); }
  };
  return [
    P.ready && section("Namaluj tło", ed.jobs.size ? h("div", { class: "job" }, [...ed.jobs.values()].map((j) => h("div", null, h("span", null, j.progress > 0.9 ? "Ostatnie pociągnięcia…" : j.progress > 0.35 ? "Kładę światło i detale…" : "Szkicuję kompozycję…"), h("div", { class: "bar" }, h("i", { style: `width:${Math.round(j.progress * 100)}%` }))))) : null,
      field("", draft.prompt, (v) => { draft.prompt = v; }, { area: true, rows: 3, ph: "Co ma być na tle? Np. zimowe góry o świcie i złota linia boiska", max: 600, id: "bg-wish", wrap: (el) => voice(el, "bg", (v) => { draft.prompt = v; }, "Opowiedz, co ma być na tle") }),
      h("div", { class: "chips" }, STYLES.map(([id, n]) => chip(n, draft.style === id, () => { draft.style = id; ed.refresh(); }))),
      h("div", { class: "lbl" }, "Gdzie zostawić miejsce na treść"), segmented(SPACES, draft.space, (v) => { draft.space = v; ed.refresh(); }),
      toggle("W barwach projektu", draft.colors, (v) => { draft.colors = v; }),
      h("div", { class: "row" }, btn("Namaluj", () => paint(), { kind: "main", ico: "brush", disabled: !left }), current && btn("Popraw to tło", () => paint(current.id), { disabled: !left })),
      h("small", { class: "note" }, left ? `Maluje około minuty. Zostało dziś ${plural(left, "malowanie", "malowania", "malowań")}.` : "Dzisiejszy limit malowania jest wykorzystany.")),
    section("Gotowe grafiki", h("div", { class: "grid2" }, GRAFIKI.map((t) => { const c = h("canvas"); ed.bgThumb(c, t.id); return h("button", { type: "button", class: `card ${b.type === "pattern" && b.id === t.id ? "on" : ""}`, onClick: () => (ed.scene.touched || ed.scene.design === "pusty" ? ed.commit({ ...ed.scene, bg: { ...ed.scene.bg, type: "pattern", id: t.id, veil: 0, opacity: 1, zoom: 1, dx: 0, dy: 0 } }) : ed.setDesign(t.img)) }, c, h("span", null, t.name)); })),
      toggle("W barwach projektu", b.tint !== false, (v) => set({ tint: v }), "Wyłącz, żeby wrócić do granatu")),
    section("Twoje grafiki", h("div", { class: "grid2" }, h("button", { type: "button", class: "card up", onClick: () => ed.upload("background") }, icon("upload", 26), h("span", null, "Wgraj grafikę")), images.map((a) => h("div", { class: `card ${b.src === a.url ? "on" : ""}` }, h("button", { type: "button", "aria-label": a.prompt || "Tło", onClick: () => ed.setImageBg(a) }, h("img", { src: a.thumb_url || a.url, alt: "", loading: "lazy" })), ibtn("trash", "Usuń z galerii", () => confirmBox("Usunąć grafikę z galerii?", "Certyfikaty, które już jej używają, zostaną bez zmian.", "Usuń", async () => { try { await api(`/assets/${a.id}`, { method: "DELETE" }); ed.boot.assets = ed.boot.assets.filter((x) => x !== a); ed.refresh(); } catch (e) { toast(e.message); } }, true), { class: "mini" }))))),
    section("Wzory w Twoich barwach", h("div", { class: "grid2" }, TLA.map((t) => h("button", { type: "button", class: `card ${b.type === "pattern" && b.id === t.id ? "on" : ""}`, onClick: () => ed.commit({ ...ed.scene, bg: { ...ed.scene.bg, type: "pattern", id: t.id } }) }, patternThumb(t.id, sc.palette, ratio), h("span", null, t.name))))),
    section("Gładkie", h("div", { class: "swrow" }, pick("Kolor", b.type === "color" ? b.color : sc.palette.paper, (v) => set({ type: "color", color: v }, "bgc")), pick("Przejście", b.type === "color" && b.color2 ? b.color2 : mix(sc.palette.paper, sc.palette.c1, 0.3), (v) => set({ type: "color", color: ed.scene.bg.color || sc.palette.paper, color2: v }, "bgc2")))),
    section("Dopasowanie",
      b.type === "pattern" && ["noc", "parkiet", "marmur", "akwarela"].includes(b.id) && btn("Wylosuj inny wariant", () => set({ seed: 1 + Math.floor(Math.random() * 1e6) }), { ico: "dice" }),
      slider("Rozjaśnienie pod treścią", b.veil || 0, 0, 1, 0.02, (v) => set({ veil: v }, "veil"), (v) => `${Math.round(v * 100)}%`), slider("Krycie tła", b.opacity ?? 1, 0.1, 1, 0.02, (v) => set({ opacity: v }, "bgo"), (v) => `${Math.round(v * 100)}%`),
      (b.type === "image" || (b.type === "pattern" && tlo(b.id).img)) && [slider("Powiększenie", b.zoom || 1, 1, 3, 0.02, (v) => set({ zoom: v }, "bgz"), (v) => `${Math.round(v * 100)}%`), slider("W poziomie", b.dx || 0, -1, 1, 0.02, (v) => set({ dx: v }, "bgx"), (v) => `${Math.round(v * 100)}`), slider("W pionie", b.dy || 0, -1, 1, 0.02, (v) => set({ dy: v }, "bgy"), (v) => `${Math.round(v * 100)}`), b.type === "image" && toggle("Tło jest ciemne", b.dark, (v) => set({ dark: v }), "Tekst zmienia się na jasny")]),
  ];
}

// ── dodaj ──────────────────────────────────────────────────────────────────
export function addPanel(ed) {
  const { w: W, h: Hh } = ed.scene, k = Math.min(W / 297, Hh / 210), cx = W / 2, cy = Hh / 2, cw = W * 0.6, x = cx - cw / 2, put = (e) => ed.add(e), T = (ic, name, fn) => h("button", { type: "button", class: "tile", onClick: fn }, ic, h("span", null, name)), lead = font(VOICES.find((v) => v.id === ed.scene.voice)?.t || "cormorant"), sample = (css, w = 600) => h("em", { style: `font-family:'${css}';font-weight:${w}` }, "Aa");
  return [
    section("Tekst", h("div", { class: "tiles" }, T(sample(lead.css, lead.weights.at(-1)), "Nagłówek", () => put(make.text("Dyplom", x, cy - 14 * k, cw, 54 * k, { name: "Nagłówek", font: lead.id, weight: lead.weights.at(-1), color: "accent" }))), T(sample("Geist", 400), "Akapit", () => put(make.text("Napisz tu swój tekst", x, cy - 4 * k, cw, 13 * k, { name: "Akapit", font: "geist", weight: 400 }))), T(sample("CC Vibes", 400), "Pismo", () => put(make.text("z gratulacjami", x, cy - 8 * k, cw, 32 * k, { name: "Pismo", font: "vibes", weight: 400 }))))),
    section("Pola, które wypełnią się same", h("div", { class: "chips" }, TOKENS.map((t) => chip(t.name, false, () => put(make.text(t.t, x, cy - 6 * k, cw, (t.t.startsWith("{osoba") ? 40 : 14) * k, { name: t.name, weight: t.t.startsWith("{osoba") ? 700 : 600, fit: t.t.startsWith("{osoba") })))))),
    section("Podpisy i pieczęć", h("div", { class: "tiles" }, T(icon("edit", 26), "Miejsce na podpis", () => put(make.sign("Funkcja", cx - 29 * k, cy, 58 * k, { h: 26 * k, size: 9.5 * k }))), T(icon("star", 26), "Złota pieczęć", () => put(make.seal(cx - 17 * k, cy - 17 * k, 34 * k))), T(icon("upload", 26), "Skan podpisu", () => ed.upload("signature")))),
    section("Herb i obrazy", h("div", { class: "tiles" }, T(h("img", { src: ed.boot.province.crest, alt: "" }), "Herb okręgu", () => put(make.crest(cx - 16 * k, cy - 16 * k, 32 * k))), T(icon("upload", 26), "Wgraj obraz", () => ed.upload("image")), ed.boot.assets.filter((a) => a.kind !== "background").map((a) => T(h("img", { src: a.thumb_url || a.url, alt: "", loading: "lazy" }), a.kind === "signature" ? "Podpis" : "Obraz", () => ed.addAsset(a))))),
    section("Ozdobniki", h("div", { class: "tiles" }, ORNAMENTS.map(([id, n]) => { const sq = ["laurel", "whistle", "ball", "arcs"].includes(id), e = make.orn(id, cx - (sq ? 15 : 45) * k, cy - (sq ? 15 : 4) * k, (sq ? 30 : 90) * k, (sq ? 30 : 8) * k, { name: n }); const c = h("canvas", { width: 150, height: 90, class: "in" }); ed.elementThumb(c, e); return T(c, n, () => put({ ...e, id: uid() })); }))),
    section("Kształty", h("div", { class: "tiles" }, [["rect", "Prostokąt", {}], ["ellipse", "Koło", { w: 40 * k, h: 40 * k }], ["ribbon", "Wstęga", { w: 110 * k, h: 16 * k, shadow: true }], ["rect", "Ramka", { fill: "", stroke: "gold", strokeFoil: true, x: W * 0.04, y: W * 0.04, w: W * 0.92, h: Hh - W * 0.08, sw: 0.9 * k, name: "Ramka" }]].map(([kind, n, o]) => T(h("i", { class: `shp ${n === "Ramka" ? "frame" : kind}` }), n, () => put(make.shape(kind, cx - 30 * k, cy - 12 * k, 60 * k, 24 * k, { name: n, ...o })))))),
  ];
}

// ── treść wspólna ──────────────────────────────────────────────────────────
export function contentPanel(ed) {
  const v = ed.scene.vars, set = (k, x) => ed.commit({ ...ed.scene, vars: { ...ed.scene.vars, [k]: x } }, `var-${k}`), own = v.own || [], setOwn = (list, key) => ed.commit({ ...ed.scene, vars: { ...ed.scene.vars, own: list } }, key);
  return [
    section("Dane kursu", h("p", { class: "note" }, "Wpisz raz, a zmieni się na każdym certyfikacie."), FIELDS.map((f) => field(f.label, v[f.key], (x) => set(f.key, x), { type: f.type, ph: f.ph, hint: f.key === "numer" ? "{nr} to kolejny numer osoby, {rok} to rok wydania" : "" }))),
    section("Własne pola", h("p", { class: "note" }, "Np. liczba godzin albo nazwisko prowadzącego. W tekście wstawisz je jako {nazwa pola}."), own.map((f, i) => h("div", { class: "own" }, field("Nazwa", f.key, (x) => setOwn((ed.scene.vars.own || []).map((q, j) => (j === i ? { ...q, key: x.replace(/[{}|:]/g, "") } : q)), `ok${i}`)), field("Treść", f.value, (x) => setOwn((ed.scene.vars.own || []).map((q, j) => (j === i ? { ...q, value: x } : q)), `ov${i}`)), ibtn("trash", "Usuń pole", () => { setOwn(own.filter((_, j) => j !== i)); ed.refresh(); }))), btn("Dodaj pole", () => { setOwn([...own, { key: `pole ${own.length + 1}`, value: "" }]); ed.refresh(); }, { ico: "plus" })),
  ];
}

// ── osoby ──────────────────────────────────────────────────────────────────
let openPerson = null, showYoung = false;
export function peoplePanel(ed) {
  const P = ed.scene.people, all = ed.boot.people, course = all.filter((p) => p.course), young = all.filter((p) => !p.course), list = roster(ed.scene, all), nr = new Map(list.map((p) => [p.id, p])), off = new Set(P.off || []), on = new Set(P.on || []);
  const set = (x, key) => ed.commit({ ...ed.scene, people: { ...ed.scene.people, ...x } }, key), over = (id, x, key) => { const o = { ...(ed.scene.people.over || {}) }; o[id] = { ...(o[id] || {}), ...x }; for (const q of Object.keys(o[id])) if (o[id][q] === "" || o[id][q] === undefined) delete o[id][q]; set({ over: o }, key); };
  const flip = (p) => { const s = new Set(p.course ? off : on), was = p.course ? !off.has(p.id) : on.has(p.id); if (p.course ? was : !was) s.add(p.id); else s.delete(p.id); set({ [p.course ? "off" : "on"]: [...s] }); ed.refresh(); };
  const row = (p, guest) => {
    const inn = guest || (p.course ? !off.has(p.id) : on.has(p.id)), o = (P.over || {})[p.id] || {}, d = personData({ first: o.first || p.first, last: o.last || p.last, over: o }), open = openPerson === p.id;
    return h("div", { class: `per ${inn ? "" : "out"} ${open ? "open" : ""}` },
      h("div", { class: "per-h" }, guest ? ibtn("trash", "Usuń osobę", () => { set({ guests: P.guests.filter((g) => g.id !== p.id) }); ed.refresh(); }) : h("button", { type: "button", role: "checkbox", "aria-checked": String(inn), "aria-label": `Certyfikat dla: ${d.full.m}`, class: "chk", onClick: () => flip(p) }, icon("check", 16)),
        h("button", { type: "button", class: "per-n", "aria-expanded": String(open), onClick: () => { openPerson = open ? null : p.id; if (nr.has(p.id)) ed.show(p.id); ed.refresh(); } }, h("b", null, d.full.m || "Bez nazwiska"), h("small", null, inn && nr.get(p.id) ? `nr ${nr.get(p.id).nr} · ${d.full.d}` : d.full.d)), !d.sure && inn && h("span", { class: "flag", "data-tip": "Sprawdź odmianę" }, icon("warn", 17))),
      open && h("div", { class: "per-b" },
        !d.sure && h("p", { class: "warnp" }, "Tego nazwiska nie jestem pewien. Sprawdź formy poniżej.", btn("Formy są dobre", () => { over(p.id, { ok: 1 }); ed.refresh(); })),
        segmented([["f", "ona"], ["m", "on"]], d.g, (g) => { over(p.id, { g }); ed.refresh(); }),
        h("div", { class: "two" }, field("Imię", o.first || p.first, (x) => over(p.id, { first: x }, `f${p.id}`)), field("Nazwisko", o.last || p.last, (x) => over(p.id, { last: x }, `l${p.id}`))),
        CASES.slice(1).map((c) => field(`${c.name}: ${c.ask}`, o[c.id], (x) => over(p.id, { [c.id]: x }, `c${c.id}${p.id}`), { ph: d.full[c.id] })), field("Numer certyfikatu", o.nr, (x) => over(p.id, { nr: x }, `n${p.id}`), { ph: nr.get(p.id) ? nr.get(p.id).nr : "" })));
  };
  const add = () => dialog("Nowa osoba", (dlg) => { let first = "", last = ""; const go = () => { if (!first.trim() && !last.trim()) return; const g = { id: `g${uid()}`, first: first.trim(), last: last.trim(), guest: true }; set({ guests: [...(ed.scene.people.guests || []), g] }); dlg.close(); ed.show(g.id); ed.refresh(); }; return h("form", { onSubmit: (e) => { e.preventDefault(); go(); } }, field("Imię", "", (v) => { first = v; }), field("Nazwisko", "", (v) => { last = v; }), h("div", { class: "row end" }, h("button", { class: "btn main", type: "submit" }, "Dodaj"))); });
  return [
    section("Uczestnicy kursu", h("p", { class: "note" }, course.length ? "Lista osób z etapem „kurs” w aplikacji BAZA. Odznacz tych, którzy certyfikatu nie dostaną." : "W tym okręgu nikt nie ma teraz etapu „kurs”. Osoby dodasz ręcznie albo wybierzesz z listy Młodych."), course.map((p) => row(p))),
    section("Dopisani ręcznie", (P.guests || []).map((g) => row(g, true)), btn("Dodaj osobę", add, { ico: "plus" })),
    young.length > 0 && section("Młodzi sędziowie", btn(showYoung ? "Zwiń listę" : `Wybierz z listy (${young.length})`, () => { showYoung = !showYoung; ed.refresh(); }, { ico: showYoung ? "up" : "down" }), showYoung ? young.map((p) => row(p)) : young.filter((p) => on.has(p.id)).map((p) => row(p))),
    section("Numeracja", field("Pierwszy numer", String(P.first || 1), (v) => set({ first: Math.max(1, parseInt(v, 10) || 1) }, "first"), { mode: "numeric" })),
  ];
}

// ── warstwy ────────────────────────────────────────────────────────────────
const TYPE_ICON = { text: "text", image: "bg", orn: "star", shape: "form", sign: "edit", seal: "star" };
export function layersPanel(ed) {
  const els = [...ed.scene.elements].reverse(), list = h("div", { class: "layers" });
  if (!els.length) return [section("", h("p", { class: "note" }, "Kartka jest pusta. Dodaj pierwszy element."), btn("Dodaj element", () => ed.open("add"), { kind: "main", ico: "plus" }))];
  els.forEach((e) => {
    const name = e.type === "text" ? fill(e.text, ed.env().vars, ed.env().who, true).text.replace(/\n/g, " ") : e.type === "sign" ? e.person || e.role : "", r = h("div", { class: `lay ${ed.sel.has(e.id) ? "on" : ""} ${e.hidden ? "out" : ""}`, "data-id": e.id },
      h("button", { type: "button", class: "grip", "aria-label": "Przeciągnij, aby zmienić kolejność", onPointerdown: (ev) => dragLayer(ed, list, r, ev) }, icon(TYPE_ICON[e.type] || "form", 18)), h("button", { type: "button", class: "lay-n", onClick: (ev) => ed.select(ev.shiftKey ? [...ed.sel, e.id] : [e.id]) }, h("b", null, e.name), name && h("small", null, name)),
      ibtn(e.locked ? "lock" : "unlock", e.locked ? "Odblokuj" : "Zablokuj", () => { ed.patch(e.id, { locked: !e.locked }); ed.refresh(); }, { class: e.locked ? "hot" : "" }), ibtn(e.hidden ? "off" : "eye", e.hidden ? "Pokaż" : "Ukryj", () => { ed.patch(e.id, { hidden: !e.hidden }); ed.refresh(); }));
    list.append(r);
  });
  return [section("", h("p", { class: "note" }, "Wyżej na liście znaczy bliżej wierzchu. Przeciągnij ikonę, żeby zmienić kolejność."), list)];
}
function dragLayer(ed, list, row, ev) {
  ev.preventDefault(); const grip = ev.currentTarget; grip.setPointerCapture(ev.pointerId); row.classList.add("drag");
  const move = (e) => { const others = [...list.children].filter((r) => r !== row), next = others.find((r) => { const b = r.getBoundingClientRect(); return e.clientY < b.top + b.height / 2; }); if (next) { if (row.nextSibling !== next) list.insertBefore(row, next); } else if (list.lastChild !== row) list.append(row); };
  const end = () => { grip.removeEventListener("pointermove", move); row.classList.remove("drag"); const order = [...list.children].map((r) => r.dataset.id).reverse(), by = new Map(ed.scene.elements.map((e) => [e.id, e])); if (order.join() !== ed.scene.elements.map((e) => e.id).join()) ed.commit({ ...ed.scene, touched: true, elements: order.map((i) => by.get(i)) }); ed.refresh(); };
  grip.addEventListener("pointermove", move); grip.addEventListener("pointerup", end, { once: true }); grip.addEventListener("pointercancel", end, { once: true });
}

// ── ustawienia zaznaczenia ─────────────────────────────────────────────────
function colors(ed, value, onPick) {
  const p = ed.scene, names = [["ink", "Tekst"], ["soft", "Przygaszony"], ["accent", "Tytuły"], ["gold", "Folia"], ["c1", "Barwa 1"], ["c2", "Barwa 2"], ["#FFFFFF", "Biały"]], i = h("input", { type: "color", "aria-label": "Własny kolor" }); i.value = color(p, value) || "#000000"; i.addEventListener("input", () => onPick(i.value.toUpperCase()));
  return h("div", { class: "sws" }, names.map(([id, n]) => h("button", { type: "button", class: `swc ${value === id ? "on" : ""}`, style: `background:${color(p, id)}`, "aria-label": n, "data-tip": n, onClick: () => { onPick(id); ed.refresh(); } })), h("label", { class: `swc any ${value && value[0] === "#" && value !== "#FFFFFF" ? "on" : ""}`, "data-tip": "Własny" }, i));
}
export function inspector(ed) {
  const sel = ed.selected(); if (!sel.length) return null;
  const e = sel[0], many = sel.length > 1, set = (p, key) => ed.patchMany(sel.map((x) => [x.id, p]), key && `${key}-${e.id}`), both = (p, key) => { set(p, key); ed.refresh(); }, out = [], sc = ed.scene;
  const head = h("div", { class: "ins-h" }, many ? h("h2", null, plural(sel.length, "element", "elementy", "elementów")) : field("", e.name, (v) => set({ name: v }, "name")), h("div", { class: "ins-a" }, ibtn("copy", "Powiel", () => ed.duplicate()), ibtn("up", "Wyżej", () => ed.reorder(1)), ibtn("down", "Niżej", () => ed.reorder(-1)), ibtn(e.locked ? "lock" : "unlock", e.locked ? "Odblokuj" : "Zablokuj", () => both({ locked: !e.locked }), { class: e.locked ? "hot" : "" }), ibtn("trash", "Usuń", () => ed.remove(), { class: "red" })));
  if (!many && e.type === "text") {
    const ta = h("textarea", { id: "ins-text", rows: 3, "aria-label": "Treść" }); ta.value = e.text; ta.addEventListener("input", () => set({ text: ta.value }, "text"));
    const ins = (t) => { const a = ta.selectionStart ?? ta.value.length, b = ta.selectionEnd ?? a; ta.setRangeText(t, a, b, "end"); set({ text: ta.value }); ta.focus(); };
    out.push(section("Treść", voice(ta, `text-${e.id}`, (v) => ed.patch(e.id, { text: v }), "Podyktuj napis"), h("details", { class: "tok", open: ed.tokOpen, onToggle: (ev) => { ed.tokOpen = ev.target.open; } }, h("summary", null, "Wstaw pole"), h("div", { class: "chips" }, [...TOKENS, ...(sc.vars.own || []).filter((f) => f.key).map((f) => ({ t: `{${f.key}}`, name: f.key }))].map((t) => chip(t.name, false, () => ins(t.t))), h("small", { class: "note" }, "Własna odmiana przez płeć: {zdobył|zdobyła}")))));
  }
  if (sel.every((x) => x.type === "text")) {
    const f = font(e.font);
    out.push(section("Pismo", h("div", { class: "fonts" }, FONTS.map((x) => h("button", { type: "button", class: x.id === e.font ? "on" : "", style: `font-family:'${x.css}'`, onClick: () => both({ font: x.id, weight: x.weights.includes(e.weight) ? e.weight : x.weights[x.weights.length - 1], upper: x.script ? false : e.upper }) }, x.name))),
      f.weights.length > 1 && segmented(f.weights.map((w) => [w, { 400: "Zwykłe", 500: "Średnie", 600: "Mocne", 700: "Grube" }[w]]), e.weight, (w) => both({ weight: w })),
      slider("Rozmiar", e.size, 4, Math.max(120, e.size * 1.5), 0.5, (v) => set({ size: v }, "size"), (v) => `${Math.round(v * 10) / 10} pt`), segmented([["left", "Do lewej", "tl"], ["center", "Na środku", "tc"], ["right", "Do prawej", "tr"]], e.align, (v) => both({ align: v }))));
    out.push(section("Kolor", colors(ed, e.color, (c) => set({ color: c }, "color")), toggle("Metaliczna folia", e.foil, (v) => set({ foil: v })), toggle("Miękki cień", e.shadow, (v) => set({ shadow: v }))));
    out.push(section("Skład", slider("Odstęp liter", e.ls || 0, -0.05, 0.5, 0.01, (v) => set({ ls: v }, "ls"), (v) => `${Math.round(v * 100)}%`), slider("Wysokość wiersza", e.lh || 1.2, 0.8, 2.4, 0.05, (v) => set({ lh: v }, "lh")), !f.script && toggle("Wersaliki", e.upper, (v) => set({ upper: v })), e.font === "cormorant" && toggle("Kursywa", e.italic, (v) => set({ italic: v })), toggle("Zmieść w jednym wierszu", e.fit, (v) => set({ fit: v }), "Długie nazwisko samo się zmniejszy")));
  }
  if (!many && e.type === "sign") out.push(section("Podpis", field("Imię i nazwisko", e.person, (v) => set({ person: v }, "person"), { ph: "zostaw puste, jeśli podpis jest odręczny" }), field("Funkcja", e.role, (v) => set({ role: v }, "role")), segmented([["", "Na środku", "tc"], ["left", "Do lewej", "tl"]], e.align === "left" ? "left" : "", (v) => both({ align: v })), slider("Rozmiar", e.size, 4, 30, 0.5, (v) => set({ size: v }, "size"), (v) => `${v} pt`)),
    section("Skan podpisu", ed.boot.assets.some((a) => a.kind === "signature") && h("div", { class: "tiles" }, ed.boot.assets.filter((a) => a.kind === "signature").map((a) => h("button", { type: "button", class: `tile ${e.src === a.url ? "on" : ""}`, onClick: () => both({ src: a.url }) }, h("img", { src: a.thumb_url || a.url, alt: "Podpis" })))), h("div", { class: "row" }, btn("Wgraj skan", () => ed.upload("signature", e.id), { ico: "upload" }), e.src && btn("Usuń skan", () => both({ src: "" }))), h("small", { class: "note" }, "Najlepiej PNG z przezroczystym tłem.")));
  if (!many && e.type === "seal") out.push(section("Pieczęć", field("Napis u góry", e.top, (v) => set({ top: v }, "top")), field("Napis na dole", e.bottom, (v) => set({ bottom: v }, "bottom")), h("div", { class: "lbl" }, "W środku"), segmented([["herb", "Herb"], ["year", "Rok"], ["whistle", "Gwizdek"], ["ball", "Piłka"]], e.center, (v) => both({ center: v })), toggle("Wstążki", e.ribbon !== false, (v) => set({ ribbon: v }))), section("Kolor", colors(ed, e.color, (c) => set({ color: c }, "color"))));
  if (sel.every((x) => x.type === "orn")) out.push(section("Ozdobnik", !many && h("div", { class: "chips" }, ORNAMENTS.map(([id, n]) => chip(n, e.kind === id, () => both({ kind: id, name: n })))), colors(ed, e.color, (c) => set({ color: c }, "color")), toggle("Metaliczna folia", e.foil, (v) => set({ foil: v }))));
  if (sel.every((x) => x.type === "shape")) out.push(section("Wypełnienie", colors(ed, e.fill, (c) => set({ fill: c }, "fill")), e.fill && h("div", { class: "row" }, btn("Bez wypełnienia", () => both({ fill: "", stroke: e.stroke || "gold" }))), toggle("Metaliczna folia", e.foil, (v) => set({ foil: v })), toggle("Cień", e.shadow, (v) => set({ shadow: v }))),
    section("Obrys", colors(ed, e.stroke, (c) => set({ stroke: c }, "stroke")), e.stroke && [slider("Grubość", e.sw || 0.5, 0.1, 6, 0.1, (v) => set({ sw: v }, "sw"), (v) => `${v} mm`), toggle("Obrys z folii", e.strokeFoil, (v) => set({ strokeFoil: v })), h("div", { class: "row" }, btn("Bez obrysu", () => both({ stroke: "", fill: e.fill || "c1" })))], e.kind === "rect" && slider("Zaokrąglenie", e.radius || 0, 0, 60, 0.5, (v) => set({ radius: v }, "rad"), (v) => `${v} mm`)));
  if (sel.every((x) => x.type === "image")) out.push(section("Obraz", segmented([["contain", "Cały"], ["cover", "Wypełnij"]], e.fit || "contain", (v) => both({ fit: v })), e.fit === "cover" && slider("Zaokrąglenie", e.radius || 0, 0, 80, 0.5, (v) => set({ radius: v }, "rad"), (v) => `${v} mm`), toggle("Cień", e.shadow, (v) => set({ shadow: v })), !many && h("div", { class: "row" }, btn("Podmień", () => ed.upload("image", e.id), { ico: "upload" }), e.src !== "herb" && btn("Herb okręgu", () => both({ src: "herb", fit: "contain" })))));
  out.push(section(many ? "Wyrównaj do siebie" : "Wyrównaj do kartki", h("div", { class: "aligns" }, [["al", "Do lewej"], ["ac", "Środek w poziomie"], ["ar", "Do prawej"], ["at", "Do góry"], ["am", "Środek w pionie"], ["ab", "Do dołu"]].map(([i, n]) => ibtn(i, n, () => ed.align(i)))), many && sel.length > 2 && h("div", { class: "row" }, btn("Równe odstępy w pionie", () => ed.distribute("y")), btn("W poziomie", () => ed.distribute("x")))));
  const num = (label, v, k) => field(label, String(Math.round(v * 10) / 10), (x) => { const n = parseFloat(x.replace(",", ".")); if (Number.isFinite(n)) set({ [k]: k === "w" || k === "h" ? Math.max(1, n) : n }, `n${k}`); }, { mode: "decimal" });
  out.push(section("Położenie", !many && h("div", { class: "four" }, num("X", e.x, "x"), num("Y", e.y, "y"), num("Szer.", e.w, "w"), e.type !== "text" && num("Wys.", e.h, "h")), !many && slider("Obrót", e.rot || 0, -180, 180, 1, (v) => set({ rot: v }, "rot"), (v) => `${Math.round(v)}°`), slider("Krycie", e.opacity ?? 1, 0.05, 1, 0.01, (v) => set({ opacity: v }, "op"), (v) => `${Math.round(v * 100)}%`)));
  return [head, ...out];
}
export { isDark, format };
