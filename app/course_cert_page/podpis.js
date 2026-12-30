/* Podpis palcem: kto podpisuje, pełnoekranowe pole i od razu gotowy podpis na certyfikacie. */
import { api } from "./api.js";
import { h, btn, ibtn, chip, section, field, toast, dialog, layer, confirmBox } from "./ui.js";
import { make, color, fill } from "./scena.js";
import { lum } from "./tla.js";
import { BASE, nextPoint, outline, enough, bounds, local } from "./atrament.js";

const PENS = [["#1D3C8F", "Niebieski"], ["#17171B", "Czarny"], ["#F6EFDF", "Jasny"]];
const plain = (ed, t) => fill(t || "", ed.env().vars, ed.env().who, false).text;

/** Okno „Podpis” dla miejsca na podpis `id`; bez niego podpis trafia w pierwsze wolne miejsce na kartce albo w nowe. */
export function signFor(ed, id) {
  const free = id ? [] : ed.scene.elements.filter((x) => x.type === "sign" && !x.src && !x.locked && !x.hidden), who = {}; let e = null;
  const aim = (x) => { e = x || null; id = x && x.id; Object.assign(who, { person: x ? x.person : "", role: x ? x.role : "" }); }; aim(id ? ed.scene.elements.find((x) => x.id === id) : free[0]);
  const saved = ed.boot.assets.filter((a) => a.kind === "signature");
  const put = (src, extra = {}) => {
    const p = { src, person: who.person.trim(), role: who.role.trim(), ...extra };
    if (e && ed.scene.elements.some((x) => x.id === id)) { ed.patch(id, p); ed.refresh(); return; }
    const k = Math.min(ed.scene.w, ed.scene.h) / 210; ed.add(make.sign(p.role, ed.scene.w / 2 - 29 * k, ed.scene.h * 0.7, 58 * k, { h: 26 * k, size: 9.5 * k, src, person: p.person }));
  };
  dialog("Podpis", (d) => [
    free.length > 0 && h("div", { class: "chips" }, [...free, null].map((x) => chip(x ? plain(ed, x.role || x.person) || "Miejsce na podpis" : "Nowe miejsce", x === e, () => { aim(x); d.render(); }))),
    field("Kto się podpisuje", who.person, (v) => { who.person = v; }, { ph: "imię i nazwisko" }), field("Funkcja", who.role, (v) => { who.role = v; }, { ph: "np. Kierownik kursu" }),
    btn("Podpisz palcem", () => { d.close(); pad(ed, { name: plain(ed, who.person), role: plain(ed, who.role), dark: lum(color(ed.scene, "ink")) > 0.4 }, (a) => { put(a.url); toast("Podpis jest na certyfikacie."); }); }, { kind: "main", ico: "edit" }),
    saved.length > 0 && section("Zapisane podpisy", h("div", { class: "tiles sigs" }, saved.map((a) => h("button", { type: "button", class: `tile ${e && e.src === a.url ? "on" : ""}`, onClick: () => { if (!who.person.trim() && a.prompt) who.person = a.prompt; put(a.url); d.close(); toast("Podpis jest na certyfikacie."); } }, h("img", { src: a.thumb_url || a.url, alt: "" }), h("span", null, a.prompt || "Podpis"))))),
    h("div", { class: "row" }, btn("Wgraj skan", () => { if (e) ed.patch(id, { person: who.person.trim(), role: who.role.trim() }); d.close(); ed.upload("signature", e && e.id); }, { ico: "upload" }), e && e.src && btn("Usuń podpis", () => { put(""); d.close(); }, { ico: "trash" })),
  ]);
}

/** Pełny ekran do podpisu. Telefon w pionie trzyma się bokiem, więc całe pole jest obrócone. */
function pad(ed, who, done) {
  const strokes = []; let live = null, pen = who.dark ? 2 : 0, busy = false; const canvas = h("canvas", { "aria-label": "Pole podpisu" }), hint = h("p", { class: "sg-hint" }, "Podpisz się tutaj");
  const ok = btn("Gotowe", () => save(), { kind: "main", ico: "check", class: "btn main sg-ok" }), undo = ibtn("undo", "Cofnij kreskę", () => { strokes.pop(); draw(); }), clear = ibtn("trash", "Wyczyść", () => { strokes.length = 0; draw(); });
  const pens = PENS.map(([c, n], i) => h("button", { type: "button", class: "pen", style: `--pen:${c}`, "aria-label": `Atrament: ${n}`, onClick: () => { pen = i; draw(); } }));
  const root = h("div", { class: "sg", role: "dialog", "aria-modal": "true", "aria-label": "Podpis palcem" }, h("div", { class: "sg-in" },
    h("header", null, h("div", { class: "sg-who" }, h("b", null, who.name || who.role || "Podpis"), who.name && who.role && h("span", null, who.role)), h("div", { class: "pens" }, pens), undo, clear, ibtn("close", "Zamknij", () => box.close(), { class: "round" })),
    h("div", { class: "sg-pad" }, canvas, h("i"), hint), ok));
  const turned = () => matchMedia("(orientation:portrait) and (max-width:820px)").matches;
  const trace = (x, list, k) => { x.fillStyle = PENS[pen][0]; for (const s of list) { const p = outline(s); if (!p.length) continue; x.beginPath(); p.forEach(([a, b], i) => x[i ? "lineTo" : "moveTo"](a * k, b * k)); x.closePath(); x.fill(); } };
  let frame = 0; const draw = () => { if (frame) return; frame = requestAnimationFrame(() => { frame = 0; const w = canvas.offsetWidth, hh = canvas.offsetHeight, r = Math.min(3, devicePixelRatio || 1); if (!w) return; if (canvas.width !== Math.round(w * r) || canvas.height !== Math.round(hh * r)) { canvas.width = Math.round(w * r); canvas.height = Math.round(hh * r); } const x = canvas.getContext("2d"); x.clearRect(0, 0, canvas.width, canvas.height); trace(x, live ? [...strokes, live] : strokes, canvas.width / BASE);
    hint.hidden = strokes.length > 0 || Boolean(live); undo.disabled = clear.disabled = !strokes.length || busy; root.classList.toggle("has", enough(strokes)); ok.disabled = busy || !enough(strokes); root.classList.toggle("night", pen === 2); pens.forEach((b, i) => { b.classList.toggle("on", i === pen); b.setAttribute("aria-pressed", String(i === pen)); }); }); };
  const at = (ev) => local(canvas.getBoundingClientRect(), ev.clientX, ev.clientY, turned());
  canvas.addEventListener("pointerdown", (ev) => { if (live || busy) return; ev.preventDefault(); canvas.setPointerCapture(ev.pointerId); live = [nextPoint(undefined, ...at(ev), ev.timeStamp, ev.pressure)]; live.id = ev.pointerId; draw(); });
  canvas.addEventListener("pointermove", (ev) => { if (!live || live.id !== ev.pointerId) return; const all = ev.getCoalescedEvents ? ev.getCoalescedEvents() : []; for (const q of all.length ? all : [ev]) { const [x, y] = at(q), last = live[live.length - 1]; if (Math.hypot(x - last.x, y - last.y) > 1.2) live.push(nextPoint(last, x, y, q.timeStamp, q.pointerType === "pen" ? q.pressure : 0)); } draw(); });
  const end = (ev) => { if (!live || live.id !== ev.pointerId) return; strokes.push(live); live = null; draw(); }; canvas.addEventListener("pointerup", end); canvas.addEventListener("pointercancel", end);
  const save = async () => {
    if (busy || !enough(strokes)) return; busy = true; root.classList.add("busy"); draw(); const b = bounds(strokes), k = 1.8, c = document.createElement("canvas"); c.width = Math.ceil(b.w * k); c.height = Math.ceil(b.h * k); const x = c.getContext("2d"); x.translate(-b.x * k, -b.y * k); trace(x, strokes, k);
    try { const body = await new Promise((res, rej) => c.toBlob((f) => (f ? res(f) : rej(new Error("Nie udało się zapisać podpisu."))), "image/png")), a = await api(`/assets?kind=signature&name=${encodeURIComponent(who.name || who.role)}`, { method: "POST", body }); ed.boot.assets.unshift(a); strokes.length = 0; busy = false; box.close(); done(a); }
    catch (e) { busy = false; root.classList.remove("busy"); draw(); toast(e.message || "Nie udało się zapisać podpisu."); } // kreski zostają, można ponowić
  };
  const seen = new ResizeObserver(draw); seen.observe(canvas);
  const box = layer(root, { guard: () => { if (busy) return false; if (!enough(strokes)) return true; confirmBox("Porzucić podpis?", "Narysowany podpis nie trafi na certyfikat.", "Porzuć", () => { strokes.length = 0; box.close(); }, true); return false; }, onClose: () => { seen.disconnect(); cancelAnimationFrame(frame); } });
  draw();
}
