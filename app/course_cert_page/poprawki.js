/* Panel „Ulepsz": gotowe układy od ręki i propozycje AI. Każda karta to ta sama treść w innym rozstawieniu. */
import { h, btn, chip, section, toast, plural } from "./ui.js";
import { fill } from "./scena.js";
import { measurer, quiet, backdrop, drawScene, ready } from "./rysuj.js";
import { ideas, apply, movable } from "./ulepsz.js";
import { bold } from "./odwazne.js";
import { voice } from "./glos.js";
import { api } from "./api.js";

const WISHES = ["Ogromny tytuł", "Nazwisko jak na plakacie", "Zaskocz mnie", "Więcej oddechu", "Tytuł pionowo"];
const S = { project: null, base: null, shown: null, on: "", ai: [], busy: false, wish: "", run: 0, round: 0 };
const same = (a, b) => a && b && a.elements === b.elements;

/** Punkt wyjścia to ostatnia ręczna wersja: po każdej własnej zmianie propozycje liczą się od niej. */
function rebase(ed) {
  if (S.project !== ed.project) Object.assign(S, { project: ed.project, ai: [], busy: false, wish: "", run: S.run + 1, base: null });
  if (!S.base || (!same(ed.scene, S.shown) && !same(ed.scene, S.base))) Object.assign(S, { base: ed.scene, shown: null, on: "" }); else if (same(ed.scene, S.base)) Object.assign(S, { shown: null, on: "" });
  // Tło i barwy mogły się zmienić po drodze: bierzemy bieżące, a z bazy tylko elementy.
  return { ...ed.scene, elements: S.base.elements };
}

export function fixPanel(ed) {
  const base = rebase(ed), m = measurer(ed.env()), free = movable(base).length;
  if (free < 2) return [section("", h("p", { class: "note" }, "Dodaj na kartkę przynajmniej dwa elementy albo je odblokuj, a ułożę je na nowo."), btn("Dodaj element", () => ed.open("add"), { kind: "main", ico: "plus" }))];
  const pick = (id, elements) => { if (S.on === id || (!id && !S.on)) return; S.on = id; S.shown = id ? { elements } : null; ed.fly({ ...ed.scene, touched: true, elements }); mark(); };
  const mark = () => { const root = document.querySelector(".fix"); if (!root) return; root.querySelectorAll(".idea").forEach((c) => { const y = c.dataset.id === S.on; c.classList.toggle("on", y); c.querySelector("button").setAttribute("aria-pressed", String(y)); }); root.querySelector(".fix-end .btn").hidden = !S.on; };
  const card = (id, name, why, els, i) => { const c = h("canvas"); setTimeout(() => c.isConnected && ed.sceneThumb(c, { ...base, elements: els }), 30 + i * 60); return h("div", { class: `card idea ${S.on === id ? "on" : ""}`, "data-id": id, style: `--i:${i}` }, h("button", { type: "button", "aria-pressed": String(S.on === id), "aria-label": `${name}. ${why}`, onClick: () => pick(id, els) }, c), h("b", null, name), h("small", null, why)); };
  const again = btn("Ulepszaj dalej od tej wersji", () => { Object.assign(S, { base: ed.scene, shown: null, on: "", ai: [] }); toast("To jest teraz Twój punkt wyjścia."); ed.refresh(); }, { ico: "check" }); again.hidden = !S.on;
  const ask = async () => {
    if (S.busy) return; const my = ++S.run; S.busy = true; ed.refresh();
    try {
      const r = await api("/improve", { method: "POST", again: true, json: await request(ed, base, S.wish, S.round++) }); if (my !== S.run) return;
      S.ai = r.variants.map((v, i) => ({ ...v, id: `ai${my}-${i}` })); S.busy = false; if (ed.tab !== "fix") { if (ed.scene) toast("AI ułożyło nowe propozycje.", { label: "Zobacz", run: () => ed.open("fix") }); return; }
      ed.refresh(); requestAnimationFrame(() => document.querySelector(".fix .ai")?.scrollIntoView({ block: "center", behavior: "smooth" })); const first = S.ai[0]; if (first && !S.on && same(ed.scene, S.base)) pick(first.id, apply(base, first.moves, m));
    } catch (e) { if (my !== S.run) return; S.busy = false; toast(e.message); if (ed.tab === "fix") ed.refresh(); }
  };
  const wish = h("textarea", { id: "fix-wish", rows: 2, maxlength: "400", placeholder: "Czego brakuje? Np. większe nazwisko i podpisy niżej", "aria-label": "Życzenie do układu" }); wish.value = S.wish; const setWish = (v) => { S.wish = v; }; wish.addEventListener("input", () => setWish(wish.value));
  const back = backdrop(base); if (!back.ok) { back.ready.then(() => ed.tab === "fix" && ed.scene && ed.refresh()); return [h("div", { class: "fix" }, h("div", { class: "grid2" }, [0, 1, 2, 3].map((i) => h("div", { class: "think", style: `aspect-ratio:${base.w}/${base.h};--i:${i}` }, h("i"), h("i"), h("i"), h("i")))))]; }
  const field = quiet(base, ed.env()), wild = bold(base, m, field);
  const root = h("div", { class: "fix" },
    ed.boot.improve && section("Ułóż z AI", h("p", { class: "note" }, "AI obejrzy grafikę i ułoży kartkę na trzy zupełnie różne sposoby. Kolejne stuknięcie to nowe kierunki. Treść i barwy zostają."), h("div", { class: "fld" }, voice(wish, "fix", setWish, "Powiedz, co poprawić")),
      h("div", { class: "chips" }, WISHES.map((w) => chip(w, S.wish.includes(w), () => { const list = S.wish.split(", ").filter(Boolean), i = list.indexOf(w); if (i < 0) list.push(w); else list.splice(i, 1); setWish(list.join(", ")); ed.refresh(); }))),
      btn(S.busy ? "Układam…" : S.ai.length ? "Ułóż jeszcze raz" : "Ulepsz z AI", ask, { kind: "main", ico: "spark", disabled: S.busy }),
      S.busy ? h("div", { class: "grid2" }, [0, 1].map((i) => h("div", { class: "think", style: `aspect-ratio:${base.w}/${base.h};--i:${i}` }, h("i"), h("i"), h("i"), h("i")))) : S.ai.length > 0 && h("div", { class: "grid2 ai" }, S.ai.map((v, i) => card(v.id, v.name, v.why, apply(base, v.moves, m), i)))),
    wild.length > 0 && section("Odważne", h("p", { class: "note" }, `Dobrane do tej grafiki. Stuknij, a ${plural(free, "element przejdzie", "elementy przejdą", "elementów przejdzie")} na nowe miejsca.`), h("div", { class: "grid2" }, wild.map((v, i) => card(v.id, v.name, v.why, apply(base, v.moves, m), i)))),
    section("Klasyczne", h("div", { class: "grid2" }, card("", "Twoja wersja", "Punkt wyjścia", S.base.elements, wild.length), ideas(base, m, field).map((v, i) => card(v.id, v.name, v.why, apply(base, v.moves, m), wild.length + i + 1)))),
    h("div", { class: "fix-end" }, again));
  return [root];
}

/** Kartka dla AI: przykładowe nazwiska zamiast prawdziwych, obraz pomniejszony. */
async function request(ed, scene, wish, round) {
  const env = ed.sampleEnv(), safe = { ...scene, elements: scene.elements.map((e) => (e.type === "sign" && e.person ? { ...e, person: "Jan Nowak", src: "" } : e.type === "sign" ? { ...e, src: "" } : e)) }, m = measurer(env), W = scene.w >= scene.h ? 1000 : Math.round((1000 * scene.w) / scene.h), Hh = Math.round((W * scene.h) / scene.w), c = document.createElement("canvas"); c.width = W; c.height = Hh;
  await ready(safe, env, W); drawScene(c.getContext("2d"), safe, env, W, Hh, false);
  return { page: { w: scene.w, h: scene.h }, wish: wish.trim(), round, busy: quiet(scene, env)?.map(12, Math.max(6, Math.min(20, Math.round((12 * scene.h) / scene.w)))) || [], image: c.toDataURL("image/jpeg", 0.82), elements: safe.elements.filter((e) => !e.hidden).map((e) => ({ id: e.id, type: e.type, name: e.name, text: e.type === "text" ? fill(e.text, env.vars, env.who, true).text : e.type === "sign" ? e.role : "", x: e.x, y: e.y, w: e.w, h: e.type === "text" ? m(e).h : e.h, size: e.size || 0, align: e.align || "center", font: e.font || "", fit: Boolean(e.fit), locked: Boolean(e.locked || e.rot) })) };
}
