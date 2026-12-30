/*
 * Odważne układy: elementy rozchodzą się po całej kartce i szukają miejsc, w których tło je niesie. Bez DOM-u i sieci.
 * Szkic mówi, gdzie co ma stać i jak duże; każdy blok próbuje okolicy szkicu i wybiera miejsce spokojne, czytelne i wolne.
 * `field` = { noise(x0,y0,x1,y1), lost(x0,y0,x1,y1,atrament) } w ułamkach kartki, 0..1 (rysuj.js: quiet). Bez niego liczy się sam szkic.
 */
import { OPTIC, color } from "./scena.js";
import { fixed, movable, roles, unit, wrapShapes } from "./ulepsz.js";

const EDGE = 0.052, fill = (w, max) => ({ fill: w, max });
/** Bloki pionowej kartki. `at` to kotwica (ułamki), `al`/`v` mówią, którym bokiem blok do niej przylega, `or` to zapasowe miejsca. */
const TALL = [
  { id: "plakat", name: "Plakat", why: "Tytuł przez całą szerokość, reszta w rogach i przy krawędziach", b: [
    { of: ["title"], at: [0.5, 0.13], w: 0.88, s: { title: fill(1, 170) } }, { of: ["mark", "head"], side: true, at: [0.06, 0.05], w: 0.6, al: "left" }, { of: ["foot"], at: [0.94, 0.065], w: 0.3, al: "right" },
    { of: ["intro", "person", "orn"], at: [0.94, 0.36], w: 0.8, al: "right", s: { person: fill(0.86, 74) } }, { of: ["body"], at: [0.94, 0.53], w: 0.52, al: "right" } ] },
  { id: "bohater", name: "Pierwszy plan", why: "Nazwisko największe na kartce, tytuł zszedł na drugi plan", b: [
    { of: ["intro", "person"], at: [0.5, 0.33], w: 0.9, s: { person: fill(1, 150) } }, { of: ["mark"], at: [0.06, 0.05], w: 0.2, al: "left" }, { of: ["title"], at: [0.94, 0.055], w: 0.62, al: "right", s: { title: fill(0.72, 60) } }, { of: ["head"], at: [0.94, 0.14], w: 0.62, al: "right" },
    { of: ["orn", "body", "foot"], at: [0.94, 0.52], w: 0.56, al: "right" } ] },
  { id: "grzbiet", name: "Grzbiet", why: "Tytuł stoi pionowo jak na grzbiecie książki", b: [
    { of: ["title"], turn: -90, at: [0.06, 0.5], w: 0.86, al: "left", v: "m", s: { title: fill(1, 190) } }, { of: ["mark"], at: [0.94, 0.05], w: 0.3, al: "right", big: 1.25 }, { of: ["head"], at: [0.94, 0.19], w: 0.56, al: "right" },
    { of: ["intro", "person", "orn"], at: [0.94, 0.36], w: 0.62, al: "right", s: { person: fill(1, 80) } }, { of: ["body"], at: [0.94, 0.52], w: 0.5, al: "right" }, { of: ["foot"], at: [0.94, 0.66], w: 0.5, al: "right" } ] },
  { id: "schody", name: "Schody", why: "Treść schodzi po skosie i prowadzi wzrok do podpisów", b: [
    { of: ["title"], at: [0.06, 0.15], w: 0.74, al: "left", s: { title: fill(0.95, 120) } }, { of: ["mark", "head"], side: true, at: [0.06, 0.05], w: 0.7, al: "left" }, { of: ["intro", "person"], at: [0.56, 0.35], w: 0.76, s: { person: fill(0.86, 78) } }, { of: ["orn", "body"], at: [0.94, 0.52], w: 0.52, al: "right" }, { of: ["foot"], at: [0.94, 0.67], w: 0.4, al: "right" } ] },
  { id: "medal", name: "Medal", why: "Wielka pieczęć prowadzi, a napisy stają w jej rytmie", b: [
    { of: ["seal"], at: [0.5, 0.05], w: 0.4, big: 2.15 }, { of: ["title"], at: [0.5, 0.33], w: 0.86, s: { title: fill(0.8, 110) } }, { of: ["intro", "person", "orn"], at: [0.5, 0.46], w: 0.84, s: { person: fill(0.84, 76) } }, { of: ["body"], at: [0.5, 0.63], w: 0.6 }, { of: ["mark", "head"], side: true, at: [0.06, 0.05], w: 0.26, al: "left", or: [[0.06, 0.93]] }, { of: ["foot"], at: [0.94, 0.06], w: 0.24, al: "right" } ] },
  { id: "krance", name: "Dwa krańce", why: "Tytuł u góry, nazwisko na dole, a tło gra między nimi", b: [
    { of: ["title"], at: [0.06, 0.05], w: 0.8, al: "left", s: { title: fill(0.92, 120) } }, { of: ["head"], at: [0.06, 0.18], w: 0.6, al: "left" }, { of: ["mark"], at: [0.94, 0.05], w: 0.16, al: "right" },
    { of: ["intro", "person"], at: [0.94, 0.6], w: 0.86, al: "right", v: "m", s: { person: fill(1, 104) } }, { of: ["orn", "body"], at: [0.94, 0.7], w: 0.54, al: "right" }, { of: ["foot"], at: [0.06, 0.225], w: 0.5, al: "left" } ] },
];
const WIDE = [
  { id: "plakat", name: "Plakat", why: "Tytuł przez całą szerokość, reszta w rogach i przy krawędziach", b: [
    { of: ["title"], at: [0.5, 0.17], w: 0.84, s: { title: fill(1, 210) } }, { of: ["mark", "head"], side: true, at: [0.05, 0.06], w: 0.5, al: "left" }, { of: ["foot"], at: [0.95, 0.075], w: 0.3, al: "right" },
    { of: ["intro", "person"], at: [0.05, 0.53], w: 0.52, al: "left", s: { person: fill(1, 78) } }, { of: ["orn", "body"], at: [0.95, 0.55], w: 0.34, al: "right" } ] },
  { id: "bohater", name: "Pierwszy plan", why: "Nazwisko największe na kartce, tytuł zszedł na drugi plan", b: [
    { of: ["intro", "person"], at: [0.5, 0.3], w: 0.88, s: { person: fill(1, 170) } }, { of: ["mark", "head"], side: true, at: [0.05, 0.06], w: 0.5, al: "left" }, { of: ["title"], at: [0.95, 0.05], w: 0.44, al: "right", s: { title: fill(0.7, 56) } }, { of: ["orn", "body"], at: [0.5, 0.6], w: 0.5 }, { of: ["foot"], at: [0.95, 0.18], w: 0.36, al: "right" } ] },
  { id: "grzbiet", name: "Grzbiet", why: "Tytuł stoi pionowo jak na grzbiecie książki", b: [
    { of: ["title"], turn: -90, at: [0.05, 0.5], w: 0.86, al: "left", v: "m", s: { title: fill(1, 150) } }, { of: ["mark", "head"], side: true, at: [0.3, 0.07], w: 0.6, al: "left" }, { of: ["intro", "person", "orn"], at: [0.3, 0.27], w: 0.62, al: "left", s: { person: fill(1, 96) } }, { of: ["body"], at: [0.3, 0.55], w: 0.5, al: "left" }, { of: ["foot"], at: [0.95, 0.08], w: 0.3, al: "right" } ] },
  { id: "schody", name: "Schody", why: "Treść schodzi po skosie i prowadzi wzrok do podpisów", b: [
    { of: ["title"], at: [0.05, 0.16], w: 0.52, al: "left", s: { title: fill(1, 120) } }, { of: ["mark", "head"], side: true, at: [0.05, 0.06], w: 0.5, al: "left" }, { of: ["intro", "person"], at: [0.52, 0.42], w: 0.6, s: { person: fill(1, 92) } }, { of: ["orn", "body"], at: [0.95, 0.63], w: 0.44, al: "right" }, { of: ["foot"], at: [0.95, 0.075], w: 0.3, al: "right" } ] },
  { id: "okladka", name: "Okładka", why: "Dwie strony jak w magazynie: tytuł naprzeciw nazwiska", b: [
    { of: ["title"], at: [0.05, 0.42], w: 0.42, al: "left", v: "m", s: { title: fill(1, 110) } }, { of: ["mark"], at: [0.05, 0.07], w: 0.2, al: "left", big: 1.5 }, { of: ["head"], at: [0.05, 0.54], w: 0.4, al: "left" }, { of: ["intro", "person", "orn"], at: [0.53, 0.18], w: 0.42, al: "left", s: { person: fill(1, 70) } }, { of: ["body"], at: [0.53, 0.44], w: 0.4, al: "left" }, { of: ["foot"], at: [0.53, 0.07], w: 0.4, al: "left" } ] },
  { id: "medal", name: "Medal", why: "Wielka pieczęć prowadzi, a napisy stają w jej rytmie", b: [
    { of: ["seal"], at: [0.06, 0.42], w: 0.3, al: "left", v: "m", big: 2.5 }, { of: ["title"], at: [0.95, 0.17], w: 0.56, al: "right", s: { title: fill(0.95, 120) } }, { of: ["mark", "head"], side: true, at: [0.95, 0.06], w: 0.5, al: "right" }, { of: ["intro", "person", "orn"], at: [0.95, 0.42], w: 0.56, al: "right", s: { person: fill(0.92, 80) } }, { of: ["body"], at: [0.95, 0.66], w: 0.5, al: "right" }, { of: ["foot"], at: [0.06, 0.07], w: 0.3, al: "left" } ] },
];
const SIGNS = [
  { of: ["sign"], at: [0.5, 0.945], w: 0.88, v: "b" }, { of: ["sign"], at: [0.95, 0.945], w: 0.6, al: "right", v: "b" }, { of: ["sign"], at: [0.05, 0.945], w: 0.6, al: "left", v: "b" }, { of: ["sign"], at: [0.95, 0.945], w: 0.34, al: "right", v: "b", col: true }, { of: ["sign"], at: [0.05, 0.945], w: 0.34, al: "left", v: "b", col: true },
];
const SEALS = [[0.5, 0.9], [0.87, 0.88], [0.13, 0.88], [0.87, 0.72], [0.13, 0.7], [0.87, 0.16], [0.13, 0.3], [0.87, 0.45]];

const BASE = { title: 46, person: 46, head: 13.5, foot: 12.5, intro: 17 }, GAP = { head: 2, title: 3, intro: 0, person: 1.4, orn: 3.4, body: 4, foot: 3, mark: 0 };
const mirror = (b) => ({ ...b, at: [1 - b.at[0], b.at[1]], al: b.al === "left" ? "right" : b.al === "right" ? "left" : b.al, or: b.or && b.or.map(([x, y]) => [1 - x, y]) });
/** Prostokąt po obrocie o ćwierć. */
export const turned = (r, rot) => (Math.abs(rot || 0) === 90 ? { x: r.x + r.w / 2 - r.h / 2, y: r.y + r.h / 2 - r.w / 2, w: r.h, h: r.w } : r);
/** W poziomie odstęp jest większy: dwa napisy obok siebie nie mogą czytać się jak jedno zdanie. */
const cross = (a, b, m) => a.x < b.x + b.w + m * 3.4 && b.x < a.x + a.w + m * 3.4 && a.y < b.y + b.h + m && b.y < a.y + a.h + m;

/** Pole wewnątrz ramy (mm). Pas przy krawędzi pełen rysunku, a za nim spokój, to rama: cały szkic wpisuje się w jej środek. */
function inside(sc, field) {
  const W = sc.w, H = sc.h, m = EDGE * Math.min(W, H), out = [m, m, m, m]; if (!field) return { x: m, y: m, w: W - 2 * m, h: H - 2 * m };
  const strip = (side, d, t) => field.noise(...[[d, 0.25, d + t, 0.75], [0.25, d, 0.75, d + t], [1 - d - t, 0.25, 1 - d, 0.75], [0.25, 1 - d - t, 0.75, 1 - d]][side]);
  for (let s = 0; s < 4; s++) { const L = s % 2 ? H : W, t = (0.022 * Math.min(W, H)) / L, top = (0.17 * Math.min(W, H)) / L; let last = 0, hit = false; for (let d = 0; d < top; d += t) if (strip(s, d, t) > 0.2) { last = d + t; hit = true; } if (hit && last < top - t && strip(s, last, t * 2) < 0.2) out[s] = Math.max(m, last * L + m * 0.7); }
  return { x: out[0], y: out[1], w: W - out[0] - out[2], h: H - out[1] - out[3] };
}

function kinds(sc) {
  const role = roles(sc), out = {}; let intro = null; const person = movable(sc).find((e) => role.get(e.id) === "person");
  for (const e of [...movable(sc)].sort((a, b) => a.y - b.y)) {
    let r = role.get(e.id); if (r === "shape") continue;
    if (r === "body" && person && !intro && e.y < person.y + 0.1 && (/^(Kto otrzymuje|Dla kogo)$/.test(e.name) || e.text.length < 24)) { r = "intro"; intro = e; }
    (out[r] = out[r] || []).push(e);
  }
  if (out.sign) out.sign.sort((a, b) => a.x - b.x); return out;
}

/** Blok w skali `q`: prostokąty elementów względem lewego górnego rogu i szerokość tuszu, po której liczy się czytelność. */
function build(sc, measure, k, b, items, q, box) {
  const W = b.w * (b.turn ? box.h : box.w) * 1.09, al = b.al || "center", rows = []; let h = 0, wide = 0;
  const ink = (e, w) => { const m = measure(e), t = Math.min(w, m.w ?? w); return { w: t, h: m.h, lines: m.lines }; }, shift = (w) => (al === "left" ? 0 : al === "right" ? W - w : (W - w) / 2);
  if (b.of[0] === "sign") {
    const n = items.length, one = Math.min(62 * k * q, b.col || n === 1 ? W : (W * 0.96) / n - 3 * k), hh = 26 * k * Math.max(0.8, Math.min(1, one / (52 * k))); if (one < 34 * k) return null;
    const step = b.col || n === 1 ? 0 : al === "center" ? (W - one) / (n - 1) : Math.min((W - one) / (n - 1), one + 10 * k); // przy krawędzi stoją blisko siebie, na środku rozchodzą się do brzegów
    const used = one + step * (n - 1), from = shift(used); items.forEach((e, i) => { const x = from + i * step, y = b.col ? i * hh * 1.04 : 0; rows.push({ e, x, y, w: one, h: hh, size: 9.8 * k * Math.max(0.86, Math.min(1, one / (54 * k))), align: al === "left" ? "left" : "" }); });
    return { rows, w: W, h: b.col ? n * hh * 1.04 : hh, W };
  }
  if (b.of[0] === "seal") { const s = 32 * k * (b.big || 1) * q; items.forEach((e, i) => rows.push({ e, x: shift(s) + i * s * 1.05, y: 0, w: s, h: s })); return { rows, h: s, W }; }
  let left = 0, from = 0;
  for (const e of items) {
    const r = e.kind_; if (e.type === "image") { const mh = 25 * k * q * (b.big || 1), w = Math.min(mh * (e.w / e.h), W * 0.7); if (b.side) { rows.push({ e, x: al === "right" ? W - w - from : from, y: 0, w, h: (w * e.h) / e.w }); from += w + 4 * k; left = from; h = Math.max(h, mh); } else { rows.push({ e, x: shift(w), y: h, w, h: (w * e.h) / e.w }); h += (w * e.h) / e.w + 2 * k; } continue; }
    if (e.type === "orn") { const w = Math.min(W * 0.62, 72 * k * q), hh = Math.min((w * e.h) / e.w, 9 * k); h += GAP.orn * k; rows.push({ e, x: shift(w), y: h, w, h: hh }); h += hh; continue; }
    const want = (b.s || {})[r], opt = OPTIC[e.font] || 1, room = W - left; let size;
    if (want) { const t = { ...e, size: 40, w: sc.w * 9 }, m = measure(t); size = Math.min(want.max * k * (opt / 0.95), (40 * room * want.fill * 0.985) / Math.max(1, m.w ?? room)) * q; } else size = (BASE[r] ? BASE[r] * k * (r === "title" || r === "person" ? opt / 0.95 : 1) : Math.max(15 * k, Math.min(e.size * 1.2, 21 * k))) * Math.max(q, 0.86);
    const t = { ...e, size, w: room }, one = 1 + (e.text.match(/\n/g) || []).length; let m = ink(t, room); for (let i = 0; i < 20 && m.lines > one && r !== "body"; i++) { t.size *= 0.94; m = ink(t, room); }
    if (b.side && left) { rows.push({ e, x: al === "right" ? 0 : left, y: Math.max(0, (h - m.h) / 2), w: room, h: m.h, size: t.size, align: al === "center" ? "left" : al, ink: m.w }); h = Math.max(h, m.h); continue; }
    h += h ? GAP[r] * k * q : 0; rows.push({ e, x: 0, y: h, w: room, h: m.h, size: t.size, align: al, ink: m.w }); h += m.h; wide = Math.max(wide, m.w);
  }
  return { rows, h, W };
}
/** Prostokąt tuszu wiersza po postawieniu bloku w (x, y). */
const inkBox = (r, x, y) => { const w = r.ink ?? r.w, dx = r.align === "left" || r.ink === undefined ? 0 : r.align === "right" ? r.w - w : (r.w - w) / 2; return { x: x + r.x + dx, y: y + r.y, w, h: r.h }; };

const WEIGHT = { text: [2.6, 6], sign: [2.2, 6], image: [1.8, 1.5], orn: [1.1, 1], seal: [0.55, 0] };
/** Stawia blok: najlepsze z pobliskich miejsc albo null, gdy nigdzie się nie mieści. */
function place(sc, measure, field, k, blocks, items, taken, box) {
  const W = sc.w, H = sc.h, gap = 1.6 * k, X0 = box.x - 0.5, Y0 = box.y - 0.5, X1 = box.x + box.w + 0.5, Y1 = box.y + box.h + 0.5; let best = null;
  blocks.forEach((b, alt) => {
    for (const q of b.of[0] === "sign" ? [1] : [1, 0.88, 0.76, 0.64]) {
      const made = build(sc, measure, k, b, items, q, box); if (!made) continue; const bw = b.turn ? made.h : made.W, bh = b.turn ? made.W : made.h;
      if (bw > box.w + 1 || bh > box.h + 1) continue;
      // Kotwice szkicu mają w sobie margines 5%, więc przeliczamy je na pole wewnątrz ramy.
      const px = box.x + ((b.at[0] - 0.05) / 0.9) * box.w, py = box.y + ((b.at[1] - 0.05) / 0.9) * box.h, ax = px - (b.al === "left" ? 0 : b.al === "right" ? bw : bw / 2), ay = py - (b.v === "b" ? bh : b.v === "m" ? bh / 2 : 0);
      for (let i = -5; i <= 5; i++) for (let j = -6; j <= 6; j++) {
        const dx = i * 0.028, dy = j * 0.026, x = ax + dx * W, y = ay + dy * H; let cost = Math.abs(dx) * 2.4 + Math.abs(dy) * 1.8 + (1 - q) * 0.9 + alt * 0.09; if (best && cost >= best.cost) continue;
        const boxes = []; let area = 0, sum = 0, ok = true;
        for (const r of made.rows) {
          const tail = r.e.type === "seal" && r.e.ribbon !== false ? r.h * 0.24 : 0; // wstążki pieczęci wiszą poniżej jej pola
          let bx = b.turn ? turned({ x: x + bw / 2 - made.W / 2 + r.x, y: y + bh / 2 - made.h / 2 + r.y, w: r.w, h: r.h }, b.turn) : inkBox(r, x, y); if (tail) bx = { ...bx, h: bx.h + tail };
          if (bx.x < X0 || bx.y < Y0 || bx.x + bx.w > X1 || bx.y + bx.h > Y1 || taken.some((t) => cross(t, bx, gap))) { ok = false; break; }
          boxes.push(bx); if (!field) continue;
          // Wielkie litery zniosą delikatny rysunek, drobny druk nie.
          const [n, l] = WEIGHT[r.e.type] || WEIGHT.text, big = r.size && r.size > 44 * k ? 0.55 : 1, a = [bx.x / W, bx.y / H, (bx.x + bx.w) / W, (bx.y + bx.h) / H], s = Math.sqrt(bx.w * bx.h); // Liczy się też najgorszy kawałek: napis, który końcem wchodzi na ramę, jest zły, choć średnio stoi spokojnie.
          const long = bx.w >= bx.h, bad = [0, 1, 2, 3, 4].map((t) => (long ? [a[0] + ((a[2] - a[0]) * t) / 5, a[1], a[0] + ((a[2] - a[0]) * (t + 1)) / 5, a[3]] : [a[0], a[1] + ((a[3] - a[1]) * t) / 5, a[2], a[1] + ((a[3] - a[1]) * (t + 1)) / 5])), top = Math.max(...bad.map((q) => field.noise(...q)));
          sum += s * (n * big * (field.noise(...a) + top * 0.9) + l * field.lost(...a, r.e.type === "text" || r.e.type === "sign" ? color(sc, r.e.color || "ink") : "")); area += s;
        }
        if (!ok) continue; if (area) cost += sum / area; if (!best || cost < best.cost) best = { cost, b, made, x, y, bw, bh, boxes };
      }
    }
  });
  return best;
}

function sketch(sc, measure, field, plan, flip, box) {
  const k = unit(sc), all = kinds(sc), taken = sc.elements.filter((e) => fixed(e, sc) && !e.hidden && !(e.w > sc.w * 0.55 && e.h > sc.h * 0.55) && e.type !== "shape").map((e) => ({ x: e.x, y: e.y, w: e.w, h: e.h })), out = {}; let total = 0, worst = 0;
  const own = new Set(plan.b.flatMap((b) => b.of)), blocks = [...(all.sign ? [SIGNS] : []), ...plan.b.map((b) => [b, ...(b.or || []).map((at) => ({ ...b, at }))]), ...(all.seal && !own.has("seal") ? [SEALS.map((at) => ({ of: ["seal"], at, w: 0.2, v: "m" }))] : [])];
  // Najpierw to, co prowadzi układ, potem podpisy, na końcu drobnica.
  const order = [blocks.find((l) => l[0].of.some((r) => r === "title" || r === "person" || r === "seal") && l[0] === plan.b[0]), ...blocks]; const seen = new Set();
  for (const list of order) {
    if (!list || seen.has(list)) continue; seen.add(list); const items = list[0].of.flatMap((r) => (all[r] || []).map((e) => ({ ...e, kind_: r }))); if (!items.length) continue;
    const got = place(sc, measure, field, k, flip ? list.map(mirror) : list, items, taken, box); if (!got) return null; total += got.cost; worst = Math.max(worst, got.cost); taken.push(...got.boxes);
    for (const r of got.made.rows) { const turn = got.b.turn || 0, x = turn ? got.x + got.bw / 2 - got.made.W / 2 + r.x : got.x + r.x, y = turn ? got.y + got.bh / 2 - got.made.h / 2 + r.y : got.y + r.y; out[r.e.id] = { x, y, w: r.w, h: r.h, ...(r.size ? { size: r.size } : {}), ...(r.align !== undefined ? { align: r.align } : {}), ...(turn ? { rot: turn } : {}) }; }
  }
  return { moves: wrapShapes(sc, out, measure), cost: total, worst };
}

/** Najlepsze odważne układy tej kartki, od najtrafniejszego. Szkic, który z tym tłem się kłóci, wypada. */
export function bold(sc, measure, field, limit = 5) {
  const plans = sc.h > sc.w * 1.05 ? TALL : WIDE, k = kinds(sc), box = inside(sc, field); if (!k.title && !k.person) return [];
  return plans.map((p) => { if (p.id === "medal" && !k.seal) return null; const r = [false, true].map((f) => sketch(sc, measure, field, p, f, box)).filter(Boolean).sort((a, b) => a.cost - b.cost)[0]; return r && { id: `b-${p.id}`, name: p.name, why: p.why, ...r }; }).filter((v) => v && v.worst < 2.4).sort((a, b) => a.cost - b.cost).slice(0, limit);
}
