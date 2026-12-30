/*
 * „Ulepsz”: ta sama treść, nowe rozstawienie i rozmiary. Bez DOM-u i sieci.
 * Układ to łatki { id: { x, y, w, h, size, align, rot } }, więc nakłada się na bieżącą scenę i nie rusza treści, barw ani krojów.
 * `measure(e)` oddaje zmierzony tekst { h, lines } w mm. Zablokowane, ukryte, obrócone i duże (ramki) elementy zostają.
 */
import { DESIGNS, ROOM, OPTIC, format, laid } from "./scena.js";

const r2 = (v) => Math.round(v * 100) / 100, clamp = (v, a, b) => Math.max(a, Math.min(b, v)), tallPage = (sc) => sc.h > sc.w * 1.05;
export const unit = (sc) => Math.min(sc.w / 297, sc.h / 210) * (tallPage(sc) ? 1.22 : 1);
export const fixed = (e, sc) => Boolean(e.locked || e.hidden || (e.rot && !e.turn) || (["shape", "image"].includes(e.type) && e.w > sc.w * 0.55 && e.h > sc.h * 0.55));
export const movable = (sc) => sc.elements.filter((e) => !fixed(e, sc));

/** Wolne pole na treść. Gotowe grafiki znają swoje; na obcym tle wygrywa najspokojniejszy fragment (`noise(x0,y0,x1,y1)` 0..1). */
export function zone(sc, noise) {
  const tall = tallPage(sc), own = sc.bg.type === "pattern" && /^g-/.test(sc.bg.id || "") && ROOM[sc.bg.id.slice(2)], box = ([l, t, r, b], o = {}) => ({ x: l * sc.w, y: t * sc.h, w: (r - l) * sc.w, h: (b - t) * sc.h, ...o });
  if (own) { const [[l, t, r, b], o] = own[tall ? "p" : "l"]; return box([l, t, r || l + (tall ? 0.66 : 0.6), b], { side: r ? "" : "left", signs: o.signs, seal: o.seal }); }
  const all = [[0.1, 0.09, 0.9, 0.91], ...(tall ? [[0.1, 0.07, 0.9, 0.64], [0.1, 0.36, 0.9, 0.93]] : [[0.07, 0.09, 0.62, 0.91], [0.38, 0.09, 0.93, 0.91]])], full = 0.8 * 0.82;
  if (!noise) return box(all[0], { side: "" });
  const best = all.map((c, i) => ({ c, i, s: noise(...c) + 0.3 * (1 - ((c[2] - c[0]) * (c[3] - c[1])) / full) })).sort((a, b) => a.s - b.s)[0];
  return box(best.c, { side: !tall && best.i ? (best.i === 1 ? "left" : "right") : "" });
}

/** Rola elementu w dyplomie: od niej zależy wielkość i odstęp. */
export function roles(sc) {
  const out = new Map(), texts = movable(sc).filter((e) => e.type === "text"), who = texts.filter((e) => /\{(osoba|imię|nazwisko)/i.test(e.text)), rest = texts.filter((e) => !who.includes(e)), title = rest.find((e) => e.name === "Tytuł") || [...rest].sort((a, b) => b.size - a.size)[0];
  const name = [...who].sort((a, b) => b.size - a.size)[0];
  for (const e of movable(sc)) out.set(e.id, e.type === "text" ? (e === name ? "person" : e === title ? "title" : e.name === "Organizator" ? "head" : e.name === "Numer i data" ? "foot" : "body") : e.type === "image" ? "mark" : e.type);
  return out;
}

const SIZE = { title: [66, 46], person: [46, 64], head: [11, 10.5], foot: [9.5, 9.5] };
const GAP = { mark: 0, head: 3.5, title: 3, person: 3, orn: 4, body: 4, foot: 5 };

/** Składa wszystko od nowa: znak, tytuł, nazwisko, treść i rząd podpisów na dole wolnego pola. */
export function compose(sc, measure, z, { side = "", hero = false, air = 1 } = {}) {
  const k = unit(sc), role = roles(sc), els = movable(sc), of = (...r) => els.filter((e) => r.includes(role.get(e.id))).sort((a, b) => a.y - b.y), out = {}, align = side || "center", tall = tallPage(sc);
  const xAt = (w) => (side === "left" ? z.x : side === "right" ? z.x + z.w - w : z.x + (z.w - w) / 2);
  const marks = of("mark"), flow = of("title", "person", "head", "body", "foot", "orn"), signs = of("sign").sort((a, b) => a.x - b.x), seals = of("seal");
  // Rząd podpisów: pieczęć między nimi, a gdy grafika ma na nią miejsce w rogu, to tam.
  const [sa, sz] = z.signs && !side ? [z.signs[0] * sc.w, z.signs[1] * sc.w] : [z.x, z.x + z.w], corner = !side && z.seal, line = [...signs]; if (!corner) line.splice(Math.ceil(signs.length / 2), 0, ...seals);
  const want = line.map((e) => (e.type === "seal" ? 30 * k : 58 * k)), room = sz - sa, column = signs.length > 1 && room / signs.length < 38 * k, sumW = want.reduce((a, b) => a + b, 0), q = column ? 1 : Math.min(1, (room * 0.96) / Math.max(1, sumW)), signH = 26 * k * Math.max(q, 0.82);
  const bottom = !line.length ? 0 : column ? line.length * signH : signH;
  if (column) line.forEach((e, i) => { const w = Math.min(room, 58 * k); out[e.id] = e.type === "seal" ? { x: sa, y: z.y + z.h - bottom + i * signH, w: signH, h: signH } : { x: sa, y: z.y + z.h - bottom + i * signH, w, h: signH, size: Math.min(9.5 * k, e.size) }; });
  else { const free = room - sumW * q, step = line.length > 1 ? (side || z.close ? Math.min(free / (line.length - 1), 10 * k) : free / (line.length - 1)) : 0, used = sumW * q + step * (line.length - 1); let at = side === "right" ? sz - used : side === "left" ? sa : line.length === 1 || z.close ? sa + (room - used) / 2 : sa; line.forEach((e, i) => { const w = want[i] * q, h = e.type === "seal" ? w : signH; out[e.id] = { x: at, y: z.y + z.h - h + (e.type === "seal" ? h * 0.06 : 0), w, h, ...(e.size ? { size: 9.5 * k * Math.max(q, 0.86), ...(side === "left" ? { align: "left" } : { align: "" }) } : {}) }; at += w + step; }); }
  if (corner) seals.forEach((e) => { const w = 32 * k; out[e.id] = { x: z.seal[0] * sc.w - w / 2, y: z.seal[1] * sc.h - w / 2, w, h: w }; });
  const top = z.h - bottom - (bottom ? 5 * k : 0), beside = side === "left" && marks.length === 1 && flow[0] && role.get(flow[0].id) === "head";
  const lay = (s) => {
    const rows = []; let h = 0;
    if (marks.length) { const mh = (hero ? 20 : beside ? 20 : 27) * k * s, ws = marks.map((e) => mh * Math.min(e.w / e.h, 2.6)), total = ws.reduce((a, b) => a + b, 0) + (marks.length - 1) * 6 * k * s; let x = xAt(total); marks.forEach((e, i) => { rows.push({ e, dy: 0, p: { x, w: ws[i], h: ws[i] / (e.w / e.h) } }); x += ws[i] + 6 * k * s; }); h = mh; }
    flow.forEach((e, i) => {
      const r = role.get(e.id), big = SIZE[r], opt = OPTIC[e.font] || 1;
      if (e.type === "orn") { const w = Math.min(z.w * 0.5, Math.max(e.w, 60 * k), 90 * k) * Math.min(1, s * 1.05), hh = Math.min(w * (e.h / e.w), 14 * k), gap = GAP.orn * k * s * air; h += h ? gap : 0; rows.push({ e, gap: i, dy: h, p: { x: xAt(w), w, h: hh } }); h += hh; return; }
      let size = (big ? big[hero ? 1 : 0] * k * (r === "title" || r === "person" ? opt / 0.95 : 1) : clamp(e.size, 11.5 * k, 21 * k)) * s, t; const aside = beside && !i, mw = rows[0] && aside ? rows[0].p.w + 5 * k : 0, w = z.w - mw;
      for (let n = 0; n < 24; n++) { t = { ...e, size, w }; const m = measure(t); if ((r === "title" || r === "head") && m.lines > 1 + (e.text.match(/\n/g) || []).length && size > 7 * k) size *= 0.94; else { t.h = m.h; break; } }
      if (!t.h) t.h = measure(t).h; if (aside) { rows.push({ e, dy: Math.max(0, (h - t.h) / 2), p: { x: z.x + mw, w, size, align } }); return; }
      h += h ? GAP[r] * k * s * air : 0; rows.push({ e, gap: i, dy: h, p: { x: z.x, w, size, align } }); h += t.h;
    });
    return { rows, h };
  };
  let s = 1, L = lay(1); for (let i = 0; i < 40 && L.h > top && s > 0.3; i++) { s *= Math.max(0.9, Math.min(0.985, top / L.h)); L = lay(s); }
  // Zapas wysokości: część rozchodzi się między wiersze, reszta zostaje jako oddech nad i pod treścią.
  const gaps = L.rows.filter((r) => r.gap > 0 || (r.gap === 0 && marks.length && !beside)).length, spare = Math.max(0, top - L.h), add = gaps ? Math.min((spare * 0.7) / gaps, 6 * k * air) : 0, from = z.y + (spare - add * gaps) * (tall ? 0.4 : 0.45); let n = 0;
  for (const r of L.rows) { if (r.gap > 0 || (r.gap === 0 && marks.length && !beside)) n++; out[r.e.id] = { ...r.p, y: from + r.dy + add * n }; }
  return wrapShapes(sc, out, measure);
}

/** Porządek bez rewolucji: wspólna oś, równe odstępy, nic nie wychodzi poza pole. */
export function tidy(sc, measure, z) {
  const k = unit(sc), els = movable(sc).filter((e) => e.type !== "shape").map((e) => ({ ...e, h: e.type === "text" ? measure(e).h : e.h })).sort((a, b) => a.y - b.y), rows = [], out = {}; if (!els.length) return out;
  for (const e of els) { const last = rows[rows.length - 1], cy = e.y + e.h / 2; if (last && cy > last.y && cy < last.y + last.h && e.w < sc.w * 0.6) { last.items.push(e); last.h = Math.max(last.y + last.h, e.y + e.h) - Math.min(last.y, e.y); last.y = Math.min(last.y, e.y); } else rows.push({ y: e.y, h: e.h, items: [e] }); }
  const left = els.filter((e) => e.type === "text" && e.align === "left"), axis = left.length > els.filter((e) => e.type === "text").length / 2 ? "left" : "center", sum = rows.reduce((a, r) => a + r.h, 0), s = Math.min(1, (z.h - (rows.length - 1) * 2 * k) / sum), free = z.h - sum * s, orig = rows.slice(1).map((r, i) => Math.max(1.5 * k, r.y - rows[i].y - rows[i].h)), mean = free / Math.max(1, rows.length - 1);
  let gaps = orig.map((g) => 0.45 * g + 0.55 * Math.min(mean, 9 * k)); const all = gaps.reduce((a, b) => a + b, 0); if (all > free) gaps = gaps.map((g) => (g * free) / all); let y = z.y + Math.max(0, free - gaps.reduce((a, b) => a + b, 0)) / 2;
  rows.forEach((r, i) => {
    const one = r.items.length === 1, x0 = Math.min(...r.items.map((e) => e.x)), x1 = Math.max(...r.items.map((e) => e.x + e.w)), span = Math.min(z.w, (x1 - x0) * s), q = span / (x1 - x0);
    for (const e of r.items) {
      const p = { y: y + (e.y - r.y) * s, h: e.h * s, ...(e.size ? { size: e.size * s } : {}) };
      if (one) { p.w = e.type === "text" ? Math.min(e.w, z.w) : Math.min(e.w * s, z.w); if (e.type !== "text") p.h = e.type === "sign" ? e.h * s : (p.w * e.h) / e.w; p.x = axis === "left" ? z.x : z.x + (z.w - p.w) / 2; if (e.type === "text") p.align = axis; }
      else { p.w = e.w * q; if (e.type === "image" || e.type === "seal") p.h = (p.w * e.h) / e.w; const from = axis === "left" ? z.x : z.x + (z.w - span) / 2; p.x = from + (e.x - x0) * q; }
      if (e.type === "text") delete p.h; out[e.id] = p;
    }
    y += r.h * s + (gaps[i] || 0);
  });
  return wrapShapes(sc, out, measure);
}

/** Wstęga albo ramka pod napisem jedzie razem z nim. */
export function wrapShapes(sc, out, measure) {
  const box = (e) => ({ x: e.x, y: e.y, r: e.x + e.w, b: e.y + (e.type === "text" ? measure(e).h : e.h) }), union = (l) => l.reduce((a, b) => ({ x: Math.min(a.x, b.x), y: Math.min(a.y, b.y), r: Math.max(a.r, b.r), b: Math.max(a.b, b.b) }));
  for (const s of movable(sc)) {
    if (s.type !== "shape") continue; const inside = sc.elements.filter((e) => { if (e === s || !out[e.id] || e.type === "shape") return false; const b = box(e), cx = (b.x + b.r) / 2, cy = (b.y + b.b) / 2; return cx > s.x && cx < s.x + s.w && cy > s.y && cy < s.y + s.h; }); if (!inside.length) continue;
    const a = union(inside.map(box)), b = union(inside.map((e) => box({ ...e, ...out[e.id] }))), f = (b.b - b.y) / Math.max(1, a.b - a.y); out[s.id] = { w: s.w, h: (b.b - b.y) + (a.y - s.y + s.y + s.h - a.b) * f, x: (b.x + b.r) / 2 - s.w / 2 + (s.x + s.w / 2 - (a.x + a.r) / 2), y: b.y - (a.y - s.y) * f };
  }
  return out;
}

/** Nakłada łatki na scenę i pilnuje porządku: kartka, rozsądne pismo, zero nowych kolizji. */
export function apply(sc, patches, measure) {
  const m = Math.min(sc.w, sc.h) * 0.025, by = new Map(sc.elements.map((e) => [e.id, e])), els = sc.elements.map((e) => {
    const p = patches[e.id]; if (!p || fixed(e, sc)) return e; const n = { ...e }, num = (v) => Number.isFinite(v);
    const turn = Math.abs(p.rot || 0) === 90 ? p.rot : 0; if (turn) { n.rot = turn; n.turn = true; } else if (e.turn) { n.rot = 0; delete n.turn; }
    if (num(p.w)) n.w = clamp(p.w, 4, turn ? sc.h - 2 * m : sc.w); if (num(p.size) && e.size) n.size = clamp(p.size, 5, Math.min(sc.w, sc.h) * 0.9);
    if (e.type === "image" || e.type === "seal") n.h = (n.w * e.h) / e.w; else if (e.type !== "text" && num(p.h)) n.h = clamp(p.h, 1, sc.h);
    if (e.radius && e.w) n.radius = (e.radius * n.w) / e.w; if (["left", "center", "right", ""].includes(p.align) && (e.type === "text" || e.type === "sign")) n.align = e.type === "text" ? p.align || "center" : p.align === "left" ? "left" : "";
    if (e.type === "text") n.h = measure(n).h; const hh = n.h;
    // Napis pionowy: na kartce ma się zmieścić to, co widać po obrocie.
    if (turn) { const cx = clamp((num(p.x) ? p.x : e.x) + n.w / 2, m + hh / 2, sc.w - m - hh / 2), cy = clamp((num(p.y) ? p.y : e.y) + hh / 2, m + n.w / 2, sc.h - m - n.w / 2); n.x = cx - n.w / 2; n.y = cy - hh / 2; return n; }
    n.x = clamp(num(p.x) ? p.x : e.x, Math.min(m, (sc.w - n.w) / 2), Math.max(sc.w - m - n.w, (sc.w - n.w) / 2)); n.y = clamp(num(p.y) ? p.y : e.y, m, Math.max(m, sc.h - m - hh)); return n;
  });
  // Kolizje, których wcześniej nie było: niższy element zjeżdża, a gdy brakuje kartki, cała kolumna się ściska.
  const solid = els.filter((e) => patches[e.id] && !fixed(by.get(e.id), sc) && e.type !== "shape" && e.type !== "seal" && !e.turn), H = (e) => (e.type === "text" ? measure(e).h : e.h), hit = (a, b) => ink(a, measure).x < ink(b, measure).r - 0.5 && ink(b, measure).x < ink(a, measure).r - 0.5 && a.y < b.y + H(b) - 0.8 && b.y < a.y + H(a) - 0.8;
  for (let round = 0; round < 4; round++) {
    solid.sort((a, b) => a.y - b.y); let moved = false;
    for (let i = 0; i < solid.length; i++) for (let j = i + 1; j < solid.length; j++) if (hit(solid[i], solid[j])) { solid[j].y = solid[i].y + H(solid[i]) + 0.8; moved = true; }
    const low = Math.max(0, ...solid.map((e) => e.y + H(e))), top = Math.min(sc.h, ...solid.map((e) => e.y)); if (low > sc.h - m + 0.1) { const f = (sc.h - m - top) / (low - top); for (const e of solid) { e.y = top + (e.y - top) * f; if (e.size) e.size *= f; if (e.type !== "text") { const w = e.w * f; e.x += (e.w - w) / 2; e.w = w; e.h *= f; } } moved = true; }
    if (!moved) break;
  }
  return els.map((e) => (patches[e.id] ? { ...e, x: r2(e.x), y: r2(e.y), w: r2(e.w), h: r2(e.h), ...(e.size ? { size: r2(e.size) } : {}) } : e));
}
/** Rzeczywista szerokość napisu, nie całego pola. */
function ink(e, measure) { if (e.type !== "text") return { x: e.x, r: e.x + e.w }; const w = Math.min(e.w, measure(e).w ?? e.w), x = e.align === "left" ? e.x : e.align === "right" ? e.x + e.w - w : e.x + (e.w - w) / 2; return { x, r: x + w }; }

/** Układ przy krawędzi odsuwa się od ozdób w narożnikach; gdy nie ma gdzie, wypada z listy. */
function aside(sc, measure, z, base, noise) {
  const side = z.side || "left"; if (z.side || !noise) return compose(sc, measure, base, { side }); const spots = movable(sc).filter((e) => e.type !== "shape" && e.type !== "text");
  for (const dx of [0, 0.04, 0.08, 0.12]) for (const dy of [0, 0.04, 0.08]) {
    const moves = compose(sc, measure, { ...base, x: base.x + dx * sc.w, w: base.w - Math.max(0, base.x + dx * sc.w + base.w - z.x - z.w), y: base.y + dy * sc.h, h: base.h - 1.4 * dy * sc.h }, { side });
    if (spots.every((e) => { const p = moves[e.id]; return !p || e.type === "seal" || noise(p.x / sc.w, p.y / sc.h, (p.x + p.w) / sc.w, (p.y + p.h) / sc.h) < CALM; })) return moves;
  }
  return null;
}
const CALM = 0.16;

/** Układy liczone na miejscu: działają od razu i bez sieci. */
export function ideas(sc, measure, noise) {
  const z = zone(sc, noise), wide = z.w > sc.w * 0.7, sideZone = wide && !tallPage(sc) ? { ...z, w: z.w * 0.8, signs: null, seal: null } : { ...z, signs: null, seal: null };
  // Grafika z jednej strony schodzi na dół kartki: podpisy na osi stoją wtedy blisko siebie i trochę wyżej.
  const mid = z.side ? { ...z, h: z.h * 0.955, close: true } : z;
  return [
    { id: "lad", name: "Porządek", why: "Ta sama kompozycja, równe odstępy i jedna oś", moves: tidy(sc, measure, z) },
    { id: "os", name: "Na osi", why: "Klasyczny dyplom ze środkiem i oddechem", moves: compose(sc, measure, mid, {}) },
    { id: "nazwisko", name: "Bohater wieczoru", why: "Nazwisko większe od tytułu", moves: compose(sc, measure, mid, { hero: true }) },
    { id: "bok", name: z.side === "right" ? "Przy prawej" : "Przy lewej", why: "Treść przy krawędzi, reszta dla tła", moves: aside(sc, measure, z, sideZone, noise) },
  ].filter((v) => v.moves);
}

/** Klatka przejścia między układami (0..1). Wyrównanie jedzie płynnie, bo liczy się jako ułamek. */
export function between(a, b, t) {
  if (t >= 1) return b;
  const from = new Map(a.elements.map((e) => [e.id, e])), q = 1 - (1 - t) ** 4, al = (e) => (e.align === "left" ? 0 : e.align === "right" ? 1 : 0.5);
  return { ...b, elements: b.elements.map((e) => { const o = from.get(e.id); if (!o || o === e) return e; const n = { ...e }; if ((e.rot || 0) !== (o.rot || 0)) n.rot = (o.rot || 0) + ((e.rot || 0) - (o.rot || 0)) * q; for (const p of ["x", "y", "w", "h", "size", "radius"]) if (Number.isFinite(e[p]) && Number.isFinite(o[p])) n[p] = o[p] + (e[p] - o[p]) * q; if (e.type === "text") n.align = al(o) + (al(e) - al(o)) * q; return n; }) };
}

// ── zmiana formatu ─────────────────────────────────────────────────────────
const GEO = ["x", "y", "w", "h", "size", "radius"], geo = (e) => GEO.map((k) => (Number.isFinite(e[k]) ? e[k] : null));
const mark = (els) => { let n = 5381; for (const c of JSON.stringify(els.map((e) => [e.id, geo(e), e.align || ""]))) n = ((n * 33) ^ c.charCodeAt(0)) >>> 0; return n; };

/**
 * Inny format tej samej kartki. Skala zależy tylko od obu formatów, więc przełączanie w kółko niczego nie zmniejsza,
 * a powrót do formatu wyjściowego oddaje układ co do milimetra (`base` pamięta go do pierwszej ręcznej zmiany).
 */
export function reformat(scene, fmt, measure) {
  const f = format(fmt); if (f.id === scene.format) return scene;
  const d = DESIGNS.find((x) => x.id === scene.design), { base: _, ...plain } = scene, to = { ...plain, format: f.id, w: f.w, h: f.h };
  // Nietknięty układ składa się na nowo: wygląda lepiej niż przeskalowany.
  if (d && !scene.touched && d.id !== "pusty") return { ...to, elements: laid(d, f.w, f.h, scene.voice) };
  const old = scene.base && scene.base.key === mark(scene.elements) ? scene.base : null, src = old ? { ...plain, ...format(old.format), format: old.format, elements: scene.elements.map((e) => { const n = { ...e, align: old.at[e.id][1] ?? e.align }; old.at[e.id][0].forEach((v, i) => { if (v !== null) n[GEO[i]] = v; }); return n; }) } : plain;
  const from = { format: src.format, at: Object.fromEntries(src.elements.map((e) => [e.id, [geo(e), e.align]])) };
  let elements = src.elements;
  if (f.id !== src.format) {
    // Treść przechodzi z wolnego pola grafiki w wolne pole tej samej grafiki w nowym kształcie.
    const a = zone({ ...src, w: format(src.format).w, h: format(src.format).h }), b = zone(to), s = unit(to) / unit({ w: format(src.format).w, h: format(src.format).h }), kx = b.w / a.w, ky = b.h / a.h, sx = f.w / format(src.format).w, sy = f.h / format(src.format).h;
    elements = elements.map((e) => {
      const full = fixed({ ...e, locked: false, rot: 0, hidden: false }, { w: format(src.format).w, h: format(src.format).h }), n = { ...e, w: e.w * (full ? sx : e.turn ? ky : e.type === "text" ? kx : s), h: e.h * (full ? sy : s) };
      if (e.size) n.size = e.size * s; if (e.radius) n.radius = e.radius * s; const cx = e.x + e.w / 2, cy = e.y + e.h / 2;
      n.x = (full ? cx * sx : b.x + (cx - a.x) * kx) - n.w / 2; n.y = (full ? cy * sy : b.y + (cy - a.y) * ky) - n.h / 2;
      if (e.type !== "text" && e.align === "left" && !full) n.x = b.x + (e.x - a.x) * kx; return n;
    });
    if (measure) elements = apply({ ...to, elements }, Object.fromEntries(elements.map((e) => [e.id, { x: e.x, y: e.y, w: e.w, h: e.h, size: e.size, align: e.align, rot: e.turn ? e.rot : 0 }])), measure);
  }
  return { ...to, elements, base: { ...from, key: mark(elements) } };
}

/** Projekty zapisane, gdy zmiana formatu kurczyła treść: napisy i znaki wracają do wielkości swojego wzoru. */
export function heal(scene, measure) {
  const d = DESIGNS.find((x) => x.id === scene.design); if (!d || d.id === "pusty" || !scene.touched) return scene;
  const own = new Map(laid(d, scene.w, scene.h, scene.voice).filter((e) => e.type === "text").map((e) => [e.name, e])), q = scene.elements.filter((e) => e.type === "text" && own.has(e.name)).map((e) => own.get(e.name).size / e.size).sort((a, b) => a - b), k = q[q.length >> 1];
  if (q.length < 3 || !(k > 1.7) || q[0] < 1.35) return scene;
  // Kurczyło wszystko jednakowo, więc jeden mnożnik oddaje też proporcje ustawione ręcznie.
  const elements = scene.elements.map((e) => { const n = { ...e, h: e.h * k }; if (e.type !== "text") n.w = e.w * k; if (e.size) n.size = e.size * k; if (e.radius) n.radius = e.radius * k; n.x = e.x + (e.w - n.w) / 2; n.y = e.y + (e.h - n.h) / 2; return n; }), at = { ...scene, elements };
  delete at.base; at.elements = apply(at, Object.fromEntries(elements.map((e) => [e.id, { x: e.x, y: e.y, w: e.w, h: e.h, size: e.size, align: e.align, rot: e.turn ? e.rot : 0 }])), measure); return at;
}
