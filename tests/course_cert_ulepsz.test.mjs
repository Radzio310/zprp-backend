import test from "node:test";
import assert from "node:assert/strict";
import { DESIGNS, FORMATS, newScene, make, districtPalette } from "../app/course_cert_page/scena.js";
import { reformat, heal, ideas, apply, between, movable, zone } from "../app/course_cert_page/ulepsz.js";

const palette = districtPalette(["#0D4F9E", "#EEB90A"]);
// Miara bez płótna: szerokość znaku to pół punktu pisma, reszta jak w layoutText.
const measure = (e) => {
  const pt = 0.3528, wide = (l) => l.length * e.size * pt * 0.48, lines = e.text.split("\n"), n = e.fit ? lines.length : lines.reduce((a, l) => a + Math.max(1, Math.ceil(wide(l) / e.w)), 0);
  return { lines: n, h: n * e.size * pt * (e.lh || 1.2), w: Math.min(e.w, Math.max(...lines.map(wide))) };
};
const H = (e) => (e.type === "text" ? measure(e).h : e.h);
const inside = (sc, els, name) => { for (const e of els) assert.ok(e.x > -1 && e.y > -1 && e.x + e.w < sc.w + 1 && e.y + H(e) < sc.h + 1.5, `${name}: ${e.name} ${JSON.stringify([e.x, e.y, e.w, H(e)])}`); };
const clash = (els) => { const s = els.filter((e) => ["text", "sign"].includes(e.type)), out = []; for (let i = 0; i < s.length; i++) for (let j = i + 1; j < s.length; j++) { const a = s[i], b = s[j]; if (a.type === b.type && a.type === "sign" ? a.x < b.x + b.w - 1 && b.x < a.x + a.w - 1 && a.y < b.y + b.h - 1 && b.y < a.y + a.h - 1 : a.y < b.y + H(b) - 1.5 && b.y < a.y + H(a) - 1.5 && a.x < b.x + b.w && b.x < a.x + a.w) out.push(`${a.name}/${b.name}`); } return out; };

test("każdy pomysł mieści się na kartce i nie nakłada napisów", () => {
  for (const f of FORMATS) for (const d of DESIGNS) {
    const sc = newScene({ design: d.id, fmt: f.id, palette });
    for (const v of ideas(sc, measure)) { const els = apply(sc, v.moves, measure), name = `${f.id}/${d.id}/${v.id}`; assert.equal(els.length, sc.elements.length); inside(sc, els, name); assert.deepEqual(clash(els), [], name); }
  }
});

test("treść, kroje, barwy i zablokowane elementy zostają", () => {
  const sc = newScene({ design: "linia", palette }); sc.elements[2] = { ...sc.elements[2], locked: true };
  for (const v of ideas(sc, measure)) { const els = apply(sc, v.moves, measure); assert.equal(els[2], sc.elements[2]); els.forEach((e, i) => { for (const k of ["id", "text", "font", "color", "weight", "type"]) assert.equal(e[k], sc.elements[i][k]); }); }
});

test("bałagan zostaje uporządkowany, a bohater jest większy od tytułu", () => {
  const sc = newScene({ design: "gala", palette }); sc.elements = sc.elements.map((e, i) => ({ ...e, x: (i * 37) % 180, y: (i * 53) % 170 }));
  for (const v of ideas(sc, measure)) { const els = apply(sc, v.moves, measure); inside(sc, els, v.id); assert.deepEqual(clash(els), [], v.id); }
  const els = apply(sc, ideas(sc, measure).find((v) => v.id === "nazwisko").moves, measure), size = (n) => els.find((e) => e.name === n).size; assert.ok(size("Imię i nazwisko") > size("Tytuł"));
});

test("odpowiedź z serwera spoza kartki jest prostowana", () => {
  const sc = newScene({ design: "linia", palette }), [a, b, c] = sc.elements, els = apply(sc, { [a.id]: { x: -500, y: 900, w: 9000 }, [b.id]: { x: NaN, size: 9999, align: "zle" }, [c.id]: { y: b.y }, brak: { x: 1 } }, measure);
  inside(sc, els, "zle"); assert.equal(els.find((e) => e.id === b.id).align, "center");
});

test("wstęga jedzie z napisem, ramka zostaje; puste i samotne sceny działają", () => {
  const sc = newScene({ design: "linia", palette }), t = sc.elements.find((e) => e.name === "Tytuł"), rib = make.shape("ribbon", t.x, t.y - 2, t.w, H(t) + 4), frame = make.shape("rect", 5, 5, 287, 200); sc.elements = [frame, rib, ...sc.elements];
  const els = apply(sc, ideas(sc, measure)[1].moves, measure), T = els.find((e) => e.id === t.id), R = els.find((e) => e.id === rib.id); assert.equal(els[0], frame); assert.ok(R.y < T.y && R.y + R.h > T.y + H(T) - 1);
  const empty = newScene({ design: "pusty", palette }); assert.equal(movable(empty).length, 0); for (const v of ideas(empty, measure)) assert.deepEqual(apply(empty, v.moves, measure), []);
  empty.elements = [make.seal(10, 10, 30)]; for (const v of ideas(empty, measure)) inside(empty, apply(empty, v.moves, measure), v.id);
});

test("obce tło: treść szuka spokoju, a przejście kończy się dokładnie w celu", () => {
  const sc = newScene({ design: "linia", palette }); sc.bg = { type: "image", src: "x" }; const z = zone(sc, (x0) => (x0 < 0.3 ? 0.9 : 0.05)); assert.equal(z.side, "right"); assert.ok(z.x > sc.w * 0.3);
  const next = { ...sc, elements: apply(sc, ideas(sc, measure)[3].moves, measure) }; assert.deepEqual(between(sc, next, 1), next); assert.equal(between(sc, next, 0).elements[2].x, sc.elements[2].x);
});

test("zmiana formatu: sto przełączeń nie rusza wielkości, a powrót oddaje ten sam układ", () => {
  for (const d of DESIGNS) for (const touched of [false, true]) {
    const start = { ...newScene({ design: d.id, palette }), touched }; let sc = start; const seen = {};
    for (let i = 0; i < 100; i++) { const f = FORMATS[(i * 7 + 1) % FORMATS.length].id; sc = JSON.parse(JSON.stringify(reformat(sc, f, measure))); const now = sc.elements.map((e) => [e.x, e.y, e.w, e.h, e.size]); if (seen[f]) assert.deepEqual(now, seen[f], `${d.id}/${f}`); seen[f] = now; }
    sc = reformat(sc, "a4l", measure); sc.elements.forEach((e, i) => { for (const k of ["x", "y", "w", "h", "size", "align", "text"]) assert.equal(e[k], start.elements[i][k], `${d.id} ${e.name} ${k}`); });
  }
});

test("zmiana formatu z poprawką po drodze też nie kurczy", () => {
  for (const d of DESIGNS.filter((x) => x.id !== "pusty")) {
    let sc = { ...newScene({ design: d.id, palette }), touched: true }; const was = sc.elements.find((e) => e.name === "Tytuł").size;
    for (let i = 0; i < 24; i++) { sc = reformat(sc, i % 2 ? "a4l" : "a4p", measure); sc.elements = sc.elements.map((e) => (e.name === "Treść" ? { ...e, x: e.x + 0.01 } : e)); }
    const now = sc.elements.find((e) => e.name === "Tytuł").size; assert.ok(now > was * 0.75 && now < was * 1.05, `${d.id} ${was} ${now}`);
  }
});

test("przerobiony układ mieści się w każdym formacie", () => {
  for (const f of FORMATS) for (const d of DESIGNS) { const s = { ...newScene({ design: d.id, palette }), touched: true }, r = reformat(s, f.id, measure); inside(r, r.elements, `${f.id}/${d.id}`); assert.deepEqual(clash(r.elements), [], `${f.id}/${d.id}`); }
});

test("skurczony projekt wraca do wielkości wzoru, zdrowy zostaje", () => {
  const s = { ...newScene({ design: "parkiet", palette }), touched: true }; assert.equal(heal(s, measure), s);
  const small = { ...s, elements: s.elements.map((e) => ({ ...e, size: e.size && e.size * 0.05, h: e.h * 0.05, y: e.y + e.h * 0.475, ...(e.type === "text" ? {} : { w: e.w * 0.05, x: e.x + e.w * 0.475 }) })) }, back = heal(small, measure);
  back.elements.forEach((e, i) => { if (e.size) assert.ok(Math.abs(e.size / s.elements[i].size - 1) < 0.02, e.name); assert.ok(Math.abs(e.w / s.elements[i].w - 1) < 0.02, e.name); });
});
