import test from "node:test";
import assert from "node:assert/strict";
import { DESIGNS, FORMATS, newScene, districtPalette } from "../app/course_cert_page/scena.js";
import { apply, between, reformat } from "../app/course_cert_page/ulepsz.js";
import { bold, turned } from "../app/course_cert_page/odwazne.js";
import { fieldOf } from "../app/course_cert_page/rysuj.js";
import { nextPoint, outline, enough, bounds, local, BASE } from "../app/course_cert_page/atrament.js";
import { lum } from "../app/course_cert_page/tla.js";

const palette = districtPalette(["#0D4F9E", "#EEB90A"]);
const measure = (e) => { const wide = (l) => l.length * e.size * 0.3528 * 0.48, lines = e.text.split("\n"), n = e.fit ? lines.length : lines.reduce((a, l) => a + Math.max(1, Math.ceil(wide(l) / e.w)), 0); return { lines: n, h: n * e.size * 0.3528 * (e.lh || 1.2), w: Math.min(e.w, Math.max(...lines.map(wide))) }; };
const box = (e) => { const m = e.type === "text" ? measure(e) : { w: e.w, h: e.h }, r = turned({ x: e.x, y: e.y, w: e.w, h: m.h }, e.rot); if (e.type !== "text" || e.rot) return r; return { ...r, w: m.w, x: e.align === "right" ? e.x + e.w - m.w : e.align === "center" ? e.x + (e.w - m.w) / 2 : e.x }; };
const hit = (a, b) => a.x < b.x + b.w - 0.6 && b.x < a.x + a.w - 0.6 && a.y < b.y + b.h - 0.6 && b.y < a.y + a.h - 0.6;
/** Tło z ciemną plamą w prawym dolnym rogu. */
const stain = (sc) => { const W = 96, H = Math.round((W * sc.h) / sc.w), L = new Float32Array(W * H); for (let j = 0; j < H; j++) for (let i = 0; i < W; i++) L[j * W + i] = i > W * 0.62 && j > H * 0.5 ? ((i + j) % 2 ? 0.1 : 0.5) : 0.95; return fieldOf(L, L.map((v) => v ** 2.2), W, H, lum); };

test("odważne układy stoją na kartce, nie nachodzą na siebie i są od siebie różne", () => {
  let turnedOnes = 0;
  for (const f of FORMATS) for (const d of DESIGNS) {
    const sc = newScene({ design: d.id, fmt: f.id, palette }), list = bold(sc, measure, null, 9), seen = new Set(); if (d.id !== "pusty" && ["a4l", "a4p", "a3p", "a5l"].includes(f.id)) assert.ok(list.length >= 3, `${f.id}/${d.id}: ${list.length}`);
    for (const v of list) {
      const els = apply(sc, v.moves, measure).filter((e) => e.type !== "shape"), b = els.map(box), name = `${f.id}/${d.id}/${v.id}`;
      b.forEach((r, i) => { assert.ok(r.x > -1 && r.y > -1 && r.x + r.w < sc.w + 1 && r.y + r.h < sc.h + 1.5, `${name}: ${els[i].name} ${JSON.stringify(r)}`); if (els[i].rot) turnedOnes++; for (let j = 0; j < i; j++) assert.ok(!hit(r, b[j]), `${name}: ${els[i].name} na ${els[j].name}`); });
      seen.add(JSON.stringify(b.map((r) => [Math.round(r.x / 6), Math.round(r.y / 6)])));
    }
    assert.equal(seen.size, list.length);
  }
  assert.ok(turnedOnes > 0);
});

test("drobny tekst omija ruchliwe tło", () => {
  for (const fmt of ["a4l", "a4p"]) { const sc = newScene({ design: "linia", fmt, palette }), f = stain(sc), list = bold(sc, measure, f); assert.ok(list.length);
    for (const v of list) for (const e of apply(sc, v.moves, measure)) if (e.type === "text" && e.size < 24) { const r = box(e); assert.ok(f.noise(r.x / sc.w, r.y / sc.h, (r.x + r.w) / sc.w, (r.y + r.h) / sc.h) < 0.75, `${fmt}/${v.id}: ${e.name}`); } }
});

test("tytuł pionowy wraca do poziomu i przeżywa zmianę formatu", () => {
  const sc = newScene({ design: "linia", fmt: "a4l", palette }), v = bold(sc, measure, null, 9).find((x) => x.id === "b-grzbiet"), els = apply(sc, v.moves, measure), t = els.find((e) => e.rot); assert.equal(Math.abs(t.rot), 90);
  assert.equal(between(els, sc.elements, 1).find((e) => e.id === t.id).rot || 0, 0);
  const other = bold({ ...sc, elements: els }, measure, null, 9).find((x) => x.id === "b-plakat"); assert.equal(apply({ ...sc, elements: els }, other.moves, measure).find((e) => e.id === t.id).rot, 0);
  const p = reformat({ ...sc, touched: true, elements: els }, "a4p", measure), r = box(p.elements.find((e) => e.rot)); assert.ok(r.y > -1 && r.y + r.h < p.h + 1 && r.x > -1 && r.x + r.w < p.w + 1, JSON.stringify(r));
});

test("atrament: kropka to nie podpis, kreska ma obrys, obrócone pole czyta dotyk poprawnie", () => {
  assert.equal(enough([[nextPoint(undefined, 5, 5, 0)]]), false);
  const s = [nextPoint(undefined, 100, 100, 0)]; for (let i = 1; i < 12; i++) s.push(nextPoint(s[i - 1], 100 + i * 12, 100 + (i % 3) * 6, i * 16)); assert.ok(enough([s]) && outline(s).length > 20);
  const b = bounds([s]); assert.ok(b.x < 100 && b.x + b.w > 232); assert.equal(bounds([]), null);
  const slow = nextPoint(s[0], 101, 100, 100), fast = nextPoint(s[0], 300, 100, 16); assert.ok(slow.w > fast.w);
  const r = { left: 20, right: 320, top: 50, width: 300, height: 750 }; assert.deepEqual(local(r, 320, 50, true), [0, 0]); assert.deepEqual(local(r, 320, 800, true), [BASE, 0]); assert.deepEqual(local(r, 20, 50, true), [0, 400]);
});
