import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { GRAFIKI, tint, tlo } from "../app/course_cert_page/tla.js";
import { DESIGNS, FORMATS, fill, voiced, newScene, roster, personData, rangeDate, districtPalette } from "../app/course_cert_page/scena.js";
import { reformat } from "../app/course_cert_page/ulepsz.js";

const V = { kurs: "kurs na sędziego", numer: "{nr}/{rok}", data: "2027-02-20", od: "2027-02-05", do: "2027-02-14", miejsce: "Katowice", own: [{ key: "Godziny", value: "40" }] };
const ona = personData({ first: "Anna", last: "Kowalska", nr: "7" }), on = personData({ first: "Jan", last: "Nowak", nr: "8" });

test("pola i formy zależne od osoby", () => {
  assert.equal(fill("{osoba} {ukończył|ukończyła} {kurs}", V, ona).text, "Anna Kowalska ukończyła kurs na sędziego");
  assert.equal(fill("{Pan|Pani} {osoba:dopełniacz}", V, on).text, "Pan Jana Nowaka");
  assert.equal(fill("Nr {numer}, {data}", V, ona).text, "Nr 7/2027, 20 lutego 2027 r.");
  assert.equal(fill("{miejsce}, {termin}; {godziny} h", V, ona).text, "Katowice, 5–14 lutego 2027 r.; 40 h");
  assert.equal(fill("{nieznane}", V, ona).text, "{nieznane}");
});
test("puste pole nie zostawia śmieci, a podgląd je pokazuje", () => {
  const p = { numer: "{nr}/{rok}", own: [] };
  assert.equal(fill("{edycja}\n{miejsce}, {termin}", p, ona).text, "");
  assert.equal(fill("Nr {numer}  ·  {data}", p, ona).text, "Nr 7");
  assert.equal(fill("{edycja}", p, ona, true).text, "‹edycja›");
  assert.deepEqual(fill("{numer}", p, ona).missing, ["rok"]);
});
test("terminy", () => {
  assert.equal(rangeDate("2027-01-30", "2027-02-02"), "30 stycznia – 2 lutego 2027 r.");
  assert.equal(rangeDate("2027-02-05", ""), "5 lutego 2027 r.");
  assert.equal(rangeDate("2026-12-30", "2027-01-02"), "30 grudnia 2026 r. – 2 stycznia 2027 r.");
});
test("każdy układ mieści się na kartce w każdym formacie", () => {
  const palette = districtPalette(["#EEB90A", "#005CA3"]);
  for (const d of DESIGNS) for (const f of FORMATS) {
    const s = newScene({ design: d.id, fmt: f.id, palette, vars: V });
    for (const e of s.elements) {
      assert.ok([e.x, e.y, e.w, e.h].every(Number.isFinite), `${d.id}/${f.id}/${e.name}`);
      assert.ok(e.x >= -0.5 && e.y >= -0.5 && e.x + e.w <= f.w + 0.5 && e.y + e.h <= f.h + 0.5, `${d.id}/${f.id}/${e.name} poza kartką`);
    }
    if (d.id !== "pusty") { const moved = reformat({ ...s, touched: true }, f.id === "a4p" ? "a4l" : "a4p"); assert.equal(moved.elements.length, s.elements.length); }
  }
});
test("lista osób: odznaczeni, dopisani i numeracja", () => {
  const people = [{ id: "1", first: "A", last: "X", course: true }, { id: "2", first: "B", last: "Y", course: true }, { id: "3", first: "C", last: "Z" }];
  const s = { people: { off: ["1"], on: ["3"], first: 10, over: { 3: { nr: "99" } }, guests: [{ id: "g", first: "D", last: "W" }] } };
  assert.deepEqual(roster(s, people).map((p) => [p.id, p.nr]), [["2", "10"], ["3", "99"], ["g", "12"]]);
});
test("gotowe grafiki: komplet plików i barwa zamiast granatu", () => {
  for (const g of GRAFIKI) for (const v of ["l", "p", "l-m", "p-m"]) assert.ok(existsSync(new URL(`../app/course_cert_page/tla/${g.img}-${v}.jpg`, import.meta.url)), `${g.img}-${v}`);
  for (const d of DESIGNS) assert.equal(tlo(d.bg).id, d.bg);
  const px = [10, 25, 55, 255, 200, 160, 70, 255, 252, 246, 232, 255]; tint(px, "#056839");
  assert.ok(px[1] > px[2] && px[1] > px[0]); assert.deepEqual(px.slice(4), [200, 160, 70, 255, 252, 246, 232, 255]);
});
test("pismo: Fontastique domyślnie, zmiana w obie strony, dopiski i stare sceny zostają", () => {
  const palette = districtPalette(["#EEB90A", "#005CA3"]), by = (els, n) => els.find((e) => e.name === n);
  for (const d of DESIGNS.filter((x) => x.id !== "pusty")) {
    const s = newScene({ design: d.id, palette, vars: V }), bare = newScene({ design: d.id, palette, vars: V, voice: "wzor" });
    for (const n of ["Tytuł", "Imię i nazwisko", "Treść"]) assert.equal(by(s.elements, n).font, "fontastique", `${d.id}/${n}`);
    const back = voiced(s.elements, "wzor", d.id);
    back.forEach((e, i) => { const { id, size, ...a } = e, { id: _, size: z, ...b } = bare.elements[i]; assert.deepEqual({ ...a, upper: !!a.upper }, { ...b, upper: !!b.upper }); if (z) assert.ok(Math.abs(size - z) < 1e-6); });
  }
  const own = { id: "x", type: "text", name: "Akapit", font: "geist", size: 10 };
  assert.equal(voiced([own], "fontastique", "linia")[0], own);
  const old = newScene({ design: "gala", palette, vars: V, voice: "wzor" }); delete old.voice;
  assert.equal(by(reformat(old, "a4p").elements, "Tytuł").font, "cinzel");
  assert.equal(by(reformat(newScene({ design: "gala", palette, vars: V }), "a4p").elements, "Tytuł").font, "fontastique");
});
