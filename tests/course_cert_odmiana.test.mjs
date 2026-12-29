// Uruchamia: node --test tests/course_cert_odmiana.test.mjs (z pytest: tests/test_course_cert_page.py)
import test from "node:test";
import assert from "node:assert/strict";
import { person, gender } from "../app/course_cert_page/odmiana.js";

const T = [
  // imię, nazwisko, dopełniacz, celownik, biernik, narzędnik
  ["Jan", "Kowalski", "Jana Kowalskiego", "Janowi Kowalskiemu", "Jana Kowalskiego", "Janem Kowalskim"],
  ["Anna", "Kowalska", "Anny Kowalskiej", "Annie Kowalskiej", "Annę Kowalską", "Anną Kowalską"],
  ["Paweł", "Mazurek", "Pawła Mazurka", "Pawłowi Mazurkowi", "Pawła Mazurka", "Pawłem Mazurkiem"],
  ["Marek", "Zięba", "Marka Zięby", "Markowi Ziębie", "Marka Ziębę", "Markiem Ziębą"],
  ["Julia", "Nowak", "Julii Nowak", "Julii Nowak", "Julię Nowak", "Julią Nowak"],
  ["Maja", "Wójcik", "Mai Wójcik", "Mai Wójcik", "Maję Wójcik", "Mają Wójcik"],
  ["Alicja", "Sikora", "Alicji Sikory", "Alicji Sikorze", "Alicję Sikorę", "Alicją Sikorą"],
  ["Kuba", "Krawiec", "Kuby Krawca", "Kubie Krawcowi", "Kubę Krawca", "Kubą Krawcem"],
  ["Jerzy", "Kania", "Jerzego Kani", "Jerzemu Kani", "Jerzego Kanię", "Jerzym Kanią"],
  ["Antoni", "Kościuszko", "Antoniego Kościuszki", "Antoniemu Kościuszce", "Antoniego Kościuszkę", "Antonim Kościuszką"],
  ["Monika", "Mucha", "Moniki Muchy", "Monice Musze", "Monikę Muchę", "Moniką Muchą"],
  ["Tomasz", "Stępień", "Tomasza Stępnia", "Tomaszowi Stępniowi", "Tomasza Stępnia", "Tomaszem Stępniem"],
  ["Michał", "Wróbel", "Michała Wróbla", "Michałowi Wróblowi", "Michała Wróbla", "Michałem Wróblem"],
  ["Hania", "Gałązka", "Hani Gałązki", "Hani Gałązce", "Hanię Gałązkę", "Hanią Gałązką"],
  ["Stefania", "Duda", "Stefanii Dudy", "Stefanii Dudzie", "Stefanię Dudę", "Stefanią Dudą"],
  ["Zofia", "Nowak-Lis", "Zofii Nowak-Lis", "Zofii Nowak-Lis", "Zofię Nowak-Lis", "Zofią Nowak-Lis"],
  ["Piotr", "Kuś", "Piotra Kusia", "Piotrowi Kusiowi", "Piotra Kusia", "Piotrem Kusiem"],
  ["Jan Piotr", "Batory", "Jana Piotra Batorego", "Janowi Piotrowi Batoremu", "Jana Piotra Batorego", "Janem Piotrem Batorym"],
  ["Ola", "Biała", "Oli Białej", "Oli Białej", "Olę Białą", "Olą Białą"],
  ["Karolina", "Pustelnik", "Karoliny Pustelnik", "Karolinie Pustelnik", "Karolinę Pustelnik", "Karoliną Pustelnik"],
  ["Kamila", "Wiśniewska", "Kamili Wiśniewskiej", "Kamili Wiśniewskiej", "Kamilę Wiśniewską", "Kamilą Wiśniewską"],
  ["Weronika", "Polska", "Weroniki Polskiej", "Weronice Polskiej", "Weronikę Polską", "Weroniką Polską"],
  ["Adam", "Goniec", "Adama Gońca", "Adamowi Gońcowi", "Adama Gońca", "Adamem Gońcem"],
  ["Marta", "Zawadzka", "Marty Zawadzkiej", "Marcie Zawadzkiej", "Martę Zawadzką", "Martą Zawadzką"],
  ["Ewa", "Laska", "Ewy Laski", "Ewie Lasce", "Ewę Laskę", "Ewą Laską"],
  ["Dawid", "Moskwa", "Dawida Moskwy", "Dawidowi Moskwie", "Dawida Moskwę", "Dawidem Moskwą"],
  ["Ignacy", "Niedźwiedź", "Ignacego Niedźwiedzia", "Ignacemu Niedźwiedziowi", "Ignacego Niedźwiedzia", "Ignacym Niedźwiedziem"],
];
for (const [f, l, d, c, b, n] of T) test(`${f} ${l}`, () => {
  const p = person(f, l);
  assert.deepEqual([p.full.d, p.full.c, p.full.b, p.full.n], [d, c, b, n]);
});

test("płeć", () => {
  for (const [n, g] of [["Kuba", "m"], ["Noemi", "f"], ["Barnaba", "m"], ["Ada", "f"], ["Oskar", "m"], ["", "m"]]) assert.equal(gender(n), g);
});
test("niepewne formy są oznaczone, a poprawka gasi znacznik", () => {
  assert.equal(person("Jan", "Kowalski").sure, true);
  for (const l of ["Linde", "Marx", "O'Neil", "Gołąb"]) assert.equal(person("Jan", l).sure, false);
  const p = person("Jan", "Gołąb", { c: "Janowi Gołąbowi" });
  assert.equal(p.sure, true); assert.equal(p.full.c, "Janowi Gołąbowi");
});
