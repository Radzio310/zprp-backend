/*
 * Scena certyfikatu: formaty, treść z polami, gotowe układy. Bez DOM-u i sieci.
 * Współrzędne w milimetrach strony (formaty ekranowe mają umowną szerokość w mm).
 */
import { person } from "./odmiana.js";
import { mix, lum, tlo } from "./tla.js";

export const FORMATS = [
  { id: "a4l", name: "A4 poziomo", w: 297, h: 210, print: true },
  { id: "a4p", name: "A4 pionowo", w: 210, h: 297, print: true },
  { id: "a5l", name: "A5 poziomo", w: 210, h: 148, print: true },
  { id: "a5p", name: "A5 pionowo", w: 148, h: 210, print: true },
  { id: "a3l", name: "A3 poziomo", w: 420, h: 297, print: true },
  { id: "a3p", name: "A3 pionowo", w: 297, h: 420, print: true },
  { id: "dl", name: "Dyplom DL", w: 210, h: 99, print: true },
  { id: "sq", name: "Post 1:1", w: 210, h: 210, px: 2160 },
  { id: "post", name: "Post 4:5", w: 168, h: 210, px: 2160 },
  { id: "story", name: "Relacja 9:16", w: 160, h: 284.4, px: 2160 },
  { id: "wide", name: "Ekran 16:9", w: 284.4, h: 160, px: 3840 },
];
export const format = (id) => FORMATS.find((f) => f.id === id) || FORMATS[0];

export const FONTS = [
  { id: "fontastique", name: "Fontastique", css: "Fontastique PL", weights: [400], sample: "Certyfikat" },
  { id: "cormorant", name: "Cormorant", css: "CC Cormorant", weights: [400, 600, 700], sample: "Certyfikat" },
  { id: "playfair", name: "Playfair", css: "CC Playfair", weights: [400, 700], sample: "Certyfikat" },
  { id: "cinzel", name: "Cinzel", css: "CC Cinzel", weights: [400, 700], sample: "Certyfikat" },
  { id: "vibes", name: "Great Vibes", css: "CC Vibes", weights: [400], script: true, sample: "Certyfikat" },
  { id: "allura", name: "Allura", css: "CC Allura", weights: [400], script: true, sample: "Certyfikat" },
  { id: "montserrat", name: "Montserrat", css: "CC Montserrat", weights: [400, 600, 700], sample: "Certyfikat" },
  { id: "geist", name: "Geist", css: "Geist", weights: [400, 500, 700], sample: "Certyfikat" },
];
export const font = (id) => FONTS.find((f) => f.id === id) || FONTS[1];

let counter = 0;
export const uid = () => Date.now().toString(36) + (counter++).toString(36) + Math.random().toString(36).slice(2, 6);

// ── treść z polami ─────────────────────────────────────────────────────────
const MONTHS = ["stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca", "sierpnia", "września", "października", "listopada", "grudnia"];
const parse = (d) => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d || ""); return m ? [+m[1], +m[2], +m[3]] : null; };
export const longDate = (d) => { const p = parse(d); return p ? `${p[2]} ${MONTHS[p[1] - 1]} ${p[0]} r.` : ""; };
export const shortDate = (d) => { const p = parse(d); return p ? `${String(p[2]).padStart(2, "0")}.${String(p[1]).padStart(2, "0")}.${p[0]}` : ""; };
export function rangeDate(a, b) {
  const x = parse(a), y = parse(b); if (!x || !y || a === b) return longDate(a || b);
  if (x[0] !== y[0]) return `${longDate(a)} – ${longDate(b)}`;
  if (x[1] !== y[1]) return `${x[2]} ${MONTHS[x[1] - 1]} – ${y[2]} ${MONTHS[y[1] - 1]} ${y[0]} r.`;
  return `${x[2]}–${y[2]} ${MONTHS[x[1] - 1]} ${x[0]} r.`;
}

export const FIELDS = [
  { key: "kurs", label: "Nazwa kursu", ph: "np. Kurs na sędziego piłki ręcznej" },
  { key: "edycja", label: "Edycja", ph: "np. III edycja" },
  { key: "organizator", label: "Organizator", ph: "np. nazwa związku" },
  { key: "miejsce", label: "Miejscowość", ph: "np. Katowice" },
  { key: "od", label: "Kurs od", type: "date" },
  { key: "do", label: "Kurs do", type: "date" },
  { key: "data", label: "Data wydania", type: "date" },
  { key: "numer", label: "Wzór numeru", ph: "np. {nr}/2027" },
];
/** Pola do wstawiania w tekst (przyciski w edytorze). */
export const TOKENS = [
  { t: "{osoba}", name: "Imię i nazwisko", person: true }, { t: "{osoba:dopełniacz}", name: "kogo (dopełniacz)", person: true }, { t: "{osoba:celownik}", name: "komu (celownik)", person: true },
  { t: "{osoba:biernik}", name: "kogo (biernik)", person: true }, { t: "{osoba:narzędnik}", name: "z kim (narzędnik)", person: true },
  { t: "{Pan|Pani}", name: "Pan / Pani", person: true }, { t: "{Panu|Pani}", name: "Panu / Pani", person: true }, { t: "{ukończył|ukończyła}", name: "ukończył / ukończyła", person: true }, { t: "{imię}", name: "Imię", person: true }, { t: "{nazwisko}", name: "Nazwisko", person: true },
  { t: "{kurs}", name: "Nazwa kursu" }, { t: "{edycja}", name: "Edycja" }, { t: "{organizator}", name: "Organizator" }, { t: "{miejsce}", name: "Miejscowość" }, { t: "{termin}", name: "Termin kursu" }, { t: "{data}", name: "Data wydania" }, { t: "{data krótka}", name: "Data 01.02.2027" }, { t: "{rok}", name: "Rok" }, { t: "{numer}", name: "Numer" },
];
const CASE = { mianownik: "m", dopełniacz: "d", celownik: "c", biernik: "b", narzędnik: "n" };

/** Dane osoby do podstawienia: { first, last, nr, …poprawki }. */
export function personData(p) { return p ? { ...person(p.first, p.last, p.over || {}), nr: p.nr } : null; }

/** Pole → wartość; `null` = nieznane pole (zostaje w tekście), "" = brak danych. */
export function value(name, vars, who) {
  const key = name.trim(), low = key.toLowerCase();
  if (key.includes("|")) { const [m, f = ""] = key.split("|"); return who ? (who.g === "f" ? f : m) : `${m}/${f}`; }
  const [base, kind] = low.split(":").map((x) => x.trim());
  if (base === "osoba" || base === "imię" || base === "nazwisko") {
    if (!who) return "";
    const src = base === "osoba" ? who.full : base === "imię" ? who.first : who.last;
    return src[CASE[kind] || "m"] || "";
  }
  if (low === "termin") return rangeDate(vars.od, vars.do);
  if (low === "data") return longDate(vars.data);
  if (low === "data krótka") return shortDate(vars.data);
  if (low === "rok") return (vars.data || vars.do || vars.od || "").slice(0, 4);
  if (low === "nr") return who && who.nr ? String(who.nr) : "";
  if (low === "okręg") return vars.okręg || "";
  if (low in vars) return String(vars[low] || "");
  const own = (vars.own || []).find((f) => f.key.toLowerCase() === low);
  return own ? String(own.value || "") : low in LABEL ? "" : null;
}

/** Podstawia pola. `missing` = nazwy pól bez wartości; w podglądzie widać je w ‹nawiasach›. */
export function fill(text, vars, who, preview = false) {
  const missing = [], lines = [];
  for (const line of String(text || "").split("\n")) {
    const before = missing.length;
    const out = line.replace(/\{([^{}]+)\}/g, (all, name) => {
      if (name.trim().toLowerCase() === "numer" && vars.numer) { const n = fill(vars.numer, { ...vars, numer: "" }, who, preview); missing.push(...n.missing); return n.text; }
      const v = value(name, vars, who);
      if (v === null) return all;
      if (v === "") { const label = LABEL[name.trim().toLowerCase().split(":")[0]] || name; missing.push(label); return preview ? `‹${label}›` : ""; }
      return v;
    });
    if (preview || missing.length === before) { lines.push(out); continue; }
    // Puste pole nie zostawia po sobie samotnego przecinka ani pustego wiersza.
    const tidy = out.replace(/[ \t]{2,}/g, " ").replace(/ +([,.;])/g, "$1").replace(/^[\s,;·/–-]+|[\s,;·/–-]+$/g, "");
    if (tidy) lines.push(tidy);
  }
  return { text: lines.join("\n"), missing };
}
const LABEL = { osoba: "Imię i nazwisko", imię: "Imię", nazwisko: "Nazwisko", kurs: "Nazwa kursu", termin: "termin kursu", data: "data", numer: "numer", nr: "nr", rok: "rok", miejsce: "miejscowość", edycja: "edycja", organizator: "organizator" };

// ── paleta i elementy ──────────────────────────────────────────────────────
export const PALETTES = [
  { id: "gold", name: "Papier i złoto", ink: "#2B2118", soft: "#7A6A58", accent: "#A8823A", gold: "#B8903F", c1: "#A8823A", c2: "#2B2118", paper: "#FBF6EA" },
  { id: "navy", name: "Granat i złoto", ink: "#14213D", soft: "#5B6478", accent: "#B8903F", gold: "#C49A45", c1: "#14213D", c2: "#33507F", paper: "#FAF7F0" },
  { id: "burgundy", name: "Bordo", ink: "#2E1518", soft: "#7C6163", accent: "#7A1F2B", gold: "#B8903F", c1: "#7A1F2B", c2: "#3B0F16", paper: "#FBF5EE" },
  { id: "forest", name: "Butelkowa zieleń", ink: "#16261F", soft: "#5D6E64", accent: "#1F5C45", gold: "#B8903F", c1: "#1F5C45", c2: "#0F3327", paper: "#F9F7EE" },
  { id: "silver", name: "Srebro", ink: "#1E242B", soft: "#66707C", accent: "#58677A", gold: "#8E98A4", c1: "#3E4C5E", c2: "#8E98A4", paper: "#F7F8F9" },
];
/** Barwy okręgu na jasnym papierze: ciemniejsza z pary prowadzi tekst, złoto folii zostaje. */
export function districtPalette([c1, c2]) {
  const [d] = [c1, c2].sort((a, b) => lum(a) - lum(b)); let accent = d;
  for (let i = 0; i < 12 && 1.05 / (lum(accent) + 0.05) < 4.2; i++) accent = mix(accent, "#1A0F00", 0.12);
  return { id: "district", name: "Barwy okręgu", ink: "#231C16", soft: "#6E6257", accent, gold: "#B8903F", c1, c2: c1 === c2 ? mix(c1, "#1A1208", 0.72) : c2, paper: "#FBF6EA" };
}
/** Na ciemnym tle atramentem jest kość słoniowa, a akcentem złoto. */
export const inkOn = (pal, dark) => (dark ? { ink: "#F7EFDC", soft: "#CBBFA4", accent: "#E2BE6E" } : { ink: pal.ink, soft: pal.soft, accent: pal.accent });

const base = (type, name, x, y, w, h) => ({ id: uid(), type, name, x, y, w, h, rot: 0, opacity: 1 });
export const make = {
  text: (text, x, y, w, size, o = {}) => ({ ...base("text", o.name || "Tekst", x, y, w, size * 0.5), text, font: "cormorant", weight: 600, size, align: "center", color: "ink", ls: 0, lh: 1.22, ...o }),
  crest: (x, y, s, o = {}) => ({ ...base("image", "Herb okręgu", x, y, s, s), src: "herb", fit: "contain", ...o }),
  image: (src, x, y, w, h, o = {}) => ({ ...base("image", "Obraz", x, y, w, h), src, fit: "contain", radius: 0, ...o }),
  orn: (kind, x, y, w, h, o = {}) => ({ ...base("orn", "Ozdobnik", x, y, w, h), kind, color: "gold", foil: true, ...o }),
  shape: (kind, x, y, w, h, o = {}) => ({ ...base("shape", "Kształt", x, y, w, h), kind, fill: "c1", stroke: "", sw: 0.5, radius: 0, ...o }),
  sign: (role, x, y, w, o = {}) => ({ ...base("sign", "Podpis", x, y, w, 26), role, person: "", src: "", font: "geist", size: 9, color: "ink", ...o }),
  seal: (x, y, s, o = {}) => ({ ...base("seal", "Pieczęć", x, y, s, s), top: "KURS SĘDZIOWSKI", bottom: "{organizator}", center: "herb", color: "gold", ...o }),
};

// ── gotowe układy ──────────────────────────────────────────────────────────
/*
 * Układ to funkcja prostokąta treści: ta sama logika składa A4, pion i kwadrat.
 * k = skala względem A4 poziomo (210 mm krótszego boku).
 */
const BODY = "{ukończył|ukończyła} {kurs}";
function classic(W, H, o = {}) {
  const k = Math.min(W / 297, H / 210) * (H > W * 1.05 ? 1.22 : 1), cx = W / 2, tall = H > W * 1.05, cw = W * (tall ? 0.8 : 0.72), x = cx - cw / 2;
  const top = H * (tall ? 0.1 : 0.085), f = o.font || "cormorant", y = (t) => top + t * (tall ? k * 1.36 : k);
  const el = [
    make.crest(cx - 14 * k, y(-1), 28 * k),
    make.text("{organizator}", x, y(29), cw, 11.5 * k, { name: "Organizator", font: o.small || "geist", weight: 500, ls: 0.08, upper: true, color: "soft" }),
    make.text(o.title || "Certyfikat", x, y(33.4), cw, (o.titleSize || 74) * k, { name: "Tytuł", font: o.titleFont || f, weight: o.titleWeight || 700, color: o.titleFoil === false ? "accent" : "gold", foil: o.titleFoil !== false, ls: o.titleLs || 0, upper: o.titleUpper, lh: 1.05, shadow: o.titleFoil !== false }),
    make.text("otrzymuje", x, y(64), cw, 15 * k, { name: "Kto otrzymuje", font: f, weight: 400, color: "soft" }),
    make.text("{osoba}", x, y(69.6), cw, (o.nameSize || 46) * k, { name: "Imię i nazwisko", font: o.nameFont || f, weight: o.nameWeight || 700, fit: true, lh: 1.15 }),
    make.orn(o.orn || "flourish", cx - 42 * k, y(89), 84 * k, 7.6 * k),
    make.text(BODY, x, y(99), cw, 19 * k, { name: "Treść", font: f, weight: 600, lh: 1.25 }),
    make.text("{edycja}\n{miejsce}, {termin}", x, y(111), cw, 14 * k, { name: "Edycja i termin", font: f, weight: 400, color: "soft", lh: 1.3 }),
    make.text("Nr {numer}  ·  {data}", x, y(125.5), cw, 9 * k, { name: "Numer i data", font: "geist", weight: 400, color: "soft" }),
  ];
  const sy = H - (tall ? 0.115 : 0.1) * H - 26 * k, sw = Math.min(60 * k, W * 0.3), pad = W * (o.pad || (tall ? 0.1 : 0.13));
  el.push(make.sign("Przewodniczący Kolegium Sędziów", pad, sy, sw, { h: 26 * k, size: 9.5 * k }), make.sign("Kierownik kursu", W - pad - sw, sy, sw, { h: 26 * k, size: 9.5 * k }));
  el.push(make.seal(cx - 15 * k, sy - 5 * k, 30 * k));
  return el;
}
/** Treść wyrównana do lewej, po prawej (albo na dole) miejsce na grafikę tła. */
function left(W, H, o = {}) {
  const tall = H > W * 1.05, k = Math.min(W / 297, H / 210) * (tall ? 1.18 : 1), x = W * (o.shift || (tall ? 0.1 : 0.08)), cw = tall ? W * (o.tallWide || 0.8) : W * (o.wide || 0.66), t = H * (tall ? 0.09 : 0.09), y = (v) => t + v * k * (tall ? 1.36 : 1), f = o.font || "playfair", A = { align: "left" };
  const sy = H - H * 0.09 - 26 * k, sw = Math.min(56 * k, cw * 0.44);
  return [
    make.crest(x, y(0), 22 * k),
    make.text("{organizator}", x + 27 * k, y(7.5), cw - 27 * k, 11 * k, { ...A, name: "Organizator", font: "geist", weight: 500, color: "soft", ls: 0.04 }),
    make.text(o.title || "Certyfikat", x, y(29), cw, (o.titleSize || 60) * k, { ...A, name: "Tytuł", font: o.titleFont || f, weight: 700, color: "accent", upper: o.titleUpper, lh: 1.1, foil: o.titleFoil }),
    make.orn("line", x, y(54), 40 * k, 2 * k),
    make.text("dla", x, y(61), cw, 13 * k, { ...A, name: "Dla kogo", font: f, weight: 400, color: "soft" }),
    make.text("{osoba:dopełniacz}", x, y(68), cw, (o.nameSize || 36) * k, { ...A, name: "Imię i nazwisko", font: o.nameFont || f, weight: o.nameWeight || 700, fit: true, lh: 1.15 }),
    make.text("za ukończenie: {kurs}", x, y(90), cw * 0.92, 16.5 * k, { ...A, name: "Treść", font: o.body || "geist", weight: 400, lh: 1.35 }),
    make.text("{edycja}\n{miejsce}, {termin}", x, y(111), cw, 12.5 * k, { ...A, name: "Edycja i termin", font: o.body || "geist", weight: 400, color: "soft", lh: 1.45 }),
    make.sign("Przewodniczący Kolegium Sędziów", x, sy, sw, { h: 26 * k, size: 9.2 * k, align: "left" }),
    make.sign("Kierownik kursu", x + sw + 8 * k, sy, sw, { h: 26 * k, size: 9.2 * k, align: "left" }),
    make.text("Nr {numer}  ·  {data}", x, H - 0.052 * H - 4 * k, cw, 8 * k, { ...A, name: "Numer i data", font: "geist", weight: 400, color: "soft" }),
  ];
}

/**
 * Pola wolne od grafiki, w ułamkach kartki: [lewa, góra, prawa, dół]. `signs` zawęża podpisy, `seal` przenosi pieczęć
 * na wstęgę w rogu (podpisy stają wtedy po lewej: obok siebie, a w pionie jeden pod drugim).
 */
export const ROOM = {
  linia: { l: [[0.14, 0.085, 0.86, 0.91], { signs: [0.1, 0.56], seal: [0.85, 0.82] }], p: [[0.1, 0.1, 0.9, 0.9], { signs: [0.1, 0.44], seal: [0.76, 0.86] }] },
  gilosz: { l: [[0.15, 0.165, 0.85, 0.845], { signs: [0.17, 0.83] }], p: [[0.18, 0.13, 0.82, 0.86], {}] },
  lot: { l: [[0.08, 0.09, 0, 0.93], {}], p: [[0.1, 0.09, 0, 0.88], { stack: true }] },
  gala: { l: [[0.13, 0.1, 0.87, 0.9], {}], p: [[0.12, 0.1, 0.88, 0.88], {}] },
  deco: { l: [[0.15, 0.14, 0.85, 0.86], { signs: [0.25, 0.75] }], p: [[0.15, 0.13, 0.85, 0.765], {}] },
  wstegi: { l: [[0.14, 0.18, 0.86, 0.88], { signs: [0.12, 0.58], seal: [0.87, 0.86] }], p: [[0.1, 0.14, 0.9, 0.87], {}] },
  siatka: { l: [[0.08, 0.09, 0, 0.89], {}], p: [[0.1, 0.09, 0, 0.8], { stack: true }] },
  promienie: { l: [[0.13, 0.085, 0.87, 0.88], {}], p: [[0.1, 0.1, 0.9, 0.9], {}] },
  ukos: { l: [[0.24, 0.09, 0, 0.93], {}], p: [[0.3, 0.09, 0, 0.93], {}] },
  parkiet: { l: [[0.2, 0.1, 0.8, 0.9], {}], p: [[0.1, 0.19, 0.9, 0.81], {}] },
  marmur: { l: [[0.13, 0.125, 0.87, 0.875], {}], p: [[0.15, 0.11, 0.85, 0.88], {}] },
  akwarela: { l: [[0.14, 0.085, 0.86, 0.91], { signs: [0.08, 0.5], seal: [0.86, 0.84] }], p: [[0.1, 0.1, 0.9, 0.88], { signs: [0.08, 0.42], seal: [0.78, 0.86] }] },
};
/** Wkłada gotowy układ w wolne pole grafiki; proporcje odstępów zostają, pismo nigdy nie rośnie. */
function room(id, els, W, H) {
  const tall = H > W * 1.05, [[l, t, r, b], o] = ROOM[id][tall ? "p" : "l"], y0 = Math.min(...els.map((e) => e.y)), y1 = Math.max(...els.map((e) => e.y + e.h)), S = ((b - t) * H) / (y1 - y0), s = Math.min(1, S), signs = els.filter((e) => e.type === "sign"), stack = o.stack || (o.seal && tall);
  return els.map((e) => {
    const n = { ...e, y: t * H + (e.y - y0) * S + (e.type === "sign" || e.name === "Numer i data" ? e.h * (S - s) : 0), h: e.h * s }; if (e.size) n.size = e.size * s;
    if (e.type === "text") { if (r) { n.x = l * W; n.w = (r - l) * W; } return n; }
    if (e.type === "sign") {
      const [a, z] = o.signs || [l, r], i = signs.indexOf(e), span = (z - a) * W;
      if (r) { n.w = stack ? span : Math.min(e.w * s, span * (o.seal ? 0.46 : 0.36)); n.x = stack || !i ? a * W : z * W - n.w; } else if (stack) n.x = l * W;
      if (stack) { n.w = Math.max(n.w, W * 0.34); if (!i) n.y -= n.h * 1.02; }
      return n;
    }
    n.w = e.w * s; n.x = r ? e.x + (e.w - n.w) / 2 : e.x; if (!r && e.name === "Organizator") n.x = e.x;
    if (e.type === "seal" && o.seal) { n.x = o.seal[0] * W - n.w / 2; n.y = o.seal[1] * H - n.h / 2; }
    return n;
  });
}
const classicIn = (id, o) => (W, H) => room(id, classic(W, H, o), W, H), leftIn = (id, o) => (W, H) => room(id, left(W, H, o), W, H);

export const DESIGNS = [
  { id: "linia", name: "Linia sześciu metrów", bg: "g-linia", build: classicIn("linia") },
  { id: "gilosz", name: "Dyplom z giloszem", bg: "g-gilosz", build: classicIn("gilosz", { font: "playfair", titleSize: 62, nameFont: "vibes", nameWeight: 400, nameSize: 54 }) },
  { id: "lot", name: "Lot piłki", bg: "g-lot", build: leftIn("lot", { font: "cormorant", titleSize: 72, nameSize: 46, wide: 0.62, tallWide: 0.62 }) },
  { id: "gala", name: "Gala", bg: "g-gala", build: classicIn("gala", { font: "cormorant", titleFont: "cinzel", titleSize: 56, titleLs: 0.08 }) },
  { id: "deco", name: "Art déco", bg: "g-deco", build: classicIn("deco", { font: "cormorant", titleFont: "cinzel", titleSize: 54, titleLs: 0.06, orn: "diamond", nameSize: 42 }) },
  { id: "wstegi", name: "Wstęgi w barwach", bg: "g-wstegi", build: classicIn("wstegi", { font: "playfair", titleSize: 64, nameSize: 40, titleFoil: false }) },
  { id: "siatka", name: "W siatce", bg: "g-siatka", build: leftIn("siatka", { font: "playfair", titleFont: "fontastique", titleSize: 70, nameFont: "allura", nameWeight: 400, nameSize: 56, tallWide: 0.64 }) },
  { id: "promienie", name: "Promienie", bg: "g-promienie", build: classicIn("promienie", { font: "playfair", titleFont: "fontastique", titleSize: 72, nameSize: 42, titleFoil: false }) },
  { id: "ukos", name: "Nowoczesny ukos", bg: "g-ukos", build: (W, H) => room("ukos", left(W, H, { font: "montserrat", titleSize: 50, titleUpper: true, nameSize: 33, body: "montserrat", shift: H > W * 1.05 ? 0.3 : 0.24, wide: 0.7, tallWide: 0.64 }), W, H) },
  { id: "parkiet", name: "Parkiet", bg: "g-parkiet", build: classicIn("parkiet", { font: "cormorant", titleFont: "fontastique", titleSize: 72, titleFoil: false }) },
  { id: "marmur", name: "Marmur i złoto", bg: "g-marmur", build: classicIn("marmur", { font: "cormorant", titleFont: "vibes", titleWeight: 400, titleSize: 70, nameFont: "cinzel", nameSize: 33 }) },
  { id: "akwarela", name: "Akwarela", bg: "g-akwarela", build: classicIn("akwarela", { font: "cormorant", titleFont: "allura", titleWeight: 400, titleSize: 80 }) },
  { id: "pusty", name: "Czysta kartka", bg: "czysty", build: () => [] },
];

/*
 * Pismo całego certyfikatu: tytuł, nazwisko i treść jednym wyborem. `t`/`n`/`b`/`d` = krój tytułu, nazwiska, treści i drobnych danych.
 * Fontastique jest domyślne; "wzor" oddaje kroje, z którymi zaprojektowano układ. Napisy dodane ręcznie zostają.
 */
export const VOICES = [
  { id: "fontastique", name: "Fontastique", t: "fontastique", n: "fontastique", b: "fontastique", d: "geist" },
  { id: "podpis", name: "Fontastique i pismo", t: "fontastique", n: "vibes", b: "fontastique", d: "geist" },
  { id: "wzor", name: "Z układu" },
  { id: "klasyczne", name: "Klasyczne", t: "cinzel", n: "cormorant", b: "cormorant", d: "cormorant" },
  { id: "eleganckie", name: "Eleganckie", t: "playfair", n: "playfair", b: "playfair", d: "playfair" },
  { id: "odreczne", name: "Odręczne", t: "allura", n: "vibes", b: "cormorant", d: "cormorant" },
  { id: "nowoczesne", name: "Nowoczesne", t: "montserrat", n: "montserrat", b: "montserrat", d: "montserrat" },
];
const ROLE = { "Tytuł": "t", "Imię i nazwisko": "n", "Kto otrzymuje": "b", "Dla kogo": "b", "Treść": "b", "Edycja i termin": "d" };
/** Ile punktów daje ten sam optyczny rozmiar w każdym kroju. */
export const OPTIC = { cormorant: 1, playfair: 0.86, cinzel: 0.75, vibes: 1.1, allura: 1.16, fontastique: 0.9, montserrat: 0.72, geist: 0.76 };
export function voiced(elements, voice, design) {
  const v = VOICES.find((x) => x.id === voice) || VOICES[0], own = v.t ? [] : (DESIGNS.find((d) => d.id === design) || DESIGNS[0]).build(297, 210);
  return elements.map((e) => {
    const role = e.type === "text" && ROLE[e.name]; if (!role) return e;
    const src = own.find((x) => x.name === e.name), to = v.t ? v[role] : src && src.font; if (!to || to === e.font) return e;
    const f = font(to), want = e.name === "Treść" ? 600 : role === "b" || role === "d" ? 400 : 700, size = e.size * (OPTIC[to] / (OPTIC[e.font] || 1));
    return { ...e, font: to, size, weight: src ? src.weight : f.weights.includes(want) ? want : f.weights[f.weights.length - 1], ls: src ? src.ls : to === "cinzel" && role === "t" ? 0.06 : 0, upper: src ? src.upper : to === "montserrat" && role === "t" };
  });
}
/** Świeży układ w piśmie sceny. Sceny sprzed wyboru pisma trzymają kroje układu. */
export const laid = (d, w, h, voice = "wzor") => voiced(d.build(w, h), voice, d.id);

export function newScene({ design = "linia", fmt = "a4l", palette, vars = {}, voice = "fontastique" }) {
  const d = DESIGNS.find((x) => x.id === design) || DESIGNS[0], f = format(fmt);
  return { v: 1, format: f.id, w: f.w, h: f.h, design: d.id, voice, palette, bg: { type: "pattern", id: d.bg, seed: 11, veil: 0, opacity: 1, zoom: 1, dx: 0, dy: 0 }, vars, elements: laid(d, f.w, f.h, voice), people: { all: true, off: [], over: {}, guests: [], first: 1 } };
}

/** Zmiana formatu: elementy jadą proporcjonalnie, czcionki wspólną skalą. */
export function reformat(scene, fmt) {
  const f = format(fmt); if (f.id === scene.format) return scene;
  const tall = (w, h) => h > w * 1.05;
  // Zmiana orientacji nietkniętego układu: złóż go na nowo, wygląda lepiej niż przeskalowany.
  const d = DESIGNS.find((x) => x.id === scene.design);
  if (d && !scene.touched && d.id !== "pusty") return { ...scene, format: f.id, w: f.w, h: f.h, elements: laid(d, f.w, f.h, scene.voice) };
  const sx = f.w / scene.w, sy = f.h / scene.h, s = tall(f.w, f.h) === tall(scene.w, scene.h) ? Math.min(sx, sy) : Math.min(1.15 * Math.min(sx, sy), Math.max(sx, sy));
  const elements = scene.elements.map((e) => {
    const cx = (e.x + e.w / 2) * sx, cy = (e.y + e.h / 2) * sy, wide = e.type === "text" ? sx : s, n = { ...e, w: e.w * wide, h: e.h * s };
    if (e.size) n.size = e.size * s; n.x = cx - n.w / 2; n.y = cy - n.h / 2; return n;
  });
  return { ...scene, format: f.id, w: f.w, h: f.h, elements };
}

/** Kolor elementu: nazwa z palety („ink”, „gold”…) albo #hex. */
export function color(scene, c) {
  if (!c) return ""; if (c[0] === "#") return c;
  const p = scene.palette, on = inkOn(p, isDark(scene));
  return on[c] || p[c] || p.ink;
}
export const isDark = (scene) => (scene.bg.type === "pattern" ? Boolean(tlo(scene.bg.id).dark) : scene.bg.type === "color" ? lum(scene.bg.color || "#FFFFFF") < 0.22 : Boolean(scene.bg.dark));

/** Osoby na certyfikatach: lista z okręgu (bez odznaczonych) i goście, z numerami po kolei. */
export function roster(scene, people) {
  const s = scene.people || {}, off = new Set(s.off || []), on = new Set(s.on || []);
  const list = [...people.filter((p) => (p.course ? !off.has(p.id) : on.has(p.id))), ...(s.guests || [])];
  return list.map((p, i) => { const over = (s.over || {})[p.id] || {}; return { ...p, first: over.first || p.first, last: over.last || p.last, over, nr: over.nr || String((+s.first || 1) + i) }; });
}
