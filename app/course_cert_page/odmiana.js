/*
 * Odmiana polskich imion i nazwisk. Reguły, nie słownik: `sure: false` znaczy
 * „sprawdź” - edytor pokazuje wtedy znacznik, a człowiek może wpisać własną formę.
 *
 * Przypadki: m (kto), d (kogo - dopełniacz), c (komu - celownik),
 *            b (kogo - biernik), n (z kim - narzędnik).
 */
export const CASES = [
  { id: "m", name: "mianownik", ask: "kto?" },
  { id: "d", name: "dopełniacz", ask: "kogo? czego?" },
  { id: "c", name: "celownik", ask: "komu?" },
  { id: "b", name: "biernik", ask: "kogo?" },
  { id: "n", name: "narzędnik", ask: "z kim?" },
];

const MALE_A = new Set(["kuba", "barnaba", "bonawentura", "kosma", "jarema", "sasza", "misza", "nikita", "ilia", "dyzma", "zawisza", "saba", "juda", "luca", "luka", "andrea", "nicola"]);
const FEMALE_OTHER = new Set(["beatrycze", "noemi", "inez", "ines", "nel", "carmen", "karmen", "dolores", "miriam", "nicole", "nikole", "vivien", "wiwien", "abigail", "rachel", "ingrid", "astrid", "judyt", "salome", "zoe", "chloe", "emily", "mary", "naomi", "elizabeth", "sarah", "hannah", "deborah", "margaret", "isabel", "izabel", "alice", "jennifer", "vanessa", "nicol", "nikol"]);
const VOWELS = "aeiouyąęó";
const syll = (w) => (w.replace(/i(?=[aeouąęó])/g, "").match(/[aeiouyąęó]/g) || []).length;
const cut = (w, n) => w.slice(0, w.length - n);
const all = (d, c, b, n, sure = true) => ({ d, c, b, n, sure });

/** „f" | „m" po pierwszym imieniu. */
export function gender(first) {
  const w = String(first || "").trim().toLowerCase().split(/[\s-]+/)[0] || "";
  if (!w) return "m";
  if (FEMALE_OTHER.has(w)) return "f";
  return w.endsWith("a") && !MALE_A.has(w) ? "f" : "m";
}

// Celownik rzeczowników na -a: wymiana spółgłoski (Anna → Annie, Monika → Monice).
const SOFTEN = [["zda", "ździe"], ["sta", "ście"], ["ska", "sce"], ["sła", "śle"], ["sna", "śnie"], ["zna", "źnie"], ["cha", "sze"], ["ka", "ce"], ["ga", "dze"], ["ha", "że"], ["ra", "rze"], ["ła", "le"], ["ta", "cie"], ["da", "dzie"],
  ["ba", "bie"], ["pa", "pie"], ["fa", "fie"], ["va", "vie"], ["wa", "wie"], ["ma", "mie"], ["na", "nie"], ["sa", "sie"], ["za", "zie"]];
const SOFT_A = /(?:ca|cza|sza|rza|dza|dża|dża|ża|la|ja)$/;
// -nia z rodzimym zmiękczeniem: Hania → Hani; pozostałe (Antonia, Stefania) → -nii.
const SOFT_NIA = new Set(["ania", "hania", "mania", "frania", "bronia", "sonia", "tonia", "jania", "wania", "dania", "lenia", "genia", "stenia", "jadzia", "kunia", "wenia", "tania", "runia", "nunia", "marysienia"]);

function nounA(w, isFirst) {
  const l = w.toLowerCase(), stem = cut(w, 1);
  let d, c;
  if (/ia$/.test(l)) {
    const native = isFirst ? /(?:sia|zia|cia)$/.test(l) || SOFT_NIA.has(l) : !/(?:ria|lia)$/.test(l);
    d = c = native ? stem : stem + "i";
  } else if (l.endsWith("ja")) {
    d = c = VOWELS.includes(l[l.length - 3] || "") ? cut(w, 2) + "i" : stem + "i";
  } else if (l.endsWith("la")) d = c = stem + "i";
  else if (SOFT_A.test(l)) d = c = stem + "y";
  else {
    d = stem + (/[kg]a$/.test(l) ? "i" : "y");
    const hit = SOFTEN.find(([e]) => l.endsWith(e));
    c = hit ? cut(w, hit[0].length) + hit[1] : stem + "ie";
  }
  return all(d, c, stem + "ę", stem + "ą");
}

const softEnd = (stem) => {
  const map = { ń: "ni", ś: "si", ć: "ci", ź: "zi" }, l = stem.toLowerCase();
  if (l.endsWith("dź")) return cut(stem, 1) + "zi";
  return map[l.slice(-1)] ? cut(stem, 1) + map[l.slice(-1)] : stem;
};
function consonant(w, stem = w, sure = true) {
  const s = softEnd(stem), ins = /[kg]$/.test(s.toLowerCase()) ? s + "iem" : s + "em";
  return all(s + "a", s + "owi", s + "a", ins, sure);
}

const FIRST_FIXED = {
  bruno: ["Brunona", "Brunonowi", "Brunona", "Brunonem"], hugo: ["Hugona", "Hugonowi", "Hugona", "Hugonem"], leo: ["Leona", "Leonowi", "Leona", "Leonem"], otto: ["Ottona", "Ottonowi", "Ottona", "Ottonem"], iwo: ["Iwona", "Iwonowi", "Iwona", "Iwonem"],
  max: ["Maxa", "Maxowi", "Maxa", "Maxem"], alex: ["Alexa", "Alexowi", "Alexa", "Alexem"], felix: ["Felixa", "Felixowi", "Felixa", "Felixem"],
};

function firstName(w, g) {
  const l = w.toLowerCase();
  if (l.length < 2 || /\.$/.test(l)) return all(w, w, w, w, l.length > 0 && l.length < 3);
  if (g === "f") return l.endsWith("a") ? nounA(w, true) : all(w, w, w, w, FEMALE_OTHER.has(l));
  if (FIRST_FIXED[l]) { const f = FIRST_FIXED[l]; return all(f[0], f[1], f[2], f[3], false); }
  if (l.endsWith("a")) return nounA(w, true);
  if (l.endsWith("y")) { const s = cut(w, 1); return /[ckg]y$/.test(l) || /[a-ząćęłńóśźż]y$/.test(l) ? all(s + "ego", s + "emu", s + "ego", s + "ym") : all(w, w, w, w, false); }
  if (l.endsWith("i")) return all(w + "ego", w + "emu", w + "ego", w + "m");
  if (/[eouąęó]$/.test(l)) return all(w, w, w, w, false);
  if (l === "paweł") return consonant(w, "Pawł");
  if (/ek$/.test(l) && syll(l) > 1) return /iek$/.test(l) ? consonant(w, cut(w, 3) + "k", false) : consonant(w, cut(w, 2) + "k");
  return consonant(w);
}

// Nazwiska męskie z ruchomym „e” i inne nieregularne.
const SUR_FIXED = {
  wróbel: "Wróbl", hebel: "Hebl", węgiel: "Węgl", kozieł: "Kozł", orzeł: "Orł", osieł: "Osł", kocioł: "Kotł", gołąb: "Gołębi", jastrząb: "Jastrzębi", kwiecień: "Kwietni", stępień: "Stępni", sierpień: "Sierpni", styczeń: "Styczni", marzec: "Marc", dziadek: "Dziadk", karzeł: "Karł", ożóg: "Ożog", dąb: "Dęb", zając: "Zając", mróz: "Mroz", kieł: "Kł",
};
const SUR_UNSURE = new Set(["dąb", "mróz", "ożóg", "kieł", "gołąb", "jastrząb"]);
const ADJ_F = new Set(["biała", "czarna", "nowa", "zimna", "cicha", "mała", "stara", "wesoła", "dobra", "sucha", "żółta", "szara", "gorzka", "długa", "gruba", "chuda", "łysa", "święta", "wysoka", "bystra", "luta", "pusta", "śliwna", "złota", "jasna", "ciemna", "głucha", "tłusta", "lipowa", "nowotna", "polna", "leśna"]);

function surname(w, g) {
  const l = w.toLowerCase(), cap = (x) => x;
  if (l.length < 2 || /['’.]/.test(l)) return all(w, w, w, w, false);
  if (g === "f") {
    if (/(?:ck|dzk)a$/.test(l) || /(?:ow|ew|iń|yń|ań|eń|oń|uń|or|ar|er|ol|al|el|il|ul|yj|ej|ij|in|yn|om|im|ym|ęb|ub|aw|iw)ska$/.test(l) || ADJ_F.has(l)) {
      const s = cut(w, 1), i = /[kg]$/.test(s.toLowerCase()) ? "i" : ""; return all(s + i + "ej", s + i + "ej", s + "ą", s + "ą");
    }
    if (l.endsWith("a")) return nounA(w, false);
    return all(w, w, w, w);
  }
  if (l.endsWith("i")) return /[kg]i$|ci$|ni$|pi$|si$|li$|ti$|di$|ri$/.test(l) ? all(w + "ego", w + "emu", w + "ego", w + "m", /[kg]i$/.test(l)) : all(w, w, w, w, false);
  if (l.endsWith("y")) { const s = cut(w, 1); return all(s + "ego", s + "emu", s + "ego", s + "ym", !/[eao]y$/.test(l)); }
  if (l.endsWith("a")) return nounA(w, false);
  if (l.endsWith("o")) { const r = nounA(cut(w, 1) + "a", false); return { ...r, sure: /(?:ko|ło)$/.test(l) }; }
  if (l.endsWith("e")) { const s = cut(w, 1); return all(s + "ego", s + "emu", s + "ego", s + "em", false); }
  if (/[uąęóé]$/.test(l)) return all(w, w, w, w, false);
  if (SUR_FIXED[l]) return consonant(w, cap(SUR_FIXED[l]), !SUR_UNSURE.has(l));
  if (/ek$/.test(l) && syll(l) > 1) return /iek$/.test(l) ? consonant(w, w, false) : consonant(w, cut(w, 2) + "k");
  if (/iec$/.test(l) && syll(l) > 1) { let s = cut(w, 3); s = s.replace(/n$/, "ń"); return consonant(w, s + "c"); }
  if (/zec$/.test(l) && syll(l) > 1) return consonant(w, cut(w, 2) + "c", false);
  if (/(?:eł|ioł)$/.test(l) || /[^i]el$/.test(l) && syll(l) > 1 && !/(?:mel|nel|sel|zel|tel|rel|del|hel|gel|kel)$/.test(l) || /ier$/.test(l)) return consonant(w, w, false);
  if (/ień$/.test(l)) return consonant(w, w, /(?:leń|zień|rzeń)$/.test(l) || l === "jeleń");
  if (/x$/.test(l)) return consonant(w, cut(w, 1) + "ks", false);
  return consonant(w);
}

function join(text, fn) {
  const parts = String(text || "").trim().split(/(\s+|-)/).filter((x) => x !== "");
  const res = parts.map((p) => (/^(\s+|-)$/.test(p) ? null : fn(p)));
  const out = { sure: true };
  for (const k of ["d", "c", "b", "n"]) out[k] = parts.map((p, i) => (res[i] ? res[i][k] : p)).join("");
  out.sure = res.every((r) => !r || r.sure);
  return out;
}

/**
 * Formy osoby. `over` = ręczne poprawki: { g, m, d, c, b, n } (pełne „Imię Nazwisko”).
 * Zwraca { g, sure, first: {…}, last: {…}, full: {…} }.
 */
export function person(first, last, over = {}) {
  const g = over.g || gender(first), F = join(first, (w) => firstName(w, g)), S = join(last, (w) => surname(w, g));
  const f = { m: String(first || "").trim(), ...F }, s = { m: String(last || "").trim(), ...S }, full = {};
  for (const { id } of CASES) full[id] = String(over[id] || "").trim() || [f[id], s[id]].filter(Boolean).join(" ");
  return { g, sure: (F.sure && S.sure) || Boolean(over.d || over.c || over.b || over.n || over.ok), first: f, last: s, full };
}
