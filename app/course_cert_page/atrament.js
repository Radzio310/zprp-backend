/*
 * Atrament podpisu odręcznego, ten sam co w aplikacji BAZA (utils/signatureInk.ts): wolna ręka kreśli grubo, szybka cienko,
 * rysik dokłada nacisk, a końce kresek się zwężają. Bez DOM-u. Punkty żyją na płótnie o szerokości BASE.
 */
export const BASE = 1000;
const INK = { min: 2.2, max: 8.5, speed: 2.6, smooth: 0.35, taper: 6 };

export function nextPoint(prev, x, y, t, pressure) {
  if (!prev) return { x, y, t, w: (INK.max + INK.min) / 2 };
  const v = Math.hypot(x - prev.x, y - prev.y) / Math.max(1, t - prev.t), target = INK.max - (INK.max - INK.min) * Math.min(1, v / INK.speed);
  const press = pressure > 0 && pressure !== 0.5 && pressure !== 1 ? 0.55 + pressure * 0.9 : 1; return { x, y, t, w: prev.w + (target * press - prev.w) * INK.smooth };
}
const width = (s, i) => s[i].w * (0.45 + 0.55 * Math.min(1, (i + 1) / INK.taper, (s.length - i) / INK.taper));
function smooth(s) {
  if (s.length < 3) return s; const out = [s[0]], mix = (a, b, q) => ({ x: a.x * q + b.x * (1 - q), y: a.y * q + b.y * (1 - q), w: a.w * q + b.w * (1 - q) });
  for (let i = 0; i < s.length - 1; i++) out.push(mix(s[i], s[i + 1], 0.75), mix(s[i], s[i + 1], 0.25)); out.push(s[s.length - 1]); return out;
}
/** Obrys kreski jako punkty [x, y]; kropka daje kółko. */
export function outline(raw) {
  if (!raw.length) return []; const s = smooth(raw), n = s.length;
  if (n === 1 || (n === 2 && Math.hypot(s[1].x - s[0].x, s[1].y - s[0].y) < 0.5)) return Array.from({ length: 12 }, (_, i) => [s[0].x + Math.cos((i / 6) * Math.PI) * s[0].w * 0.6, s[0].y + Math.sin((i / 6) * Math.PI) * s[0].w * 0.6]);
  const left = [], right = [], ang = s.map((_, i) => { const a = s[Math.max(0, i - 1)], b = s[Math.min(n - 1, i + 1)]; return Math.atan2(b.y - a.y, b.x - a.x); }), at = (i, a) => { const r = width(s, i) / 2; return [s[i].x + Math.cos(a) * r, s[i].y + Math.sin(a) * r]; };
  for (let i = 0; i < n; i++) { left.push(at(i, ang[i] - Math.PI / 2)); right.push(at(i, ang[i] + Math.PI / 2)); }
  const cap = (i, from) => [1, 2, 3, 4, 5].map((k) => at(i, from + (k / 6) * Math.PI)); return [...left, ...cap(n - 1, ang[n - 1] - Math.PI / 2), ...right.reverse(), ...cap(0, ang[0] + Math.PI / 2)];
}
/** Pojedyncza kropka to jeszcze nie podpis. */
export const enough = (strokes) => strokes.reduce((n, s) => n + s.length, 0) >= 4 && strokes.reduce((l, s) => l + s.reduce((q, p, i) => (i ? q + Math.hypot(p.x - s[i - 1].x, p.y - s[i - 1].y) : 0), 0), 0) >= 40;
/** Prostokąt atramentu z zapasem na grubość kreski. */
export function bounds(strokes, pad = 8) {
  const p = strokes.flatMap(outline); if (!p.length) return null; const x = p.map((q) => q[0]), y = p.map((q) => q[1]), lo = (l) => l.reduce((a, b) => Math.min(a, b)), hi = (l) => l.reduce((a, b) => Math.max(a, b));
  const x0 = lo(x) - pad, y0 = lo(y) - pad; return { x: x0, y: y0, w: hi(x) + pad - x0, h: hi(y) + pad - y0 };
}
/** Punkt ekranu w układzie pola podpisu; na telefonie pole leży obrócone o 90° w prawo. */
export const local = (rect, cx, cy, turned) => { const k = BASE / (turned ? rect.height : rect.width); return turned ? [(cy - rect.top) * k, (rect.right - cx) * k] : [(cx - rect.left) * k, (cy - rect.top) * k]; };
