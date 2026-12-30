/*
 * Jeden rysownik dla podglądu, miniatur i pliku do druku: to, co widać, wychodzi z drukarki.
 * `s` = piksele na milimetr strony.
 */
import { drawPattern, foil, mix, alpha, ball, tlo as _t, grafikaUrl, tint, lum } from "./tla.js";
import { color, fill, font, isDark } from "./scena.js";

const PT = 0.352778, TAU = Math.PI * 2;

// ── obrazy ─────────────────────────────────────────────────────────────────
const images = new Map();
let onLoad = () => {};
export const whenImageLoads = (fn) => { onLoad = fn; };
export function image(src) {
  if (!src) return null;
  let it = images.get(src);
  if (!it) {
    const img = new Image(); it = { img, ok: false, failed: false };
    it.ready = new Promise((res) => { img.onload = () => { it.ok = true; res(true); onLoad(); }; img.onerror = () => { it.failed = true; res(false); images.delete(src); onLoad(); }; });
    img.src = src; images.set(src, it);
  }
  return it;
}
const srcOf = (e, env) => (e.src === "herb" ? env.crest : e.src);

/** Czeka na kroje i obrazy sceny; zwraca adresy, których nie dało się pobrać. */
export async function ready(scene, env, W = 0) {
  const g = scene.bg.type === "pattern" && _t(scene.bg.id);
  const urls = new Set([g && g.img ? grafikaUrl(g, scene.w, scene.h, small(W, (W * scene.h) / scene.w)) : "", scene.bg.type === "image" ? scene.bg.src : "", ...scene.elements.filter((e) => !e.hidden).map((e) => (e.type === "seal" ? (e.center === "herb" ? env.crest : "") : srcOf(e, env)))]);
  urls.delete(""); urls.delete(undefined);
  const list = [...urls], got = await Promise.all(list.map((u) => image(u).ready));
  const fonts = new Set(["geist"]); scene.elements.forEach((e) => { if (e.font) fonts.add(e.font); });
  await Promise.all([...fonts].flatMap((f) => font(f).weights.flatMap((w) => [document.fonts.load(`${w} 20px "${font(f).css}"`, "Aa"), document.fonts.load(`${w} 20px "${font(f).css}"`, "ąęłżź")]))).catch(() => {});
  return list.filter((_, i) => !got[i]);
}

// ── tło (z pamięcią podręczną) ─────────────────────────────────────────────
const small = (W, H) => W > 0 && Math.max(W, H) <= 420;
const tinted = new Map();
function grafika(def, W, H, b, p) {
  const src = grafikaUrl(def, W, H, small(W, H)), it = image(src); if (!it.ok) return null; if (b.tint === false) return it.img;
  const c = lum(p.c2) < lum(p.c1) ? p.c2 : p.c1, key = `${src}|${c}`, hit = tinted.get(key); if (hit) { tinted.delete(key); tinted.set(key, hit); return hit; }
  const out = document.createElement("canvas"); out.width = it.img.naturalWidth; out.height = it.img.naturalHeight;
  const x = out.getContext("2d", { willReadFrequently: true }); x.drawImage(it.img, 0, 0); const d = x.getImageData(0, 0, out.width, out.height); tint(d.data, c, def.dark); x.putImageData(d, 0, 0);
  tinted.set(key, out); while ([...tinted.keys()].filter((k) => !k.includes("-m.jpg")).length > 3) tinted.delete([...tinted.keys()].find((k) => !k.includes("-m.jpg"))); while (tinted.size > 60) tinted.delete(tinted.keys().next().value); return out;
}
const patterns = new Map();
function patternCanvas(W, H, o) {
  const key = JSON.stringify([W, H, o]); const hit = patterns.get(key); if (hit) { patterns.delete(key); patterns.set(key, hit); return hit; }
  const c = document.createElement("canvas"); c.width = W; c.height = H; drawPattern(c.getContext("2d"), W, H, o);
  patterns.set(key, c); while (patterns.size > 6) patterns.delete(patterns.keys().next().value); return c;
}
export function background(ctx, scene, W, H, keep = true) {
  const b = scene.bg, p = scene.palette, dark = isDark(scene);
  ctx.fillStyle = b.type === "color" ? b.color || "#FFFFFF" : dark ? "#0E1A2E" : p.paper; ctx.fillRect(0, 0, W, H);
  ctx.save(); ctx.globalAlpha = b.opacity ?? 1;
  if (b.type === "pattern") {
    const def = _t(b.id);
    if (def.img) { const g = grafika(def, W, H, b, p); if (g) place(ctx, g, def.img, W, H, b.zoom || 1, b.dx || 0, b.dy || 0); }
    const o = { id: b.id, seed: b.seed, paper: def.dark ? undefined : def.paper || p.paper, gold: p.gold, c1: p.c1, c2: p.c2 };
    if (def.img) { /* narysowana wyżej */ } else if (keep) ctx.drawImage(patternCanvas(W, H, o), 0, 0); else drawPattern(ctx, W, H, o);
  } else if (b.type === "image") {
    const it = image(b.src);
    if (it && it.ok) cover(ctx, it.img, 0, 0, W, H, b.zoom || 1, b.dx || 0, b.dy || 0);
  } else if (b.type === "color" && b.color2) {
    const g = ctx.createLinearGradient(0, 0, W, H); g.addColorStop(0, b.color); g.addColorStop(1, b.color2); ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
  }
  ctx.restore();
  // Zasłona: papier (albo mrok) pod treścią, gdy grafika przeszkadza w czytaniu.
  if (b.veil) {
    const tint = dark ? "#0A0F1A" : p.paper, g = ctx.createRadialGradient(W / 2, H / 2, 0, W / 2, H / 2, Math.hypot(W, H) / 2);
    g.addColorStop(0, alpha(tint, b.veil)); g.addColorStop(0.55, alpha(tint, b.veil * 0.85)); g.addColorStop(1, alpha(tint, 0)); ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
  }
}
const FRAMES = ["gilosz", "deco", "marmur"], CROPPED = ["lot", "siatka"];
/** Grafika na całej kartce: ramki skracamy między narożnikiem a środkiem, piłkę i siatkę tylko kadrujemy, resztę lekko rozciągamy. */
function place(ctx, img, id, W, H, zoom, dx, dy) {
  if (CROPPED.includes(id)) return cover(ctx, img, 0, 0, W, H, zoom, dx || -1, dy || (id === "lot" ? 1 : -1));
  const nw = img.naturalWidth || img.width, nh = img.naturalHeight || img.height, w = W * zoom, h = H * zoom, x = (W - w) / 2 + (dx * (w - W)) / 2, y = (H - h) / 2 + (dy * (h - H)) / 2;
  ctx.imageSmoothingQuality = "high"; if (!FRAMES.includes(id)) { ctx.drawImage(img, x, y, w, h); return; }
  const wide = nw > nh, L = wide ? nw : nh, k = wide ? h / nh : w / nw, D = wide ? w : h, src = [0, 0.245, 0.4, 0.6, 0.755, 1].map((v) => v * L), keep = (0.245 * 2 + 0.2) * L * k, gap = Math.max(D * 0.04, (D - keep) / 2), q = Math.min(1, (D - 2 * gap) / keep);
  const len = [0.245 * L * k * q, gap, 0.2 * L * k * q, gap, 0.245 * L * k * q]; let at = 0;
  len.forEach((n, i) => { const a = Math.round(at), e = i === 4 ? Math.round(D) : Math.round(at + n); at += n; if (wide) ctx.drawImage(img, src[i], 0, src[i + 1] - src[i], nh, x + a, y, e - a, h); else ctx.drawImage(img, 0, src[i], nw, src[i + 1] - src[i], x, y + a, w, e - a); });
}
function cover(ctx, img, x, y, w, h, zoom, dx, dy) {
  const nw = img.naturalWidth || img.width, nh = img.naturalHeight || img.height, k = Math.max(w / nw, h / nh) * zoom, iw = nw * k, ih = nh * k;
  ctx.imageSmoothingQuality = "high"; ctx.drawImage(img, x + (w - iw) / 2 + (dx * (iw - w)) / 2, y + (h - ih) / 2 + (dy * (ih - h)) / 2, iw, ih);
}
function contain(ctx, img, x, y, w, h) {
  const k = Math.min(w / img.naturalWidth, h / img.naturalHeight), iw = img.naturalWidth * k, ih = img.naturalHeight * k;
  ctx.imageSmoothingQuality = "high"; ctx.drawImage(img, x + (w - iw) / 2, y + (h - ih) / 2, iw, ih);
}

// ── tekst ──────────────────────────────────────────────────────────────────
const setFont = (ctx, e, px) => { ctx.font = `${e.italic ? "italic " : ""}${e.weight || 400} ${px}px "${font(e.font).css}", "Geist", sans-serif`; };
const width = (ctx, t, ls) => ctx.measureText(t).width + (ls ? ls * Math.max(0, [...t].length - 1) : 0);
function put(ctx, t, x, y, ls) {
  if (!ls) { ctx.fillText(t, x, y); return; }
  // Odstęp liter liczymy sami: Safari nie zna `letterSpacing` na płótnie.
  let done = ""; const base = x; let i = 0;
  for (const ch of t) { ctx.fillText(ch, base + ctx.measureText(done).width + i * ls, y); done += ch; i++; }
}
function wrap(ctx, text, max, ls) {
  const out = [];
  for (const para of text.split("\n")) {
    // Jednoliterowe spójniki nie zostają na końcu wiersza.
    const words = para.replace(/(^|\s)([aiouwzAIOUWZ])\s+/g, "$1$2\u00A0").split(/ +/); let line = "";
    for (const w of words) { const next = line ? `${line} ${w}` : w; if (line && width(ctx, next, ls) > max) { out.push(line); line = w; } else line = next; }
    out.push(line);
  }
  return out;
}
export function layoutText(ctx, e, raw, s) {
  const text = e.upper ? raw.toLocaleUpperCase("pl") : raw, w = e.w * s; let px = e.size * PT * s; const lh = px * (e.lh || 1.2);
  setFont(ctx, e, px); let ls = (e.ls || 0) * px, lines;
  if (e.fit) {
    lines = text.split("\n"); const widest = Math.max(1, ...lines.map((l) => width(ctx, l, ls)));
    if (widest > w) { px *= w / widest; ls = (e.ls || 0) * px; setFont(ctx, e, px); }
  } else lines = wrap(ctx, text, w, ls);
  return { lines, px, ls, lh, h: Math.max(lh, lines.length * lh) };
}
function drawText(ctx, scene, e, env, s) {
  const { text } = fill(e.text, env.vars, env.who, env.preview), L = layoutText(ctx, e, text, s), x = e.x * s, y = e.y * s, w = e.w * s;
  const c = color(scene, e.color), m = ctx.measureText("Hxgp"), asc = m.fontBoundingBoxAscent || L.px * 0.8, desc = m.fontBoundingBoxDescent || L.px * 0.2;
  ctx.textBaseline = "alphabetic"; ctx.textAlign = "left";
  if (e.shadow) { ctx.shadowColor = isDark(scene) ? "rgba(0,0,0,.5)" : "rgba(60,36,6,.3)"; ctx.shadowBlur = L.px * 0.06; ctx.shadowOffsetY = L.px * 0.03; }
  L.lines.forEach((line, i) => {
    const lw = width(ctx, line, L.ls), lx = e.align === "left" ? x : e.align === "right" ? x + w - lw : x + (w - lw) * (typeof e.align === "number" ? e.align : 0.5), by = y + i * L.lh + (L.lh - asc - desc) / 2 + asc;
    ctx.fillStyle = e.foil ? foil(ctx, lx, by - L.px * 0.75, lw, L.px, c, -0.35, isDark(scene) ? 1 : 0.3) : c; put(ctx, line, lx, by, L.ls);
  });
  return L.h / s;
}

// ── ozdobniki ──────────────────────────────────────────────────────────────
function whistle(ctx, cx, cy, r, fillC, hole) {
  ctx.save(); ctx.translate(cx, cy); ctx.scale(r, r); ctx.fillStyle = fillC;
  ctx.beginPath(); ctx.arc(-0.28, 0.16, 0.56, 0, TAU); ctx.fill();
  ctx.beginPath(); ctx.moveTo(-0.28, -0.4); ctx.lineTo(0.92, -0.4); ctx.lineTo(0.92, -0.06); ctx.lineTo(0.32, 0.02); ctx.lineTo(0.2, 0.34); ctx.lineTo(-0.28, 0.2); ctx.closePath(); ctx.fill();
  ctx.fillStyle = hole; ctx.beginPath(); ctx.arc(-0.28, 0.16, 0.26, 0, TAU); ctx.fill(); ctx.fillRect(0.12, -0.4, 0.16, 0.2);
  ctx.strokeStyle = fillC; ctx.lineWidth = 0.08; ctx.beginPath(); ctx.arc(-0.86, -0.32, 0.16, 0, TAU); ctx.stroke(); ctx.restore();
}
function star(ctx, x, y, r) { ctx.beginPath(); for (let i = 0; i < 10; i++) { const a = -Math.PI / 2 + (i * Math.PI) / 5, q = i % 2 ? r * 0.42 : r; ctx[i ? "lineTo" : "moveTo"](x + Math.cos(a) * q, y + Math.sin(a) * q); } ctx.closePath(); ctx.fill(); }
const taper = (ctx, x0, x1, y, t) => { ctx.beginPath(); ctx.moveTo(x0, y); ctx.lineTo(x1, y - t / 2); ctx.lineTo(x1, y + t / 2); ctx.closePath(); ctx.fill(); };
function leaf(ctx, x, y, a, l) { ctx.save(); ctx.translate(x, y); ctx.rotate(a); ctx.beginPath(); ctx.moveTo(0, 0); ctx.quadraticCurveTo(l * 0.5, -l * 0.34, l, 0); ctx.quadraticCurveTo(l * 0.5, l * 0.34, 0, 0); ctx.fill(); ctx.restore(); }

export const ORNAMENTS = [["flourish", "Zawijas"], ["diamond", "Romb"], ["line", "Linia"], ["double", "Dwie linie"], ["stars", "Gwiazdki"], ["laurel", "Wawrzyn"], ["whistle", "Gwizdek"], ["ball", "Piłka"], ["arcs", "Łuki pola"]];
function drawOrn(ctx, scene, e, s) {
  const x = e.x * s, y = e.y * s, w = e.w * s, h = e.h * s, cx = x + w / 2, cy = y + h / 2, c = color(scene, e.color), g = e.foil ? foil(ctx, x, y, w, h, c, -0.3) : c;
  ctx.fillStyle = g; ctx.strokeStyle = g; ctx.lineCap = "round"; ctx.lineJoin = "round";
  if (e.kind === "line") ctx.fillRect(x, cy - Math.min(h, w * 0.02) / 2, w, Math.max(1, Math.min(h, w * 0.02)));
  else if (e.kind === "double") { ctx.fillRect(x, y + h * 0.2, w, Math.max(1, h * 0.22)); ctx.fillRect(x, y + h * 0.7, w, Math.max(1, h * 0.08)); }
  else if (e.kind === "diamond") {
    const d = h * 0.42; for (const [dx, k] of [[0, 1], [-d * 2.1, 0.5], [d * 2.1, 0.5]]) { ctx.beginPath(); ctx.moveTo(cx + dx, cy - d * k); ctx.lineTo(cx + dx + d * k, cy); ctx.lineTo(cx + dx, cy + d * k); ctx.lineTo(cx + dx - d * k, cy); ctx.closePath(); ctx.fill(); }
    taper(ctx, x, cx - d * 3.2, cy, h * 0.09); taper(ctx, x + w, cx + d * 3.2, cy, h * 0.09);
  } else if (e.kind === "flourish") {
    for (const k of [1, -1]) {
      const X = (t) => cx + k * t * w, Y = (t) => cy + t * h; ctx.lineWidth = h * 0.09;
      ctx.beginPath(); ctx.moveTo(X(0.035), Y(0)); ctx.bezierCurveTo(X(0.1), Y(-0.75), X(0.2), Y(-0.45), X(0.22), Y(-0.05)); ctx.bezierCurveTo(X(0.235), Y(0.35), X(0.165), Y(0.42), X(0.16), Y(0.08)); ctx.bezierCurveTo(X(0.158), Y(-0.12), X(0.19), Y(-0.14), X(0.192), Y(0)); ctx.stroke();
      ctx.lineWidth = h * 0.06; ctx.beginPath(); ctx.moveTo(X(0.06), Y(0.16)); ctx.bezierCurveTo(X(0.12), Y(0.62), X(0.24), Y(0.5), X(0.3), Y(0.04)); ctx.stroke();
      taper(ctx, X(0.5), X(0.235), cy, h * 0.08); leaf(ctx, X(0.3), Y(0.02), k > 0 ? -0.75 : Math.PI + 0.75, h * 0.42);
    }
    ctx.beginPath(); ctx.moveTo(cx, cy - h * 0.3); ctx.lineTo(cx + h * 0.2, cy); ctx.lineTo(cx, cy + h * 0.3); ctx.lineTo(cx - h * 0.2, cy); ctx.closePath(); ctx.fill();
  } else if (e.kind === "stars") { for (const [i, k] of [[0, 1], [-1, 0.75], [1, 0.75], [-2, 0.5], [2, 0.5]]) star(ctx, cx + i * w * 0.19, cy, Math.min(h * 0.48, w * 0.085) * k); }
  else if (e.kind === "laurel") {
    const r = Math.min(w, h * 1.05) * 0.44; for (const k of [1, -1]) for (let i = 0; i < 9; i++) { const a = Math.PI / 2 - k * (0.18 + i * 0.27), lx = cx + Math.cos(a) * r, ly = cy + Math.sin(a) * r, dir = a - k * (Math.PI / 2), l = r * (0.42 - i * 0.018); leaf(ctx, lx, ly, dir - k * 0.5, l); leaf(ctx, lx, ly, dir + k * 0.42, l); }
    ctx.lineWidth = r * 0.035; ctx.beginPath(); ctx.arc(cx, cy, r, Math.PI / 2 - 2.35, Math.PI / 2 + 2.35); ctx.stroke();
  } else if (e.kind === "whistle") whistle(ctx, cx, cy, Math.min(w, h) * 0.5, g, isDark(scene) ? "#0E1A2E" : scene.palette.paper);
  else if (e.kind === "ball") ball(ctx, cx, cy, Math.min(w, h) * 0.48, { line: g, width: 0.035, shade: false });
  else if (e.kind === "arcs") { ctx.lineWidth = h * 0.05; for (const [k, dash] of [[0.95, true], [0.7, false], [0.45, false]]) { ctx.setLineDash(dash ? [h * 0.09, h * 0.09] : []); ctx.beginPath(); ctx.arc(cx, y + h, Math.min(w / 2, h) * k, Math.PI, 0); ctx.stroke(); } ctx.setLineDash([]); }
}

function drawShape(ctx, scene, e, s) {
  const x = e.x * s, y = e.y * s, w = e.w * s, h = e.h * s, c = color(scene, e.fill), path = () => {
    ctx.beginPath();
    if (e.kind === "ellipse") ctx.ellipse(x + w / 2, y + h / 2, w / 2, h / 2, 0, 0, TAU);
    else if (e.kind === "ribbon") { const t = h * 0.42; ctx.moveTo(x, y); ctx.lineTo(x + w, y); ctx.lineTo(x + w - t, y + h / 2); ctx.lineTo(x + w, y + h); ctx.lineTo(x, y + h); ctx.lineTo(x + t, y + h / 2); ctx.closePath(); }
    else ctx.roundRect(x, y, w, h, Math.min((e.radius || 0) * s, w / 2, h / 2));
  };
  if (e.fill) { ctx.save(); if (e.shadow) { ctx.shadowColor = "rgba(60,36,6,.35)"; ctx.shadowBlur = 2.4 * s; ctx.shadowOffsetY = 0.8 * s; } ctx.fillStyle = e.foil ? foil(ctx, x, y, w, h, c) : c; path(); ctx.fill(); ctx.restore(); }
  if (e.stroke) { const k = color(scene, e.stroke); ctx.strokeStyle = e.strokeFoil ? foil(ctx, x, y, w, h, k, -0.6) : k; ctx.lineWidth = (e.sw || 0.5) * s; path(); ctx.stroke(); }
}

function drawImageEl(ctx, e, env, s) {
  const it = image(srcOf(e, env)), x = e.x * s, y = e.y * s, w = e.w * s, h = e.h * s;
  if (!it || !it.ok) { if (env.preview) { ctx.strokeStyle = "rgba(120,100,70,.5)"; ctx.setLineDash([4, 4]); ctx.strokeRect(x, y, w, h); ctx.setLineDash([]); } return; }
  if (e.shadow) { ctx.shadowColor = "rgba(40,24,4,.35)"; ctx.shadowBlur = 2.6 * s; ctx.shadowOffsetY = 0.8 * s; }
  if (e.fit === "cover") { ctx.save(); ctx.beginPath(); ctx.roundRect(x, y, w, h, Math.min((e.radius || 0) * s, w / 2, h / 2)); ctx.clip(); cover(ctx, it.img, x, y, w, h, 1, 0, 0); ctx.restore(); } else contain(ctx, it.img, x, y, w, h);
}

function drawSign(ctx, scene, e, env, s) {
  const x = e.x * s, y = e.y * s, w = e.w * s, h = e.h * s, line = y + h * 0.56, c = color(scene, e.color), soft = color(scene, "soft"), px = e.size * PT * s;
  if (e.src) { const it = image(e.src); if (it && it.ok) { const k = Math.min(w / it.img.naturalWidth, (h * 0.62) / it.img.naturalHeight), iw = it.img.naturalWidth * k, ih = it.img.naturalHeight * k; ctx.drawImage(it.img, e.align === "left" ? x : x + (w - iw) / 2, line - ih * 0.94, iw, ih); } }
  ctx.fillStyle = alpha(soft, 0.8); ctx.fillRect(x, line, w, Math.max(1, 0.22 * s));
  const row = (t, weight, col, yy, size) => { if (!t) return 0; const el = { ...e, weight, size: size / PT / s, fit: false, ls: 0, lh: 1.25 }, L = layoutText(ctx, el, t, s), asc = size * 0.95; ctx.fillStyle = col; ctx.textAlign = "left"; ctx.textBaseline = "alphabetic"; L.lines.forEach((l, i) => ctx.fillText(l, e.align === "left" ? x : x + (w - ctx.measureText(l).width) / 2, yy + i * L.lh + asc)); return L.h; };
  let yy = line + 1.1 * s; const name = fill(e.person, env.vars, env.who, false).text, role = fill(e.role, env.vars, env.who, false).text, weights = font(e.font).weights;
  yy += row(name, weights.includes(700) ? 700 : 400, c, yy, px * 1.16); row(role, 400, soft, yy, px);
}

function arcText(ctx, t, cx, cy, r, mid, inside) {
  const total = ctx.measureText(t).width, k = inside ? -1 : 1; let a = mid - (k * total) / r / 2;
  for (const ch of t) { const w = ctx.measureText(ch).width; a += (k * w) / r / 2; ctx.save(); ctx.translate(cx + Math.cos(a) * r, cy + Math.sin(a) * r); ctx.rotate(a + (inside ? -Math.PI / 2 : Math.PI / 2)); ctx.fillText(ch, -w / 2, 0); ctx.restore(); a += (k * w) / r / 2; }
}
function drawSeal(ctx, scene, e, env, s) {
  const R = Math.min(e.w, e.h) * s * 0.48, cx = (e.x + e.w / 2) * s, cy = (e.y + e.h / 2) * s, c = color(scene, e.color), deep = mix(c, "#2A1600", 0.62), n = 36;
  if (e.ribbon !== false) for (const k of [1, -1]) { ctx.save(); ctx.translate(cx, cy); ctx.rotate(k * -0.32); ctx.fillStyle = k > 0 ? color(scene, "c1") : color(scene, "c2"); ctx.shadowColor = "rgba(50,28,4,.3)"; ctx.shadowBlur = R * 0.08; ctx.shadowOffsetY = R * 0.03; const rw = R * 0.46, rl = R * 1.62; ctx.beginPath(); ctx.moveTo(-rw / 2, R * 0.4); ctx.lineTo(rw / 2, R * 0.4); ctx.lineTo(rw / 2, rl); ctx.lineTo(0, rl - rw * 0.42); ctx.lineTo(-rw / 2, rl); ctx.closePath(); ctx.fill(); ctx.restore(); }
  ctx.save(); ctx.shadowColor = "rgba(50,28,4,.42)"; ctx.shadowBlur = R * 0.14; ctx.shadowOffsetY = R * 0.05; ctx.fillStyle = foil(ctx, cx - R, cy - R, 2 * R, 2 * R, c, -0.8); ctx.beginPath();
  for (let i = 0; i <= n * 8; i++) { const a = (i / (n * 8)) * TAU, r = R * (0.965 + 0.035 * Math.cos(a * n)); ctx[i ? "lineTo" : "moveTo"](cx + Math.cos(a) * r, cy + Math.sin(a) * r); } ctx.closePath(); ctx.fill(); ctx.restore();
  const ring = (r, w, col) => { ctx.strokeStyle = col; ctx.lineWidth = w * R; ctx.beginPath(); ctx.arc(cx, cy, r * R, 0, TAU); ctx.stroke(); };
  ring(0.87, 0.02, alpha(deep, 0.6)); ring(0.845, 0.012, alpha("#FFF6D8", 0.75));
  ctx.save(); const g = ctx.createRadialGradient(cx - R * 0.2, cy - R * 0.25, 0, cx, cy, R * 0.6); g.addColorStop(0, mix(c, "#FFFFFF", 0.62)); g.addColorStop(1, mix(c, "#FFFFFF", 0.12)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, R * 0.56, 0, TAU); ctx.fill(); ctx.restore();
  ring(0.57, 0.018, alpha(deep, 0.65)); ring(0.6, 0.01, alpha("#FFF6D8", 0.8));
  const arc = (raw, bottom) => {
    const t = fill(raw, env.vars, env.who, false).text.toLocaleUpperCase("pl"); if (!t) return; let px = R * 0.165; const F = () => { ctx.font = `700 ${px}px "Geist", sans-serif`; }; F();
    const max = R * 0.71 * (bottom ? 2.5 : 2.9), w = ctx.measureText(t).width; if (w > max) { px *= max / w; F(); }
    ctx.textBaseline = "middle"; ctx.textAlign = "left"; ctx.fillStyle = alpha("#FFF6D8", 0.7); arcText(ctx, t, cx, cy + R * 0.008, R * 0.72, bottom ? Math.PI / 2 : -Math.PI / 2, bottom); ctx.fillStyle = deep; arcText(ctx, t, cx, cy, R * 0.72, bottom ? Math.PI / 2 : -Math.PI / 2, bottom);
  };
  arc(e.top, false); arc(e.bottom, true);
  const it = e.center === "herb" ? image(env.crest) : null;
  if (it && it.ok) contain(ctx, it.img, cx - R * 0.42, cy - R * 0.42, R * 0.84, R * 0.84);
  else if (e.center === "whistle") whistle(ctx, cx + R * 0.02, cy, R * 0.4, deep, mix(c, "#FFFFFF", 0.4));
  else if (e.center === "ball") ball(ctx, cx, cy, R * 0.4, { line: deep, width: 0.04, shade: false });
  else if (e.center === "year") { const t = fill("{rok}", env.vars, env.who).text; ctx.font = `700 ${R * 0.4}px "CC Cormorant", serif`; ctx.fillStyle = deep; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(t, cx, cy + R * 0.02); }
}

/** Rysuje elementy. Zwraca zmierzone wysokości tekstów (mm) – uchwyty edytora z nich korzystają. */
export function drawElements(ctx, scene, env, s) {
  const heights = {};
  for (const e of scene.elements) {
    if (e.hidden) continue;
    ctx.save(); ctx.globalAlpha = e.opacity ?? 1;
    let h = e.h; if (e.type === "text") { h = layoutText(ctx, e, fill(e.text, env.vars, env.who, env.preview).text, s).h / s; heights[e.id] = h; }
    if (e.rot) { const cx = (e.x + e.w / 2) * s, cy = (e.y + h / 2) * s; ctx.translate(cx, cy); ctx.rotate((e.rot * Math.PI) / 180); ctx.translate(-cx, -cy); }
    if (e.type === "text") drawText(ctx, scene, e, env, s); else if (e.type === "image") drawImageEl(ctx, e, env, s); else if (e.type === "orn") drawOrn(ctx, scene, e, s);
    else if (e.type === "shape") drawShape(ctx, scene, e, s); else if (e.type === "sign") drawSign(ctx, scene, e, env, s); else if (e.type === "seal") drawSeal(ctx, scene, e, env, s);
    ctx.restore();
  }
  return heights;
}
/** Miara napisów w mm bez rysowania na stole; wyniki pamiętane, bo „Ulepsz" pyta o te same po wiele razy. */
export function measurer(env) {
  const ctx = document.createElement("canvas").getContext("2d"), memo = new Map(), s = 4;
  return (e) => { const key = `${e.id}|${e.size}|${e.w}`, hit = memo.get(key); if (hit) return hit; const L = layoutText(ctx, e, fill(e.text, env.vars, env.who, env.preview).text, s), r = { h: L.h / s, lines: L.lines.length, w: Math.max(...L.lines.map((l) => width(ctx, l, L.ls))) / s }; memo.set(key, r); return r; };
}
/** Obraz tła sceny gotowy do oglądania? Zanim się wczyta, układy widziałyby pustą kartkę. */
export function backdrop(scene) {
  const g = scene.bg.type === "pattern" && _t(scene.bg.id), src = g && g.img ? grafikaUrl(g, scene.w, scene.h, true) : scene.bg.type === "image" ? scene.bg.src : "", it = src ? image(src) : null; return { ok: !it || it.ok || it.failed, ready: it ? it.ready : Promise.resolve(true) };
}
/**
 * Co robi tło w prostokącie (ułamki kartki). `noise` = gęstość rysunku 0..1, `lost` = jaka część pola zlewa się z atramentem.
 * Sumy narastające, bo układy pytają o tysiące prostokątów.
 */
export function quiet(scene, env) {
  try {
    const W = 96, H = Math.round((W * scene.h) / scene.w), c = document.createElement("canvas"); c.width = W; c.height = H; const x = c.getContext("2d", { willReadFrequently: true }); background(x, scene, W, H, false);
    const d = x.getImageData(0, 0, W, H).data, L = new Float32Array(W * H), R = new Float32Array(W * H); for (let i = 0; i < L.length; i++) { L[i] = (0.21 * d[i * 4] + 0.72 * d[i * 4 + 1] + 0.07 * d[i * 4 + 2]) / 255; R[i] = L[i] ** 2.2; }
    return fieldOf(L, R, W, H, lum);
  } catch { return null; }
}
export function fieldOf(L, R, W, H, lum) {
  const table = (f) => { const t = new Float64Array((W + 1) * (H + 1)); for (let j = 0; j < H; j++) { let row = 0; for (let i = 0; i < W; i++) { row += f(j * W + i, i, j); t[(j + 1) * (W + 1) + i + 1] = t[j * (W + 1) + i + 1] + row; } } return (a, b, p, q) => t[q * (W + 1) + p] - t[b * (W + 1) + p] - t[q * (W + 1) + a] + t[b * (W + 1) + a]; };
  const edge = table((n, i, j) => (i ? Math.abs(L[n] - L[n - 1]) : 0) + (j ? Math.abs(L[n] - L[n - W]) : 0)), one = table((n) => L[n]), two = table((n) => L[n] * L[n]), inks = new Map();
  const cut = (x0, y0, x1, y1) => { const a = Math.max(0, Math.min(W - 1, Math.floor(x0 * W))), b = Math.max(0, Math.min(H - 1, Math.floor(y0 * H))); return [a, b, Math.max(a + 1, Math.min(W, Math.ceil(x1 * W))), Math.max(b + 1, Math.min(H, Math.ceil(y1 * H)))]; };
  const noise = (...r) => { const [a, b, p, q] = cut(...r), n = (p - a) * (q - b), m = one(a, b, p, q) / n; return Math.min(1, (edge(a, b, p, q) / n) * 7 + Math.sqrt(Math.max(0, two(a, b, p, q) / n - m * m)) * 1.6); };
  const lost = (x0, y0, x1, y1, ink) => { if (!ink) return 0; let t = inks.get(ink); if (!t) { const k = lum(ink), con = (v) => (Math.max(v, k) + 0.05) / (Math.min(v, k) + 0.05), typical = con([...R].sort((a, b) => a - b)[R.length >> 1]), need = Math.min(2.6, typical * 0.72); t = table((n) => (con(R[n]) < need ? 1 : 0)); inks.set(ink, t); } const [a, b, p, q] = cut(x0, y0, x1, y1); return t(a, b, p, q) / ((p - a) * (q - b)); };
  /** Mapa dla AI: cyfry 0-9 w równych polach. */
  const map = (cols, rows) => Array.from({ length: rows }, (_, j) => Array.from({ length: cols }, (_, i) => Math.min(9, Math.round(noise(i / cols, j / rows, (i + 1) / cols, (j + 1) / rows) * 14))).join(""));
  return Object.assign((...r) => noise(...r), { noise, lost, map });
}
export function drawScene(ctx, scene, env, W, H, keep = true) { background(ctx, scene, W, H, keep); return drawElements(ctx, scene, env, W / scene.w); }
