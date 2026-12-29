/*
 * Tła certyfikatów rysowane w locie (Canvas 2D), nie pliki.
 * Dzięki temu są ostre w każdym formacie i przyjmują barwy okręgu.
 *
 * Każde tło to funkcja (ctx, W, H, o): W/H w pikselach, u = 1% krótszego boku,
 * o = { paper, gold, c1, c2, rnd }. Środek kartki zostaje spokojny - tam stoi treść.
 */

const TAU = Math.PI * 2;

// ── barwy ──────────────────────────────────────────────────────────────────
export function rgb(hex) {
  const h = String(hex || "#000000").replace("#", "");
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) || 0);
}
export const hex = (c) => "#" + c.map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, "0")).join("").toUpperCase();
export const mix = (a, b, t) => { const x = rgb(a), y = rgb(b); return hex(x.map((v, i) => v + (y[i] - v) * t)); };
export const alpha = (c, a) => `rgba(${rgb(c).join(",")},${a})`;
export function lum(c) {
  const [r, g, b] = rgb(c).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** Folia: przejście metaliczne wyprowadzone z jednego koloru (złoto, srebro, barwa okręgu). */
export function foil(ctx, x, y, w, h, color, angle = -0.5, shine = 1) {
  const cx = x + w / 2, cy = y + h / 2, r = (Math.abs(w * Math.cos(angle)) + Math.abs(h * Math.sin(angle))) / 2 || 1;
  const g = ctx.createLinearGradient(cx - Math.cos(angle) * r, cy - Math.sin(angle) * r, cx + Math.cos(angle) * r, cy + Math.sin(angle) * r);
  const dark = mix(color, "#2A1600", 0.34), light = mix(color, "#FFF6D8", 0.62 * shine), mid = color;
  [[0, mid], [0.12, light], [0.24, mid], [0.38, dark], [0.52, mid], [0.63, mix(light, "#FFFFFF", 0.35 * shine)], [0.74, mid], [0.88, dark], [1, mid]]
    .forEach(([s, c]) => g.addColorStop(s, c));
  return g;
}

export function rng(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

function canvas(w, h) { const c = document.createElement("canvas"); c.width = Math.max(1, Math.round(w)); c.height = Math.max(1, Math.round(h)); return c; }

let grainTile = null;
function grain() {
  if (grainTile) return grainTile;
  const n = 320, c = canvas(n, n), x = c.getContext("2d"), r = rng(7), d = x.createImageData(n, n);
  for (let i = 0; i < d.data.length; i += 4) { const v = r() < 0.5 ? 0 : 255; d.data[i] = d.data[i + 1] = d.data[i + 2] = v; d.data[i + 3] = 6 + r() * 8; }
  x.putImageData(d, 0, 0);
  // Włókna papieru: krótkie, ledwo widoczne kreski.
  for (let i = 0; i < 90; i++) {
    const a = r() * TAU, px = r() * n, py = r() * n, l = 4 + r() * 12;
    x.strokeStyle = r() < 0.5 ? "rgba(90,60,20,.07)" : "rgba(255,255,255,.18)"; x.lineWidth = 0.6;
    x.beginPath(); x.moveTo(px, py); x.quadraticCurveTo(px + Math.cos(a) * l * 0.5 + 2, py + Math.sin(a) * l * 0.5, px + Math.cos(a) * l, py + Math.sin(a) * l); x.stroke();
  }
  return (grainTile = c);
}

function paper(ctx, W, H, color, depth = 1) {
  ctx.fillStyle = color; ctx.fillRect(0, 0, W, H);
  const dark = lum(color) < 0.2;
  let g = ctx.createRadialGradient(W * 0.42, H * 0.34, 0, W * 0.5, H * 0.5, Math.hypot(W, H) * 0.62);
  g.addColorStop(0, dark ? alpha(mix(color, "#FFFFFF", 0.3), 0.5) : "rgba(255,255,255,.6)");
  g.addColorStop(0.6, "rgba(255,255,255,0)");
  g.addColorStop(1, dark ? "rgba(0,0,0,.45)" : alpha(mix(color, "#7A5A24", 0.7), 0.13 * depth));
  ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
}
function finish(ctx, W, H, u, strength = 1) {
  ctx.save(); ctx.globalAlpha = 0.75 * strength; const k = u / 7;
  ctx.scale(k, k); ctx.fillStyle = ctx.createPattern(grain(), "repeat"); ctx.fillRect(0, 0, W / k, H / k); ctx.restore();
}

function relief(ctx, u, fill, path, lift = 1, tint = "#4A3008") {
  ctx.save(); ctx.shadowColor = alpha(tint, 0.34); ctx.shadowBlur = 2.6 * u * lift; ctx.shadowOffsetX = 0.3 * u * lift; ctx.shadowOffsetY = 0.9 * u * lift;
  ctx.fillStyle = fill; ctx.beginPath(); path(ctx); ctx.fill(); ctx.restore();
}
function edge(ctx, W, H, u, color, width, path, angle) {
  ctx.save(); ctx.strokeStyle = foil(ctx, 0, 0, W, H, color, angle); ctx.lineWidth = width * u; ctx.lineJoin = "round"; ctx.lineCap = "round"; ctx.beginPath(); path(ctx); ctx.stroke(); ctx.restore();
}
const inset = (W, H, d) => (c) => c.rect(d, d, W - 2 * d, H - 2 * d);

// ── piłka: krawędzie dwudziestościanu ściętego rzutowane na kulę ────────────
const BALL = (() => {
  const p = (1 + Math.sqrt(5)) / 2, v = [];
  for (const s of [1, -1]) for (const t of [1, -1]) v.push([0, s, t * p], [s, t * p, 0], [t * p, 0, s]);
  const L = 2, near = (a, b) => Math.abs(Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]) - L) < 0.01;
  const edges = [], cut = (a, b) => a.map((x, i) => (2 * x + b[i]) / 3);
  for (let i = 0; i < 12; i++) for (let j = i + 1; j < 12; j++) if (near(v[i], v[j])) edges.push([cut(v[i], v[j]), cut(v[j], v[i])]);
  const pent = v.map((a) => {
    const c = v.filter((b) => near(a, b)).map((b) => cut(a, b)), n = a, ref = c[0].map((x, i) => x - n[i]);
    const cross = (q, w) => [q[1] * w[2] - q[2] * w[1], q[2] * w[0] - q[0] * w[2], q[0] * w[1] - q[1] * w[0]], dot = (q, w) => q[0] * w[0] + q[1] * w[1] + q[2] * w[2];
    const side = cross(n, ref);
    return c.map((k) => { const d = k.map((x, i) => x - n[i]); return [Math.atan2(dot(d, side) / Math.hypot(...side), dot(d, ref) / Math.hypot(...ref)), k]; }).sort((q, w) => q[0] - w[0]).map((q) => q[1]);
  });
  pent.forEach((q) => q.forEach((k, i) => edges.push([k, q[(i + 1) % q.length]])));
  return { edges, pent };
})();

export function ball(ctx, cx, cy, r, { line, fill, panel, width = 0.02, tilt = [0.5, 0.35, 0.2], shade = true }) {
  const [a, b, c] = tilt, rot = ([x, y, z]) => {
    let t = y * Math.cos(a) - z * Math.sin(a); z = y * Math.sin(a) + z * Math.cos(a); y = t;
    t = x * Math.cos(b) + z * Math.sin(b); z = -x * Math.sin(b) + z * Math.cos(b); x = t;
    t = x * Math.cos(c) - y * Math.sin(c); y = x * Math.sin(c) + y * Math.cos(c); x = t;
    const n = Math.hypot(x, y, z); return [x / n, y / n, z / n];
  };
  const arc = (p, q, n = 8) => { const out = []; for (let i = 0; i <= n; i++) { const t = i / n, m = p.map((x, k) => x + (q[k] - x) * t), l = Math.hypot(...m); out.push(m.map((x) => x / l)); } return out; };
  ctx.save();
  ctx.beginPath(); ctx.arc(cx, cy, r, 0, TAU); ctx.closePath();
  if (fill) { ctx.fillStyle = fill; ctx.fill(); }
  ctx.save(); ctx.clip();
  if (panel) BALL.pent.forEach((q) => {
    const pts = q.map(rot); if (pts.reduce((s, k) => s + k[2], 0) < 0.4) return;
    ctx.beginPath(); pts.forEach((k, i) => arc(k, pts[(i + 1) % pts.length]).forEach((m, j) => (i || j ? ctx.lineTo : ctx.moveTo).call(ctx, cx + m[0] * r, cy + m[1] * r)));
    ctx.fillStyle = panel; ctx.fill();
  });
  if (shade) {
    const g = ctx.createRadialGradient(cx - r * 0.35, cy - r * 0.42, r * 0.05, cx, cy, r * 1.05);
    g.addColorStop(0, "rgba(255,255,255,.55)"); g.addColorStop(0.45, "rgba(255,255,255,0)"); g.addColorStop(1, "rgba(50,28,4,.42)");
    ctx.fillStyle = g; ctx.fillRect(cx - r, cy - r, 2 * r, 2 * r);
  }
  ctx.restore();
  ctx.strokeStyle = line; ctx.lineCap = "round"; ctx.lineWidth = r * width;
  BALL.edges.forEach(([p, q]) => {
    let pen = false; ctx.beginPath();
    arc(rot(p), rot(q), 10).forEach((m) => { if (m[2] < 0.02) { pen = false; return; } ctx[pen ? "lineTo" : "moveTo"](cx + m[0] * r, cy + m[1] * r); pen = true; }); ctx.stroke();
  });
  ctx.lineWidth = r * width * 1.5; ctx.beginPath(); ctx.arc(cx, cy, r, 0, TAU); ctx.stroke();
  ctx.restore();
}

// ── tła ────────────────────────────────────────────────────────────────────

function luki(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p);
  const corner = (cx, cy, k, colors, flip) => {
    colors.forEach(([r, fill], i) => {
      const path = (c) => c.arc(cx, cy, r * k * u, 0, TAU);
      relief(ctx, u, fill, path, 0.9 + i * 0.15);
      edge(ctx, W, H, u, gold, i === colors.length - 1 ? 0.55 : 0.28, path, flip ? 0.6 : -0.6);
    });
    // Linia dziewięciu metrów: przerywana, dalej od rogu.
    ctx.save(); ctx.setLineDash([1.7 * u, 1.5 * u]); edge(ctx, W, H, u, gold, 0.3, (c) => c.arc(cx, cy, colors[0][0] * k * u + 5.5 * u, 0, TAU)); ctx.restore();
  };
  const s = (t) => mix(p, "#E3CFA2", t);
  corner(W + 6 * u, H + 10 * u, 0.76, [[62, s(0.22)], [51, s(0.5)], [41, mix(p, c2, 0.18)], [32, c2], [22, c1]]);
  corner(-8 * u, -12 * u, 0.8, [[56, s(0.22)], [45, s(0.5)], [35, c1], [25, c2]], true);
  finish(ctx, W, H, u);
}

function gilosz(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p, 0.7);
  // Rozeta w środku: znak wodny.
  ctx.save(); ctx.translate(W / 2, H / 2); ctx.lineWidth = 0.1 * u;
  for (let k = 0; k < 26; k++) {
    ctx.strokeStyle = alpha(k % 2 ? gold : c1, 0.12); ctx.beginPath();
    for (let i = 0; i <= 720; i++) { const t = (i / 720) * TAU, r = u * (20 + 7 * Math.sin(9 * t + (k / 26) * TAU) + 3.4 * Math.cos(18 * t - (k / 26) * TAU)); ctx[i ? "lineTo" : "moveTo"](Math.cos(t) * r, Math.sin(t) * r); }
    ctx.stroke();
  }
  ctx.restore();
  // Obwód zaokrąglonej ramki: punkt i normalna dla drogi s.
  const d = 6.2 * u, R = 7 * u, w = W - 2 * d, h = H - 2 * d, sx = w - 2 * R, sy = h - 2 * R, q = (Math.PI / 2) * R, total = 2 * (sx + sy) + 4 * q;
  const at = (s) => {
    const seg = [[sx, (t) => [d + R + t, d, 0, -1]], [q, (t) => cor(d + R + sx, d + R, -Math.PI / 2 + t / R)], [sy, (t) => [d + w, d + R + t, 1, 0]], [q, (t) => cor(d + w - R, d + R + sy, t / R)],
      [sx, (t) => [d + R + sx - t, d + h, 0, 1]], [q, (t) => cor(d + R, d + h - R, Math.PI / 2 + t / R)], [sy, (t) => [d, d + R + sy - t, -1, 0]], [q, (t) => cor(d + R, d + R, Math.PI + t / R)]];
    for (const [l, f] of seg) { if (s <= l) return f(s); s -= l; } return seg[0][1](0);
  };
  const cor = (cx, cy, a) => [cx + R * Math.cos(a), cy + R * Math.sin(a), Math.cos(a), Math.sin(a)];
  const waves = Math.round(total / (5.2 * u)), steps = waves * 26;
  const strand = (amp, phase, mult, color, width, a) => {
    ctx.strokeStyle = color; ctx.globalAlpha = a; ctx.lineWidth = width * u; ctx.beginPath();
    for (let i = 0; i <= steps; i++) { const t = i / steps, [x, y, nx, ny] = at(t * total * 0.99999), f = amp * u * Math.sin(t * TAU * waves * mult + phase) ; ctx[i ? "lineTo" : "moveTo"](x + nx * f, y + ny * f); }
    ctx.stroke(); ctx.globalAlpha = 1;
  };
  const g = foil(ctx, 0, 0, W, H, gold, -0.6);
  for (let k = 0; k < 12; k++) strand(2.1 - k * 0.05, (k * TAU) / 12, 1, k % 3 === 0 ? c1 : g, 0.1, 0.8);
  for (let k = 0; k < 6; k++) strand(1.15, (k * TAU) / 6, 2, k % 2 ? c2 : g, 0.09, 0.7);
  const rr = (e) => (c) => c.roundRect(d + e, d + e, w - 2 * e, h - 2 * e, Math.max(0, R - e));
  edge(ctx, W, H, u, gold, 0.5, rr(-3 * u)); edge(ctx, W, H, u, gold, 0.18, rr(-3.9 * u)); edge(ctx, W, H, u, gold, 0.35, rr(3 * u)); edge(ctx, W, H, u, gold, 0.12, rr(3.8 * u));
  // Rozetki w narożach.
  [[d + R * 0.3, d + R * 0.3], [W - d - R * 0.3, d + R * 0.3], [d + R * 0.3, H - d - R * 0.3], [W - d - R * 0.3, H - d - R * 0.3]].forEach(([x, y]) => {
    relief(ctx, u, p, (c) => c.arc(x, y, 5.6 * u, 0, TAU), 0.5);
    for (let k = 0; k < 10; k++) { ctx.strokeStyle = k % 3 ? g : c1; ctx.lineWidth = 0.1 * u; ctx.beginPath(); for (let i = 0; i <= 240; i++) { const t = (i / 240) * TAU, r = u * (3.1 + 1.5 * Math.sin(8 * t + (k * TAU) / 10)); ctx[i ? "lineTo" : "moveTo"](x + Math.cos(t) * r, y + Math.sin(t) * r); } ctx.stroke(); }
    edge(ctx, W, H, u, gold, 0.35, (c) => c.arc(x, y, 5.1 * u, 0, TAU));
    ctx.fillStyle = c1; ctx.beginPath(); ctx.arc(x, y, 1.1 * u, 0, TAU); ctx.fill();
  });
  finish(ctx, W, H, u);
}

function lot(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p);
  const bx = W - 17 * u, by = 18 * u, r = 11.5 * u;
  const n = 54;
  for (let k = 0; k < n; k++) {
    const t = k / (n - 1), spread = (t - 0.5) * 2;
    ctx.strokeStyle = k % 9 === 0 ? foil(ctx, 0, 0, W, H, gold, -0.4) : alpha(k % 2 ? gold : t < 0.5 ? c1 : c2, 0.34);
    ctx.lineWidth = (k % 9 === 0 ? 0.3 : 0.11) * u; ctx.beginPath();
    ctx.moveTo(-4 * u, H * 0.72 + t * H * 0.42);
    ctx.bezierCurveTo(W * 0.34, H * (1.16 + spread * 0.05), W * (0.86 + spread * 0.13), H * (0.98 + spread * 0.12), bx + spread * r * 0.9, by + Math.sqrt(Math.max(0, 1 - (spread * 0.9) ** 2)) * r);
    ctx.stroke();
  }
  relief(ctx, u, p, (c) => c.arc(bx, by, r, 0, TAU), 1.8);
  ball(ctx, bx, by, r, { fill: c2, panel: mix(c2, "#FFFFFF", 0.16), line: foil(ctx, bx - r, by - r, 2 * r, 2 * r, gold), width: 0.032 });
  ctx.save(); ctx.setLineDash([1.6 * u, 1.4 * u]); edge(ctx, W, H, u, gold, 0.28, (c) => c.arc(bx, by, r + 4 * u, 0, TAU)); ctx.restore();
  edge(ctx, W, H, u, gold, 0.12, (c) => c.arc(bx, by, r + 7 * u, 0, TAU));
  finish(ctx, W, H, u);
}

function siatka(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p);
  const bx = W * 0.87, by = H * 0.8, r = 12 * u, push = 26 * u;
  const layer = canvas(W, H), x = layer.getContext("2d");
  const warp = (px, py) => { const dx = px - bx, dy = py - by, d = Math.hypot(dx, dy), f = Math.exp(-((d / push) ** 2)) * 0.55; return [px - dx * f, py - dy * f]; };
  x.strokeStyle = foil(x, 0, 0, W, H, gold, -0.4); x.lineJoin = "round";
  const step = 5.6 * u, D = W + H;
  for (const dir of [1, -1]) for (let s = -D; s < D; s += step) {
    x.lineWidth = 0.24 * u; x.beginPath(); let pen = false;
    for (let t = 0; t <= D; t += 1.6 * u) { const px = dir > 0 ? s + t : W - s - t, py = t; if (px < -step || px > W + step || py > H + step) { pen = false; continue; } const [a, b] = warp(px, py); x[pen ? "lineTo" : "moveTo"](a, b); pen = true; }
    x.stroke();
  }
  // Siatka gaśnie ku środkowi kartki - tam stoi treść.
  x.globalCompositeOperation = "destination-in";
  const g = x.createRadialGradient(bx, by, r, bx, by, Math.max(W, H) * 0.62); g.addColorStop(0, "rgba(0,0,0,.95)"); g.addColorStop(0.3, "rgba(0,0,0,.6)"); g.addColorStop(0.62, "rgba(0,0,0,.1)"); g.addColorStop(1, "rgba(0,0,0,.05)");
  x.fillStyle = g; x.fillRect(0, 0, W, H); ctx.drawImage(layer, 0, 0);
  const bar = 2.6 * u; // słupek i poprzeczka: pasy w barwach
  for (let i = 0, y = 0; y < H; i++, y += 7 * u) { ctx.fillStyle = i % 2 ? mix(p, "#FFFFFF", 0.6) : c1; ctx.fillRect(0, y, bar, 7 * u); }
  for (let i = 0, a = 0; a < W; i++, a += 7 * u) { ctx.fillStyle = i % 2 ? mix(p, "#FFFFFF", 0.6) : c1; ctx.fillRect(a, 0, 7 * u, bar); }
  edge(ctx, W, H, u, gold, 0.3, (c) => { c.moveTo(bar, H); c.lineTo(bar, bar); c.lineTo(W, bar); });
  relief(ctx, u, p, (c) => c.arc(bx, by, r, 0, TAU), 2);
  ball(ctx, bx, by, r, { fill: c1, panel: mix(c1, "#FFFFFF", 0.22), line: foil(ctx, bx - r, by - r, 2 * r, 2 * r, gold), width: 0.032, tilt: [0.1, 0.9, 0.4] });
  finish(ctx, W, H, u);
}

function wstegi(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p);
  const ribbon = (y0, amp, thick, ph, fill, up, lift) => {
    const top = (c) => { for (let i = 0; i <= 60; i++) { const t = i / 60, y = y0 + amp * Math.sin(t * Math.PI * 1.35 + ph) - thick * Math.sin(t * Math.PI) * 0.35; c[i ? "lineTo" : "moveTo"](t * W, y); } };
    relief(ctx, u, fill, (c) => { top(c); c.lineTo(W + 9 * u, up ? -9 * u : H + 9 * u); c.lineTo(-9 * u, up ? -9 * u : H + 9 * u); c.closePath(); }, lift);
    edge(ctx, W, H, u, gold, 0.34, top);
  };
  const shine = (c) => { const g = ctx.createLinearGradient(0, 0, W, 0); [[0, mix(c, "#000000", 0.16)], [0.3, mix(c, "#FFFFFF", 0.14)], [0.55, c], [0.8, mix(c, "#FFFFFF", 0.1)], [1, mix(c, "#000000", 0.2)]].forEach(([s, k]) => g.addColorStop(s, k)); return g; };
  ribbon(H - 9 * u, 7 * u, 10 * u, 2.5, mix(p, "#E3CFA2", 0.35), false, 0.8);
  ribbon(H - 5 * u, 7 * u, 9 * u, 2.9, shine(c2), false, 1);
  ribbon(H - 1.2 * u, 6 * u, 7 * u, 3.3, mix(p, "#FFFFFF", 0.5), false, 1);
  ribbon(H + 1 * u, 5.5 * u, 7 * u, 3.5, shine(c1), false, 1.1);
  ribbon(8 * u, 5 * u, -6 * u, 0.2, mix(p, "#E3CFA2", 0.35), true, 0.8);
  ribbon(4.5 * u, 4.6 * u, -6 * u, -0.1, shine(c1), true, 1);
  ribbon(1.4 * u, 4 * u, -5 * u, -0.3, shine(c2), true, 1);
  finish(ctx, W, H, u);
}

function deco(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p, 0.7);
  const fan = 23 * u, d = 4.4 * u;
  [[0, 0, 0], [W, 0, 1], [W, H, 2], [0, H, 3]].forEach(([x, y, q]) => {
    ctx.save(); ctx.translate(x, y); ctx.rotate((q * Math.PI) / 2); ctx.translate(d, d);
    const g = foil(ctx, 0, 0, fan, fan, gold, 0.8);
    [[1, c1], [0.78, mix(p, "#FFFFFF", 0.4)], [0.66, c2], [0.44, mix(p, "#FFFFFF", 0.4)]].forEach(([k, f]) => {
      relief(ctx, u, f, (c) => { c.moveTo(0, 0); c.arc(0, 0, fan * k, 0, Math.PI / 2); c.closePath(); }, 0.45);
      ctx.strokeStyle = g; ctx.lineWidth = 0.4 * u; ctx.beginPath(); ctx.arc(0, 0, fan * k, 0, Math.PI / 2); ctx.stroke();
    });
    ctx.lineWidth = 0.2 * u; for (let i = 1; i < 12; i++) { const a = (i / 12) * (Math.PI / 2); ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(Math.cos(a) * fan, Math.sin(a) * fan); ctx.stroke(); }
    ctx.fillStyle = g; ctx.beginPath(); ctx.moveTo(0, 0); ctx.arc(0, 0, fan * 0.2, 0, Math.PI / 2); ctx.closePath(); ctx.fill();
    ctx.restore();
  });
  edge(ctx, W, H, u, gold, 0.9, inset(W, H, d)); edge(ctx, W, H, u, gold, 0.22, inset(W, H, d - 1.5 * u));
  const a = d + 2.2 * u, k = d + fan + 3 * u;
  edge(ctx, W, H, u, gold, 0.26, (c) => { c.moveTo(k, a); c.lineTo(W - k, a); c.moveTo(k, H - a); c.lineTo(W - k, H - a); c.moveTo(a, k); c.lineTo(a, H - k); c.moveTo(W - a, k); c.lineTo(W - a, H - k); });
  finish(ctx, W, H, u);
}

function noc(ctx, W, H, o) {
  const { u, gold, c1, c2, rnd } = o; const base = o.paper; paper(ctx, W, H, base);
  const glow = (x, y, r, c, a) => { const g = ctx.createRadialGradient(x, y, 0, x, y, r); g.addColorStop(0, alpha(c, a)); g.addColorStop(1, alpha(c, 0)); ctx.fillStyle = g; ctx.fillRect(0, 0, W, H); };
  glow(W * 0.12, H * 1.02, 70 * u, c2, 0.5); glow(W * 0.95, -4 * u, 62 * u, c1, 0.3); glow(W * 0.9, H, 60 * u, gold, 0.2);
  for (let k = 0; k < 8; k++) { ctx.globalAlpha = 0.9 - k * 0.1; edge(ctx, W, H, u, gold, 0.5 - k * 0.045, (c) => c.arc(W * 0.5, H + 88 * u, (103 + k * k * 0.3 + k) * u, 0, TAU), 0.1); } ctx.globalAlpha = 1;
  for (let i = 0; i < 520; i++) {
    const e = rnd(), side = rnd() < 0.5, x = rnd() * W, y = side ? H - e * e * 46 * u : e * e * 30 * u, r = (0.07 + rnd() ** 5 * 0.95) * u, a = 0.18 + rnd() * 0.7;
    if (r > 0.4 * u) { const g = ctx.createRadialGradient(x, y, 0, x, y, r * 2.4); g.addColorStop(0, alpha(mix(gold, "#FFFFFF", 0.5), a * 0.55)); g.addColorStop(0.5, alpha(gold, a * 0.3)); g.addColorStop(1, alpha(gold, 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r * 2.4, 0, TAU); ctx.fill(); }
    else { ctx.fillStyle = alpha(mix(gold, "#FFFFFF", rnd() * 0.6), a); ctx.beginPath(); ctx.arc(x, y, r, 0, TAU); ctx.fill(); }
  }
  edge(ctx, W, H, u, gold, 0.45, inset(W, H, 4 * u)); edge(ctx, W, H, u, gold, 0.14, inset(W, H, 5.2 * u));
  finish(ctx, W, H, u, 0.5);
}

function parkiet(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2, rnd } = o; paper(ctx, W, H, p);
  const ph = 5 * u;
  for (let y = 0, r = 0; y < H; y += ph, r++) for (let x = -rnd() * 40 * u; x < W;) {
    const l = (28 + rnd() * 26) * u; ctx.fillStyle = alpha(mix("#D9B98A", "#B98A4E", rnd()), 0.05 + rnd() * 0.12); ctx.fillRect(x, y, l, ph);
    for (let k = 0; k < 4; k++) { ctx.strokeStyle = alpha("#8A5A22", 0.05); ctx.lineWidth = 0.08 * u; const yy = y + rnd() * ph; ctx.beginPath(); ctx.moveTo(x, yy); ctx.bezierCurveTo(x + l * 0.3, yy + rnd() * u, x + l * 0.6, yy - rnd() * u, x + l, yy); ctx.stroke(); }
    ctx.strokeStyle = alpha("#7A4E1C", 0.16); ctx.lineWidth = 0.09 * u; ctx.strokeRect(x, y, l, ph); x += l;
  }
  const g = ctx.createRadialGradient(W / 2, H / 2, 0, W / 2, H / 2, Math.hypot(W, H) * 0.48); g.addColorStop(0, alpha(mix(p, "#FFFFFF", 0.5), 0.9)); g.addColorStop(0.62, alpha(p, 0.66)); g.addColorStop(1, alpha(p, 0));
  // Boisko z góry: pola bramkowe przy krótszych bokach.
  const L = W > H, half = L ? H / 2 : W / 2, zone = (flip) => {
    ctx.save(); if (L) { if (flip) { ctx.translate(W, 0); ctx.scale(-1, 1); } } else { ctx.translate(0, flip ? H : 0); ctx.scale(1, flip ? -1 : 1); ctx.transform(0, 1, 1, 0, 0, 0); }
    const arc6 = (r) => (c) => { c.moveTo(-2 * u, half - r); c.arc(0, half - 6 * u, r - 6 * u, -Math.PI / 2, 0); c.arc(0, half + 6 * u, r - 6 * u, 0, Math.PI / 2); c.lineTo(-2 * u, half + r); };
    relief(ctx, u, flip ? c2 : c1, arc6(27 * u), 0.8); edge(ctx, W, H, u, "#FFFFFF", 0.9, arc6(27 * u)); edge(ctx, W, H, u, gold, 0.25, arc6(28 * u));
    ctx.setLineDash([2.6 * u, 2.2 * u]); edge(ctx, W, H, u, gold, 0.5, arc6(37 * u)); ctx.setLineDash([]); ctx.restore();
  };
  ctx.fillStyle = g; ctx.fillRect(0, 0, W, H); zone(false); zone(true);
  finish(ctx, W, H, u);
}

function marmur(ctx, W, H, o) {
  const { u, paper: p, gold, c1, rnd } = o; const n = 760, k = n / Math.max(W, H), w = Math.ceil(W * k), h = Math.ceil(H * k), c = canvas(w, h), x = c.getContext("2d"), d = x.createImageData(w, h);
  const G = 64, lat = Float32Array.from({ length: G * G }, rnd), sm = (t) => t * t * (3 - 2 * t);
  const noise = (a, b) => { const i = Math.floor(a), j = Math.floor(b), f = sm(a - i), g = sm(b - j), q = (m, l) => lat[(((l % G) + G) % G) * G + (((m % G) + G) % G)]; return (q(i, j) * (1 - f) + q(i + 1, j) * f) * (1 - g) + (q(i, j + 1) * (1 - f) + q(i + 1, j + 1) * f) * g; };
  const fbm = (a, b) => noise(a, b) * 0.5 + noise(a * 2.1, b * 2.1) * 0.25 + noise(a * 4.3, b * 4.3) * 0.14 + noise(a * 8.9, b * 8.9) * 0.08;
  const P = rgb(p), S = rgb(mix(p, "#9A8F86", 0.42)), D = rgb(mix(gold, "#5A3A08", 0.25)), L = rgb(mix(gold, "#FFF3C8", 0.5));
  for (let j = 0; j < h; j++) for (let i = 0; i < w; i++) {
    const a = (i / n) * 5, b = (j / n) * 5, q = fbm(a, b), v = fbm(a + 3.2 * q + 1.7, b + 3.2 * q + 9.2), e = Math.min(1, Math.hypot((i / w - 0.5) * 2, (j / h - 0.5) * 2) ** 3);
    const cloud = Math.min(1, Math.max(0, (v - 0.36) * 2.3)) * (0.25 + 0.75 * e), vein = Math.max(0, 1 - Math.abs(q - 0.47) * 95) * e, vein2 = Math.max(0, 1 - Math.abs(v - 0.52) * 60) * 0.35 * e, t = (j * w + i) * 4, shine = noise(a * 9, b * 9);
    for (let m = 0; m < 3; m++) { let z = P[m] + (S[m] - P[m]) * cloud; z += (S[m] * 0.8 - z) * vein2; d.data[t + m] = z + (D[m] + (L[m] - D[m]) * shine - z) * Math.min(1, vein * 1.5); } d.data[t + 3] = 255;
  }
  x.putImageData(d, 0, 0); ctx.imageSmoothingQuality = "high"; ctx.drawImage(c, 0, 0, W, H);
  edge(ctx, W, H, u, gold, 0.7, inset(W, H, 5 * u)); edge(ctx, W, H, u, c1, 0.25, inset(W, H, 6.6 * u));
  finish(ctx, W, H, u, 0.7);
}

function promienie(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p);
  const cx = W / 2, cy = H - 4 * u, R = Math.hypot(W, H), n = 44;
  for (let i = 0; i < n; i++) if (i % 2) { const a = Math.PI + (i / n) * Math.PI, b = Math.PI + ((i + 1) / n) * Math.PI; const g = ctx.createRadialGradient(cx, cy, 20 * u, cx, cy, R * 0.8); g.addColorStop(0, alpha(gold, 0.3)); g.addColorStop(0.4, alpha(gold, 0.09)); g.addColorStop(1, alpha(gold, 0.16)); ctx.fillStyle = g; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, a, b); ctx.closePath(); ctx.fill(); }
  const dome = (r) => (c) => c.arc(cx, H + 74 * u, r * u, 0, TAU);
  [[94, mix(p, "#E3CFA2", 0.45)], [90, c2], [85.5, mix(p, "#FFFFFF", 0.5)], [83.5, c1]].forEach(([r, f], i) => { relief(ctx, u, f, dome(r), 1); edge(ctx, W, H, u, gold, i % 2 ? 0.4 : 0.25, dome(r), 0); });
  edge(ctx, W, H, u, gold, 0.4, (c) => { const d = 4.5 * u; c.moveTo(d, H - 26 * u); c.lineTo(d, d); c.lineTo(W - d, d); c.lineTo(W - d, H - 26 * u); });
  edge(ctx, W, H, u, gold, 0.14, (c) => { const d = 5.8 * u; c.moveTo(d, H - 27 * u); c.lineTo(d, d); c.lineTo(W - d, d); c.lineTo(W - d, H - 27 * u); });
  finish(ctx, W, H, u);
}

function akwarela(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2, rnd } = o; paper(ctx, W, H, p, 0.6);
  const gauss = () => (rnd() + rnd() + rnd() - 1.5) / 1.5;
  const deform = (pts, k, times) => { for (let q = 0; q < times; q++) { const out = []; pts.forEach((a, i) => { const b = pts[(i + 1) % pts.length], l = Math.hypot(b[0] - a[0], b[1] - a[1]); out.push(a, [(a[0] + b[0]) / 2 + gauss() * l * k, (a[1] + b[1]) / 2 + gauss() * l * k]); }); pts = out; } return pts; };
  const blob = (x, y, r, color, layers = 46) => {
    const ring = (k) => deform(Array.from({ length: 9 }, (_, i) => [x + Math.cos((i / 9) * TAU) * r * k * (0.8 + rnd() * 0.4), y + Math.sin((i / 9) * TAU) * r * k * (0.8 + rnd() * 0.4)]), 0.4, 5);
    ctx.save();
    for (let i = 0; i < layers; i++) { const k = 0.35 + (i / layers) * 1.05; ctx.fillStyle = alpha(mix(color, "#FFFFFF", 0.12 + (i % 3) * 0.1), 0.045); ctx.beginPath(); ring(k).forEach((q, j) => ctx[j ? "lineTo" : "moveTo"](q[0], q[1])); ctx.closePath(); ctx.fill(); }
    // Zaciek: ciemniejsza krawędź, tak schnie farba.
    ctx.strokeStyle = alpha(color, 0.16); ctx.lineWidth = 0.16 * u; for (let i = 0; i < 2; i++) { ctx.beginPath(); ring(1.1 - i * 0.3).forEach((q, j) => ctx[j ? "lineTo" : "moveTo"](q[0], q[1])); ctx.closePath(); ctx.stroke(); }
    ctx.restore();
  };
  blob(W * 0.98, H * 0.98, 30 * u, c1); blob(W * 0.84, H * 1.06, 24 * u, c2); blob(W * 1.02, H * 0.72, 17 * u, gold);
  blob(W * 0.02, H * 0.02, 27 * u, c2); blob(W * 0.18, -H * 0.06, 21 * u, c1); blob(-W * 0.02, H * 0.28, 14 * u, gold);
  for (let i = 0; i < 150; i++) { const s = rnd() < 0.5, x = s ? W - rnd() ** 1.6 * 46 * u : rnd() ** 1.6 * 46 * u, y = s ? H - rnd() ** 1.6 * 34 * u : rnd() ** 1.6 * 34 * u; ctx.fillStyle = foil(ctx, x - u, y - u, 2 * u, 2 * u, gold); ctx.globalAlpha = 0.5 + rnd() * 0.5; ctx.beginPath(); ctx.arc(x, y, (0.07 + rnd() ** 4 * 0.42) * u, 0, TAU); ctx.fill(); } ctx.globalAlpha = 1;
  finish(ctx, W, H, u, 1.3);
}

function pas(ctx, W, H, o) {
  const { u, paper: p, gold, c1, c2 } = o; paper(ctx, W, H, p, 0.5);
  const cut = (k) => (c) => { c.moveTo(-9 * u, -9 * u); c.lineTo(k * u, -9 * u); c.lineTo((k - 13) * u, H + 9 * u); c.lineTo(-9 * u, H + 9 * u); c.closePath(); };
  [[25, mix(p, "#E3CFA2", 0.35)], [21.5, c2], [18.5, mix(p, "#FFFFFF", 0.5)], [16.8, c1]].forEach(([k, f]) => { relief(ctx, u, f, cut(k), 0.8); edge(ctx, W, H, u, gold, 0.26, cut(k)); });
  finish(ctx, W, H, u);
}

function czysty(ctx, W, H, o) { paper(ctx, W, H, o.paper, 0.6); finish(ctx, W, H, o.u); }

export const TLA = [
  { id: "luki", name: "Linia sześciu metrów", draw: luki },
  { id: "gilosz", name: "Gilosz", draw: gilosz },
  { id: "lot", name: "Lot piłki", draw: lot },
  { id: "siatka", name: "W siatce", draw: siatka },
  { id: "wstegi", name: "Wstęgi", draw: wstegi },
  { id: "deco", name: "Art déco", draw: deco },
  { id: "noc", name: "Gala", draw: noc, dark: true, paper: "#0E1A2E" },
  { id: "parkiet", name: "Parkiet", draw: parkiet },
  { id: "marmur", name: "Marmur", draw: marmur, paper: "#F7F4EF" },
  { id: "promienie", name: "Promienie", draw: promienie },
  { id: "akwarela", name: "Akwarela", draw: akwarela, paper: "#FBF8F1" },
  { id: "pas", name: "Ukos", draw: pas },
  { id: "czysty", name: "Sam papier", draw: czysty },
];
/** Gotowe grafiki: plik poziomy (-l) i pionowy (-p), miniatura z końcówką -m. Granat przechodzi w barwę projektu. */
export const GRAFIKI = [["linia", "Linia sześciu metrów"], ["gilosz", "Gilosz"], ["lot", "Lot piłki"], ["gala", "Gala"], ["deco", "Art déco"], ["wstegi", "Wstęgi"], ["siatka", "W siatce"], ["promienie", "Promienie"], ["ukos", "Nowoczesny ukos"], ["parkiet", "Parkiet"], ["marmur", "Marmur i złoto"], ["akwarela", "Akwarela"]].map(([img, name]) => ({ id: `g-${img}`, name, img, dark: img === "gala", draw: czysty }));
export const tlo = (id) => TLA.find((t) => t.id === id) || GRAFIKI.find((t) => t.id === id) || TLA[0];
export const grafikaUrl = (def, W, H, small) => new URL(`./tla/${def.img}-${W >= H ? "l" : "p"}${small ? "-m" : ""}.jpg`, import.meta.url).pathname;
/** Granat grafiki w barwie projektu: światło i cień zostają, złoto i papier nietknięte. */
export function tint(d, c, dark) {
  let t = rgb(c), L = (0.21 * t[0] + 0.72 * t[1] + 0.07 * t[2]) / 255; const top = dark ? 0.1 : 0.34;
  if (L > top) { t = t.map((v) => v * (top / L)); L = top; }
  const base = dark ? 0.035 : 0.13;
  for (let i = 0; i < d.length; i += 4) {
    const r = d[i], b = d[i + 2], w = Math.min(1, (b - r + 1) / 16); if (w <= 0) continue;
    const l = (0.21 * r + 0.72 * d[i + 1] + 0.07 * b) / 255, k = l < base ? 0.3 + (0.7 * l) / base : 1, q = l < base ? 0 : (l - base) / (1 - base);
    for (let j = 0; j < 3; j++) { const v = t[j] * k; d[i + j] += (v + (255 - v) * q - d[i + j]) * w; }
  }
}

/** Rysuje tło o danym wzorze na płótnie W×H px. */
export function drawPattern(ctx, W, H, { id, paper: p, gold, c1, c2, seed = 11 }) {
  const def = tlo(id); ctx.save(); ctx.beginPath(); ctx.rect(0, 0, W, H); ctx.clip();
  def.draw(ctx, W, H, { u: Math.min(W, H) / 100, paper: p || def.paper || "#FBF6EA", gold: gold || "#B8903F", c1: c1 || "#A8823A", c2: c2 || "#2B2118", rnd: rng(seed) });
  ctx.restore();
}
