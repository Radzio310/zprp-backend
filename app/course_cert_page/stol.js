/*
 * Stół: kartka na płótnie, zaznaczanie, przeciąganie z prowadnicami, skala, obrót,
 * powiększanie dwoma palcami i kółkiem. Stan sceny należy do `ed` (app.js).
 */
import { h, icon } from "./ui.js";
import { drawScene } from "./rysuj.js";

const SNAP = 7, TAP = 4;
export function stage(ed) {
  const canvas = h("canvas"), ov = h("div", { class: "ov" }), pageEl = h("div", { class: "page" }, canvas, ov), root = h("div", { class: "stage", tabindex: "-1", "aria-label": "Podgląd certyfikatu" }, pageEl);
  const view = { fit: 1, zoom: 1, x: 0, y: 0 }, pointers = new Map();
  let heights = {}, act = null, guides = [], queued = false;
  const px = () => view.fit * view.zoom, H = (e) => (e.type === "text" ? heights[e.id] || e.h : e.h);

  function layout() {
    const r = root.getBoundingClientRect(); if (!r.width || !ed.scene) return;
    const m = r.width < 640 ? 14 : 44; view.fit = Math.min((r.width - 2 * m) / ed.scene.w, (r.height - 2 * m) / ed.scene.h); if (view.zoom === 1) view.x = view.y = 0; redraw();
  }
  const redraw = () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; draw(); }); } };
  /** Rysuje od razu: w przejściu między ekranami klatki przeglądarki stoją. */
  function flush() { layout(); draw(); }
  function draw() {
    const sc = ed.scene && ed.view(); if (!sc || !root.isConnected) return;
    const s = px(), dpr = Math.min(window.devicePixelRatio || 1, 2.5), cap = Math.min(1, 3400 / (Math.max(sc.w, sc.h) * s * dpr)), W = Math.max(1, Math.round(sc.w * s * dpr * cap)), Hh = Math.max(1, Math.round(sc.h * s * dpr * cap));
    if (canvas.width !== W || canvas.height !== Hh) { canvas.width = W; canvas.height = Hh; }
    pageEl.style.width = `${sc.w * s}px`; pageEl.style.height = `${sc.h * s}px`; pageEl.style.transform = `translate(-50%,-50%) translate(${view.x}px,${view.y}px)`;
    heights = drawScene(canvas.getContext("2d"), sc, ed.env(), W, Hh); overlay();
  }
  function box(list) {
    if (list.length === 1) { const e = list[0]; return { x: e.x, y: e.y, w: e.w, h: H(e), rot: e.rot || 0 }; }
    let a = 1e9, b = 1e9, c = -1e9, d = -1e9; for (const e of list) for (const [x, y] of corners(e)) { a = Math.min(a, x); b = Math.min(b, y); c = Math.max(c, x); d = Math.max(d, y); } return { x: a, y: b, w: c - a, h: d - b, rot: 0 };
  }
  function corners(e) { const hh = H(e), cx = e.x + e.w / 2, cy = e.y + hh / 2, a = ((e.rot || 0) * Math.PI) / 180, C = Math.cos(a), S = Math.sin(a); return [[-1, -1], [1, -1], [1, 1], [-1, 1]].map(([i, j]) => [cx + (i * e.w * C) / 2 - (j * hh * S) / 2, cy + (i * e.w * S) / 2 + (j * hh * C) / 2]); }
  function overlay() {
    const s = px(), sel = ed.selected(), kids = [];
    for (const g of guides) kids.push(h("i", { class: g.v !== undefined ? "gv" : "gh", style: g.v !== undefined ? `left:${g.v * s}px` : `top:${g.h * s}px` }));
    if (sel.length > 1) for (const e of sel) kids.push(h("i", { class: "thin", style: `left:${e.x * s}px;top:${e.y * s}px;width:${e.w * s}px;height:${H(e) * s}px;transform:rotate(${e.rot || 0}deg)` }));
    if (sel.length) {
      const b = box(sel), locked = sel.some((e) => e.locked), one = sel.length === 1 && sel[0], el = h("div", { class: `selbox ${locked ? "locked" : ""}`, style: `left:${b.x * s}px;top:${b.y * s}px;width:${b.w * s}px;height:${b.h * s}px;transform:rotate(${b.rot}deg)` });
      if (!locked && !(act && act.kind === "move" && act.moved)) {
        for (const c of ["nw", "ne", "se", "sw"]) el.append(h("b", { class: `hd ${c}`, "data-h": c }));
        if (one) { for (const c of one.type === "text" ? ["e", "w"] : one.type === "seal" ? [] : ["n", "e", "s", "w"]) if (b[c === "n" || c === "s" ? "w" : "h"] * s > 26) el.append(h("b", { class: `hd ${c}`, "data-h": c })); el.append(h("b", { class: "hd rot", "data-h": "rot" }, icon("redo", 14))); }
      }
      if (act && act.label) el.append(h("em", null, act.label)); kids.push(el);
    }
    if (act && act.kind === "marquee" && act.moved) { const { a, b } = act; kids.push(h("i", { class: "marq", style: `left:${Math.min(a[0], b[0]) * s}px;top:${Math.min(a[1], b[1]) * s}px;width:${Math.abs(a[0] - b[0]) * s}px;height:${Math.abs(a[1] - b[1]) * s}px` })); }
    ov.replaceChildren(...kids);
  }
  const mm = (e) => { const r = pageEl.getBoundingClientRect(); return [((e.clientX - r.left) / r.width) * ed.scene.w, ((e.clientY - r.top) / r.height) * ed.scene.h]; };
  function hit([x, y]) {
    const pad = 5 / px(), els = ed.scene.elements;
    for (let i = els.length - 1; i >= 0; i--) { const e = els[i]; if (e.hidden || e.locked) continue; const hh = H(e), cx = e.x + e.w / 2, cy = e.y + hh / 2, a = (-(e.rot || 0) * Math.PI) / 180, dx = x - cx, dy = y - cy, lx = dx * Math.cos(a) - dy * Math.sin(a), ly = dx * Math.sin(a) + dy * Math.cos(a); if (Math.abs(lx) <= e.w / 2 + pad && Math.abs(ly) <= Math.max(hh / 2, 1.5) + pad) return e; }
    return null;
  }
  function snapMove(b, skip) {
    const tol = SNAP / px(), sc = ed.scene, V = [0, sc.w / 2, sc.w, sc.w * 0.05, sc.w * 0.95], Hz = [0, sc.h / 2, sc.h, sc.h * 0.05, sc.h * 0.95];
    for (const e of sc.elements) if (!skip.has(e.id) && !e.hidden) { V.push(e.x, e.x + e.w / 2, e.x + e.w); Hz.push(e.y, e.y + H(e) / 2, e.y + H(e)); }
    const best = (pts, lines) => { let r = null; for (const p of pts) for (const l of lines) { const d = l - p; if (Math.abs(d) < tol && (!r || Math.abs(d) < Math.abs(r[0]) - 1e-6)) r = [d, l]; } return r; };
    const v = best([b.x + b.w / 2, b.x, b.x + b.w], V), hz = best([b.y + b.h / 2, b.y, b.y + b.h], Hz); guides = [...(v ? [{ v: v[1] }] : []), ...(hz ? [{ h: hz[1] }] : [])]; return [v ? v[0] : 0, hz ? hz[0] : 0];
  }

  function down(e) {
    if (e.button > 1) return; root.focus({ preventScroll: true }); pointers.set(e.pointerId, [e.clientX, e.clientY]); root.setPointerCapture(e.pointerId);
    if (pointers.size === 2) { if (act && act.moved) ed.revert(); const [p, q] = [...pointers.values()]; act = { kind: "pinch", d: Math.hypot(p[0] - q[0], p[1] - q[1]), m: [(p[0] + q[0]) / 2, (p[1] + q[1]) / 2], z: view.zoom, x: view.x, y: view.y, moved: true }; guides = []; return; }
    if (pointers.size > 2) return;
    const p = mm(e), start = { sx: e.clientX, sy: e.clientY, p }, hd = e.target.closest && e.target.closest("[data-h]");
    if (hd) { const sel = ed.selected(); act = { ...start, kind: hd.dataset.h === "rot" ? "rotate" : "size", dir: hd.dataset.h, b: box(sel), els: sel.map((x) => ({ ...x, _h: H(x) })) }; return; }
    if (e.button === 1 || e.altKey) { act = { ...start, kind: "pan", x: view.x, y: view.y }; return; }
    let el = hit(p); const inSel = ed.selected().find((x) => !x.locked && x === el);
    if (el) { if (e.shiftKey) { ed.select(ed.sel.has(el.id) ? [...ed.sel].filter((i) => i !== el.id) : [...ed.sel, el.id]); act = null; return; } if (!inSel) ed.select([el.id]); const sel = ed.selected().filter((x) => !x.locked); act = { ...start, kind: "move", b: box(sel), els: sel.map((x) => ({ ...x })), again: Boolean(inSel) }; }
    else act = { ...start, kind: e.pointerType === "mouse" ? "marquee" : "pan", x: view.x, y: view.y, a: p, b: p, empty: true };
  }
  function move(e) {
    if (!pointers.has(e.pointerId)) { root.style.cursor = e.pointerType === "mouse" && ed.scene && hit(mm(e)) ? "move" : ""; return; } pointers.set(e.pointerId, [e.clientX, e.clientY]); if (!act) return;
    if (act.kind === "pinch") { if (pointers.size < 2) return; const [p, q] = [...pointers.values()], d = Math.hypot(p[0] - q[0], p[1] - q[1]), m = [(p[0] + q[0]) / 2, (p[1] + q[1]) / 2]; zoomAt(act.z * (d / act.d), act.m, { z: act.z, x: act.x, y: act.y }, [m[0] - act.m[0], m[1] - act.m[1]]); return; }
    const dx = e.clientX - act.sx, dy = e.clientY - act.sy; if (!act.moved && Math.hypot(dx, dy) < TAP) return; act.moved = true; const p = mm(e), ddx = p[0] - act.p[0], ddy = p[1] - act.p[1];
    if (act.kind === "pan") { view.x = act.x + dx; view.y = act.y + dy; clampView(); redraw(); }
    else if (act.kind === "marquee") { act.b = p; overlay(); }
    else if (act.kind === "move") { let mx = ddx, my = ddy; if (e.shiftKey) Math.abs(mx) > Math.abs(my) ? (my = 0) : (mx = 0); const [a, b] = e.ctrlKey || e.metaKey ? ((guides = []), [0, 0]) : snapMove({ ...act.b, x: act.b.x + mx, y: act.b.y + my }, ed.sel); ed.patchMany(act.els.map((x) => [x.id, { x: x.x + mx + a, y: x.y + my + b }]), "drag"); }
    else if (act.kind === "rotate") { const b = act.b, cx = b.x + b.w / 2, cy = b.y + b.h / 2; let a = (Math.atan2(p[1] - cy, p[0] - cx) * 180) / Math.PI + 90; for (const q of [-180, -135, -90, -45, 0, 45, 90, 135, 180, 225, 270]) if (Math.abs(a - q) < 3.5) a = q; if (e.shiftKey) a = Math.round(a / 15) * 15; if (a > 180) a -= 360; act.label = `${Math.round(a)}°`; ed.patchMany([[act.els[0].id, { rot: Math.round(a * 10) / 10 }]], "drag"); }
    else if (act.kind === "size") resize(p, e);
  }
  function resize(p, ev) {
    const b = act.b, d = act.dir, one = act.els.length === 1 ? act.els[0] : null, a = (b.rot * Math.PI) / 180, C = Math.cos(a), S = Math.sin(a), sx = d.includes("e") ? 1 : d.includes("w") ? -1 : 0, sy = d.includes("s") ? 1 : d.includes("n") ? -1 : 0;
    const cx = b.x + b.w / 2, cy = b.y + b.h / 2, ax = cx - ((sx * b.w) / 2) * C + ((sy * b.h) / 2) * S, ay = cy - ((sx * b.w) / 2) * S - ((sy * b.h) / 2) * C; // punkt zaczepienia po drugiej stronie
    const rx = p[0] - ax, ry = p[1] - ay, lx = (rx * C + ry * S) * sx, ly = (-rx * S + ry * C) * sy, min = 3;
    let w = b.w, hh = b.h;
    if (sx && sy) { const free = ev.shiftKey && one && (one.type === "shape" || one.type === "image"); if (free) { w = Math.max(min, lx); hh = Math.max(min, ly); } else { const k = Math.max(min / b.w, min / Math.max(b.h, 1), (lx * b.w + ly * b.h) / (b.w * b.w + b.h * b.h)); w = b.w * k; hh = b.h * k; } } else if (sx) w = Math.max(min, lx); else hh = Math.max(1, ly);
    act.label = `${Math.round(w)} × ${Math.round(hh)} mm`;
    if (one) {
      const k = w / b.w, patch = { w }; let nh = hh;
      if (one.type === "text") { if (sx && sy) patch.size = Math.max(3, Math.round(one.size * k * 10) / 10); nh = sx && sy ? b.h * k : b.h; } else { patch.h = one.type === "sign" && !sy ? one.h : hh; nh = patch.h; if (one.type === "sign" && sx && sy) patch.size = one.size * k; if (one.radius && sx && sy) patch.radius = one.radius * k; }
      const ncx = ax + ((sx * w) / 2) * C - ((sy * nh) / 2) * S, ncy = ay + ((sx * w) / 2) * S + ((sy * nh) / 2) * C; patch.x = ncx - w / 2; patch.y = ncy - nh / 2; ed.patchMany([[one.id, patch]], "drag");
    } else { const k = w / b.w; ed.patchMany(act.els.map((x) => { const q = { x: ax + (x.x - ax) * k, y: ay + (x.y - ay) * k, w: x.w * k, h: x.h * k }; if (x.size) q.size = x.size * k; if (x.radius) q.radius = x.radius * k; return [x.id, q]; }), "drag"); }
  }
  let lastTap = 0;
  function up(e) {
    if (!pointers.delete(e.pointerId)) return; const a = act; if (a && a.kind === "pinch") { if (!pointers.size) act = null; return; } act = null; guides = [];
    if (!a) return;
    if (a.kind === "marquee" && a.moved) { const [x0, x1] = [a.a[0], a.b[0]].sort((p, q) => p - q), [y0, y1] = [a.a[1], a.b[1]].sort((p, q) => p - q); ed.select(ed.scene.elements.filter((x) => !x.hidden && !x.locked && x.x < x1 && x.x + x.w > x0 && x.y < y1 && x.y + H(x) > y0).map((x) => x.id)); }
    else if (a.empty && !a.moved) ed.select([]);
    else if (a.kind === "move" && !a.moved) { const now = Date.now(); if (now - lastTap < 380 || (a.again && e.pointerType !== "mouse")) ed.editText(); lastTap = now; }
    if (a.moved && a.kind !== "pan") ed.settle(); redraw();
  }
  function clampView() { const r = root.getBoundingClientRect(), s = px(), mx = Math.max(0, (ed.scene.w * s - r.width) / 2 + r.width * 0.35), my = Math.max(0, (ed.scene.h * s - r.height) / 2 + r.height * 0.35); view.x = Math.max(-mx, Math.min(mx, view.x)); view.y = Math.max(-my, Math.min(my, view.y)); }
  function zoomAt(z, at, from = { z: view.zoom, x: view.x, y: view.y }, shift = [0, 0]) {
    z = Math.max(1, Math.min(8, z)); const r = root.getBoundingClientRect(), ox = at[0] - r.left - r.width / 2, oy = at[1] - r.top - r.height / 2, k = z / from.z;
    view.zoom = z; view.x = ox - (ox - from.x) * k + shift[0]; view.y = oy - (oy - from.y) * k + shift[1]; if (z === 1) view.x = view.y = 0; clampView(); redraw(); ed.onZoom(z);
  }
  root.addEventListener("pointerdown", down); root.addEventListener("pointermove", move); root.addEventListener("pointerup", up); root.addEventListener("pointercancel", up);
  root.addEventListener("wheel", (e) => { e.preventDefault(); if (e.ctrlKey || e.metaKey || view.zoom === 1) { if (e.ctrlKey || e.metaKey) zoomAt(view.zoom * Math.exp(-e.deltaY * 0.008), [e.clientX, e.clientY]); } else { view.x -= e.deltaX; view.y -= e.deltaY; clampView(); redraw(); } }, { passive: false });
  new ResizeObserver(layout).observe(root);
  return { root, redraw, layout, flush, height: (e) => H(e), box, zoom: (k) => { const r = root.getBoundingClientRect(); zoomAt(k ? view.zoom * k : 1, [r.left + r.width / 2, r.top + r.height / 2]); }, busy: () => Boolean(act && act.moved) };
}
