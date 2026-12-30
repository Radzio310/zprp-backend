/* Klocki interfejsu: elementy, ikony, kontrolki, okna i dymki. */
export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v; else if (k === "style") el.style.cssText = v; else if (k.startsWith("on")) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k in el && k !== "list" && typeof v !== "string") el[k] = v; else if (k === "value") el.value = v; else el.setAttribute(k, v === true ? "" : v);
  }
  add(el, kids); return el;
}
function add(el, kids) { for (const k of kids.flat(9)) if (k !== null && k !== undefined && k !== false) el.append(k.nodeType ? k : document.createTextNode(k)); }

const P = {
  back: "M15 5l-7 7 7 7", next: "M9 5l7 7-7 7", undo: "M9 7H15a5 5 0 010 10H8M9 7l3.4-3.4M9 7l3.4 3.4", redo: "M15 7H9a5 5 0 000 10h7M15 7l-3.4-3.4M15 7l-3.4 3.4", more: "M5 12h.01M12 12h.01M19 12h.01",
  plus: "M12 5v14M5 12h14", close: "M6 6l12 12M18 6L6 18", trash: "M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12M10 11v5M14 11v5", copy: "M9 9h10v10H9zM15 9V5H5v10h4", lock: "M7 11h10v8H7zM9 11V8a3 3 0 016 0v3", unlock: "M7 11h10v8H7zM9 11V8a3 3 0 015.6-1.5",
  eye: "M3 12s3.5-6 9-6 9 6 9 6-3.5 6-9 6-9-6-9-6zM12 14.5a2.5 2.5 0 100-5 2.5 2.5 0 000 5z", off: "M4 4l16 16M9.5 6.4A9 9 0 0112 6c5.500 0 9 6 9 6a16 16 0 01-2.700 3.300M6.300 8.200A16 16 0 003 12s3.500 6 9 6c1.300 0 2.500-.3 3.600-.8", up: "M12 19V6M6 11l6-6 6 6", down: "M12 5v13M6 13l6 6 6-6",
  look: "M4 5h16v14H4zM4 10h16M10 10v9", bg: "M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15.500 9.500h.01", text: "M5 7V5h14v2M12 5v14M9 19h6", people: "M9 11a3 3 0 100-6 3 3 0 000 6zM3 19c.5-3.500 3-5 6-5s5.500 1.500 6 5M16 5.500a3 3 0 010 5.500M18 14.500c1.700.7 2.700 2.200 3 4.500", layers: "M12 4l9 5-9 5-9-5zM4 13.500l8 4.500 8-4.500", form: "M5 4h14v16H5zM8 9h8M8 13h8M8 17h4",
  save: "M12 4v11M7 11l5 5 5-5M5 20h14", brush: "M14 4l6 6-8 7-5-5zM7 12c-3 1-2 4-4 7 4 1 8 0 9-2", upload: "M12 16V5M7 10l5-5 5 5M5 19h14", check: "M5 12.500l4.500 4.500L19 7.500", warn: "M12 4l9 16H3zM12 10v4M12 17h.01", dice: "M5 5h14v14H5zM9 9h.01M15 9h.01M12 12h.01M9 15h.01M15 15h.01", fit: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  al: "M4 4v16M8 8h12M8 15h7", ac: "M12 4v16M6 8h12M8 15h8", ar: "M20 4v16M4 8h12M9 15h7", at: "M4 4h16M9 8v12M15 8v7", am: "M4 12h16M9 6v12M15 8v8", ab: "M4 20h16M9 4v12M15 9v7", tl: "M4 6h16M4 11h10M4 16h13", tc: "M4 6h16M7 11h10M5 16h14", tr: "M4 6h16M10 11h10M7 16h13", mic: "M12 4a3 3 0 00-3 3v4.500a3 3 0 006 0V7a3 3 0 00-3-3zM6 11.500a6 6 0 0012 0M12 17.500V20.500", spark: "M11 4l1.700 4.800L17.500 10.500l-4.800 1.700L11 17l-1.700-4.800L4.500 10.500l4.800-1.700zM18.500 15l.8 2.200 2.200.8-2.200.8-.8 2.200-.8-2.200-2.200-.8 2.200-.8z", star: "M12 4l2.400 5 5.600.8-4 3.900 1 5.500-5-2.600-5 2.600 1-5.500-4-3.900 5.600-.8z", edit: "M5 19l1-4L16.500 4.500l3 3L9 18z",
};
export const icon = (name, size = 20) => { const t = document.createElement("template"); t.innerHTML = `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="${name === "more" ? 3 : 1.8}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${P[name]}"/></svg>`; return t.content.firstChild; };

export const btn = (label, onClick, { kind = "", ico, disabled, ...o } = {}) => h("button", { type: "button", class: `btn ${kind}`, onClick, disabled, ...o }, ico && icon(ico, 18), label && h("span", null, label));
export const ibtn = (ico, label, onClick, o = {}) => h("button", { type: "button", "aria-label": label, "data-tip": label, ...o, class: `ib ${o.class || ""}`, onClick }, icon(ico));
export const chip = (label, on, onClick, o = {}) => h("button", { type: "button", ...o, class: `chip ${on ? "on" : ""} ${o.class || ""}`, "aria-pressed": String(Boolean(on)), onClick }, label);
export const section = (title, ...kids) => h("section", { class: "sec" }, title && h("h3", null, title), ...kids);

export function field(label, value, onInput, o = {}) {
  const el = o.area ? h("textarea", { rows: o.rows || 2, placeholder: o.ph }) : h("input", { type: o.type || "text", placeholder: o.ph, inputmode: o.mode, maxlength: o.max && String(o.max) });
  el.value = value ?? ""; el.addEventListener("input", () => onInput(el.value)); if (o.id) el.id = o.id; if (o.onDone) el.addEventListener("change", () => o.onDone(el.value));
  return h(o.wrap ? "div" : "label", { class: "fld" }, label && h("span", null, label), o.wrap ? o.wrap(el) : el, o.hint && h("small", null, o.hint));
}
/** Suwak z liczbą. `onChange(v, koniec)` */
export function slider(label, value, min, max, step, onChange, fmt = (v) => String(Math.round(v * 100) / 100)) {
  const out = h("output", null, fmt(value)), r = h("input", { type: "range", min: String(min), max: String(max), step: String(step), "aria-label": label }); r.value = value;
  const paint = () => r.style.setProperty("--p", `${((r.value - min) / (max - min)) * 100}%`); paint();
  r.addEventListener("input", () => { out.textContent = fmt(+r.value); paint(); onChange(+r.value); });
  return h("label", { class: "sld" }, h("span", null, label), out, r);
}
export function toggle(label, on, onChange, hint) {
  const b = h("button", { type: "button", role: "switch", "aria-checked": String(Boolean(on)), class: "tgl", onClick: () => { const v = b.getAttribute("aria-checked") !== "true"; b.setAttribute("aria-checked", String(v)); onChange(v); } }, h("span", null, label, hint && h("small", null, hint)), h("i"));
  return b;
}
export function segmented(items, value, onChange) { return h("div", { class: "seg", role: "group" }, items.map(([v, label, ico]) => h("button", { type: "button", class: v === value ? "on" : "", "aria-pressed": String(v === value), "aria-label": label, onClick: () => onChange(v) }, ico ? icon(ico, 19) : label))); }

export function toast(text, action) {
  const box = document.getElementById("toasts"), t = h("div", { class: "toast" }, h("span", null, text), action && h("button", { type: "button", onClick: () => { action.run(); t.remove(); } }, action.label));
  while (box.children.length > 1) box.firstChild.remove(); box.append(t); setTimeout(() => { t.classList.add("bye"); setTimeout(() => t.remove(), 260); }, action ? 6500 : 3200);
}

export const clearToasts = () => document.getElementById("toasts").replaceChildren();

const stack = [];
export const closeTop = () => { const d = stack[stack.length - 1]; if (d) d.close(); return Boolean(d); };
/** Pełnoekranowa warstwa na stosie okien: gest wstecz zamyka ją jak okno. `guard` może zamknięcie wstrzymać. */
export function layer(node, { guard, onClose } = {}) {
  const me = { close() { if (me.dead || (guard && !guard())) return; me.dead = true; stack.splice(stack.indexOf(me), 1); node.classList.add("bye"); setTimeout(() => node.remove(), 220); if (onClose) onClose(); } };
  clearToasts(); stack.push(me); document.getElementById("layer").append(node); return me;
}
/** Okno: na telefonie wyjeżdża z dołu, na komputerze stoi na środku. */
export function dialog(title, build, { wide, onClose } = {}) {
  const prev = document.activeElement, body = h("div", { class: "dlg-b" }), box = h("div", { class: `dlg ${wide ? "wide" : ""}`, role: "dialog", "aria-modal": "true", "aria-label": title }, h("header", null, h("h2", null, title), ibtn("close", "Zamknij", () => api.close(), { class: "round" })), body), veil = h("div", { class: "veil", onPointerdown: (e) => { if (e.target === veil) api.close(); } }, box);
  const api = { body, close() { if (api.dead) return; api.dead = true; stack.splice(stack.indexOf(api), 1); veil.classList.add("bye"); setTimeout(() => veil.remove(), 220); if (prev && prev.focus) prev.focus({ preventScroll: true }); if (onClose) onClose(); }, render() { body.replaceChildren(); add(body, [build(api)]); } };
  clearToasts(); stack.push(api); document.getElementById("layer").append(veil); api.render();
  const f = body.querySelector("input,textarea,button"); if (f && matchMedia("(pointer:fine)").matches) f.focus();
  return api;
}
export function confirmBox(title, text, yes, run, danger) { dialog(title, (d) => [h("p", { class: "lead" }, text), h("div", { class: "row end" }, btn("Anuluj", d.close), btn(yes, () => { d.close(); run(); }, { kind: danger ? "danger" : "main" }))]); }
export const debounce = (fn, ms) => { let t; const f = (...a) => { clearTimeout(t); t = setTimeout(() => { t = 0; fn(...a); }, ms); }; f.flush = () => { if (t) { clearTimeout(t); t = 0; fn(); } }; return f; };
export const plural = (n, one, few, many) => `${n} ${n === 1 ? one : n % 10 > 1 && n % 10 < 5 && (n % 100 < 12 || n % 100 > 14) ? few : many}`;
export { add };
