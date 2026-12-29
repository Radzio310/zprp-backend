/* Zapis do pliku: PNG i wielostronicowy PDF (własny, bez biblioteki), wysyłka do aplikacji. */
import { drawScene } from "./rysuj.js";
import { format } from "./scena.js";

const enc = new TextEncoder();
const blobOf = (c, type, q) => new Promise((res, rej) => c.toBlob((b) => (b ? res(b) : rej(new Error("Za mało pamięci na taki plik. Spróbuj na komputerze."))), type, q));

/** Strona w pikselach: druk 300 dpi (A3 220), ekran w pełnej rozdzielczości. */
export function pixels(scene, phone) {
  const f = format(scene.format);
  if (f.px) return [f.px, Math.round((f.px * f.h) / f.w)];
  const dpi = Math.max(f.w, f.h) > 300 ? (phone ? 170 : 220) : phone ? 250 : 300; return [Math.round((f.w / 25.4) * dpi), Math.round((f.h / 25.4) * dpi)];
}
function page(scene, env, W, H, reuse) {
  const c = reuse || document.createElement("canvas"); if (c.width !== W || c.height !== H) { c.width = W; c.height = H; }
  const x = c.getContext("2d"); x.setTransform(1, 0, 0, 1, 0, 0); drawScene(x, scene, { ...env, preview: false }, W, H); return c;
}
export async function png(scene, env, phone) { const [W, H] = pixels(scene, phone); return blobOf(page(scene, env, W, H), "image/png"); }

export async function pdf(scene, envs, phone, onStep, title) {
  const [W, H] = pixels(scene, phone), k = 72 / 25.4, pw = (scene.w * k).toFixed(2), ph = (scene.h * k).toFixed(2), parts = [], at = []; let size = 0, canvas = null;
  const add = (p) => { const b = typeof p === "string" ? enc.encode(p) : p; parts.push(b); size += b.length; };
  const obj = (n, head, body) => { at[n] = size; add(`${n} 0 obj\n${head}`); if (body) { add("\nstream\n"); add(body); add("\nendstream"); } add("\nendobj\n"); };
  add("%PDF-1.4\n"); add(new Uint8Array([37, 226, 227, 207, 211, 10]));
  const n = envs.length, kids = envs.map((_, i) => `${4 + i * 3} 0 R`).join(" "), utf = "FEFF" + [...title].map((c) => { let o = ""; for (let i = 0; i < c.length; i++) o += c.charCodeAt(i).toString(16).padStart(4, "0"); return o; }).join("");
  obj(1, "<< /Type /Catalog /Pages 2 0 R >>"); obj(2, `<< /Type /Pages /Count ${n} /Kids [${kids}] >>`); obj(3, `<< /Title <${utf}> /Producer (BAZA) >>`);
  for (let i = 0; i < n; i++) {
    onStep(i, n); await new Promise((r) => setTimeout(r, 0));
    canvas = page(scene, envs[i], W, H, canvas);
    const jpg = new Uint8Array(await (await blobOf(canvas, "image/jpeg", 0.93)).arrayBuffer()), b = 4 + i * 3, draw = enc.encode(`q ${pw} 0 0 ${ph} 0 0 cm /I Do Q`);
    obj(b, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pw} ${ph}] /Resources << /XObject << /I ${b + 2} 0 R >> >> /Contents ${b + 1} 0 R >>`);
    obj(b + 1, `<< /Length ${draw.length} >>`, draw);
    obj(b + 2, `<< /Type /XObject /Subtype /Image /Width ${W} /Height ${H} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpg.length} >>`, jpg);
  }
  const start = size, total = at.length; add(`xref\n0 ${total}\n0000000000 65535 f \n`); for (let i = 1; i < total; i++) add(`${String(at[i]).padStart(10, "0")} 00000 n \n`);
  add(`trailer\n<< /Size ${total} /Root 1 0 R /Info 3 0 R >>\nstartxref\n${start}\n%%EOF`); onStep(n, n);
  return new Blob(parts, { type: "application/pdf" });
}

export const native = () => (typeof window !== "undefined" && window.ReactNativeWebView) || null;
export const post = (msg) => { const n = native(); if (n) n.postMessage(JSON.stringify(msg)); };

/** Przeglądarka zapisuje plik; aplikacja dostaje go w kawałkach base64 i otwiera udostępnianie. */
export async function deliver(blob, name) {
  if (!native()) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); return; }
  const CHUNK = 3 * 180000, id = Date.now().toString(36), parts = Math.ceil(blob.size / CHUNK);
  for (let i = 0; i < parts; i++) {
    const buf = new Uint8Array(await blob.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer()); let bin = ""; for (let j = 0; j < buf.length; j += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(j, j + 0x8000));
    post({ type: "file", id, name, mime: blob.type, part: i, parts, data: btoa(bin) }); await new Promise((r) => setTimeout(r, 8));
  }
}
export const safeName = (s) => String(s || "certyfikat").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/ł/g, "l").replace(/Ł/g, "L").replace(/[^\w.-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 80) || "certyfikat";
