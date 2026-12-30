/*
 * Dyktowanie w polach tekstowych. Mikrofon w rogu pola zamienia je w boisko: piłka toczy się w rytm głosu,
 * a nad nią stoi półkole prawdziwego widma dźwięku. Stuknięcie w piłkę kończy, serwer oddaje tekst, słowa wchodzą w pole.
 * W aplikacji i w przeglądarce działa ten sam kod (getUserMedia); bez mikrofonu przycisku nie ma.
 */
import { h, icon, toast } from "./ui.js";
import { api } from "./api.js";
import { ball } from "./tla.js";

const MAX_S = 90, calm = () => matchMedia("(prefers-reduced-motion:reduce)").matches;
let on = false, live = null;
export const allowVoice = (yes) => { on = Boolean(yes && navigator.mediaDevices?.getUserMedia && window.MediaRecorder); };
const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

/** Dokłada mikrofon do pola. `key` łączy trwające nagranie z polem także po przerysowaniu panelu. */
export function voice(el, key, onText, hint) {
  if (!on) return el;
  const box = h("div", { class: "mic" }, el, h("button", { type: "button", class: "mic-b", "aria-label": "Dyktuj", onClick: (e) => { e.preventDefault(); begin(box, el, key, onText, hint); } }, icon("mic", 20)));
  if (live && live.key === key) { live.box = box; live.el = el; live.onText = onText; box.classList.add("rec"); box.append(live.node); }
  return box;
}

async function begin(box, el, key, onText, hint) {
  if (live) return; el.blur();
  const cap = h("p", null, "Włączam mikrofon…"), time = h("output", null, "0:00"), canvas = h("canvas"), stop = h("button", { type: "button", class: "rec-ball", "aria-label": "Zakończ dyktowanie", onClick: (e) => { e.preventDefault(); finish(me); } }), quit = h("button", { type: "button", class: "rec-x", "aria-label": "Porzuć nagranie", onClick: (e) => { e.preventDefault(); drop(me); } }, icon("close", 18));
  const me = live = { key, box, el, onText, cap, time, canvas, phase: "start", level: 0, peak: 0, roll: 0, rings: [], node: h("div", { class: "rec-in", role: "group", "aria-label": "Dyktowanie" }, canvas, cap, time, quit, stop) };
  box.classList.add("rec"); box.append(me.node); paint(me);
  try {
    me.stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
  } catch (e) { drop(me); toast(e.name === "NotFoundError" ? "Nie widzę mikrofonu w tym urządzeniu." : e.name === "NotReadableError" ? "Mikrofon jest teraz zajęty przez inną aplikację." : "Brak zgody na mikrofon. Włącz ją w ustawieniach i spróbuj ponownie."); return; }
  if (me.phase === "gone") { me.stream.getTracks().forEach((t) => t.stop()); return; }
  try {
    const C = window.AudioContext || window.webkitAudioContext; me.audio = new C(); me.audio.resume?.(); me.an = me.audio.createAnalyser(); me.an.fftSize = 512; me.an.smoothingTimeConstant = 0.72; me.audio.createMediaStreamSource(me.stream).connect(me.an); me.freq = new Uint8Array(me.an.frequencyBinCount); me.wave = new Uint8Array(me.an.fftSize);
  } catch { me.an = null; }
  try {
    const type = ["audio/webm;codecs=opus", "audio/mp4", "audio/ogg;codecs=opus"].find((t) => MediaRecorder.isTypeSupported(t)); me.parts = []; me.rec = new MediaRecorder(me.stream, { ...(type ? { mimeType: type } : {}), audioBitsPerSecond: 48000 });
    me.rec.addEventListener("dataavailable", (e) => e.data.size && me.parts.push(e.data)); me.rec.start(500);
  } catch { drop(me); toast("Ta przeglądarka nie umie nagrywać. Wpisz tekst ręcznie."); return; }
  me.phase = "rec"; me.at = performance.now(); cap.textContent = `${hint || "Mów"}\nStuknij piłkę, gdy skończysz`; navigator.vibrate?.(18);
}

function hush(me) { me.stream?.getTracks().forEach((t) => t.stop()); me.audio?.close?.().catch(() => {}); }
function away(me) { me.phase = "gone"; if (live === me) live = null; me.box.classList.remove("rec"); me.node.remove(); }
/** Porzucone nagranie nigdzie nie idzie. */
function drop(me) { if (me.phase === "gone") return; me.phase = "gone"; try { if (me.rec && me.rec.state !== "inactive") me.rec.stop(); } catch { /* już stoi */ } hush(me); away(me); }
export const stopVoice = () => { if (!live) return false; drop(live); return true; };

async function finish(me) {
  if (me.phase !== "rec") return; if (performance.now() - me.at < 500) { drop(me); return; }
  me.phase = "read"; me.cap.textContent = "Zapisuję słowa…"; navigator.vibrate?.(10);
  await new Promise((r) => { me.rec.addEventListener("stop", r, { once: true }); try { me.rec.stop(); } catch { r(); } }); hush(me); if (me.phase === "gone") return;
  // Cisza nie leci na serwer: rozpoznawanie mowy zmyśla na niej całe zdania.
  if (me.an && me.peak < 0.02) { away(me); toast("Nic nie usłyszałem. Mów trochę bliżej telefonu."); return; }
  let text = ""; try { text = (await api("/speech", { method: "POST", again: true, body: new Blob(me.parts, { type: me.rec.mimeType || "audio/webm" }) })).text; } catch (e) { if (me.phase !== "gone") { away(me); toast(e.message); } return; }
  if (me.phase === "gone") return; const { el, onText } = me; away(me); if (!text) { toast("Nic nie usłyszałem. Spróbuj jeszcze raz."); return; } write(el, text, onText);
}
/** Słowa wchodzą po kolei tam, gdzie kończy się dotychczasowy tekst. */
function write(el, text, onText) {
  const had = el.value.trim(), max = +el.getAttribute("maxlength") || 1e4, full = `${had}${had ? (/[.!?…]$/.test(had) ? " " : ", ") : ""}${had && !/[.!?…]$/.test(had) ? text.charAt(0).toLowerCase() + text.slice(1) : text}`.slice(0, max); onText(full);
  if (calm() || !el.isConnected) { el.value = full; return; }
  const words = full.slice(had.length).split(/(?<=\s)/); let i = 0, at = had; el.classList.add("wrote"); const tick = () => { if (i && el.value !== at) return; if (i >= words.length) { setTimeout(() => el.classList.remove("wrote"), 700); return; } at = had + words.slice(0, ++i).join(""); el.value = at; el.scrollTop = el.scrollHeight; setTimeout(tick, Math.max(18, 700 / words.length)); }; tick();
}

function paint(me) {
  const ctx = me.canvas.getContext("2d"), still = calm(), N = 44, bars = new Float32Array(N); let lost = 0, last = performance.now();
  const frame = (now) => {
    if (me.phase === "gone") return; const dt = Math.min(60, now - last); last = now;
    if (!me.node.isConnected) { lost += dt; if (lost > 700) { drop(me); return; } } else lost = 0;
    const w = me.canvas.clientWidth, hh = me.canvas.clientHeight, dpr = Math.min(devicePixelRatio || 1, 2.5); if (!w) { requestAnimationFrame(frame); return; }
    if (me.canvas.width !== Math.round(w * dpr)) { me.canvas.width = Math.round(w * dpr); me.canvas.height = Math.round(hh * dpr); }
    let lv = 0;
    if (me.phase === "rec" && me.an) { me.an.getByteTimeDomainData(me.wave); let s = 0; for (const v of me.wave) s += ((v - 128) / 128) ** 2; lv = Math.sqrt(s / me.wave.length); me.peak = Math.max(me.peak, lv); me.an.getByteFrequencyData(me.freq); }
    const loud = Math.min(1, lv * 5.5); if (loud - me.level > 0.22 && !still) me.rings.push({ t: 0, p: loud }); me.level += (loud - me.level) * (loud > me.level ? 0.5 : 0.12); me.roll += dt * (0.0004 + me.level * 0.012) * (still ? 0 : 1);
    if (me.phase === "rec") { const s = (now - me.at) / 1000; me.time.textContent = clock(s); if (s >= MAX_S) finish(me); }
    const acc = css("--acc"), gold = css("--gold"), line = css("--line2"), cx = w / 2, cy = hh - 46, R = 27, wide = Math.min(w / 2 - 14, 150), tall = hh - 90;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, hh); ctx.lineCap = "round";
    // Linie pola: dziewięć metrów przerywana, sześć ciągła.
    ctx.strokeStyle = line; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(10, hh - 14); ctx.lineTo(w - 10, hh - 14); ctx.stroke();
    ctx.setLineDash([6, 7]); ctx.beginPath(); ctx.ellipse(cx, hh - 14, wide + 6, tall + 20, 0, Math.PI, 0); ctx.stroke(); ctx.setLineDash([]);
    for (let i = 0; i < N; i++) {
      const m = Math.abs(i - (N - 1) / 2) / ((N - 1) / 2), src = me.phase === "rec" ? (me.freq ? me.freq[2 + Math.floor(m * 62)] / 255 : 0.2) : me.phase === "read" ? 0.18 + 0.3 * Math.max(0, Math.sin(now / 170 - i * 0.32)) : 0.05;
      bars[i] += (src - bars[i]) * (src > bars[i] ? 0.45 : 0.16); const a = Math.PI + ((i + 0.5) / N) * Math.PI, r0 = R + 13, len = 3 + bars[i] * Math.min(tall - R - 4, 46), C = Math.cos(a), S = Math.sin(a);
      ctx.strokeStyle = i % 2 ? gold : acc; ctx.globalAlpha = 0.45 + bars[i] * 0.55; ctx.lineWidth = 3; ctx.beginPath(); ctx.moveTo(cx + C * r0, cy + S * r0); ctx.lineTo(cx + C * (r0 + len), cy + S * (r0 + len)); ctx.stroke();
    }
    me.rings = me.rings.filter((r) => (r.t += dt / 700) < 1); for (const r of me.rings) { ctx.globalAlpha = (1 - r.t) * 0.5 * r.p; ctx.strokeStyle = gold; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(cx, cy, R + 6 + r.t * wide * 0.8, Math.PI, 0); ctx.stroke(); }
    ctx.globalAlpha = 1; const s = R * (1 + me.level * 0.14); ctx.save(); ctx.translate(cx, cy); ctx.rotate(me.roll); ctx.fillStyle = acc; ctx.beginPath(); ctx.arc(0, 0, s, 0, 7); ctx.fill(); ball(ctx, 0, 0, s, { line: css("--on"), width: 0.05, shade: false }); ctx.restore();
    if (me.phase === "rec") { ctx.strokeStyle = gold; ctx.lineWidth = 3; ctx.beginPath(); ctx.arc(cx, cy, s + 5, -Math.PI / 2, -Math.PI / 2 + ((now - me.at) / 1000 / MAX_S) * Math.PI * 2); ctx.stroke(); }
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
document.addEventListener("visibilitychange", () => { if (document.hidden && live && live.phase === "rec") finish(live); });
