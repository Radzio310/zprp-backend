/* Rozmowa z serwerem. Token linku stoi po # i idzie wyłącznie w nagłówku. */
const token = decodeURIComponent(location.hash.replace(/^#/, "").split("&")[0] || "");
export const hasToken = () => Boolean(token);

export class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
/**
 * `again`: zapytanie bez skutków ubocznych. Gdy serwer akurat się restartuje (kilkadziesiąt sekund),
 * ponawiamy po cichu zamiast pokazywać błąd.
 */
export async function api(path, { method = "GET", json, body, again = false } = {}) {
  let res; const until = Date.now() + 90000;
  for (;;) {
    let down = false;
    try {
      res = await fetch(`/course-cert${path}`, { method, headers: { "X-Cert-Link": token, ...(json ? { "Content-Type": "application/json" } : {}) }, body: json ? JSON.stringify(json) : body, cache: "no-store" });
      // Własne błędy 5xx niosą zdanie dla człowieka; bez niego odpowiada platforma, nie aplikacja.
      down = res.status >= 502 && res.status <= 504 && !(await res.clone().json().then((d) => typeof (d.detail || d.error) === "string", () => false));
    } catch { if (!again || navigator.onLine === false) throw new ApiError("Brak połączenia z serwerem.", 0); down = true; res = null; }
    if (!down) break;
    if (!again || Date.now() > until) throw new ApiError("Serwer właśnie się uruchamia. Spróbuj za pół minuty.", res ? res.status : 0);
    await wait(3000);
  }
  let data = null; try { data = await res.json(); } catch { /* pusta odpowiedź */ }
  if (!res.ok) throw new ApiError([data?.error, data?.detail].find((x) => typeof x === "string" && x) || "Coś poszło nie tak. Spróbuj jeszcze raz.", res.status);
  return data;
}
