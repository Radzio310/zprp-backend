/* Rozmowa z serwerem. Token linku stoi po # i idzie wyłącznie w nagłówku. */
const token = decodeURIComponent(location.hash.replace(/^#/, "").split("&")[0] || "");
export const hasToken = () => Boolean(token);

export class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
export async function api(path, { method = "GET", json, body } = {}) {
  let res;
  try {
    res = await fetch(`/course-cert${path}`, { method, headers: { "X-Cert-Link": token, ...(json ? { "Content-Type": "application/json" } : {}) }, body: json ? JSON.stringify(json) : body, cache: "no-store" });
  } catch { throw new ApiError("Brak połączenia z serwerem.", 0); }
  let data = null; try { data = await res.json(); } catch { /* pusta odpowiedź */ }
  if (!res.ok) throw new ApiError([data?.error, data?.detail].find((x) => typeof x === "string" && x) || "Coś poszło nie tak. Spróbuj jeszcze raz.", res.status);
  return data;
}
