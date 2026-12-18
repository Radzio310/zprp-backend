// Czysta logika monitora (bez D1 i bez fetch) - pokryta testami w test/logic.test.ts.

export const FAILS_TO_OPEN = 3; // tyle kolejnych błędów otwiera incydent
export const OKS_TO_CLOSE = 2; // tyle kolejnych sukcesów zamyka incydent
export const SLOW_MS = 2500; // wolniej = "degraded" (mimo że odpowiada)
export const RAW_RETENTION_DAYS = 7;
export const DAILY_RETENTION_DAYS = 400;
export const DAYS_IN_CONTRACT = 90;

export type Group = "api" | "web" | "connector";
export type TargetState = "up" | "down" | "degraded";
export type Overall = "ok" | "degraded" | "down";

export interface TargetDef {
  id: string;
  name: string;
  group: Group;
  url: string;
  /** Awaria krytycznego celu = overall "down"; pozostałe tylko "degraded". */
  critical: boolean;
}

export interface Counters {
  consecFail: number;
  consecOk: number;
  openIncidentId: number | null;
}

export type Action = "open" | "close" | null;

/** Jeden krok automatu incydentu po kolejnym sprawdzeniu. */
export function advance(prev: Counters, ok: boolean): { next: Counters; action: Action } {
  const next: Counters = {
    consecFail: ok ? 0 : prev.consecFail + 1,
    consecOk: ok ? prev.consecOk + 1 : 0,
    openIncidentId: prev.openIncidentId,
  };
  if (prev.openIncidentId === null && next.consecFail >= FAILS_TO_OPEN) return { next, action: "open" };
  if (prev.openIncidentId !== null && next.consecOk >= OKS_TO_CLOSE) return { next, action: "close" };
  return { next, action: null };
}

export function targetState(c: Counters, lastMs: number | null, lastOk: boolean): TargetState {
  if (c.openIncidentId !== null) return "down";
  if (!lastOk || c.consecFail > 0) return "degraded";
  if (lastMs !== null && lastMs > SLOW_MS) return "degraded";
  return "up";
}

export function overallOf(items: { critical: boolean; state: TargetState }[]): Overall {
  if (items.some((t) => t.critical && t.state === "down")) return "down";
  if (items.some((t) => t.state !== "up")) return "degraded";
  return "ok";
}

export function causeOf(httpStatus: number, error: string | null): string {
  if (error) return error.slice(0, 120);
  if (httpStatus === 0) return "brak odpowiedzi";
  return `HTTP ${httpStatus}`;
}

export function uptimePct(ok: number, total: number): number | null {
  if (!total) return null;
  return Math.round((ok / total) * 100000) / 1000; // 3 miejsca po przecinku
}

export function dayKey(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().slice(0, 10);
}

export interface DailyRow {
  date: string;
  checks: number;
  ok_checks: number;
  incidents: number;
}

export interface DayOut {
  date: string;
  uptime: number | null;
  down_minutes: number;
  incidents: number;
}

/** Dokładnie `n` dni kończących się na `today` (UTC); dni bez danych mają uptime null. */
export function buildDays(rows: DailyRow[], today: string, n = DAYS_IN_CONTRACT): DayOut[] {
  const byDate = new Map(rows.map((r) => [r.date, r]));
  const end = Date.parse(`${today}T00:00:00Z`);
  const out: DayOut[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const date = new Date(end - i * 86400000).toISOString().slice(0, 10);
    const r = byDate.get(date);
    out.push({
      date,
      uptime: r ? uptimePct(r.ok_checks, r.checks) : null,
      down_minutes: r ? Math.max(0, r.checks - r.ok_checks) : 0, // cron co minutę: 1 błąd = 1 minuta
      incidents: r ? r.incidents : 0,
    });
  }
  return out;
}

/** Suma po ostatnich `n` dniach z wierszy dziennych (dla uptime d30 / d90). */
export function uptimeOverDays(rows: DailyRow[], today: string, n: number): number | null {
  const start = new Date(Date.parse(`${today}T00:00:00Z`) - (n - 1) * 86400000).toISOString().slice(0, 10);
  let ok = 0;
  let total = 0;
  for (const r of rows) {
    if (r.date >= start && r.date <= today) {
      ok += r.ok_checks;
      total += r.checks;
    }
  }
  return uptimePct(ok, total);
}

const ALLOWED_ORIGINS = new Set(["https://bazapodreka.app", "https://www.bazapodreka.app"]);

/** Zwraca wartość Access-Control-Allow-Origin albo null (origin niedozwolony). */
export function corsOrigin(origin: string | null): string | null {
  if (!origin) return null;
  if (ALLOWED_ORIGINS.has(origin)) return origin;
  if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return origin;
  return null;
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return `${h} h ${m % 60} min`;
}
