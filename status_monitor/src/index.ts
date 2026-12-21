import {
  DAILY_RETENTION_DAYS, DAYS_IN_CONTRACT, RAW_RETENTION_DAYS, advance, buildDays, causeOf, corsOrigin, dayKey,
  formatDuration, overallOf, targetState, uptimeOverDays, uptimePct, type Counters, type DailyRow, type TargetDef,
} from "./logic";

export interface Env {
  DB: D1Database;
  API_URL: string;
  LEGACY_API_URL: string;
  WEB_URL: string;
  SITE_URL: string;
  BASTION_CONNECTOR_URL?: string;
  BACKUP_STATUS_URL?: string;
  DISCORD_WEBHOOK_URL?: string;
}

const TIMEOUT_MS = 10_000;

export function targetsFor(env: Env): TargetDef[] {
  const trim = (u: string) => u.replace(/\/+$/, "");
  const list: TargetDef[] = [
    { id: "api", name: "Serwer BAZA (api.bazapodreka.app)", group: "api", url: `${trim(env.API_URL)}/health`, critical: true },
    { id: "api_legacy", name: "Serwer zapasowy (Railway)", group: "api", url: `${trim(env.LEGACY_API_URL)}/health`, critical: false },
    { id: "web", name: "BAZA pod Ręką (www.bazapodreka.app)", group: "web", url: env.WEB_URL, critical: true },
    { id: "site", name: "Strona produktu (bazapodreka.app/baza)", group: "web", url: env.SITE_URL, critical: false },
  ];
  if (env.BASTION_CONNECTOR_URL && env.BASTION_CONNECTOR_URL.trim()) {
    list.push({ id: "connector", name: "Bastion connector", group: "connector", url: `${trim(env.BASTION_CONNECTOR_URL.trim())}/health`, critical: false });
  }
  return list;
}

interface CheckResult { target: TargetDef; ok: boolean; ms: number; status: number; error: string | null }

async function probe(target: TargetDef): Promise<CheckResult> {
  const t0 = Date.now();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(target.url, { signal: ctl.signal, redirect: "follow", headers: { "user-agent": "baza-status-monitor/1" } });
    await res.arrayBuffer().catch(() => undefined); // dokończ odczyt, żeby czas był pełny
    return { target, ok: res.status >= 200 && res.status < 300, ms: Date.now() - t0, status: res.status, error: null };
  } catch (e) {
    const aborted = e instanceof Error && e.name === "AbortError";
    return { target, ok: false, ms: Date.now() - t0, status: 0, error: aborted ? "timeout" : "brak połączenia" };
  } finally {
    clearTimeout(timer);
  }
}

async function loadCounters(db: D1Database, id: string): Promise<Counters> {
  const row = await db.prepare("SELECT consec_fail, consec_ok, open_incident_id FROM target_state WHERE target = ?").bind(id)
    .first<{ consec_fail: number; consec_ok: number; open_incident_id: number | null }>();
  return { consecFail: row?.consec_fail ?? 0, consecOk: row?.consec_ok ?? 0, openIncidentId: row?.open_incident_id ?? null };
}

async function notify(env: Env, text: string): Promise<void> {
  if (!env.DISCORD_WEBHOOK_URL) return;
  try {
    await fetch(env.DISCORD_WEBHOOK_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ content: text }) });
  } catch {
    // alarm nie może wywrócić sprawdzania
  }
}

export async function runChecks(env: Env, nowSec = Math.floor(Date.now() / 1000)): Promise<void> {
  const results = await Promise.all(targetsFor(env).map(probe));
  const date = dayKey(nowSec);
  for (const r of results) {
    const id = r.target.id;
    const { next, action } = advance(await loadCounters(env.DB, id), r.ok);
    let incidentId = next.openIncidentId;
    const stmts: D1PreparedStatement[] = [
      env.DB.prepare("INSERT INTO checks (ts, target, ok, ms, http_status) VALUES (?, ?, ?, ?, ?)").bind(nowSec, id, r.ok ? 1 : 0, r.ms, r.status),
      env.DB.prepare(
        "INSERT INTO daily (date, target, checks, ok_checks, ms_sum, incidents) VALUES (?, ?, 1, ?, ?, 0) " +
        "ON CONFLICT(date, target) DO UPDATE SET checks = checks + 1, ok_checks = ok_checks + excluded.ok_checks, ms_sum = ms_sum + excluded.ms_sum",
      ).bind(date, id, r.ok ? 1 : 0, r.ms),
      env.DB.prepare(
        "INSERT INTO hourly (h, target, checks, ok_checks) VALUES (?, ?, 1, ?) " +
        "ON CONFLICT(h, target) DO UPDATE SET checks = checks + 1, ok_checks = ok_checks + excluded.ok_checks",
      ).bind(Math.floor(nowSec / 3600), id, r.ok ? 1 : 0),
    ];
    let message: string | null = null;
    if (action === "open") {
      const cause = causeOf(r.status, r.error);
      const ins = await env.DB.prepare("INSERT INTO incidents (target, started_at, cause) VALUES (?, ?, ?)").bind(id, nowSec, cause).run();
      incidentId = Number(ins.meta.last_row_id);
      stmts.push(env.DB.prepare("UPDATE daily SET incidents = incidents + 1 WHERE date = ? AND target = ?").bind(date, id));
      message = `:red_circle: **Awaria**: ${r.target.name}. Przyczyna: ${cause}. Start: ${new Date(nowSec * 1000).toISOString()}`;
    } else if (action === "close" && incidentId !== null) {
      const inc = await env.DB.prepare("SELECT started_at FROM incidents WHERE id = ?").bind(incidentId).first<{ started_at: number }>();
      stmts.push(env.DB.prepare("UPDATE incidents SET ended_at = ? WHERE id = ?").bind(nowSec, incidentId));
      message = `:green_circle: **Przywrócono**: ${r.target.name}. Awaria trwała ${formatDuration(nowSec - (inc?.started_at ?? nowSec))}.`;
      incidentId = null;
    }
    stmts.push(
      env.DB.prepare(
        "INSERT INTO target_state (target, consec_fail, consec_ok, open_incident_id, last_error, last_ms, last_ts) VALUES (?, ?, ?, ?, ?, ?, ?) " +
        "ON CONFLICT(target) DO UPDATE SET consec_fail = excluded.consec_fail, consec_ok = excluded.consec_ok, open_incident_id = excluded.open_incident_id, " +
        "last_error = excluded.last_error, last_ms = excluded.last_ms, last_ts = excluded.last_ts",
      ).bind(id, next.consecFail, next.consecOk, incidentId, r.ok ? null : causeOf(r.status, r.error), r.ms, nowSec),
    );
    await env.DB.batch(stmts);
    if (message) await notify(env, message);
  }
  // Sprzątanie raz na godzinę (minuta 0).
  if (Math.floor(nowSec / 60) % 60 === 0) await prune(env.DB, nowSec);
  // Gotowa odpowiedź dla strony: liczona raz na minutę tutaj, a nie przy każdym otwarciu
  // (wcześniej każde GET skanowało dobę surowych sprawdzeń i wyczerpywało dzienny limit odczytów D1).
  await storeSnapshot(env, nowSec);
}

const BACKUP_EVERY_MIN = 10;

export async function storeSnapshot(env: Env, nowSec: number): Promise<string> {
  const prev = await env.DB.prepare("SELECT body FROM snapshot WHERE id = 1").first<{ body: string }>();
  let backup: unknown = null;
  if (prev && Math.floor(nowSec / 60) % BACKUP_EVERY_MIN !== 0) {
    try {
      backup = (JSON.parse(prev.body) as { backup?: unknown }).backup ?? null;
    } catch {
      backup = null;
    }
  } else {
    backup = await fetchBackup(env);
  }
  const body = JSON.stringify(await buildStatus(env, nowSec, backup));
  await env.DB.prepare(
    "INSERT INTO snapshot (id, body, built_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body, built_at = excluded.built_at",
  ).bind(body, nowSec).run();
  return body;
}

export async function prune(db: D1Database, nowSec: number): Promise<void> {
  const rawCut = nowSec - RAW_RETENTION_DAYS * 86400;
  const dailyCut = dayKey(nowSec - DAILY_RETENTION_DAYS * 86400);
  await db.batch([
    db.prepare("DELETE FROM checks WHERE ts < ?").bind(rawCut),
    db.prepare("DELETE FROM hourly WHERE h < ?").bind(Math.floor(nowSec / 3600) - 48),
    db.prepare("DELETE FROM daily WHERE date < ?").bind(dailyCut),
    db.prepare("DELETE FROM incidents WHERE ended_at IS NOT NULL AND ended_at < ?").bind(nowSec - DAILY_RETENTION_DAYS * 86400),
  ]);
}

const iso = (s: number | null) => (s === null ? null : new Date(s * 1000).toISOString());

export async function buildStatus(env: Env, nowSec = Math.floor(Date.now() / 1000), backup?: unknown): Promise<unknown> {
  const today = dayKey(nowSec);
  const since90 = dayKey(nowSec - (DAYS_IN_CONTRACT - 1) * 86400);
  const targets = [];
  const forOverall: { critical: boolean; state: "up" | "down" | "degraded" }[] = [];
  for (const t of targetsFor(env)) {
    const st = await env.DB.prepare("SELECT consec_fail, consec_ok, open_incident_id, last_ms, last_ts FROM target_state WHERE target = ?").bind(t.id)
      .first<{ consec_fail: number; consec_ok: number; open_incident_id: number | null; last_ms: number | null; last_ts: number | null }>();
    const counters: Counters = { consecFail: st?.consec_fail ?? 0, consecOk: st?.consec_ok ?? 0, openIncidentId: st?.open_incident_id ?? null };
    const state = targetState(counters, st?.last_ms ?? null, counters.consecFail === 0);
    // Ostatnie 24 pełne godziny plus bieżąca, z agregatów godzinowych (do 25 wierszy zamiast ~1440).
    const h24 = await env.DB.prepare("SELECT COALESCE(SUM(checks), 0) AS n, COALESCE(SUM(ok_checks), 0) AS ok FROM hourly WHERE target = ? AND h > ?")
      .bind(t.id, Math.floor(nowSec / 3600) - 24)
      .first<{ n: number; ok: number }>();
    const { results } = await env.DB.prepare("SELECT date, checks, ok_checks, incidents FROM daily WHERE target = ? AND date >= ? ORDER BY date").bind(t.id, since90)
      .all<DailyRow>();
    const rows = results ?? [];
    forOverall.push({ critical: t.critical, state });
    targets.push({
      id: t.id, name: t.name, group: t.group, state, latency_ms: st?.last_ms ?? null,
      uptime: { h24: uptimePct(h24?.ok ?? 0, h24?.n ?? 0), d30: uptimeOverDays(rows, today, 30), d90: uptimeOverDays(rows, today, 90) },
      days: buildDays(rows, today),
    });
  }
  const inc = await env.DB.prepare("SELECT id, target, started_at, ended_at, cause FROM incidents ORDER BY started_at DESC LIMIT 50")
    .all<{ id: number; target: string; started_at: number; ended_at: number | null; cause: string | null }>();
  const incidents = (inc.results ?? []).map((i) => ({
    id: i.id, target_id: i.target, started_at: iso(i.started_at), ended_at: iso(i.ended_at),
    duration_s: (i.ended_at ?? nowSec) - i.started_at, cause: i.cause ?? "",
  }));
  return { generated_at: iso(nowSec), overall: overallOf(forOverall), targets, incidents, backup: backup === undefined ? await fetchBackup(env) : backup };
}

async function fetchBackup(env: Env): Promise<unknown | null> {
  if (!env.BACKUP_STATUS_URL) return null;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 4000);
  try {
    const res = await fetch(env.BACKUP_STATUS_URL, { signal: ctl.signal });
    return res.ok ? await res.json() : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function headers(origin: string | null): Headers {
  const h = new Headers({ "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=30", vary: "origin" });
  const allowed = corsOrigin(origin);
  if (allowed) {
    h.set("access-control-allow-origin", allowed);
    h.set("access-control-allow-methods", "GET, OPTIONS");
  }
  return h;
}

export default {
  async scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runChecks(env));
  },

  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get("origin");
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: headers(origin) });
    if (request.method !== "GET" || url.pathname !== "/status.json") {
      return new Response(JSON.stringify({ error: "not_found" }), { status: 404, headers: headers(origin) });
    }
    // Odpowiedź z gotowego zrzutu (1 wiersz). Gdy zrzutu brak albo cron stoi > 5 min, liczymy na miejscu.
    const nowSec = Math.floor(Date.now() / 1000);
    const snap = await env.DB.prepare("SELECT body, built_at FROM snapshot WHERE id = 1").first<{ body: string; built_at: number }>();
    const body = snap && nowSec - snap.built_at <= 300 ? snap.body : await storeSnapshot(env, nowSec);
    return new Response(body, { headers: headers(origin) });
  },
} satisfies ExportedHandler<Env>;
