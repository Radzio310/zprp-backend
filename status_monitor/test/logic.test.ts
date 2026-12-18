import { describe, expect, it } from "vitest";
import {
  advance, buildDays, causeOf, corsOrigin, formatDuration, overallOf, targetState, uptimeOverDays, uptimePct,
  type Counters,
} from "../src/logic";

const fresh: Counters = { consecFail: 0, consecOk: 0, openIncidentId: null };

function run(seq: boolean[], start: Counters = fresh) {
  let c = start;
  const actions: (string | null)[] = [];
  for (const ok of seq) {
    const r = advance(c, ok);
    // symulacja: po "open" zapisujemy id incydentu, po "close" czyścimy
    c = { ...r.next, openIncidentId: r.action === "open" ? 1 : r.action === "close" ? null : r.next.openIncidentId };
    actions.push(r.action);
  }
  return { c, actions };
}

describe("incydenty", () => {
  it("nie otwiera po 2 błędach", () => {
    expect(run([false, false]).actions).toEqual([null, null]);
  });
  it("otwiera dokładnie po 3 kolejnych błędach, raz", () => {
    expect(run([false, false, false, false, false]).actions).toEqual([null, null, "open", null, null]);
  });
  it("sukces przerywa serię błędów", () => {
    expect(run([false, false, true, false, false]).actions).toEqual([null, null, null, null, null]);
  });
  it("zamyka po 2 sukcesach, nie po 1", () => {
    const opened = run([false, false, false]).c;
    expect(run([true], opened).actions).toEqual([null]);
    expect(run([true, true], opened).actions).toEqual([null, "close"]);
  });
  it("błąd między sukcesami resetuje zamykanie", () => {
    const opened = run([false, false, false]).c;
    expect(run([true, false, true], opened).actions).toEqual([null, null, null]);
    expect(run([true, false, true, true], opened).actions).toEqual([null, null, null, "close"]);
  });
  it("po zamknięciu nowa seria otwiera kolejny incydent", () => {
    expect(run([false, false, false, true, true, false, false, false]).actions)
      .toEqual([null, null, "open", null, "close", null, null, "open"]);
  });
});

describe("stan celu i overall", () => {
  it("stany", () => {
    expect(targetState(fresh, 120, true)).toBe("up");
    expect(targetState(fresh, 4000, true)).toBe("degraded");
    expect(targetState({ ...fresh, consecFail: 1 }, null, false)).toBe("degraded");
    expect(targetState({ ...fresh, openIncidentId: 5, consecOk: 1 }, 100, true)).toBe("down");
  });
  it("overall", () => {
    expect(overallOf([{ critical: true, state: "up" }, { critical: false, state: "up" }])).toBe("ok");
    expect(overallOf([{ critical: true, state: "up" }, { critical: false, state: "down" }])).toBe("degraded");
    expect(overallOf([{ critical: true, state: "down" }, { critical: false, state: "up" }])).toBe("down");
    expect(overallOf([{ critical: true, state: "degraded" }])).toBe("degraded");
  });
  it("przyczyna", () => {
    expect(causeOf(503, null)).toBe("HTTP 503");
    expect(causeOf(0, null)).toBe("brak odpowiedzi");
    expect(causeOf(0, "timeout")).toBe("timeout");
  });
});

describe("agregaty", () => {
  const rows = [
    { date: "2026-12-18", checks: 1440, ok_checks: 1430, incidents: 1 },
    { date: "2026-12-17", checks: 1440, ok_checks: 1440, incidents: 0 },
    { date: "2026-10-01", checks: 100, ok_checks: 50, incidents: 2 },
  ];
  it("uptime", () => {
    expect(uptimePct(1430, 1440)).toBe(99.306);
    expect(uptimePct(0, 0)).toBeNull();
  });
  it("90 dni z lukami", () => {
    const days = buildDays(rows, "2026-12-18");
    expect(days).toHaveLength(90);
    expect(days[89]).toEqual({ date: "2026-12-18", uptime: 99.306, down_minutes: 10, incidents: 1 });
    expect(days[88].uptime).toBe(100);
    expect(days[0].uptime).toBeNull();
  });
  it("okna d30 i d90", () => {
    expect(uptimeOverDays(rows, "2026-12-18", 30)).toBe(99.653);
    expect(uptimeOverDays(rows, "2026-12-18", 90)).toBe(uptimePct(1430 + 1440 + 50, 1440 + 1440 + 100));
    expect(uptimeOverDays([], "2026-12-18", 30)).toBeNull();
  });
});

describe("CORS i formatowanie", () => {
  it("origin", () => {
    expect(corsOrigin("https://www.bazapodreka.app")).toBe("https://www.bazapodreka.app");
    expect(corsOrigin("https://bazapodreka.app")).toBe("https://bazapodreka.app");
    expect(corsOrigin("http://localhost:3000")).toBe("http://localhost:3000");
    expect(corsOrigin("https://evil.example")).toBeNull();
    expect(corsOrigin(null)).toBeNull();
  });
  it("czas trwania", () => {
    expect(formatDuration(42)).toBe("42 s");
    expect(formatDuration(300)).toBe("5 min");
    expect(formatDuration(3720)).toBe("1 h 2 min");
  });
});
