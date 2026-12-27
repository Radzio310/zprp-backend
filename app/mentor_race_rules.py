"""Wyścig po wiedzę (10.12.2026): czysta logika bez bazy - etapy trasy, serie, rekordy, odznaki, miejsca w rankingach,
„głos sali" i dobór przypomnienia. Dane wejściowe to proste słowniki z warstwy `app/mentor_race.py`.

Dzień = dzień czasu polskiego (Europe/Warsaw). Tydzień = poniedziałek-niedziela (ISO).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from zoneinfo import ZoneInfo

WARSAW = ZoneInfo("Europe/Warsaw")

MSG_NOT_OPTED = "Dołącz do wyścigu w ustawieniach Wideoteki, aby widzieć innych i być widocznym."
MSG_CROWD_LOCKED = "Głos sali odblokuje się po Twojej odpowiedzi na ten klip."
MSG_ADMIN_ONLY = "Ta statystyka jest dostępna tylko dla administratora."
MSG_BAD_BOARD = "Nieznany ranking."
MSG_BAD_SCOPE = "Zakres to all albo province."
MSG_NO_PROVINCE = "Nie znamy Twojego okręgu, więc nie ma filtra „mój okręg”."
MSG_BAD_STAGE = "Nie ma takiego etapu trasy."
MSG_BAD_EVENTS = "Paczka zdarzeń jest za duża albo ma zły kształt."

SCOPES = ("all", "province")
BOARDS = ("solved", "week", "day_record", "flawless", "day_streak", "province")
BOARD_TITLES = {
    "solved": "Miejsce na trasie", "week": "Sprint tygodnia", "day_record": "Najwięcej klipów jednego dnia",
    "flawless": "Seria odpowiedzi bez błędu", "day_streak": "Seria dni z rzędu", "province": "Tabela okręgów",
}
BOARD_UNITS = {"solved": "klipów", "week": "klipów", "day_record": "klipów", "flawless": "odpowiedzi", "day_streak": "dni",
               "province": "klipów"}

BASE_STAGES = (10, 25, 50, 100, 150, 200, 300, 400, 500, 750, 1000)
MIN_CROWD = 3
WEEK_REMIND_MAX = 3
REMIND_FROM_HOUR = 16
REMIND_TO_HOUR = 20

#: Zdarzenia zapisywane przez serwer (klient ich nie wysyła).
SERVER_KINDS = ("vl_open", "summary_open", "clip_open", "clip_answer", "race_open", "race_consent", "journey_open")
#: Zdarzenia interfejsu przyjmowane w paczce `POST /events`.
CLIENT_KINDS = (
    "screen_view", "tab_switch", "filter_apply", "search", "clip_play", "clip_replay", "clip_next", "frame_open",
    "favourite_toggle", "lesson_start", "lesson_finish", "race_view", "track_view", "rank_view", "stage_open",
    "person_open", "crowd_view", "badge_view", "consent_prompt_shown", "consent_prompt_dismissed", "settings_open",
    "reminder_open", "nudge_open", "tap",
)
#: Zdarzenia, po których uznajemy, że osoba tego dnia „była aktywna" (nie przypominamy).
ACTIVE_KINDS = ("vl_open", "summary_open", "clip_open", "clip_answer")
EVENT_BATCH_MAX = 50
EVENT_PAYLOAD_MAX = 600
EVENT_DAY_MAX = 3000
KIND_RE = re.compile(r"^[a-z0-9_]{2,40}$")


class RaceRuleError(ValueError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# ─── Pomocnicze ─────────────────────────────────────────────────────────────


def aware(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, dt.datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


def to_day(value: Any) -> Optional[dt.date]:
    if isinstance(value, dt.datetime):
        return value.date()
    return value if isinstance(value, dt.date) else None


def day_of(moment: dt.datetime) -> dt.date:
    """Dzień czasu polskiego dla chwili."""
    return (aware(moment) or moment).astimezone(WARSAW).date()


def week_bounds(today: dt.date) -> Tuple[dt.date, dt.date]:
    start = today - dt.timedelta(days=today.weekday())
    return start, start + dt.timedelta(days=6)


def plural(n: int, one: str, few: str, many: str) -> str:
    n = abs(int(n))
    if n == 1:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def clips_word(n: int) -> str:
    return plural(n, "klip", "klipy", "klipów")


def clips_gen(n: int) -> str:
    """Dopełniacz po „brakuje": 1 klipu, 2 klipów, 5 klipów."""
    return "klipu" if abs(int(n)) == 1 else "klipów"


def arrived(n: int) -> str:
    """„Doszedł 1 klip", „Doszły 3 klipy", „Doszło 5 klipów"."""
    word = plural(n, "Doszedł", "Doszły", "Doszło")
    return f"{word} {n} {clips_word(n)}"


def days_word(n: int) -> str:
    return plural(n, "dzień", "dni", "dni")


def pct(part: int, whole: int) -> Optional[float]:
    return round(part / whole, 4) if whole else None


# ─── Etapy trasy ────────────────────────────────────────────────────────────


def stages(lib_total: int) -> List[Dict[str, Any]]:
    """Etapy trasy: `index 0` = Start, potem kamienie milowe mniejsze od całej Wideoteki i meta „Cała Wideoteka"
    (`final`). `lib_total` = największa znana liczba klipów dostępnych komuś (rozwiązane + do rozwiązania)."""
    total = max(int(lib_total or 0), 0)
    out = [{"index": 0, "at": 0, "label": "Start", "final": False}]
    marks = [m for m in BASE_STAGES if m < total]
    for m in marks:
        out.append({"index": len(out), "at": m, "label": f"{m} {clips_word(m)}", "final": False})
    if total > 0:
        out.append({"index": len(out), "at": total, "label": "Cała Wideoteka", "final": True})
    return out


def stage_for(solved: int, route: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    cur = route[0]
    for s in route:
        if int(solved or 0) >= s["at"]:
            cur = s
    return dict(cur)


def next_stage(solved: int, route: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    for s in route:
        if s["at"] > int(solved or 0):
            return {**s, "missing": s["at"] - int(solved or 0)}
    return None


def start_block(member: Optional[Mapping[str, Any]], solved_now: int, route: Sequence[Mapping[str, Any]],
                iso: Any = None) -> Optional[Dict[str, Any]]:
    """Blok `start` osoby: moment pierwszego dołączenia i poziom, z jakiego startowała. None, gdy nie dołączyła nigdy.
    `solved_since` = rozwiązane teraz minus rozwiązane przy dołączeniu (nie mniej niż 0); etap startowy to próg
    `stage_at_join` odczytany z aktualnej trasy (a gdy go brak - wyliczony z `solved_at_join`)."""
    if not member or member.get("joined_at") is None or member.get("solved_at_join") is None:
        return None
    at_join = max(int(member["solved_at_join"]), 0)
    threshold = member.get("stage_at_join")
    stage = stage_for(at_join if threshold is None else int(threshold), route)
    joined = member["joined_at"]
    return {"joined_at": iso(joined) if iso else joined, "solved_at_join": at_join, "stage_at_join": stage,
            "solved_since": max(int(solved_now or 0) - at_join, 0)}


# ─── Serie i rekordy ────────────────────────────────────────────────────────


HISTORY_DAYS = 14


def streak_calendar(days: Iterable[dt.date], today: dt.date, done: Iterable[dt.date] = ()) -> Dict[str, Any]:
    """Seria dni z zamrożeniem: jeden „wolny dzień" na tydzień ISO. Pusty dzień wewnątrz trwającej serii zużywa wolny dzień
    tygodnia automatycznie (seria nie rośnie, ale się nie zeruje); drugi pusty dzień tego samego tygodnia ją przerywa.
    Dzisiejszy brak aktywności nie jest jeszcze pudłem (liczymy do wczoraj). Zwraca `best`, `current` (same dni aktywne),
    `freeze_available` / `freeze_used_on` (bieżący tydzień) i `history` z ostatnich 14 dni (active / frozen / empty).

    `done` (27.12.2026) = dni, w których osoba miała rozwiązane 100% klipów (nie było czego rozwiązywać): taki pusty
    dzień jest zamrożony sam - nie przerywa serii, nie wydłuża jej i nie zużywa wolnego dnia tygodnia. W `history`
    ma `state: frozen` i `all_done: true` (dziś też, gdy dziś wszystko rozwiązane i jeszcze bez klipu)."""
    have = {d for d in days if isinstance(d, dt.date)}
    ice = {d for d in done if isinstance(d, dt.date)} - have
    run = best = 0
    alive = False
    used: Dict[dt.date, dt.date] = {}
    frozen = set()
    if have:
        d = min(have)
        while d < today:
            if d in have:
                run += 1
                alive = True
                best = max(best, run)
            elif d in ice:
                pass  # wszystko rozwiązane: dzień pod lodem, seria stoi
            else:
                wk = week_bounds(d)[0]
                if alive and wk not in used:
                    used[wk] = d
                    frozen.add(d)
                else:
                    run, alive = 0, False
            d += dt.timedelta(days=1)
        if today in have:
            run += 1
            best = max(best, run)
    wk_now = week_bounds(today)[0]
    history = []
    for i in range(HISTORY_DAYS - 1, -1, -1):
        d = today - dt.timedelta(days=i)
        if d in have:
            history.append({"d": d.isoformat(), "state": "active"})
        elif d in ice:
            history.append({"d": d.isoformat(), "state": "frozen", "all_done": True})
        else:
            history.append({"d": d.isoformat(), "state": "frozen" if d in frozen else "empty"})
    used_on = used.get(wk_now)
    return {"best": best, "current": run, "freeze_available": wk_now not in used,
            "freeze_used_on": used_on.isoformat() if used_on else None, "history": history}


GRID_WEEKS = 4


def day_grid(rows: Sequence[Mapping[str, Any]], today: dt.date, history: Sequence[Mapping[str, Any]],
             weeks: int = GRID_WEEKS) -> List[Dict[str, Any]]:
    """Kratki aktywności (ekran główny BAZY, 14.12.2026): `weeks` pełnych tygodni ISO do niedzieli bieżącego tygodnia,
    od najstarszego poniedziałku. Kratka `{d, n, state}`: `n` = klipy rozwiązane tego dnia (`rows` z `day`), `state` =
    active / frozen (z `history`: wolny dzień serii albo wszystko rozwiązane) / empty / future (po dziś). Kratka
    zamrożona ma też `frozen: true`, a zamrożona, bo wszystko było rozwiązane, dodatkowo `all_done: true`."""
    per_day = Counter(to_day(r.get("day")) for r in rows if to_day(r.get("day")))
    hist = {str(h.get("d")): h for h in history}
    start = week_bounds(today)[0] - dt.timedelta(weeks=weeks - 1)
    out = []
    for i in range(weeks * 7):
        d = start + dt.timedelta(days=i)
        n = per_day.get(d, 0) if d <= today else 0
        h = hist.get(d.isoformat()) or {}
        state = "future" if d > today else "active" if n else ("frozen" if h.get("state") == "frozen" else "empty")
        cell: Dict[str, Any] = {"d": d.isoformat(), "n": n, "state": state}
        if state == "frozen":
            cell["frozen"] = True
            if h.get("all_done"):
                cell["all_done"] = True
        out.append(cell)
    return out


def merge_days(answers: Sequence[Mapping[str, Any]], journal: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Dni rozwiązań osoby do JEJ serii i kratek (27.12.2026): odpowiedzi z BAZY (`mentor_race_answers`, source=answer)
    razem z dziennikiem Wideoteki (`mentor_vl_activity`: też klipy rozwiązane w portalu Bastionu albo zauważone przez
    zbieracz w tle). Klip liczy się raz: dzień odpowiedzi z BAZY, a bez niej dzień z dziennika (linia bazowa bez dnia
    nic nie wnosi). Rankingi wyścigu (sprint, rekord dnia, seria w tabeli) liczą dalej same odpowiedzi z BAZY."""
    out: Dict[int, dt.date] = {}
    for r in journal:
        d = to_day(r.get("day"))
        if d is not None and r.get("clip_id") is not None:
            out[int(r["clip_id"])] = d
    for r in answers:
        d = to_day(r.get("day"))
        if d is not None and r.get("clip_id") is not None:
            out[int(r["clip_id"])] = d
    return [{"clip_id": c, "day": d} for c, d in sorted(out.items())]


def day_streaks(days: Iterable[dt.date], today: dt.date) -> Dict[str, int]:
    """Najdłuższa i bieżąca seria dni (z zamrożeniem, patrz `streak_calendar`)."""
    cal = streak_calendar(days, today)
    return {"best": cal["best"], "current": cal["current"]}


SUMMARY_DAYS = 30
NO_PROVINCE_LABEL = "Nieznany okręg"
MSG_BAD_PROVINCE = "Nie ma takiego okręgu."


def admin_summary(people: Sequence[Mapping[str, Any]], today: dt.date) -> Dict[str, Any]:
    """Podsumowanie całej populacji (połączone konta) dla ekranu admina, bez względu na filtr i stronę listy.
    Osoba: `{province, asked, opted_in, joined, days: set[date], answers, correct, events_30d, answer_days: {date: n},
    solved_since}`. Aktywny = w danym dniu (czasu polskiego) miał zdarzenie rejestru albo odpowiedź w BAZIE (`days`).
    `correct` = odpowiedzi w pełni poprawne; `accuracy` = correct / answers."""
    d7, d30 = today - dt.timedelta(days=6), today - dt.timedelta(days=SUMMARY_DAYS - 1)
    day_active: Counter = Counter()
    day_answers: Counter = Counter()
    prov: Dict[str, Dict[str, Any]] = {}
    out = {"connected": 0, "asked": 0, "opted_in": 0, "left": 0, "active_today": 0, "active_7d": 0, "active_30d": 0,
           "answers": 0, "correct": 0, "events_30d": 0}
    for p in people:
        days = {d for d in p.get("days", ()) if isinstance(d, dt.date)}
        a7, a30 = any(d7 <= d <= today for d in days), any(d30 <= d <= today for d in days)
        out["connected"] += 1
        out["asked"] += 1 if p.get("asked") else 0
        out["opted_in"] += 1 if p.get("opted_in") else 0
        out["left"] += 1 if p.get("joined") and not p.get("opted_in") else 0
        out["active_today"] += 1 if today in days else 0
        out["active_7d"] += 1 if a7 else 0
        out["active_30d"] += 1 if a30 else 0
        out["answers"] += int(p.get("answers") or 0)
        out["correct"] += int(p.get("correct") or 0)
        out["events_30d"] += int(p.get("events_30d") or 0)
        for d in days:
            if d30 <= d <= today:
                day_active[d] += 1
        for d, n in (p.get("answer_days") or {}).items():
            if isinstance(d, dt.date) and d30 <= d <= today:
                day_answers[d] += int(n)
        row = prov.setdefault(p.get("province") or NO_PROVINCE_LABEL,
                              {"connected": 0, "opted_in": 0, "active_7d": 0, "solved_since": 0})
        row["connected"] += 1
        row["opted_in"] += 1 if p.get("opted_in") else 0
        row["active_7d"] += 1 if a7 else 0
        row["solved_since"] += int(p.get("solved_since") or 0)
    out["accuracy"] = pct(out["correct"], out["answers"])
    out["days_30"] = [{"d": (d30 + dt.timedelta(days=i)).isoformat(), "active": day_active[d30 + dt.timedelta(days=i)],
                       "answers": day_answers[d30 + dt.timedelta(days=i)]} for i in range(SUMMARY_DAYS)]
    out["provinces"] = [{"province": name, **v} for name, v in sorted(prov.items(), key=lambda kv: (-kv[1]["connected"], kv[0]))]
    return out


def flawless_runs(fulls: Sequence[bool]) -> Dict[str, int]:
    """Serie kolejnych odpowiedzi bez błędu (pełny wynik klipu); `fulls` w kolejności czasu."""
    best = run = 0
    for f in fulls:
        run = run + 1 if f else 0
        best = max(best, run)
    return {"best": best, "current": run}


def person_records(rows: Sequence[Mapping[str, Any]], today: dt.date) -> Dict[str, Any]:
    """Rekordy osoby z odpowiedzi złożonych w BAZIE. Wiersz: `{day: date, full: bool, at: datetime}`."""
    ordered = sorted(rows, key=lambda r: (aware(r.get("at")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)))
    per_day = Counter(to_day(r.get("day")) for r in ordered if to_day(r.get("day")))
    best_day, best_n = None, 0
    for d, n in sorted(per_day.items()):
        if n > best_n:
            best_day, best_n = d, n
    streaks = streak_calendar(per_day.keys(), today)
    start, end = week_bounds(today)
    week = sum(n for d, n in per_day.items() if start <= d <= end)
    return {
        "answered": len(ordered),
        "today": per_day.get(today, 0),
        "week": week,
        "day_record": {"value": best_n, "day": best_day.isoformat() if best_day else None},
        "flawless": flawless_runs([bool(r.get("full")) for r in ordered]),
        "day_streak": streaks,
        "last_day": max(per_day).isoformat() if per_day else None,
    }


# ─── Odznaki ────────────────────────────────────────────────────────────────

BADGE_DEFS: Tuple[Tuple[str, str, str, int], ...] = (
    ("clips_25", "25 klipów", "clips", 25), ("clips_50", "50 klipów", "clips", 50), ("clips_100", "100 klipów", "clips", 100),
    ("clips_250", "250 klipów", "clips", 250), ("clips_500", "500 klipów", "clips", 500),
    ("streak_3", "Seria 3 dni", "streak", 3), ("streak_7", "Seria 7 dni", "streak", 7), ("streak_14", "Seria 14 dni", "streak", 14),
    ("streak_30", "Seria 30 dni", "streak", 30),
    ("flawless_5", "5 bez błędu", "flawless", 5), ("flawless_10", "10 bez błędu", "flawless", 10),
    ("flawless_25", "25 bez błędu", "flawless", 25),
    ("day_5", "5 klipów w dzień", "day", 5), ("day_10", "10 klipów w dzień", "day", 10), ("day_25", "25 klipów w dzień", "day", 25),
)


def badges(solved: int, records: Mapping[str, Any], lib_total: int, accuracy: Optional[float]) -> List[Dict[str, Any]]:
    """Wszystkie odznaki z flagą `earned` (aplikacja pokazuje też zablokowane). `all` = cała Wideoteka, `sharp` =
    trafność co najmniej 90% przy co najmniej 25 klipach."""
    metric = {"clips": int(solved or 0), "streak": int((records.get("day_streak") or {}).get("best") or 0),
              "flawless": int((records.get("flawless") or {}).get("best") or 0),
              "day": int((records.get("day_record") or {}).get("value") or 0)}
    out = [{"key": k, "label": label, "group": g, "threshold": n, "earned": metric[g] >= n} for k, label, g, n in BADGE_DEFS]
    out.append({"key": "all", "label": "Cała Wideoteka", "group": "clips", "threshold": int(lib_total or 0),
                "earned": bool(lib_total) and int(solved or 0) >= int(lib_total)})
    out.append({"key": "sharp", "label": "Trafność 90%+", "group": "accuracy", "threshold": 90,
                "earned": accuracy is not None and accuracy >= 0.9 and int(solved or 0) >= 25})
    return out


# ─── Rankingi ───────────────────────────────────────────────────────────────


def order_rows(rows: List[Dict[str, Any]], value_key: str = "value") -> List[Dict[str, Any]]:
    """Sortuje (wartość malejąco, trafność malejąco, nazwisko) i nadaje miejsca ex aequo: równa wartość = to samo miejsce
    (1, 1, 3). Trafność rozstrzyga tylko kolejność wiersza, nie miejsce."""
    rows.sort(key=lambda r: (-(r.get(value_key) or 0), -(r.get("accuracy") if r.get("accuracy") is not None else -1),
                             str(r.get("name") or r.get("province") or "").lower()))
    place, prev = 0, None
    for i, r in enumerate(rows, 1):
        v = r.get(value_key) or 0
        if prev is None or v != prev:
            place = i
        r["place"] = place
        prev = v
    return rows


def place_of(rows: Sequence[Mapping[str, Any]], judge_id: str) -> Optional[Dict[str, Any]]:
    for r in rows:
        if r.get("judge_id") == judge_id:
            return dict(r)
    return None


def would_place(values: Iterable[int], mine: int) -> int:
    """Miejsce, które zająłby niedołączony sędzia z `mine` klipami wśród uczestników (`values`), po zasadzie ex aequo:
    1 + liczba uczestników z większą liczbą klipów (zaproszenie „Byłbyś na N. miejscu”, 14.12.2026)."""
    return 1 + sum(1 for v in values if int(v or 0) > int(mine or 0))


def neighbors(rows: Sequence[Mapping[str, Any]], judge_id: str) -> Dict[str, Optional[Dict[str, Any]]]:
    for i, r in enumerate(rows):
        if r.get("judge_id") == judge_id:
            return {"above": dict(rows[i - 1]) if i > 0 else None, "below": dict(rows[i + 1]) if i + 1 < len(rows) else None}
    return {"above": None, "below": None}


def province_table(entries: Sequence[Mapping[str, Any]], lib_total: int, today: dt.date) -> List[Dict[str, Any]]:
    """Tabela okręgów: średni postęp (klipy i % całej Wideoteki) uczestników i liczba aktywnych (odpowiedź w BAZIE
    w ostatnich 7 dniach). Wpis: `{province, solved, last_day}`; okręgi bez uczestników pomijamy."""
    by: Dict[str, List[Mapping[str, Any]]] = {}
    for e in entries:
        if e.get("province"):
            by.setdefault(str(e["province"]), []).append(e)
    since = today - dt.timedelta(days=6)
    out = []
    for prov, items in by.items():
        avg = sum(int(i.get("solved") or 0) for i in items) / len(items)
        active = 0
        for i in items:
            ld = i.get("last_day")
            d = dt.date.fromisoformat(ld) if isinstance(ld, str) else to_day(ld)
            if d and since <= d <= today:
                active += 1
        out.append({"province": prov, "value": round(avg, 1), "avg_progress": pct(round(avg), lib_total) if lib_total else None,
                    "participants": len(items), "active": active, "accuracy": None})
    return order_rows(out)


# ─── Głos sali ──────────────────────────────────────────────────────────────


def crowd(rows: Sequence[Mapping[str, Any]], options: Sequence[Mapping[str, Any]], mine: Sequence[int]) -> Dict[str, Any]:
    """Zbiorczy rozkład odpowiedzi na klip (bez nazwisk). `rows`: odpowiedzi `{selected:[id], full:bool}`; `options`:
    odpowiedzi do wyboru `{id, text, correct}`. Poniżej `MIN_CROWD` osób procenty są ukryte (`enough: false`)."""
    n = len(rows)
    enough = n >= MIN_CROWD
    counts: Counter = Counter()
    for r in rows:
        for i in set(r.get("selected") or []):
            counts[int(i)] += 1
    hit = sum(1 for r in rows if r.get("full"))
    out = []
    for o in options:
        oid = int(o["id"])
        c = counts.get(oid, 0)
        out.append({"id": oid, "text": o.get("text") or "", "correct": bool(o.get("correct")), "chosen": oid in set(mine),
                    "count": c if enough else None, "percent": pct(c, n) if enough else None})
    return {"n": n, "enough": enough, "options": out,
            "hit": {"count": hit if enough else None, "percent": pct(hit, n) if enough else None}}


# ─── Zdarzenia interfejsu ───────────────────────────────────────────────────


def clean_events(raw: Any, now: dt.datetime) -> Tuple[List[Dict[str, Any]], int]:
    """Paczka zdarzeń z aplikacji -> (wiersze do zapisu, liczba odrzuconych). Zły kształt całości = `RaceRuleError`."""
    if not isinstance(raw, list) or len(raw) > EVENT_BATCH_MAX:
        raise RaceRuleError(422, "BAD_EVENTS", MSG_BAD_EVENTS)
    ok: List[Dict[str, Any]] = []
    dropped = 0
    for e in raw:
        if not isinstance(e, Mapping):
            dropped += 1
            continue
        kind = e.get("kind")
        if not isinstance(kind, str) or not KIND_RE.match(kind) or kind not in CLIENT_KINDS:
            dropped += 1
            continue
        clip = e.get("clip_id")
        clip = clip if isinstance(clip, int) and not isinstance(clip, bool) and 0 < clip < 10**12 else None
        ts = now
        at = e.get("at")
        if isinstance(at, str):
            try:
                parsed = aware(dt.datetime.fromisoformat(at.replace("Z", "+00:00")))
                if parsed and now - dt.timedelta(hours=48) <= parsed <= now + dt.timedelta(minutes=5):
                    ts = parsed
            except ValueError:
                pass
        data = e.get("data")
        payload = None
        if data is not None:
            try:
                payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            except (TypeError, ValueError):
                dropped += 1
                continue
            if len(payload) > EVENT_PAYLOAD_MAX:
                payload = json.dumps({"truncated": True})
        ok.append({"kind": kind, "clip_id": clip, "ts": ts, "payload": payload})
    return ok, dropped


# ─── Przypomnienia ──────────────────────────────────────────────────────────


def pick_hour(judge_id: str, day: dt.date) -> int:
    """Godzina (16-19, czas polski), od której tej osobie wolno wysłać przypomnienie danego dnia - rozkłada wysyłkę."""
    digest = hashlib.sha1(f"{judge_id}:{day.isoformat()}".encode("utf-8")).hexdigest()
    return REMIND_FROM_HOUR + int(digest[:4], 16) % (REMIND_TO_HOUR - REMIND_FROM_HOUR)


def pick_reminder(ctx: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Czy i co przypomnieć. `ctx`: now (aware), judge_id, solved, todo, prev_todo (z ostatniego przypomnienia albo None),
    active_today, streak_current, next_missing, next_label, week_gap (ile brakuje do podium tygodnia albo None),
    sent_this_week, last_sent_day (date albo None), sent_today, today_frozen (dziś wszystko rozwiązane).
    Zasady: okno 16-20 czasu polskiego i godzina osoby, nie w dniu aktywności, najwyżej 3 na tydzień ISO, co najmniej
    1 dzień przerwy, tylko gdy coś czeka. Treść wg priorytetu: zagrożona seria, brakuje do etapu, do podium, nowe klipy, ogólna.
    Wynik: `{kind, target, title, body}` albo None."""
    now = aware(ctx["now"]).astimezone(WARSAW)
    today = now.date()
    if ctx.get("active_today") or ctx.get("sent_today"):
        return None
    # Dzień zamrożony (27.12.2026): wszystko rozwiązane, nie ma czego przypominać ani czego bronić - nawet gdy licznik
    # `todo` z ostatniego odczytu jest jeszcze nieświeży. Poniedziałkowe podsumowanie tygodnia zostaje.
    frozen = bool(ctx.get("today_frozen"))
    if int(ctx.get("sent_this_week") or 0) >= WEEK_REMIND_MAX:
        return None
    last = ctx.get("last_sent_day")
    if last is not None and (today - last).days < 2:
        return None
    if not (REMIND_FROM_HOUR <= now.hour < REMIND_TO_HOUR) or now.hour < pick_hour(str(ctx.get("judge_id")), today):
        return None
    todo = int(ctx.get("todo") or 0)
    wk = ctx.get("week_summary")
    if today.weekday() == 0 and isinstance(wk, Mapping) and int(wk.get("solved") or 0) > 0:
        return week_reminder(wk)
    if todo <= 0 or frozen:
        return None
    streak = int(ctx.get("streak_current") or 0)
    if streak >= 2:
        return {"kind": "streak", "target": "race", "title": f"Seria {streak} {days_word(streak)} w zagrożeniu",
                "body": "Rozwiąż dziś jeden klip, żeby jej nie przerwać."}
    miss = ctx.get("next_missing")
    if isinstance(miss, int) and 0 < miss <= 3:
        return {"kind": "stage", "target": "race", "title": f"Brakuje {miss} {clips_gen(miss)} do etapu",
                "body": f"Etap „{ctx.get('next_label') or 'następny'}” jest tuż obok. Wideoteka czeka."}
    gap = ctx.get("week_gap")
    if isinstance(gap, int) and 0 < gap <= 3:
        return {"kind": "podium", "target": "race", "title": f"Brakuje {gap} {clips_gen(gap)} do podium tygodnia",
                "body": "Sprint tygodnia trwa do niedzieli."}
    prev = ctx.get("prev_todo")
    if isinstance(prev, int) and todo > prev:
        n = todo - prev
        return {"kind": "new", "target": "wideoteka", "title": "Nowe klipy w Wideotece",
                "body": f"{arrived(n)}. Do rozwiązania: {todo}."}
    return {"kind": "nudge", "target": "wideoteka", "title": "Wideoteka na Ciebie czeka",
            "body": f"Do rozwiązania: {todo} {clips_word(todo)}. Wystarczy jeden."}


def week_reminder(wk: Mapping[str, Any]) -> Dict[str, Any]:
    """Poniedziałkowe podsumowanie minionego tygodnia zamiast zwykłego przypomnienia."""
    n = int(wk.get("solved") or 0)
    parts = [f"Rozwiązano {n} {clips_word(n)}"]
    if wk.get("accuracy") is not None:
        parts.append(f"trafność {round(float(wk['accuracy']) * 100)}%")
    if wk.get("place"):
        parts.append(f"miejsce {wk['place']} w sprincie")
    return {"kind": "week", "target": "race", "title": "Twój tydzień w Wideotece",
            "body": ", ".join(parts) + ". Zobacz podsumowanie."}


def push_data(reminder: Mapping[str, Any]) -> Dict[str, str]:
    """Ładunek push (FCM: same napisy)."""
    return {"type": "handball_bastion", "kind": "handball_bastion", "target": str(reminder["target"]),
            "reason": str(reminder["kind"]), "tag": "handball-bastion-race", "notificationTag": "handball-bastion-race"}


# ─── Podsumowanie tygodnia ──────────────────────────────────────────────────

MIN_TOPIC_CLIPS = 3
MAX_WEEKS_BACK = 8


def _in_week(rows: Sequence[Mapping[str, Any]], start: dt.date) -> List[Mapping[str, Any]]:
    end = start + dt.timedelta(days=6)
    return [r for r in rows if to_day(r.get("day")) and start <= to_day(r.get("day")) <= end]


def week_totals(rows: Sequence[Mapping[str, Any]], start: dt.date) -> Dict[str, Any]:
    """Liczby tygodnia z odpowiedzi złożonych w BAZIE: rozwiązane, trafność (trafienia / zaznaczenia), dni aktywne."""
    wk = _in_week(rows, start)
    marks = sum(int(r.get("marks") or 0) for r in wk)
    hits = sum(int(r.get("hits") or 0) for r in wk)
    return {"solved": len(wk), "accuracy": round(hits / marks, 4) if marks else None,
            "active_days": len({to_day(r.get("day")) for r in wk})}


def week_counts(rows: Sequence[Mapping[str, Any]], start: dt.date) -> int:
    return len(_in_week(rows, start))


def week_view(rows: Sequence[Mapping[str, Any]], start: dt.date, solved_now: int, lib_total: int,
              accuracy_now: Optional[float], today: dt.date) -> Dict[str, Any]:
    """Podsumowanie tygodnia `start` (poniedziałek): liczby, odznaki zdobyte w tym tygodniu, pobite rekordy i porównanie
    z poprzednim tygodniem. Stan „na koniec tygodnia" odtwarzamy z odpowiedzi (migawka portalu nie ma historii:
    rozwiązane = obecne minus odpowiedzi z BAZY po końcu tygodnia)."""
    end = start + dt.timedelta(days=6)
    asof = min(end, today)
    after = [r for r in rows if to_day(r.get("day")) and to_day(r.get("day")) > end]
    upto = [r for r in rows if to_day(r.get("day")) and to_day(r.get("day")) <= end]
    before = [r for r in rows if to_day(r.get("day")) and to_day(r.get("day")) < start]
    cur = week_totals(rows, start)
    prev = week_totals(rows, start - dt.timedelta(days=7))
    solved_end = max(int(solved_now or 0) - len(after), 0)
    solved_before = max(solved_end - cur["solved"], 0)
    rec_end = person_records(upto, asof)
    rec_before = person_records(before, start - dt.timedelta(days=1))
    now_b = {b["key"]: b["earned"] for b in badges(solved_end, rec_end, lib_total, accuracy_now)}
    was_b = {b["key"]: b["earned"] for b in badges(solved_before, rec_before, lib_total, accuracy_now)}
    new_badges = [b for b in badges(solved_end, rec_end, lib_total, accuracy_now) if b["earned"] and not was_b.get(b["key"])]
    records = []
    for key, getter in (("day_record", lambda r: r["day_record"]["value"]), ("flawless", lambda r: r["flawless"]["best"]),
                        ("day_streak", lambda r: r["day_streak"]["best"])):
        a, b = getter(rec_before), getter(rec_end)
        if b > a and b > 0:
            records.append({"key": key, "from": a, "to": b})
    return {
        "start": start.isoformat(), "end": end.isoformat(), "current": start == week_bounds(today)[0],
        **cur, "badges": new_badges, "records": records,
        "previous": prev, "delta": {
            "solved": cur["solved"] - prev["solved"],
            "accuracy": round(cur["accuracy"] - prev["accuracy"], 4) if cur["accuracy"] is not None and prev["accuracy"] is not None else None,
            "active_days": cur["active_days"] - prev["active_days"]},
    }


MIN_COMPARE = 3


def field_compare(values: Sequence[int], mine: int) -> Optional[Dict[str, Any]]:
    """Zestawienie osoby z uczestnikami za tydzień. `values` = wyniki WSZYSTKICH uczestników (razem z moim). Miejsce ex aequo
    (remis = wspólne miejsce), `better_than_pct` = % INNYCH uczestników (bez mnie) z gorszym wynikiem (całkowity; pierwszy = 100), `solved_avg` = średnia (1 miejsce
    po przecinku). Poniżej `MIN_COMPARE` uczestników `None`, żeby nie dało się rozpoznać osób."""
    vals = [int(v or 0) for v in values]
    n = len(vals)
    if n < MIN_COMPARE:
        return None
    mine = int(mine or 0)
    worse = sum(1 for v in vals if v < mine)
    return {"place": 1 + sum(1 for v in vals if v > mine), "of": n, "better_than_pct": int(round(100 * worse / (n - 1))),
            "solved_avg": round(sum(vals) / n, 1)}


def weakest_topic(week_rows: Sequence[Mapping[str, Any]], topics_of: Any) -> Optional[Dict[str, Any]]:
    """Najsłabszy temat tygodnia: najniższa trafność przy co najmniej `MIN_TOPIC_CLIPS` klipach. `topics_of(clip_id)`
    daje listę tematów klipu (etykiety, te same co `topics` w Lekcji dnia). Remis: więcej klipów, potem nazwa."""
    hits: Dict[str, int] = {}
    marks: Dict[str, int] = {}
    clips: Dict[str, int] = {}
    for r in week_rows:
        m = int(r.get("marks") or 0)
        if not m:
            continue
        for t in topics_of(r.get("clip_id")):
            hits[t] = hits.get(t, 0) + int(r.get("hits") or 0)
            marks[t] = marks.get(t, 0) + m
            clips[t] = clips.get(t, 0) + 1
    ok = [t for t in marks if clips[t] >= MIN_TOPIC_CLIPS]
    if not ok:
        return None
    t = sorted(ok, key=lambda x: (hits[x] / marks[x], -clips[x], x))[0]
    return {"id": t, "label": t, "accuracy": round(hits[t] / marks[t], 4), "answers": clips[t]}
