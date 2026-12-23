"""MÓJ PRZEBIEG (23.12.2026) - przegląd własnego rozwiązywania klipów Wideoteki, bez sieci i bazy.

Wejście: odpowiedzi złożone w BAZIE (`mentor_race_answers`, source=answer), wiersz
`{clip_id, day, at, full, hits, marks}`; `codes` = kod klipu po `clip_id`. Wyjście (`journey`):
  - liczby: odpowiedzi, bez błędu, z błędem, trafność całości (procent odpowiedzi bez błędu),
  - seria bez błędu: bieżąca i najdłuższa, z numerami pierwszej i ostatniej odpowiedzi (podświetlenie na pasku),
  - seria dni (ta sama reguła z wolnym dniem co w wyścigu) i dzień rekordowy,
  - `answers`: każda odpowiedź po kolei (pasek odpowiedzi; klik otwiera klip) z pytaniem, odpowiedziami do wyboru
    (`options`: co było prawidłowe i co wskazałem), miniaturą, meczem i znacznikiem dyskusji pary,
  - `trend`: trafność krocząca z ostatnich TREND_WINDOW odpowiedzi po każdej odpowiedzi (linia trafności),
  - `days`: ostatnie DAYS_BACK dni z podziałem bez błędu / z błędem (słupki), także dni puste,
  - `calendar`: CALENDAR_WEEKS pełnych tygodni ISO (kratki jak na ekranie głównym: active / frozen / empty / future).
Kontrakt: docs/moj-przebieg-api.md. Testy: tests/test_mentor_journey_rules.py.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from typing import Any, Dict, List, Mapping, Optional, Sequence

from app import mentor_race_rules as RR

TREND_WINDOW = 10
DAYS_BACK = 30
CALENDAR_WEEKS = 16
ANSWERS_MAX = 5000


def _ordered(rows: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    floor = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    return sorted(rows, key=lambda r: (RR.aware(r.get("at")) or floor, int(r.get("clip_id") or 0)))


def runs(fulls: Sequence[bool]) -> Dict[str, Optional[int]]:
    """Seria bez błędu: `current`/`best` i zakresy (numery odpowiedzi od 1; None, gdy seria pusta).
    Przy remisie najdłuższa = najświeższa (ta, którą widać na końcu paska)."""
    best = run = 0
    best_from: Optional[int] = None
    best_to: Optional[int] = None
    run_from: Optional[int] = None
    for i, f in enumerate(fulls, start=1):
        if f:
            if run == 0:
                run_from = i
            run += 1
            if run >= best:
                best, best_from, best_to = run, run_from, i
        else:
            run, run_from = 0, None
    return {"current": run, "current_from": run_from if run else None, "best": best,
            "best_from": best_from if best else None, "best_to": best_to if best else None}


def trend(fulls: Sequence[bool], window: int = TREND_WINDOW) -> List[Dict[str, Any]]:
    """Trafność krocząca po każdej odpowiedzi: procent bez błędu wśród ostatnich `window` (na starcie - wszystkich dotąd)."""
    out: List[Dict[str, Any]] = []
    acc = 0
    for i, f in enumerate(fulls):
        acc += 1 if f else 0
        if i >= window and fulls[i - window]:
            acc -= 1
        n = min(i + 1, window)
        out.append({"n": i + 1, "pct": round(100.0 * acc / n, 1)})
    return out


def days(rows: Sequence[Mapping[str, Any]], today: dt.date, back: int = DAYS_BACK) -> List[Dict[str, Any]]:
    """Ostatnie `back` dni (do dziś włącznie, od najstarszego): `{d, flawless, error}`."""
    ok: Counter = Counter()
    bad: Counter = Counter()
    for r in rows:
        d = RR.to_day(r.get("day"))
        if not d:
            continue
        (ok if r.get("full") else bad)[d] += 1
    out = []
    for i in range(back - 1, -1, -1):
        d = today - dt.timedelta(days=i)
        out.append({"d": d.isoformat(), "flawless": ok.get(d, 0), "error": bad.get(d, 0)})
    return out


def _iso(value: Any) -> Optional[str]:
    m = RR.aware(value)
    return m.isoformat() if m else None


def options_view(raw_options: Any, raw_selected: Any) -> List[Dict[str, Any]]:
    """Odpowiedzi do wyboru z chwili odpowiedzi: `{id, text, correct, chosen}` (zapis z `on_clip`, JSON albo lista)."""
    import json

    def load(v: Any) -> Any:
        if isinstance(v, str):
            try:
                return json.loads(v)
            except ValueError:
                return None
        return v

    opts, sel = load(raw_options), load(raw_selected)
    chosen = {int(x) for x in sel if isinstance(x, (int, float)) and not isinstance(x, bool)} if isinstance(sel, list) else set()
    out = []
    for o in opts if isinstance(opts, list) else []:
        if not isinstance(o, dict) or o.get("id") is None:
            continue
        try:
            oid = int(o["id"])
        except (TypeError, ValueError):
            continue
        out.append({"id": oid, "text": str(o.get("text") or ""), "correct": bool(o.get("correct")), "chosen": oid in chosen})
    return out


def journey(rows: Sequence[Mapping[str, Any]], today: dt.date, codes: Mapping[int, Optional[str]],
            extra: Optional[Mapping[int, Mapping[str, Any]]] = None) -> Dict[str, Any]:
    """`extra` (po `clip_id`): pola dokładane do odpowiedzi - `question`, `thumb`, `game`, `discussion`, `flagged`."""
    ordered = _ordered(rows)
    fulls = [bool(r.get("full")) for r in ordered]
    total = len(ordered)
    ok = sum(fulls)
    per_day = Counter(RR.to_day(r.get("day")) for r in ordered if RR.to_day(r.get("day")))
    best_day, best_n = None, 0
    for d, n in sorted(per_day.items()):
        if n > best_n:
            best_day, best_n = d, n
    cal = RR.streak_calendar(per_day.keys(), today)
    answers = []
    for i, r in enumerate(ordered, start=1):
        cid = int(r.get("clip_id") or 0)
        day = RR.to_day(r.get("day"))
        hits, marks = r.get("hits"), r.get("marks")
        answers.append({
            "n": i, "clip_id": cid, "clip_code": codes.get(cid) or None, "at": _iso(r.get("at")),
            "day": day.isoformat() if day else None, "full": bool(r.get("full")),
            "hits": int(hits) if hits is not None else None, "marks": int(marks) if marks is not None else None,
            "options": options_view(r.get("options"), r.get("selected")),
            "question": None, "thumb": None, "game": None, "discussion": None, "flagged": False,
            **dict((extra or {}).get(cid) or {}),
        })
    clipped = total > ANSWERS_MAX
    return {
        "answered": total,
        "flawless_total": ok,
        "error_total": total - ok,
        "accuracy": RR.pct(ok, total),
        "flawless": runs(fulls),
        "day_streak": {"current": cal["current"], "best": cal["best"], "freeze_available": cal["freeze_available"]},
        "best_day": {"d": best_day.isoformat() if best_day else None, "value": best_n},
        "today": per_day.get(today, 0),
        "first_day": min(per_day).isoformat() if per_day else None,
        "last_day": max(per_day).isoformat() if per_day else None,
        "answers": answers[-ANSWERS_MAX:] if clipped else answers,
        "answers_clipped": clipped,
        "trend_window": TREND_WINDOW,
        "trend": trend(fulls)[-ANSWERS_MAX:],
        "days": days(ordered, today),
        "calendar": RR.day_grid(ordered, today, cal["history"], weeks=CALENDAR_WEEKS),
    }
