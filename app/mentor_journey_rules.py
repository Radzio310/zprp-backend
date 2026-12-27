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


# ─── Na tle innych (23.12.2026) ─────────────────────────────────────────────
#
# Jak wypadam w tych samych miarach co rankingi: trafność (Bastion, trafione oznaczenia), odsetek odpowiedzi bez błędu
# (BAZA), klipy bez błędu, najdłuższa seria bez błędu, wszystkie odpowiedzi. Tylko zbiorczo (średnia, mediana, najlepszy
# wynik, miejsce, rozkład w przedziałach) - bez nazwisk; poniżej MIN_FIELD osób w polu brak zestawienia.
# Pole = uczestnicy wyścigu (zgoda) + ja. Odsetki liczymy od MIN_RATE_ANSWERS odpowiedzi (mniej = szum).
#
# Podium (27.12.2026): `podium` = osoby z miejsc 1-3 bez mnie (po jednej na wolny stopień), z wynikiem i miejscem.
# Tożsamość (imię i nazwisko, inicjały, zdjęcie) TYLKO dla osoby, którą wyścig i tak pokazuje temu widzowi z nazwiska:
# widz jest w wyścigu (zgoda) i osoba też (`visible_people`) - te same warunki co trasa i rankingi (`_viewer`,
# `_need_opt_in`: „aby widzieć innych i być widocznym”). Reszta podium = sam wynik i miejsce. `values` dalej anonimowe.

MIN_FIELD = 3
MIN_RATE_ANSWERS = 5
BUCKETS = 10
#: klucz -> (czy procent, czy wymaga minimum odpowiedzi)
METRICS = {
    "accuracy": (True, False),
    "flawless_rate": (True, True),
    "flawless_total": (False, False),
    "flawless_best": (False, False),
    "answered": (False, False),
}


def person_metrics(rows: Sequence[Mapping[str, Any]], accuracy: Any) -> Dict[str, Optional[float]]:
    """Miary jednej osoby z jej odpowiedzi w BAZIE (`full`, `at`) i trafności z Bastionu (ułamek 0..1 albo procent)."""
    ordered = _ordered(rows)
    fulls = [bool(r.get("full")) for r in ordered]
    n, ok = len(fulls), sum(fulls)
    acc = None
    if accuracy is not None:
        try:
            a = float(accuracy)
            acc = round(a * 100 if a <= 1 else a, 1)
        except (TypeError, ValueError):
            acc = None
    return {
        "accuracy": acc,
        "flawless_rate": round(100.0 * ok / n, 1) if n >= MIN_RATE_ANSWERS else None,
        "flawless_total": float(ok),
        "flawless_best": float(runs(fulls)["best"]),
        "answered": float(n),
    }


def _median(vals: List[float]) -> float:
    s = sorted(vals)
    m = len(s) // 2
    return s[m] if len(s) % 2 else (s[m - 1] + s[m]) / 2


def metric_compare(values: Sequence[Optional[float]], mine: Optional[float], percent: bool) -> Optional[Dict[str, Any]]:
    """Zestawienie jednej miary. `values` = całe pole RAZEM ze mną (None = osoba nie ma wyniku w tej mierze)."""
    vals = [float(v) for v in values if v is not None]
    if len(vals) < MIN_FIELD:
        return None
    lo, hi = (0.0, 100.0) if percent else (0.0, max(vals) or 1.0)
    width = (hi - lo) / BUCKETS or 1.0

    def bucket(v: float) -> int:
        return min(BUCKETS - 1, max(0, int((v - lo) / width)))

    active = [v for v in vals if v > 0]
    hist = [0] * BUCKETS
    for v in vals:
        hist[bucket(v)] += 1
    out: Dict[str, Any] = {
        # Mediana i średnia BEZ zer: osoby z wynikiem 0 (zajrzały, nic nie trafiły) zaniżały obraz pola. Same zera = 0.
        "of": len(vals), "avg": round(sum(active) / len(active), 1) if active else 0.0,
        "median": round(_median(active), 1) if active else 0.0, "top": round(max(vals), 1),
        "min": lo, "max": round(hi, 1), "buckets": hist,
        # Wszystkie wyniki pola, rosnąco, BEZ nazwisk i bez kolejności zgłoszeń: pod wykres „każda kropka to osoba”.
        "values": sorted(round(v, 1) for v in vals), "mine": None, "place": None, "better_than_pct": None, "bucket": None,
    }
    if mine is not None:
        m = float(mine)
        out.update({"mine": round(m, 1), "place": 1 + sum(1 for v in vals if v > m),
                    # Odsetek INNYCH osób (bez mnie) z gorszym wynikiem: pierwszy z 18 = lepiej niż 100%, nie 94%.
                    "better_than_pct": int(round(100 * sum(1 for v in vals if v < m) / max(1, len(vals) - 1))), "bucket": bucket(m)})
    return out


PODIUM_PLACES = 3


def initials(name: Any) -> Optional[str]:
    """Inicjały z pierwszych dwóch słów zaczynających się literą („Jan Kowalski” -> „JK”, „Sędzia 123” -> „S”)."""
    letters = [w[0] for w in str(name or "").replace("-", " ").split() if w[:1].isalpha()]
    return "".join(letters[:2]).upper() or None


def visible_people(people: Mapping[str, Mapping[str, Any]], me_id: str, participants: Any, viewer_in_race: bool) -> Dict[str, Dict[str, Any]]:
    """Komu wolno pokazać twarz na podium: `{judge_id: {name, initials, photo_url}}`. Reguła prywatności wyścigu - innych
    z nazwiska widzi tylko uczestnik (zgoda) i tylko innych uczestników. Widz bez zgody: nikt (pusty słownik)."""
    if not viewer_in_race:
        return {}
    allowed = {str(j) for j in participants}
    out: Dict[str, Dict[str, Any]] = {}
    for j, p in people.items():
        j = str(j)
        if j == me_id or j not in allowed:
            continue
        name = str(p.get("name") or "").strip() or None
        out[j] = {"name": name, "initials": initials(name), "photo_url": p.get("photo_url") or None}
    return out


def podium(values: Mapping[str, Optional[float]], me_id: str, visible: Optional[Mapping[str, Mapping[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Inni na podium jednej miary: `[{place, value, name, initials, photo_url}]`, od najlepszego wyniku. `values` = wynik po
    `judge_id` (razem ze mną; None = brak wyniku). Miejsca jak `metric_compare.place` (ex aequo: 1, 1, 3); bierze osoby
    z miejsc 1-3 bez mnie, najwyżej tyle, ile stopni zostaje wolnych (mój stopień odpada). Twarz tylko z `visible`
    (`visible_people`); inni = same `place` i `value`, tożsamość null. Remis: najpierw osoby z twarzą, potem po nazwisku."""
    visible = visible or {}
    field = {str(j): float(v) for j, v in values.items() if v is not None}
    mine = field.get(me_id)
    my_place = 1 + sum(1 for v in field.values() if v > mine) if mine is not None else None
    free = PODIUM_PLACES - (1 if my_place is not None and my_place <= PODIUM_PLACES else 0)

    def order(j: str):
        who = visible.get(j)
        return (-field[j], who is None, str((who or {}).get("name") or "").lower(), j)

    out: List[Dict[str, Any]] = []
    for j in sorted((j for j in field if j != me_id), key=order):
        place = 1 + sum(1 for v in field.values() if v > field[j])
        if place > PODIUM_PLACES or len(out) >= free:
            break
        who = visible.get(j) or {}
        out.append({"place": place, "value": round(field[j], 1), "name": who.get("name"), "initials": who.get("initials"),
                    "photo_url": who.get("photo_url")})
    return out


def compare(field: Mapping[str, Mapping[str, Optional[float]]], me_id: str,
            visible: Optional[Mapping[str, Mapping[str, Any]]] = None) -> Dict[str, Any]:
    """`field` = miary po `judge_id` (razem ze mną). Wynik: `{metric: zestawienie|None}` + `field_size`. Każde zestawienie
    ma też `podium` (inni z miejsc 1-3; twarze tylko z `visible`, patrz `visible_people`)."""
    mine = field.get(me_id) or {}
    out: Dict[str, Any] = {"field_size": len(field), "min_field": MIN_FIELD, "min_rate_answers": MIN_RATE_ANSWERS}
    for key, (percent, _) in METRICS.items():
        m = metric_compare([p.get(key) for p in field.values()], mine.get(key), percent)
        if m is not None:
            m["podium"] = podium({j: p.get(key) for j, p in field.items()}, me_id, visible)
        out[key] = m
    return out
