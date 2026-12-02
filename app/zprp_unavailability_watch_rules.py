"""Reguły czuwania nad meczem bez terminu (liść, bez bazy i sieci).

Niedyspozycyjność nachodząca na okno kolejki meczu BEZ ustalonej daty nie
wysyła maila od razu. Serwer czeka na termin i rozstrzyga:

* termin jest i nachodzi na niedyspozycyjność -> mail + push (`overlap`),
* termin jest i NIE nachodzi                  -> sam push (`clear`),
* termin nadal nieznany na 3 dni przed początkiem niedyspozycji (albo
  zgłoszenie złożone później)                 -> mail + push (`unknown`),
* sędzia zniknął z obsady meczu              -> czuwanie gaśnie (`drop`),
* niedyspozycja minęła bez terminu           -> czuwanie gaśnie (`expired`).
"""

from __future__ import annotations

import hashlib
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterable
from zoneinfo import ZoneInfo

from app.zprp_unavailability_rules import _iso_day, window_label

WARSAW = ZoneInfo("Europe/Warsaw")
DEADLINE_DAYS = 3

WAIT = "wait"
OVERLAP = "overlap"
CLEAR = "clear"
UNKNOWN = "unknown"
DROP = "drop"
EXPIRED = "expired"
OUTCOMES = (OVERLAP, CLEAR, UNKNOWN)

# Stany wiersza czuwania.
WATCHING = "watching"
NOTIFY_PREFIX = "notify_"
DONE_PREFIX = "done_"
CANCELLED = "cancelled"
GONE = "gone"
EXPIRED_STATE = "expired"


def _clean(value: Any) -> str:
    return str(value or "").strip()


def parse_day(value: Any) -> date | None:
    return _iso_day(value)


def warsaw_day(value: datetime | None) -> date | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(WARSAW).date()


def today_warsaw(now: datetime | None = None) -> date:
    return warsaw_day(now or datetime.now(timezone.utc))  # type: ignore[return-value]


def deadline_day(date_from: date) -> date:
    """Pierwszy dzień, w którym brak terminu meczu jest już sygnałem dla referenta."""
    return date_from - timedelta(days=DEADLINE_DAYS)


def decide(
    *,
    date_from: date,
    date_to: date,
    match_day: date | None,
    judge_present: bool | None,
    today: date,
) -> str:
    """Rozstrzygnięcie jednego czuwania; `judge_present=None` = nie wiemy."""
    if judge_present is False:
        return DROP
    if match_day is not None:
        return OVERLAP if date_from <= match_day <= date_to else CLEAR
    if date_to < today:
        return EXPIRED
    if today >= deadline_day(date_from):
        return UNKNOWN
    return WAIT


def group_key(judge_id: str, date_from: date, date_to: date, outcome: str, watch_ids: Iterable[int]) -> str:
    """Stały klucz paczki rozstrzygnięć: ten sam zestaw daje ten sam klucz (idempotencja outboxu)."""
    ids = ",".join(str(i) for i in sorted(int(i) for i in watch_ids))
    digest = hashlib.sha1(ids.encode("utf-8")).hexdigest()[:12]
    return f"watch:{_clean(judge_id)}:{date_from.isoformat()}:{date_to.isoformat()}:{outcome}:{digest}"


def lookup_key(judge_id: Any, match_id: Any) -> str:
    return f"{_clean(judge_id)}|{_clean(match_id)}"


def plan_decisions(
    rows: Iterable[dict[str, Any]],
    lookups: dict[str, dict[str, Any]],
    today: date,
) -> tuple[list[tuple[int, str, datetime | None]], list[tuple[int, str]]]:
    """(rozstrzygnięcia, wygaszone) dla wierszy w stanie `watching`.

    `lookups[lookup_key(judge, match)]` = {"match_at": datetime | None,
    "present": bool | None}. Pierwsza lista: (id, OVERLAP/CLEAR/UNKNOWN,
    termin); druga: (id, DROP/EXPIRED) do cichego wygaszenia.
    """
    decided: list[tuple[int, str, datetime | None]] = []
    dropped: list[tuple[int, str]] = []
    for row in rows:
        info = lookups.get(lookup_key(row.get("judge_id"), row.get("match_id"))) or {}
        match_at = info.get("match_at")
        outcome = decide(
            date_from=row["date_from"],
            date_to=row["date_to"],
            match_day=warsaw_day(match_at),
            judge_present=info.get("present"),
            today=today,
        )
        if outcome in (DROP, EXPIRED):
            dropped.append((int(row["id"]), outcome))
        elif outcome in OUTCOMES:
            decided.append((int(row["id"]), outcome, match_at))
    return decided, dropped


def group_decisions(
    rows_by_id: dict[int, dict[str, Any]],
    decided: list[tuple[int, str, datetime | None]],
) -> dict[str, list[int]]:
    """Paczki: jedna niedyspozycja + jeden wynik = jedna wiadomość z kilkoma meczami."""
    buckets: dict[tuple[str, date, date, str], list[int]] = {}
    for watch_id, outcome, _ in decided:
        row = rows_by_id[watch_id]
        key = (_clean(row["judge_id"]), row["date_from"], row["date_to"], outcome)
        buckets.setdefault(key, []).append(watch_id)
    return {
        group_key(judge, d_from, d_to, outcome, ids): sorted(ids)
        for (judge, d_from, d_to, outcome), ids in buckets.items()
    }


def mail_match(row: dict[str, Any]) -> dict[str, Any]:
    """Mecz do maila: dla `overlap` z prawdziwą datą, dla `unknown` nadal z oknem kolejki."""
    base = dict(row.get("match_json") or {})
    outcome = _clean(row.get("outcome")) or UNKNOWN
    match_at = row.get("resolved_match_at")
    if outcome == OVERLAP and match_at is not None:
        local = match_at.astimezone(WARSAW) if match_at.tzinfo else match_at
        base["startAt"] = local.replace(tzinfo=None).isoformat()
        for key in ("tentative", "windowStart", "windowEnd"):
            base.pop(key, None)
        return base
    base["tentative"] = True
    base["windowStart"] = row["window_start"].isoformat() if row.get("window_start") else _clean(base.get("windowStart"))
    base["windowEnd"] = row["window_end"].isoformat() if row.get("window_end") else _clean(base.get("windowEnd"))
    return base


def _range(date_from: date, date_to: date) -> str:
    return window_label(date_from.isoformat(), date_to.isoformat())


def _codes(rows: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for row in rows:
        code = _clean(row.get("match_code"))
        if code and code not in out:
            out.append(code)
    return out


def push_text(outcome: str, rows: list[dict[str, Any]]) -> tuple[str, str]:
    """(tytuł, treść) pusha dla sędziego; bez długich myślników."""
    codes = _codes(rows)
    many = len(codes) > 1
    label = ", ".join(codes[:4]) + (f" +{len(codes) - 4}" if len(codes) > 4 else "")
    first = rows[0]
    span = _range(first["date_from"], first["date_to"])
    if outcome == CLEAR:
        match_at = first.get("resolved_match_at")
        day = warsaw_day(match_at)
        when = f" {day:%d.%m.%Y}" if day and not many else ""
        title = "Termin meczu ustalony" if not many else "Terminy meczów ustalone"
        body = (
            f"{'Mecz' if not many else 'Mecze'} {label} {'odbędzie' if not many else 'odbędą'} się"
            f"{when} poza Twoją niedyspozycyjnością ({span}). Nic nie musisz robić."
        )
        return title, body
    if outcome == OVERLAP:
        match_at = first.get("resolved_match_at")
        day = warsaw_day(match_at)
        when = f" {day:%d.%m.%Y}" if day and not many else ""
        title = "Mecz wypadł w Twojej niedyspozycyjności" if not many else "Mecze wypadły w Twojej niedyspozycyjności"
        body = (
            f"{'Mecz' if not many else 'Mecze'} {label} {'odbędzie' if not many else 'odbędą'} się"
            f"{when}, w terminie niedyspozycyjności ({span}). "
            "Referent obsadowy ZPRP dostał wiadomość."
        )
        return title, body
    title = "Termin meczu nadal nieznany" if not many else "Terminy meczów nadal nieznane"
    body = (
        f"{'Mecz' if not many else 'Mecze'} {label} {'nie ma' if not many else 'nie mają'} jeszcze terminu, "
        f"a Twoja niedyspozycyjność zaczyna się {first['date_from']:%d.%m.%Y}. "
        "Referent obsadowy ZPRP dostał wiadomość o możliwej kolizji."
    )
    return title, body


def push_data(outcome: str, rows: list[dict[str, Any]]) -> dict[str, str]:
    """Ładunek FCM (same napisy). Rozpoznaje go `notificationDeepLink.ts` jako zmianę meczu.

    `type: match_change` + `matchNumber`/`matchId` otwiera ten mecz także w
    starszych wersjach aplikacji.
    """
    first = rows[0]
    return {
        "kind": "offtime_watch",
        "type": "match_change",
        "outcome": outcome,
        "matchNumber": _clean(first.get("match_code")),
        "matchId": _clean(first.get("match_id")),
        "notificationThread": f"offtime-watch-{first.get('id')}",
    }


def entry_days(entry: dict[str, Any]) -> tuple[date, date] | None:
    """Zakres dni (czas warszawski) wpisu z migawki `province_central_offtimes`."""
    def day(raw: Any) -> date | None:
        text = _clean(raw)
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return _iso_day(text)
        return warsaw_day(parsed) if parsed.tzinfo else parsed.date()

    start, end = day(entry.get("from")), day(entry.get("to"))
    if start is None:
        return None
    return start, (end if end and end >= start else start)


def snapshot_verdict(
    watch: dict[str, Any], entries: list[dict[str, Any]], synced_at: datetime | None
) -> tuple[str, str | None]:
    """Czy niedyspozycja czuwania nadal istnieje w migawce ZPRP.

    Zwraca (`keep`|`bind`|`gone`, id wpisu ZPRP do zapisania). Wnioskujemy o
    usunięciu tylko z migawki NOWSZEJ niż czuwanie, bo starsza mogła powstać
    przed zapisem w ZPRP.
    """
    offtime_id = _clean(watch.get("offtime_id"))
    created = watch.get("created_at")
    fresh = bool(
        synced_at
        and created
        and (synced_at if synced_at.tzinfo else synced_at.replace(tzinfo=timezone.utc))
        > (created if created.tzinfo else created.replace(tzinfo=timezone.utc))
    )
    if offtime_id:
        for entry in entries:
            if _clean(entry.get("source_id")) == offtime_id:
                return "keep", None
        return ("gone", None) if fresh else ("keep", None)
    for entry in entries:
        days = entry_days(entry)
        if days == (watch["date_from"], watch["date_to"]) and _clean(entry.get("source_id")):
            return "bind", _clean(entry.get("source_id"))
    for entry in entries:
        days = entry_days(entry)
        if days and days[0] <= watch["date_to"] and days[1] >= watch["date_from"]:
            return "keep", None
    return ("gone", None) if fresh else ("keep", None)
