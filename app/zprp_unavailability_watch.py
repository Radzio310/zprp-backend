"""Czuwanie nad meczem bez terminu: serwer pilnuje terminu zamiast od razu pisać do obsadowego.

Zasady (decyzje właściciela):

* mecz z ustaloną datą w zgłoszeniu idzie klasycznie, od razu (outbox maili);
* mecz BEZ daty (`tentative`) dostaje wiersz czuwania, a mail NIE idzie od razu;
* czuwanie sprawdza mecz co kilka minut: termin jest i nachodzi -> mail do
  obsadowego + push; jest i nie nachodzi -> sam push; nadal brak na 3 dni przed
  początkiem niedyspozycji (albo zgłoszenie późniejsze) -> mail "termin
  nieustalony" + push;
* czuwanie gaśnie po cichu, gdy niedyspozycja zostanie usunięta, gdy sędzia
  zniknie z obsady meczu albo gdy niedyspozycja minie; edycja zakresu zdejmuje
  stare czuwania i zakłada nowe.

Źródło terminu: `province_matches` (monitor czyta prywatne listy sędziów kontem
okręgu, więc obejmuje też mecze centralne tych sędziów, którzy są w składzie
okręgu z kontem monitora albo mają token push). Dla meczów, których monitor nie
widzi (albo widzi bez daty) pytamy publiczne API ZPRP po numerze meczu.

Odporność: decyzja jest zapisywana w wierszu PRZED wysyłką (`notify_*`), mail
idzie przez outbox z kluczem paczki jako `request_id` (idempotentnie), a push
ma znacznik `push_sent_at`. Po restarcie niedokończone paczki dochodzą same.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.db import (
    database,
    province_central_offtimes,
    province_match_judges,
    province_matches,
    zprp_unavailability_watches as W,
)
from app.zprp_unavailability_rules import is_tentative, reporter_label
from app.zprp_unavailability_watch_rules import (
    CANCELLED,
    DONE_PREFIX,
    EXPIRED,
    EXPIRED_STATE,
    GONE,
    NOTIFY_PREFIX,
    OVERLAP,
    UNKNOWN,
    WATCHING,
    group_decisions,
    lookup_key,
    mail_match,
    parse_day,
    plan_decisions,
    push_data,
    push_text,
    snapshot_verdict,
    today_warsaw,
)

log = logging.getLogger(__name__)

CYCLE_SECONDS = 10 * 60
RETENTION_DAYS = 60

_WAKE = asyncio.Event()


def wake_watch_scheduler() -> None:
    try:
        _WAKE.set()
    except RuntimeError:
        pass


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _as_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    return [item for item in (value or []) if isinstance(item, dict)]


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return dict(value) if isinstance(value, dict) else {}


# ---------------------------------------------------------------------------
# Rejestracja (wołana z /judge/offtimes/create i /update po sukcesie w ZPRP)
# ---------------------------------------------------------------------------


async def register_alert(
    *,
    request_id: str,
    judge_id: str,
    judge_name: str,
    first_name: str = "",
    last_name: str = "",
    province: str,
    date_from: date,
    date_to: date,
    reason: str,
    matches: Iterable[dict[str, Any]],
    offtime_id: str = "",
) -> dict[str, Any]:
    """Mecze z datą -> mail od razu; mecze bez daty -> czuwanie (bez maila)."""
    from app.zprp_unavailability import enqueue_overlap_mail

    items = [dict(m) for m in matches or []]
    rid = _clean(request_id) or (
        f"legacy:{_clean(judge_id)}:{date_from.isoformat()}:{date_to.isoformat()}"
    )
    sure: list[dict[str, Any]] = []
    watchable: list[dict[str, Any]] = []
    for item in items:
        if not is_tentative(item):
            sure.append(item)
        elif _clean(item.get("id")):
            watchable.append(item)
        else:
            # Bez numeru meczu nie da się go pilnować: stare zachowanie (mail od razu).
            sure.append(item)

    subject_name = reporter_label(first_name, last_name, fallback=judge_name)
    alert: dict[str, Any] = {"queued": False, "matches": 0, "status": "not_required"}
    if sure:
        alert = await enqueue_overlap_mail(
            request_id=_clean(request_id),
            judge_id=judge_id,
            judge_name=judge_name,
            province=province,
            date_from=date_from,
            date_to=date_to,
            reason=reason,
            matches=sure,
            first_name=first_name,
            last_name=last_name,
        )
    watching = 0
    for item in watchable:
        if await _insert_watch(
            request_id=rid,
            judge_id=judge_id,
            judge_name=judge_name,
            subject_name=subject_name,
            province=province,
            date_from=date_from,
            date_to=date_to,
            reason=reason,
            item=item,
            offtime_id=offtime_id,
        ):
            watching += 1
    if watchable:
        wake_watch_scheduler()
        if not sure:
            alert = {"queued": False, "matches": 0, "status": "watching"}
        alert["watching"] = len(watchable)
    return alert


async def _insert_watch(
    *,
    request_id: str,
    judge_id: str,
    judge_name: str,
    subject_name: str,
    province: str,
    date_from: date,
    date_to: date,
    reason: str,
    item: dict[str, Any],
    offtime_id: str,
) -> bool:
    from app.zprp_unavailability import DEFAULT_CATEGORIES, _settings_row, central_conflicts

    cfg = await _settings_row()
    kept = central_conflicts([item], cfg.get("categories") or DEFAULT_CATEGORIES)
    if not kept:
        return False  # kategoria wyłączona w konfiguracji: nic do pilnowania
    snapshot = kept[0]
    values = {
        "request_id": request_id[:180],
        "judge_id": _clean(judge_id),
        "judge_name": _clean(judge_name) or f"Sędzia {judge_id}",
        "subject_name": _clean(subject_name) or None,
        "province": _clean(province) or None,
        "match_id": _clean(snapshot.get("id")),
        "match_code": _clean(snapshot.get("code")),
        "date_from": date_from,
        "date_to": date_to,
        "reason": _clean(reason),
        "offtime_id": _clean(offtime_id) or None,
        "window_start": parse_day(snapshot.get("windowStart")),
        "window_end": parse_day(snapshot.get("windowEnd")),
        "match_json": snapshot,
        "state": WATCHING,
    }
    try:
        await database.execute(
            pg_insert(W)
            .values(**values)
            .on_conflict_do_nothing(constraint="uq_zprp_unavail_watch_request_match")
        )
    except Exception:
        existing = await database.fetch_one(
            select(W.c.id).where(
                W.c.request_id == values["request_id"],
                W.c.match_id == values["match_id"],
            )
        )
        if not existing:
            await database.execute(W.insert().values(**values))
    return True


async def old_offtime_range(judge_id: str, offtime_id: str) -> tuple[date, date] | None:
    """Dotychczasowy zakres wpisu ZPRP z migawki serwera (przed edycją albo usunięciem)."""
    from app.zprp_unavailability_watch_rules import entry_days

    oid = _clean(offtime_id)
    if not oid:
        return None
    rows = await database.fetch_all(
        select(province_central_offtimes.c.data_json).where(
            province_central_offtimes.c.judge_id == _clean(judge_id)
        )
    )
    for row in rows:
        for entry in _as_list(row["data_json"]):
            if _clean(entry.get("source_id")) == oid:
                return entry_days(entry)
    return None


async def retire_watches(
    judge_id: str,
    *,
    offtime_id: str = "",
    old_range: tuple[date, date] | None = None,
    keep_request_id: str = "",
) -> int:
    """Cicho zdejmij czuwania usuniętej albo edytowanej niedyspozycji."""
    conditions = []
    if _clean(offtime_id):
        conditions.append(W.c.offtime_id == _clean(offtime_id))
    if old_range:
        conditions.append(
            and_(
                W.c.offtime_id.is_(None),
                W.c.date_from == old_range[0],
                W.c.date_to == old_range[1],
            )
        )
    if not conditions:
        return 0
    stmt = (
        update(W)
        .where(W.c.judge_id == _clean(judge_id), W.c.state == WATCHING, or_(*conditions))
        .values(state=CANCELLED, updated_at=datetime.now(timezone.utc))
    )
    if _clean(keep_request_id):
        stmt = stmt.where(W.c.request_id != _clean(keep_request_id)[:180])
    rows = await database.fetch_all(stmt.returning(W.c.id))
    return len(rows)


# ---------------------------------------------------------------------------
# Odczyt terminu meczu
# ---------------------------------------------------------------------------


async def _lookup_from_monitor(match_id: str, judge_id: str) -> dict[str, Any]:
    rows = [
        dict(r)
        for r in await database.fetch_all(
            select(
                province_matches.c.match_at,
                province_matches.c.active,
                province_matches.c.updated_at,
            )
            .where(province_matches.c.match_id == match_id)
            .order_by(province_matches.c.updated_at.desc())
        )
    ]
    present: bool | None = None
    match_at = None
    if rows:
        active = [r for r in rows if r["active"]]
        if not active:
            # Mecz zniknął z terminarzy wszystkich okręgów: nie ma czego pilnować.
            present = False
        for r in active:
            if r["match_at"] is not None:
                match_at = r["match_at"]
                break
    crew = [
        dict(r)
        for r in await database.fetch_all(
            select(province_match_judges.c.active).where(
                province_match_judges.c.match_id == match_id,
                province_match_judges.c.judge_id == judge_id,
            )
        )
    ]
    if crew and present is None:
        present = any(r["active"] for r in crew)
    return {"match_at": match_at, "present": present, "covered": bool(rows)}


async def _lookup_from_public_api(client: Any, match_id: str, judge_id: str) -> dict[str, Any]:
    from app.province_match_monitor import (
        _api_to_state,
        _crew_judge_ids,
        _fetch_public_details,
        parse_match_at,
    )

    payload = await _fetch_public_details(client, match_id, timeout=15.0, retries=1)
    state = _api_to_state(payload or {}, {}) if payload else None
    if not state:
        return {"match_at": None, "present": None}
    crew = _crew_judge_ids(state)
    return {
        "match_at": parse_match_at(state.get("data_fakt") or state.get("data_prop")),
        # Numery obsady z publicznego API są wiarygodne; brak jakichkolwiek = nie wiemy.
        "present": (judge_id in crew) if crew else None,
    }


async def _lookups(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    client = None
    try:
        for row in rows:
            key = lookup_key(row["judge_id"], row["match_id"])
            if key in out:
                continue
            info = await _lookup_from_monitor(_clean(row["match_id"]), _clean(row["judge_id"]))
            if info["match_at"] is None and info["present"] is not False:
                try:
                    if client is None:
                        from httpx import AsyncClient

                        client = AsyncClient(follow_redirects=True)
                    api = await _lookup_from_public_api(
                        client, _clean(row["match_id"]), _clean(row["judge_id"])
                    )
                    info["match_at"] = api["match_at"]
                    if info["present"] is None:
                        info["present"] = api["present"]
                except Exception:  # noqa: BLE001 - źródło pomocnicze, nie blokuje cyklu
                    log.warning("Czuwanie niedyspozycji: API meczu %s niedostępne", row["match_id"], exc_info=True)
            out[key] = info
    finally:
        if client is not None:
            await client.aclose()
    return out


# ---------------------------------------------------------------------------
# Cykl
# ---------------------------------------------------------------------------


async def _reconcile_with_snapshot(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Wygaś czuwania niedyspozycji, której nie ma już w migawce ZPRP; dowiąż numery wpisów."""
    by_judge: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_judge.setdefault(_clean(row["judge_id"]), []).append(row)
    alive: list[dict[str, Any]] = []
    for judge_id, items in by_judge.items():
        snap = [
            dict(r)
            for r in await database.fetch_all(
                select(
                    province_central_offtimes.c.data_json,
                    province_central_offtimes.c.synced_at,
                    province_central_offtimes.c.active,
                ).where(province_central_offtimes.c.judge_id == judge_id)
            )
        ]
        snap = [r for r in snap if r["active"]]
        if not snap:
            alive.extend(items)  # brak migawki: nie wnioskujemy o usunięciu
            continue
        entries: list[dict[str, Any]] = []
        for r in snap:
            entries.extend(_as_list(r["data_json"]))
        synced_at = max((r["synced_at"] for r in snap if r["synced_at"]), default=None)
        for row in items:
            verdict, source_id = snapshot_verdict(row, entries, synced_at)
            if verdict == "gone":
                await database.execute(
                    update(W)
                    .where(W.c.id == row["id"], W.c.state == WATCHING)
                    .values(state=CANCELLED, updated_at=datetime.now(timezone.utc))
                )
                continue
            if verdict == "bind" and source_id:
                await database.execute(
                    update(W).where(W.c.id == row["id"]).values(offtime_id=source_id)
                )
            alive.append(row)
    return alive


async def _decide_open_watches(now: datetime) -> int:
    rows = [
        dict(r)
        for r in await database.fetch_all(select(W).where(W.c.state == WATCHING).order_by(W.c.id.asc()))
    ]
    if not rows:
        return 0
    rows = await _reconcile_with_snapshot(rows)
    if not rows:
        return 0
    lookups = await _lookups(rows)
    decided, dropped = plan_decisions(rows, lookups, today_warsaw(now))
    for watch_id, outcome in dropped:
        await database.execute(
            update(W)
            .where(W.c.id == watch_id, W.c.state == WATCHING)
            .values(
                state=EXPIRED_STATE if outcome == EXPIRED else GONE,
                last_checked_at=now,
                updated_at=now,
            )
        )
    by_id = {int(r["id"]): r for r in rows}
    match_at_of = {watch_id: match_at for watch_id, _, match_at in decided}
    for key, ids in group_decisions(by_id, decided).items():
        outcome = next(o for i, o, _ in decided if i == ids[0])
        for watch_id in ids:
            # Zapis decyzji przed wysyłką: warunek `state = watching` robi z tego
            # atomowe przejęcie (drugi proces nic nie zmieni).
            await database.execute(
                update(W)
                .where(W.c.id == watch_id, W.c.state == WATCHING)
                .values(
                    state=NOTIFY_PREFIX + outcome,
                    outcome_key=key,
                    resolved_match_at=match_at_of.get(watch_id),
                    last_checked_at=now,
                    updated_at=now,
                )
            )
    open_ids = [int(r["id"]) for r in rows]
    await database.execute(update(W).where(W.c.id.in_(open_ids)).values(last_checked_at=now))
    return len(decided)


async def _deliver_pending() -> int:
    from app.zprp_unavailability import enqueue_overlap_mail

    rows = [
        dict(r)
        for r in await database.fetch_all(
            select(W).where(W.c.state.like(NOTIFY_PREFIX + "%")).order_by(W.c.id.asc())
        )
    ]
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(_clean(row["outcome_key"]) or f"watch-row:{row['id']}", []).append(row)
    delivered = 0
    for key, items in groups.items():
        outcome = _clean(items[0]["state"])[len(NOTIFY_PREFIX):]
        first = items[0]
        enriched = [{**r, "outcome": outcome} for r in items]
        if outcome in (OVERLAP, UNKNOWN) and any(r["mail_queued_at"] is None for r in items):
            try:
                await enqueue_overlap_mail(
                    request_id=key,
                    judge_id=_clean(first["judge_id"]),
                    judge_name=_clean(first["judge_name"]),
                    province=_clean(first["province"]),
                    date_from=first["date_from"],
                    date_to=first["date_to"],
                    reason=_clean(first["reason"]),
                    matches=[mail_match(r) for r in enriched],
                    subject_name=_clean(first["subject_name"]),
                )
            except Exception:  # noqa: BLE001 - spróbujemy w następnym cyklu
                log.exception("Czuwanie niedyspozycji: kolejkowanie maila %s nie powiodło się", key)
                continue
            await database.execute(
                update(W)
                .where(W.c.id.in_([r["id"] for r in items]))
                .values(mail_queued_at=datetime.now(timezone.utc))
            )
        if any(r["push_sent_at"] is None for r in items):
            claimed = await database.fetch_all(
                update(W)
                .where(W.c.id.in_([r["id"] for r in items]), W.c.push_sent_at.is_(None))
                .values(push_sent_at=datetime.now(timezone.utc))
                .returning(W.c.id)
            )
            if claimed:
                try:
                    from app.push.push import send_push_to_judges

                    title, body = push_text(outcome, enriched)
                    await send_push_to_judges(
                        [_clean(first["judge_id"])],
                        title,
                        body,
                        push_data(outcome, enriched),
                        app_variant="baza",
                    )
                except Exception:  # noqa: BLE001 - push nie może zablokować maila; zwalniamy znacznik
                    log.exception("Czuwanie niedyspozycji: push %s nie powiódł się", key)
                    await database.execute(
                        update(W).where(W.c.id.in_([r["id"] for r in claimed])).values(push_sent_at=None)
                    )
                    continue
        await database.execute(
            update(W)
            .where(W.c.id.in_([r["id"] for r in items]))
            .values(state=DONE_PREFIX + outcome, updated_at=datetime.now(timezone.utc))
        )
        delivered += 1
    return delivered


async def run_watch_cycle(now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(timezone.utc)
    delivered_old = await _deliver_pending()  # niedokończone po restarcie
    decided = await _decide_open_watches(now)
    delivered_new = await _deliver_pending() if decided else 0
    await database.execute(
        delete(W).where(
            W.c.state != WATCHING,
            W.c.state.not_like(NOTIFY_PREFIX + "%"),
            W.c.updated_at < now - timedelta(days=RETENTION_DAYS),
        )
    )
    return {"decided": decided, "delivered": delivered_old + delivered_new}


async def run_watch_scheduler() -> None:
    while True:
        try:
            await run_watch_cycle()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Czuwanie niedyspozycji: cykl nie powiódł się")
        try:
            await asyncio.wait_for(_WAKE.wait(), timeout=CYCLE_SECONDS)
            _WAKE.clear()
        except asyncio.TimeoutError:
            pass
