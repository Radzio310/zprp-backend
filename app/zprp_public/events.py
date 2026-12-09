"""Wydarzenia portalu BAZA pod Ręką (EHF EURO 2026 i kolejne) - trasy i synchronizacja.

Reguły: `event_rules` (czyste), katalog: `event_catalog`, zapis: `event_store`.
Kontrakt dla klienta: dokument „Wydarzenia - v1” (BAZA_web `apiClient/handball/events.ts`).

Źródło EHF nie ma oficjalnego API - czytamy publiczne trasy serwisu turnieju
(`GetStandingMatches` = wszystkie mecze, `GetMatchDetailsStatistics` = obsada,
delegaci, statystyki, raport PDF). Awaria EHF nie psuje portalu: zostaje ostatni
zapis z `source.ok = false`. Wyłącznik pętli: `EVENTS_SYNC_DISABLED=1`.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request, Response

from app.admin_guard import admin_write_guard
from app.zprp_public import event_catalog as CAT, event_rules as R, event_stats as ES, event_store as S

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/handball", tags=["handball_events"])
admin_router = APIRouter(prefix="/api/v1/handball", tags=["handball_events_admin"], dependencies=[Depends(admin_write_guard)])

HOT_INTERVAL = 120
IDLE_INTERVAL = 1200
START_DELAY = 25
TIMEOUT = httpx.Timeout(20.0, connect=10.0)
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; HandballPortal/1.0)", "Accept": "application/json"}
CACHE_TTL = 30.0
RECENT_DAYS = 14

_built: Dict[str, Dict[str, Any]] = {}  # slug -> {"at", "full", "details", "overrides"}
_locks: Dict[str, asyncio.Lock] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def invalidate(slug: Optional[str] = None) -> None:
    if slug:
        _built.pop(slug, None)
    else:
        _built.clear()


# ---------------------------------------------------------------- synchronizacja

async def _get_json(client: httpx.AsyncClient, url: str, params: Dict[str, Any]) -> Any:
    resp = await client.get(url, params=params)
    resp.raise_for_status()
    return resp.json()


async def sync_event(slug: str) -> Dict[str, Any]:
    """Jedna synchronizacja wydarzenia. Zwraca {ok, matches, details, hot, error?}."""
    ev = CAT.get(slug)
    if not ev:
        raise KeyError(slug)
    src = ev["source"]
    lock = _locks.setdefault(slug, asyncio.Lock())
    async with lock:
        stored = await S.load(slug)
        old = stored["payload"] or {}
        details: Dict[str, Any] = dict(old.get("details") or {})
        now = _now()
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS, follow_redirects=True) as client:
                raw = await _get_json(client, f"{src['base']}/umbraco/api/competitionapi/GetStandingMatches",
                                      {"contentId": src["standings_content_id"], "competitionId": src["competition_id"]})
                matches = R.tournament_matches(raw, src["round_id"])
                if not matches:
                    raise ValueError("EHF nie zwrócił meczów turnieju")
                fetched = 0
                for m in matches:
                    if not R.details_due(m, details.get(m["id"]), now):
                        continue
                    try:
                        d = await _get_json(client, f"{src['base']}/umbraco/api/matchdetailapi/GetMatchDetailsStatistics",
                                            {"matchId": m["id"], "contentId": src["match_content_id"]})
                        details[m["id"]] = R.trim_details(d, _now().isoformat())
                        fetched += 1
                    except (httpx.HTTPError, ValueError) as exc:
                        log.warning("[events] szczegóły %s: %s", m["id"], exc)
                    await asyncio.sleep(0.3)  # grzecznie wobec serwisu EHF
            await S.save(slug, {"matches": matches, "details": details}, True, None)
            invalidate(slug)
            return {"ok": True, "matches": len(matches), "details": fetched, "hot": R.hot(matches, now)}
        except Exception as exc:  # noqa: BLE001 - awaria źródła nie może zabić portalu
            log.warning("[events] synchronizacja %s nieudana: %s", slug, exc)
            await S.save(slug, None, False, "Źródło EHF chwilowo niedostępne - pokazujemy ostatnie dane.")
            invalidate(slug)
            return {"ok": False, "error": str(exc)[:300], "hot": R.hot(old.get("matches") or [], now)}


def _active_slugs(today) -> List[str]:
    out = []
    for slug, ev in CAT.EVENTS.items():
        start = datetime.fromisoformat(ev["starts_on"]).date()
        end = datetime.fromisoformat(ev["ends_on"]).date()
        if start - timedelta(days=30) <= today <= end + timedelta(days=RECENT_DAYS):
            out.append(slug)
    return out


async def run_events_scheduler() -> None:
    if os.getenv("EVENTS_SYNC_DISABLED", "").strip().lower() in ("1", "true", "yes"):
        log.info("[events] pętla wyłączona (EVENTS_SYNC_DISABLED)")
        return
    await asyncio.sleep(START_DELAY)
    while True:
        hot = False
        try:
            for slug in _active_slugs(_now().astimezone(R.WARSAW).date()):
                result = await sync_event(slug)
                hot = hot or bool(result.get("hot"))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - pętla nie może umrzeć
            log.exception("[events] cykl synchronizacji")
        await asyncio.sleep(HOT_INTERVAL if hot else IDLE_INTERVAL)


# ---------------------------------------------------------------- odczyt

async def _state(slug: str) -> Dict[str, Any]:
    """Zbudowany widok wydarzenia (pamięć procesu na 30 s albo do synchronizacji/korekty)."""
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    hit = _built.get(slug)
    if hit and time.monotonic() - hit["at"] < CACHE_TTL:
        return hit
    stored = await S.load(slug)
    overrides = await S.overrides(slug)
    payload = stored["payload"] or {}
    full = R.build_event(ev, payload, overrides, _now(), stored["state"])
    hit = {"at": time.monotonic(), "full": full, "details": payload.get("details") or {}, "overrides": overrides}
    _built[slug] = hit
    return hit


def _summary_of(full: Dict[str, Any]) -> Dict[str, Any]:
    keys = ("slug", "name", "short_name", "starts_on", "ends_on", "status", "accent", "accent2", "hosts", "home_city",
            "focus_team", "next_match", "live_count", "today_count", "matches_total", "matches_played", "headline")
    return {k: full.get(k) for k in keys}


async def _visible() -> List[Dict[str, Any]]:
    today = _now().astimezone(R.WARSAW).date()
    out = []
    for slug, ev in CAT.EVENTS.items():
        end = datetime.fromisoformat(ev["ends_on"]).date()
        if today > end + timedelta(days=RECENT_DAYS):
            continue
        out.append(await _state(slug))
    return out


def _dt(card: Dict[str, Any]) -> Optional[datetime]:
    return R.parse_client_dt(card.get("scheduled_at"))


@router.get("/events")
async def events_list() -> Dict[str, Any]:
    """Aktywne i nadchodzące wydarzenia (+ zakończone do 14 dni wstecz)."""
    return {"items": [_summary_of(s["full"]) for s in await _visible()]}


@router.get("/events/feed")
async def events_feed() -> Dict[str, Any]:
    """Jedno zapytanie dla ekranu „Dziś”: mecze dnia, ostatnie wyniki i najbliższe mecze wydarzeń."""
    states = await _visible()
    now = _now()
    today = now.astimezone(R.WARSAW).date()
    cards = [c for s in states for c in s["full"]["matches"]]
    todays = sorted((c for c in cards if _dt(c) and _dt(c).astimezone(R.WARSAW).date() == today), key=R._sort_key)
    recent = sorted((c for c in cards if c["status"] == "finished"), key=R._sort_key, reverse=True)[:8]
    upcoming = [c for c in sorted(cards, key=R._sort_key)
                if c["status"] == "scheduled" and _dt(c) and _dt(c).astimezone(R.WARSAW).date() >= today][:8]
    return {"today": todays, "recent": recent, "upcoming": upcoming, "events": [_summary_of(s["full"]) for s in states]}


@router.get("/events/matches")
async def events_matches(
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    limit: int = Query(300, ge=1, le=500),
) -> Dict[str, Any]:
    """Mecze wszystkich aktywnych wydarzeń w przedziale [date_from, date_to)."""
    lo, hi = R.parse_client_dt(date_from), R.parse_client_dt(date_to)
    if (date_from and lo is None) or (date_to and hi is None):
        raise HTTPException(400, "Niepoprawna data (oczekiwany format ISO)")
    items = []
    for s in await _visible():
        for c in s["full"]["matches"]:
            dt = _dt(c)
            if dt is None or (lo and dt < lo) or (hi and dt >= hi):
                continue
            items.append(c)
    items.sort(key=R._sort_key)
    return {"items": items[:limit]}


@router.get("/events/match/{match_id}")
async def event_match(match_id: str) -> Dict[str, Any]:
    parsed = R.parse_match_id(match_id)
    if not parsed:
        raise HTTPException(404, "Nie znaleziono meczu")
    slug = parsed[0]
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono meczu")
    s = await _state(slug)
    out = R.match_detail(ev, s["full"], s["details"], s["overrides"], match_id)
    if out is None:
        raise HTTPException(404, "Nie znaleziono meczu")
    return out


@router.get("/events/{slug}/calendar.ics")
async def event_calendar(slug: str, team: Optional[str] = Query(None, max_length=3)) -> Response:
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    s = await _state(slug)
    body = R.build_ics(ev, s["full"]["matches"], _now(), team)
    name = f"{slug}{'-' + team.lower() if team else ''}.ics"
    return Response(body, media_type="text/calendar; charset=utf-8",
                    headers={"Content-Disposition": f'inline; filename="{name}"', "Cache-Control": "public, max-age=300"})


@router.get("/events/{slug}/stats")
async def event_stats(slug: str) -> Dict[str, Any]:
    """Statystyki turnieju: strzelczynie, bramkarki, kary, drużyny, rekordy, frekwencja."""
    s = await _state(slug)
    if "stats" not in s:
        s["stats"] = ES.build_stats(CAT.get(slug), s["full"]["matches"], s["details"])
    return s["stats"]


@router.get("/events/{slug}")
async def event_full(slug: str) -> Dict[str, Any]:
    return (await _state(slug))["full"]


# ---------------------------------------------------------------- korekty admina

async def _read_guard(authorization: Optional[str] = Header(default=None)) -> None:
    from app.pod_reka import admin_read_guard  # import w środku: ciężki moduł, bez cykli przy starcie

    await admin_read_guard(authorization)


def _check(slug: str, match_id: str) -> None:
    if not CAT.get(slug):
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    parsed = R.parse_match_id(match_id)
    if not parsed or parsed[0] != slug:
        raise HTTPException(404, "Nie znaleziono meczu tego wydarzenia")


@router.get("/events/{slug}/overrides/{match_id}", dependencies=[Depends(_read_guard)])
async def get_override(slug: str, match_id: str) -> Dict[str, Any]:
    _check(slug, match_id)
    return await S.override_row(slug, match_id) or {"match_id": match_id, "fields": {}, "updated_by": None, "updated_at": None}


@admin_router.put("/events/{slug}/overrides/{match_id}")
async def put_override(slug: str, match_id: str, request: Request, fields: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Pełna korekta meczu (zastępuje poprzednią). Pusty obiekt `{}` usuwa korektę."""
    _check(slug, match_id)
    try:
        clean = R.validate_override(fields)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    out = await S.put_override(slug, match_id, clean, request.headers.get("X-Admin-Actor", "admin"))
    invalidate(slug)
    return out


@admin_router.post("/events/{slug}/sync")
async def force_sync(slug: str) -> Dict[str, Any]:
    if not CAT.get(slug):
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    return await sync_event(slug)
