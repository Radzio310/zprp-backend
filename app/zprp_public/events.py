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
import hashlib

from fastapi import APIRouter, Body, Depends, File, Header, HTTPException, Query, Request, Response, UploadFile

from app.admin_guard import admin_write_guard
from app.zprp_public import event_catalog as CAT, event_report as REP, event_rules as R, event_stats as ES, event_store as S
from app.zprp_public import event_app as AP, event_duties as DU, event_ticker as TK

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
REPORTS_PER_CYCLE = 12  # protokoły PDF na jeden cykl (pierwsze wypełnienie rozkłada się na kilka cykli)
TICKER_TTL = 15.0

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
        reports: Dict[str, Any] = dict(old.get("reports") or {})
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
                got = 0
                for m in matches:
                    if got >= REPORTS_PER_CYCLE:
                        break
                    det = details.get(m["id"])
                    if not R.report_due(m, det, reports.get(m["id"]), now):
                        continue
                    rep = await _fetch_report(client, m, det["report_pdf"])
                    if rep is not None:
                        reports[m["id"]] = rep
                        got += 1
                    await asyncio.sleep(0.3)
            changes = R.track_changes(old.get("matches") or [], matches, old.get("changes") or {}, now)
            await S.save(slug, {"matches": matches, "details": details, "reports": reports, "changes": changes}, True, None)
            invalidate(slug)
            return {"ok": True, "matches": len(matches), "details": fetched, "reports": got, "hot": R.hot(matches, now)}
        except Exception as exc:  # noqa: BLE001 - awaria źródła nie może zabić portalu
            log.warning("[events] synchronizacja %s nieudana: %s", slug, exc)
            await S.save(slug, None, False, "Źródło EHF chwilowo niedostępne - pokazujemy ostatnie dane.")
            invalidate(slug)
            return {"ok": False, "error": str(exc)[:300], "hot": R.hot(old.get("matches") or [], now)}


def _pdf_text(data: bytes) -> str:
    import pymupdf as fitz  # import w środku jak w protocol_convert

    with fitz.open(stream=data, filetype="pdf") as doc:
        return "\n".join(page.get_text() for page in doc)


async def _fetch_report(client: httpx.AsyncClient, m: Dict[str, Any], url: str) -> Optional[Dict[str, Any]]:
    """Protokół PDF spod linku EHF: numer z nagłówka sprawdzony z ID i drużynami, stolik, oficjele."""
    try:
        resp = await client.get(url, headers={"Accept": "application/pdf,*/*"})
        resp.raise_for_status()
        if not resp.content.startswith(b"%PDF"):
            return None
        text = await asyncio.to_thread(_pdf_text, resp.content)
    except Exception as exc:  # noqa: BLE001 - zły PDF nie psuje synchronizacji
        log.warning("[events] protokół %s: %s", m["id"], exc)
        return None
    number, _label, _ok = R.number_info(m, None)
    expected = {side: {"nation": (m.get(side) or {}).get("nation"), "name": (m.get(side) or {}).get("name")}
                for side in ("home", "away") if (m.get(side) or {}).get("nation")}
    return REP.parse(text, number, expected or None, url, _now().isoformat())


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
    hit = {"at": time.monotonic(), "full": full, "details": payload.get("details") or {}, "overrides": overrides,
           "payload": payload, "source_state": stored["state"]}
    _built[slug] = hit
    return hit


def _summary_of(full: Dict[str, Any]) -> Dict[str, Any]:
    keys = ("slug", "name", "short_name", "starts_on", "ends_on", "status", "accent", "accent2", "hosts", "home_city",
            "focus_team", "next_match", "live_count", "today_count", "matches_total", "matches_played", "headline",
            "podium", "final_match")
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


# ---------------------------------------------------------------- kafel w aplikacji BAZA
# Wszystkie wydarzenia z katalogu trafiają do panelu admina aplikacji; kafel na ekranie
# głównym widać, gdy wydarzenie jest włączone i „teraz” mieści się w jego oknie.


async def _app_admin(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    from app import admin_guard as G

    payload = _payload_of(authorization)
    allowed, _reason = await G._authorize(G.TIER_ADMIN, "", None, payload)
    if not allowed:
        raise HTTPException(403, "Ustawienia wydarzeń zmienia tylko administrator.")
    return payload


@router.get("/events/app")
async def events_app() -> Dict[str, Any]:
    """Kafle wydarzeń na ekran główny aplikacji BAZA (włączone i w oknie widoczności)."""
    now = _now()
    settings = await S.app_settings()
    items = []
    for slug, ev in CAT.EVENTS.items():
        win = AP.window_for(ev, settings.get(slug))
        if not AP.visible(win, now):
            continue
        st = await _state(slug)
        items.append(AP.app_item(st["full"], ev, win, now))
    return {"items": items, "generated_at": now.isoformat()}


@router.get("/events/app/settings")
async def events_app_settings() -> Dict[str, Any]:
    """Wszystkie wydarzenia katalogu z włącznikiem i oknem (panel admina aplikacji)."""
    now = _now()
    settings = await S.app_settings()
    proel = await S.proel_settings()
    items = []
    for slug, ev in CAT.EVENTS.items():
        s = settings.get(slug)
        win = AP.window_for(ev, s)
        items.append({
            "slug": slug,
            "name": ev.get("name"),
            "short_name": ev.get("short_name"),
            "starts_on": ev.get("starts_on"),
            "ends_on": ev.get("ends_on"),
            "accent": ev.get("accent"),
            "accent2": ev.get("accent2"),
            "enabled": win["enabled"],
            "show_from": win["from"].isoformat(),
            "show_until": win["until"].isoformat(),
            "default_from": win["default_from"].isoformat(),
            "default_until": win["default_until"].isoformat(),
            "custom": win["custom"],
            "visible_now": AP.visible(win, now),
            "stage": AP.stage(ev, now),
            "updated_by": (s or {}).get("updated_by"),
            "updated_at": (s or {}).get("updated_at").isoformat() if (s or {}).get("updated_at") else None,
            "url": AP.page_url(slug),
            # ProEl: czy przy starcie meczu domyslnie oznaczac wejscia zawodniczek.
            "track_entries": bool((proel.get(slug) or {}).get("track_entries", False)),
        })
    return {"items": items, "now": now.isoformat()}


@router.put("/events/app/settings/{slug}")
async def put_events_app_setting(slug: str, body: Dict[str, Any] = Body(...), who: Dict[str, Any] = Depends(_app_admin)) -> Dict[str, Any]:
    """Włącznik i okno widoczności kafla. `show_from`/`show_until` = null wraca do okna domyślnego.
    `track_entries` (opcjonalnie): czy ProEl domyślnie oznacza wejścia w meczach wydarzenia."""
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")

    def when(key: str) -> Optional[datetime]:
        raw = body.get(key)
        if raw in (None, ""):
            return None
        dt = R.parse_client_dt(raw)
        if dt is None:
            raise HTTPException(400, "Niepoprawna data (oczekiwany format ISO)")
        return dt

    if "track_entries" in body:
        await S.put_proel_setting(slug, bool(body.get("track_entries")), _actor(who))
    # Sam przelacznik wejsc nie rusza okna widocznosci kafla.
    if not ({"enabled", "show_from", "show_until"} & set(body.keys())):
        return await events_app_settings()
    show_from, show_until = when("show_from"), when("show_until")
    base = AP.default_window(ev)
    if (show_from or base["from"]) >= (show_until or base["until"]):
        raise HTTPException(400, "Koniec widoczności musi być po początku.")
    await S.put_app_setting(slug, bool(body.get("enabled", True)), show_from, show_until, _actor(who))
    return await events_app_settings()


@router.get("/events/app/{slug}/digest")
async def events_app_digest(slug: str) -> Dict[str, Any]:
    """Skrót „co się dziś dzieje” do pełnoekranowego podglądu w aplikacji BAZA."""
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    st = await _state(slug)
    return AP.digest(st["full"], ev, _now())


@router.get("/events/app/{slug}/matches")
async def events_app_matches(slug: str) -> Dict[str, Any]:
    """Wszystkie mecze wydarzenia (lista „Wszystkie mecze” w skrócie aplikacji BAZA)."""
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    st = await _state(slug)
    return AP.all_matches(st["full"])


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
    out = R.match_detail(ev, s["full"], s["details"], s["overrides"], match_id, s.get("payload"), s.get("source_state"))
    if out is None:
        raise HTTPException(404, "Nie znaleziono meczu")
    return out


_tickers: Dict[str, Dict[str, Any]] = {}  # match_id -> {"at", "data"}
_ticker_locks: Dict[str, asyncio.Lock] = {}


@router.get("/events/match/{match_id}/ticker")
async def event_ticker(match_id: str) -> Dict[str, Any]:
    """Oś zdarzeń z relacji EHF: na żywo co ≤15 s (pamięć procesu), po meczu z bazy."""
    parsed = R.parse_match_id(match_id)
    ev = CAT.get(parsed[0]) if parsed else None
    if not ev:
        raise HTTPException(404, "Nie znaleziono meczu")
    s = await _state(parsed[0])
    card = next((c for c in s["full"]["matches"] if c["match_id"] == match_id), None)
    if card is None:
        raise HTTPException(404, "Nie znaleziono meczu")
    src_id = parsed[1]
    if card["status"] == "scheduled":
        ko = R._parse_dt(card.get("scheduled_at"))
        if ko is None or ko - _now() > timedelta(minutes=20):
            return TK.empty(src_id, _now().isoformat())
    hit = _tickers.get(match_id)
    if hit and time.monotonic() - hit["at"] < TICKER_TTL:
        return hit["data"]
    lock = _ticker_locks.setdefault(match_id, asyncio.Lock())
    async with lock:
        hit = _tickers.get(match_id)
        if hit and time.monotonic() - hit["at"] < TICKER_TTL:
            return hit["data"]
        if card["status"] == "finished":
            stored = await S.ticker(match_id)
            if stored and stored.get("state") == "finished" and stored.get("v") == TK.PARSE_VERSION:
                _tickers[match_id] = {"at": time.monotonic() + 3600, "data": stored}
                return stored
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, headers={**HEADERS, "Origin": "https://ticker.ehf.eu",
                                                                   "Referer": TK.TICKER_WEB.format(id=src_id)}) as client:
                resp = await client.post(TK.TICKER_DATA, data={"matchID": src_id, "shortKeys": "false", "GetBase": "true"})
                resp.raise_for_status()
                data = TK.parse(resp.json(), src_id, _now().isoformat())
        except Exception as exc:  # noqa: BLE001 - relacja jest dodatkiem, nie może wywrócić karty meczu
            log.warning("[events] relacja %s: %s", src_id, exc)
            if hit:
                return hit["data"]
            stored = await S.ticker(match_id)
            return stored or TK.empty(src_id, _now().isoformat())
        if data.get("state") == "finished" and data.get("events"):
            await S.put_ticker(parsed[0], match_id, data)
        _tickers[match_id] = {"at": time.monotonic(), "data": data}
        return data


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


# ---------------------------------------------------------------- obsada stolikowa (PRYWATNE)
# Nigdy w widoku publicznym: pełna tablica tylko dla admina (zawsze ścisła kontrola tokenu i listy adminów,
# niezależnie od ADMIN_WRITE_STRICT), a zalogowana osoba widzi wyłącznie własne pozycje.

DUTY_MAX_BYTES = 2 * 1024 * 1024


def _payload_of(authorization: Optional[str]) -> Dict[str, Any]:
    from app import admin_guard as G

    payload, reason = G.decode_token(G.bearer_token(authorization))
    if payload is None:
        raise HTTPException(401, "Zaloguj się, żeby zobaczyć obsadę.")
    return payload


async def _duty_admin(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    from app import admin_guard as G

    payload = _payload_of(authorization)
    allowed, _reason = await G._authorize(G.TIER_ADMIN, "", None, payload)
    if not allowed:
        raise HTTPException(403, "Obsadę stolikową widzi tylko administrator.")
    return payload


def _actor(payload: Dict[str, Any]) -> str:
    return str(payload.get("display_name") or payload.get("sub") or "admin").split("|")[0].strip()


async def _duty_board(slug: str, only_name: Optional[str] = None) -> Dict[str, Any]:
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    s = await _state(slug)
    payload = s.get("payload") or {}
    meta, rows, imports = await S.duty_latest(slug)
    decisions = await S.duty_decisions(slug)
    raw = {R.match_id(slug, m["id"]): m for m in payload.get("matches") or []}
    reports = {R.match_id(slug, k): v for k, v in (payload.get("reports") or {}).items()}
    items = DU.board(rows, s["full"]["matches"], raw, decisions, reports)
    if only_name is not None:
        return {"name": only_name.split("|")[0].strip() or None, "items": DU.mine(items, only_name)}
    return {"import": meta, "imports": imports, "items": items,
            "conflicts": sum(1 for it in items if it["status"] in ("conflict", "unmatched"))}


@router.post("/events/{slug}/duties/import")
async def duties_import(slug: str, file: UploadFile = File(...), who: Dict[str, Any] = Depends(_duty_admin)) -> Dict[str, Any]:
    ev = CAT.get(slug)
    if not ev:
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    data = await file.read(DUTY_MAX_BYTES + 1)
    if not data:
        raise HTTPException(400, "Plik jest pusty.")
    if len(data) > DUTY_MAX_BYTES:
        raise HTTPException(413, "Plik jest za duży (do 2 MB).")
    try:
        rows = DU.parse_rows(DU.read_table(data, file.filename or ""), int(ev["starts_on"][:4]))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - zepsuty plik to komunikat, nie 500
        log.warning("[events] import obsady: %s", exc)
        raise HTTPException(400, "Nie umiem odczytać tego pliku. Wgraj arkusz .xlsx albo .csv.") from exc
    if not rows:
        raise HTTPException(400, "W arkuszu nie ma żadnej obsady.")
    created = await S.put_duty_import(slug, file.filename or "", hashlib.sha256(data).hexdigest(), rows, _actor(who))
    out = await _duty_board(slug)
    out["created"] = created
    return out


@router.get("/events/{slug}/duties")
async def duties_get(slug: str, _who: Dict[str, Any] = Depends(_duty_admin)) -> Dict[str, Any]:
    return await _duty_board(slug)


@router.put("/events/{slug}/duties/decision")
async def duties_decide(slug: str, body: Dict[str, Any] = Body(...), who: Dict[str, Any] = Depends(_duty_admin)) -> Dict[str, Any]:
    """Decyzja koordynatora: {sheet_no, match_id} wiąże pozycję arkusza z meczem; match_id null usuwa decyzję."""
    if not CAT.get(slug):
        raise HTTPException(404, "Nie znaleziono wydarzenia")
    no = DU._int(body.get("sheet_no"))
    if no is None:
        raise HTTPException(400, "Brak numeru z arkusza.")
    mid = body.get("match_id")
    if mid is not None:
        parsed = R.parse_match_id(mid)
        if not parsed or parsed[0] != slug:
            raise HTTPException(400, "To nie jest mecz tego wydarzenia.")
    await S.put_duty_decision(slug, no, mid, mid is None, _actor(who))
    return await _duty_board(slug)


@router.get("/events/{slug}/duties/mine")
async def duties_mine(slug: str, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    payload = _payload_of(authorization)
    return await _duty_board(slug, str(payload.get("display_name") or ""))
