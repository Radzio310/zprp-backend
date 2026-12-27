"""Wideoteka Bastionu w Mentorze (06.12.2026, za flagą `BASTION_ENABLED`). Kontrakt: `docs/mentor-panel.md` §19.

Wideoteka czyta i zapisuje przez connector sesją konta Bastionu PRAWDZIWEGO użytkownika (`base_actor`, nigdy `act_as`):
zawsze osobistym połączeniem (także admin; domyślne nigdy nie odpowiada, 06.12.2026) - wyniki
i lista „Do rozwiązania” są per konto, a odpowiedź jest jednorazowa. Błędy Bastionu nigdy nie są 401.
Dyskusje klipów w parze (dawne „Poleć parze”) żyją w `app/mentor_vl_discuss.py`; każdy rozwiązuje klip swoim kontem.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import logging
import os
import tempfile
import time
from datetime import timedelta
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update

from app import bastion_speed as S
from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app import mentor_vl_rules as VR
from app.db import mentor_vl_activity, mentor_vl_clip_cache, mentor_vl_done_days, mentor_vl_user_stats
from app.mentor_panel_auth import bastion_actor as base_actor, mentor_actor

logger = logging.getLogger("app.mentor_vl")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Wideoteka"])
Actor = C.MentorActor
VC = mentor_vl_clip_cache
VA = mentor_vl_activity
VS = mentor_vl_user_stats
VD = mentor_vl_done_days
WARSAW = ZoneInfo("Europe/Warsaw")
FRAME_PATH = "/mentor-panel/bastion/video-library/frame"
# Kod błędu connectora -> (status BAZY, komunikat). Odpowiedź z 409 VL_ALREADY_ANSWERED obsługuje trasa odpowiedzi.
ERRORS = {
    "VL_NOT_FOUND": (404, VR.MSG_NOT_FOUND),
    "VL_INVALID": (422, VR.MSG_INVALID),
    "VL_WRITES_DISABLED": (503, VR.MSG_WRITES_OFF),
    "BAD_QUERY": (422, VR.MSG_BAD_QUERY),
    "BAD_ANSWER": (422, VR.MSG_BAD_ANSWER),
}


def _scopes(real: Actor) -> List[str]:
    flags = MB._flags()
    MB._need_enabled(flags)
    scopes = VR.scopes_for(personal_on=flags.scope_on("personal"))
    if not scopes:
        raise MB.berr(404, "BASTION_SCOPE_DISABLED", BR.MSG_SCOPE_OFF["personal"])
    if not flags.configured:
        raise MB._unavailable()
    return scopes


def _need_auth(real: Actor, tried: List[str]) -> Exception:
    return MB.berr(409, "BASTION_AUTH_REQUIRED", VR.MSG_CONNECT, connections={s: "auth_required" for s in tried},
                   can_connect_personal=MB._flags().scope_on("personal"),
                   can_renew_default=False)


async def _call(real: Actor, op, *, prefetch: bool = False) -> Tuple[CL.Reply, str]:
    """Wywołanie Wideoteki po kolei na kontach z `_scopes`. Brak połączenia albo wygasła sesja = następne konto;
    każdy inny wynik (także odmowa portalu) jest ostateczny - nie mieszamy kont w jednej operacji.
    `prefetch` (wczytywanie z wyprzedzeniem): w przerwie po 429 tej osoby od razu 429, najwyżej jedno naraz."""
    client = MB._client()
    tried: List[str] = []
    scopes = _scopes(real)
    if prefetch and S.prefetch_blocked(real.judge_id):
        raise MB.berr(429, "BASTION_RATE_LIMITED", BR.MSG_RATE_LIMITED)
    for scope in scopes:
        owner = MB._scope_judge(scope, real)
        try:
            with S.span("portal"):
                async with S.gate(real.judge_id, prefetch):
                    reply = await op(client, scope, owner)
        except CL.ConnectorUnavailable as exc:
            raise MB._unavailable(exc.reason) from exc
        code = str(reply.body.get("error") or reply.body.get("code") or "")
        if reply.status == 200:
            await MB.verdict_ok(scope, owner)
            return reply, scope
        if code in ("BASTION_NOT_CONNECTED", "BASTION_AUTH_REQUIRED"):
            if code == "BASTION_AUTH_REQUIRED":
                await MB.apply_verdict(scope, owner, BR.PlaybackVerdict("auth_required", code))
            tried.append(scope)
            continue
        if code == "BASTION_RATE_LIMITED" or reply.status == 429:
            S.note_rate_limited(real.judge_id)
            raise MB.berr(429, "BASTION_RATE_LIMITED", BR.MSG_RATE_LIMITED)
        if code == "BASTION_RESOURCE_FORBIDDEN":
            raise MB.berr(403, code, "To konto Bastionu nie ma dostępu do Wideoteki.")
        if code in ERRORS or code == "VL_ALREADY_ANSWERED":
            if code == "VL_ALREADY_ANSWERED":
                return reply, scope
            status, msg = ERRORS[code]
            raise MB.berr(status, code, msg)
        raise MB._unavailable(code)
    raise _need_auth(real, tried)


def _frame_url(real: Actor, scope: str):
    secret = MB._flags().connector_token
    judge = real.judge_id if scope == "personal" else "-"

    def make(path: str) -> Optional[str]:
        if not secret:
            return None
        exp = int(time.time()) + VR.FRAME_TTL_S
        sig = VR.sign_frame(secret, path, scope, judge, exp)
        return FRAME_PATH + "?" + urlencode({"p": path, "s": scope, "j": judge, "e": exp, "sig": sig})

    return make


# ─── Lista, podsumowanie, klip ──────────────────────────────────────────────
# Szybkość (27.12.2026, `app/bastion_speed.py`, docs/mentor-panel.md §22): odpowiedzi portalu z pamięci procesu
# (lista krótko + odświeżenie w tle, klip osoby dłużej), zapisy w bazie po odpowiedzi. `BASTION_FAST=0` = jak dawniej.


def _unfiltered(query: Mapping[str, Any]) -> bool:
    return set(query) <= {"tab"}


def _cache_info(state: str, age: float) -> Dict[str, Any]:
    return {"state": state, "age_s": round(age, 1)}


def _embed(body: Mapping[str, Any]) -> Optional[str]:
    video = body.get("video") if isinstance(body.get("video"), Mapping) else {}
    url = video.get("embed_url")
    return url if isinstance(url, str) else None


async def _list_body(real: Actor, query: Dict[str, Any], *, fresh: bool = False) -> Tuple[Dict[str, Any], str, str, float]:
    """Surowa lista portalu: `(body, scope, cache, age_s)`, `cache` = off | miss | hit | stale (z pamięci, odświeżenie
    już leci w tle). `fresh=True` zawsze pyta portal. Każde pobranie zapisuje liczby osoby (`_after_list_fetch`)."""
    scopes = _scopes(real)
    if not S.fast_on():
        body, scope = await _list_fetch(real, query, None)
        return body, scope, "off", 0.0
    cfg = S.load_config()
    key = S.list_key("vl", real.judge_id, scopes, query)
    if not fresh:
        hit, state, age = S.VL_LISTS.get(key, cfg.list_fresh_s, cfg.list_stale_s)
        if state == "fresh":
            return hit[0], hit[1], "hit", age
        if state == "stale":
            S.FLIGHT.start(key + S.VL_LISTS.stamp(key), lambda: _list_fetch(real, query, key), label="vl_list")
            return hit[0], hit[1], "stale", age
    body, scope = await S.FLIGHT.run(key + S.VL_LISTS.stamp(key), lambda: _list_fetch(real, query, key))
    return body, scope, "miss", 0.0


async def _list_fetch(real: Actor, query: Dict[str, Any], key: Optional[Tuple[Any, ...]]) -> Tuple[Dict[str, Any], str]:
    stamp = S.VL_LISTS.stamp(key) if key else None
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_list(s, o, query))
    if key is not None:
        S.VL_LISTS.put(key, (reply.body, scope), stamp=stamp)
    await _after_list_fetch(real.judge_id, query, reply.body)
    return reply.body, scope


async def _after_list_fetch(judge_id: str, query: Mapping[str, Any], body: Dict[str, Any]) -> None:
    """Świeży odczyt z portalu (nie z pamięci): pełne „Rozwiązane” = dziennik i liczby osoby (jak podsumowanie),
    inna lista bez filtrów = liczby wyścigu. Odczyt z pamięci niczego nie zapisuje - jego dane zapisano przy pobraniu."""
    if _unfiltered(query) and VR.all_done(body):
        await S.defer(judge_id, "dzien-ukonczony", lambda: mark_done_day(judge_id))
    if dict(query) == {"tab": "solved"}:
        view = VR.list_view(body)
        stats = VR.stats(view["items"])
        await S.defer(judge_id, "dziennik", lambda: _sync_activity(judge_id, view["items"], view["counts"], stats))
    elif _unfiltered(query):
        counts = VR.list_view(body)["counts"]
        await S.defer(judge_id, "liczby-wyscigu", lambda: _sync_counts(judge_id, counts))


@router.get("/bastion/video-library")
async def vl_list(response: Response, tab: str = "todo", season_id: Optional[int] = None, q: str = "",
                  favourite: bool = False, quiz: List[str] = Query(default=[]), video_tags: List[str] = Query(default=[]),
                  educational_level: List[str] = Query(default=[]), fresh: bool = False, real: Actor = Depends(base_actor)):
    """Lista Wideoteki: `{tab, counts:{todo,solved}, filters, items[], connection_scope, cache}`. Filtry Quiz/tagi/poziom
    tylko w zakładce Rozwiązane (jak w portalu). Wiersz ma dodatki kafla z pamięci podręcznej (pytanie, odpowiedzi
    do wyboru, tematy, miniatura); `q` szuka w BAZIE: kody, drużyny, pytanie, odpowiedzi, a w rozwiązanych także
    wykładnia i prawidłowa decyzja (`match` mówi, gdzie trafiło). `fresh=true` omija pamięć (pociągnij, by odświeżyć)."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("vl_list", real.judge_id) as t:
        try:
            query = VR.list_query(tab, season_id, "", favourite, quiz, video_tags, educational_level)
            VR.list_query(tab, None, q, False, [], [], [])  # ta sama walidacja frazy
        except VR.VlRuleError as exc:
            raise C.err(exc.status, exc.code, exc.message) from exc
        body, scope, state, age = await _list_body(real, query, fresh=fresh)
        t.note(cache=state, tab=tab)
        view = VR.list_view(body)
        filtered = bool(season_id or favourite or quiz or video_tags or educational_level or q)
        await S.defer(real.judge_id, "zdarzenie-wyscigu", lambda: _race_open(real.judge_id, "vl_open", {"tab": tab, "filtered": filtered}))
        with S.span("db"):
            view["items"] = await _tiles(real, view["items"], solved=tab == "solved", q=q)
        t.note(items=len(view["items"]))
        return {**view, "connection_scope": scope, "cache": _cache_info(state, age)}


async def _cache_rows(ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
    ids = [int(i) for i in ids]
    out: Dict[int, Dict[str, Any]] = {}
    for i in range(0, len(ids), 500):
        for r in await C.rows(select(VC).where(VC.c.clip_id.in_(ids[i:i + 500]))):
            out[int(r["clip_id"])] = r
    return out


async def _tiles(real: Actor, items: List[Dict[str, Any]], *, solved: bool, q: str) -> List[Dict[str, Any]]:
    """Kafle + wyszukiwanie. Brakujące klipy trafiają do kolejki pamięci podręcznej (pobierze je pętla w tle osobistym
    połączeniem tej osoby; dopisanie do kolejki po odpowiedzi). Błąd pamięci podręcznej nigdy nie psuje listy."""
    try:
        cache = await _cache_rows(r["clip_id"] for r in items)
        missing = [r for r in items if r["clip_id"] not in cache][:60]
        if missing:
            await S.defer(real.judge_id, "kolejka-kafli", lambda: _enqueue(real.judge_id, missing))
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: pamięć podręczna kafli", exc_info=True)
        cache = {}
    out = []
    for r in items:
        c = cache.get(r["clip_id"])
        mine_solved = solved or bool(r.get("result"))
        hit = VR.search_match(q, r, c, mine_solved) if (q or "").strip() else None
        if (q or "").strip() and hit is None:
            continue
        thumb = thumb_url(r["clip_id"]) if c and c.get("thumb_status") == "ready" and c.get("thumb_key") else None
        out.append({**r, **VR.tile(r, c, mine_solved, thumb), **({"match": hit} if hit and hit["field"] != "all" else {})})
    return out


async def _enqueue(judge_id: str, rows: List[Dict[str, Any]]) -> None:
    """Klipy bez wpisu w pamięci podręcznej -> kolejka. Jedno zapytanie dla wszystkich; gdy ktoś równolegle dodał
    któryś klip (unikalny `clip_id`), po jednym jak dawniej."""
    now = C.now()
    values = [dict(clip_id=int(r["clip_id"]), clip_code=r.get("clip_code"), game_code=r.get("game_code"), date=r.get("date"),
                   home_team=r.get("home_team"), away_team=r.get("away_team"), info_status="pending", thumb_status="pending",
                   attempts=0, requested_by=judge_id, created_at=now, updated_at=now) for r in rows]
    try:
        await C.database.execute_many(VC.insert(), values)
    except Exception:  # noqa: BLE001 - wyścig: ktoś już dodał któryś z klipów
        for v in values:
            try:
                await C.database.execute(VC.insert().values(**v))
            except Exception:  # noqa: BLE001
                pass
    wake()


async def _store_clip(real: Actor, view: Dict[str, Any]) -> None:
    """Każdy odczyt klipu odświeża pamięć podręczną (pytanie, odpowiedzi; po rozwiązaniu także wykładnię)."""
    try:
        cid = int(view["clip_id"])
        fields = VR.cache_from_clip(view)
        row = await C.one(select(VC.c.clip_id, VC.c.has_reveal).where(VC.c.clip_id == cid))
        if row and row.get("has_reveal") and not fields.get("has_reveal"):
            fields = {k: v for k, v in fields.items() if k in ("clip_code", "question", "options")}
        fields.update(info_status="ready", updated_at=C.now())
        if row:
            await C.database.execute(update(VC).where(VC.c.clip_id == cid).values(**fields))
        else:
            await C.database.execute(VC.insert().values(clip_id=cid, thumb_status="pending", attempts=0,
                                                        requested_by=real.judge_id, created_at=C.now(), **fields))
            wake()
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: zapis klipu w pamięci podręcznej", exc_info=True)


def _today() -> dt.date:
    return dt.datetime.now(WARSAW).date()


async def _sync_activity(judge_id: str, solved_items: List[Dict[str, Any]], counts: Dict[str, int],
                         stats: Dict[str, Any]) -> bool:
    """Dziennik rozwiązań (pierwszy odczyt = linia bazowa „przed apką”, później nowe klipy = dziś) i liczby osoby
    (wyścig, statystyki admina). `activity_synced_at` = chwila tego pełnego odczytu. Nigdy nie rzuca; False = nie zapisano."""
    try:
        known = {int(r["clip_id"]): r for r in await C.rows(select(VA.c.clip_id).where(VA.c.judge_id == judge_id))}
        plan = VR.activity_plan(known, solved_items, _today())
        if plan:
            await C.database.execute_many(VA.insert(), [{"judge_id": judge_id, "created_at": C.now(), **p} for p in plan])
        now = C.now()
        values = {"solved": VR.race_solved(counts, stats), "todo": counts.get("todo") or 0, "full": stats["full"], "hits": stats["right"],
                  "marks": stats["total"], "accuracy": stats["accuracy"], "updated_at": now, "activity_synced_at": now}
        if await C.one(select(VS.c.judge_id).where(VS.c.judge_id == judge_id)):
            await C.database.execute(update(VS).where(VS.c.judge_id == judge_id).values(**values))
        else:
            await C.database.execute(VS.insert().values(judge_id=judge_id, **values))
        return True
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: dziennik rozwiązań", exc_info=True)
        return False


async def store_summary(judge_id: str, body: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any], bool]:
    """Wspólny rdzeń podsumowania (trasa `vl_summary` i zbieracz w tle `app/mentor_vl_collect.py`): odpowiedź
    zakładki „Rozwiązane” -> widok listy, skuteczność, zapis dziennika i liczb osoby. Nie zapisuje ruchu w wyścigu
    (to robi tylko trasa - odczyt w tle nie jest aktywnością). Zwraca `(view, stats, zapisano)`."""
    view = VR.list_view(body)
    stats = VR.stats(view["items"])
    ok = await _sync_activity(judge_id, view["items"], view["counts"], stats)
    if VR.all_done(body):
        await mark_done_day(judge_id)
    return view, stats, ok


async def mark_done_day(judge_id: str, day: Optional[dt.date] = None) -> None:
    """Dzień „wszystko rozwiązane” (licznik „Do rozwiązania” = 0): zamraża serię w dniu bez rozwiązania. Idempotentnie
    (jeden wiersz na osobę i dzień), nigdy nie rzuca."""
    day = day or _today()
    try:
        if await C.one(select(VD.c.judge_id).where(VD.c.judge_id == judge_id, VD.c.day == day)):
            return
        await C.database.execute(VD.insert().values(judge_id=judge_id, day=day, created_at=C.now()))
    except Exception:  # noqa: BLE001 - równoległy zapis tego samego dnia albo chwilowy błąd bazy
        if not await _has_done_day(judge_id, day):
            logger.warning("wideoteka: dzień wszystko rozwiązane", exc_info=True)


async def _has_done_day(judge_id: str, day: dt.date) -> bool:
    try:
        return bool(await C.one(select(VD.c.judge_id).where(VD.c.judge_id == judge_id, VD.c.day == day)))
    except Exception:  # noqa: BLE001
        return False


async def done_days(judge_id: str) -> set:
    """Dni „wszystko rozwiązane” osoby. Błąd bazy = pusty zbiór (seria jak bez zamrożenia)."""
    try:
        days = (_as_day(r["day"]) for r in await C.rows(select(VD.c.day).where(VD.c.judge_id == judge_id)))
        return {d for d in days if d is not None}
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: odczyt dni wszystko rozwiązane", exc_info=True)
        return set()


def _as_day(value: Any) -> Optional[dt.date]:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


async def _sync_counts(judge_id: str, counts: Dict[str, int]) -> None:
    """Liczby wyscigu z kazdego odczytu listy bez filtrow (te same, co liczniki zakladek). Nigdy nie rzuca."""
    try:
        if counts.get("solved") is None and counts.get("todo") is None:
            return
        values = {"solved": int(counts.get("solved") or 0), "todo": int(counts.get("todo") or 0), "updated_at": C.now()}
        if await C.one(select(VS.c.judge_id).where(VS.c.judge_id == judge_id)):
            await C.database.execute(update(VS).where(VS.c.judge_id == judge_id).values(**values))
        else:
            await C.database.execute(VS.insert().values(judge_id=judge_id, full=0, hits=0, marks=0, **values))
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: liczby wyscigu", exc_info=True)


async def _heatmap(judge_id: str) -> Dict[str, Any]:
    rows = await C.rows(select(VA.c.day, VA.c.hits, VA.c.marks).where(VA.c.judge_id == judge_id, VA.c.day.isnot(None)))
    since = await C.one(select(VA.c.created_at).where(VA.c.judge_id == judge_id).order_by(VA.c.created_at.asc()).limit(1))
    return {**VR.heatmap(rows, _today(), frozen=await done_days(judge_id)), "tracking_since": MB._iso((since or {}).get("created_at"))}


async def _activity_rows(judge_id: str) -> List[Dict[str, Any]]:
    with S.span("db"):
        return await C.rows(select(VA.c.clip_id, VA.c.day, VA.c.hits, VA.c.marks, VA.c.created_at).where(VA.c.judge_id == judge_id))


def _heatmap_now(items: List[Dict[str, Any]], rows: List[Dict[str, Any]], frozen: Iterable[dt.date] = ()) -> Dict[str, Any]:
    """Mapa aktywności bez czekania na zapis dziennika (tryb szybki): wpisy z bazy + to, co dopisze `_sync_activity`
    z tej samej listy (ta sama reguła `activity_plan`) - wynik jak `_heatmap` po zapisie. `frozen` = dni „wszystko
    rozwiązane” (z dzisiejszym, gdy ta lista to pokazuje - zapis dnia idzie po odpowiedzi)."""
    known = {int(r["clip_id"]): r for r in rows}
    plan = VR.activity_plan(known, items, _today())
    entries = [r for r in rows if r.get("day") is not None] + [p for p in plan if p.get("day") is not None]
    stamps = [R.aware(r["created_at"]) for r in rows if r.get("created_at")]
    since = min(stamps) if stamps else (C.now() if plan else None)
    return {**VR.heatmap(entries, _today(), frozen=frozen), "tracking_since": MB._iso(since)}


@router.get("/bastion/video-library/summary")
async def vl_summary(response: Response, fresh: bool = False, real: Actor = Depends(base_actor)):
    """Skuteczność z rozwiązanych (bez filtrów): `{counts, stats, activity, connection_scope, cache}`. `activity` to mapa
    dni (jak w GitHubie) z dziennika BAZY - portal nie podaje dnia rozwiązania, więc dziennik liczy od pierwszego odczytu."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("vl_summary", real.judge_id) as t:
        rows: Optional[List[Dict[str, Any]]] = None
        frozen: set = set()
        if S.fast_on():
            (body, scope, state, age), rows, frozen = await asyncio.gather(_list_body(real, {"tab": "solved"}, fresh=fresh),
                                                                           _activity_rows(real.judge_id), done_days(real.judge_id))
        else:
            body, scope, state, age = await _list_body(real, {"tab": "solved"})
        t.note(cache=state)
        await S.defer(real.judge_id, "zdarzenie-wyscigu", lambda: _race_open(real.judge_id, "summary_open"))
        view = VR.list_view(body)
        stats = VR.stats(view["items"])
        if rows is not None:
            activity = _heatmap_now(view["items"], rows, frozen | ({_today()} if VR.all_done(body) else set()))
        else:
            with S.span("db"):
                activity = await _heatmap(real.judge_id)
        return {"counts": view["counts"], "stats": stats, "activity": activity, "connection_scope": scope,
                "cache": _cache_info(state, age)}


async def _clip_body(real: Actor, clip_id: int, *, prefetch: bool = False, fresh: bool = False) -> Tuple[Dict[str, Any], str, str]:
    """Surowy klip portalu: `(body, scope, cache)`. Pamięć per osoba (klucz z `judge_id`): przed odpowiedzią to klip bez
    klucza, po odpowiedzi - wynik i wykładnia TEJ osoby; nigdy nie trafia do innej osoby."""
    scopes = _scopes(real)

    def op(cl, s, o):
        return cl.vl_clip(s, o, clip_id)

    if not S.fast_on():
        reply, scope = await _call(real, op, prefetch=prefetch)
        return reply.body, scope, "off"
    cfg = S.load_config()
    key = S.item_key("vl_clip", real.judge_id, scopes, clip_id)
    if not fresh:
        hit, state, _age = S.VL_CLIPS.get(key, cfg.vl_clip_ttl_s)
        if state == "fresh":
            return hit[0], hit[1], "hit"

    async def fetch() -> Tuple[Dict[str, Any], str]:
        stamp = S.VL_CLIPS.stamp(key)
        reply, scope = await _call(real, op, prefetch=prefetch)
        if reply.status == 200:
            S.VL_CLIPS.put(key, (reply.body, scope), stamp=stamp,
                           max_age_s=S.embed_ttl(_embed(reply.body), cfg.vl_clip_ttl_s, margin_s=cfg.embed_margin_s))
        return reply.body, scope

    body, scope = await S.FLIGHT.run(key + S.VL_CLIPS.stamp(key), fetch)
    return body, scope, "miss"


async def _clip(real: Actor, clip_id: int, *, prefetch: bool = False, fresh: bool = False) -> Dict[str, Any]:
    if not 0 < clip_id < 10**12:
        raise C.err(404, "VL_NOT_FOUND", VR.MSG_NOT_FOUND)
    body, scope, state = await _clip_body(real, clip_id, prefetch=prefetch, fresh=fresh)
    S.note(cache=state)
    view = VR.clip_view(body, _frame_url(real, scope))
    judge = real.judge_id
    if state != "hit":  # odczyt z pamięci: te dane zapisano już przy pobraniu
        await S.defer(judge, "pamiec-klipu", lambda: _store_clip(real, view))
        await S.defer(judge, "odpowiedzi-osoby", lambda: _record_answers(judge, view))
    # Wczytanie z wyprzedzeniem to nie otwarcie klipu: bez zdarzenia `clip_open` (klient woła potem trasę bez `prefetch`).
    await S.defer(judge, "wyscig-klip", lambda: _race_clip(judge, view, answered_now=False, event=not prefetch))
    return {**view, "connection_scope": scope}


async def _race_open(judge_id: str, kind: str, payload: Optional[Dict[str, Any]] = None) -> None:
    """Rejestr ruchu wyścigu po wiedzę (`app/mentor_race.py`); nigdy nie rzuca."""
    from app import mentor_race as RC

    await RC.record_open(judge_id, kind, payload)


async def _race_clip(judge_id: str, view: Dict[str, Any], *, answered_now: bool, event: bool = True) -> None:
    from app import mentor_race as RC

    await RC.on_clip(judge_id, view, answered_now=answered_now, event=event)


async def _record_answers(judge_id: str, view: Dict[str, Any]) -> None:
    from app.mentor_vl_pair import record_answers

    await record_answers(judge_id, view)


@router.get("/bastion/video-library/clips/{clip_id}")
async def vl_clip(clip_id: int, response: Response, prefetch: bool = False, real: Actor = Depends(base_actor)):
    """Klip: przed odpowiedzią pytanie i odpowiedzi bez klucza; po odpowiedzi `results` (z `state`), `score`, `reveal`.
    `embed_url` (Bunny, czasowy) tylko tutaj, `no-store`, nigdy w bazie ani logach. `prefetch=true` = wczytanie z
    wyprzedzeniem (bez zdarzenia otwarcia w wyścigu, najwyżej jedno naraz, w przerwie po 429 od razu 429)."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("vl_clip", real.judge_id) as t:
        t.note(prefetch=1 if prefetch else None)
        return await _clip(real, clip_id, prefetch=prefetch)


@router.get("/bastion/video-library/clips")
async def vl_clips(response: Response, ids: str = "", real: Actor = Depends(base_actor)):
    """Wczytanie z wyprzedzeniem do 3 klipów jednym żądaniem (`ids=1,2`): `{clips:[{clip_id, ok:true, clip} |
    {clip_id, ok:false, status, code}]}`. Klip jak w `GET .../clips/{id}?prefetch=true` (bez zdarzenia otwarcia).
    Po 409/429/503 pozostałe klipy dostają ten sam błąd bez pytania portalu."""
    response.headers["Cache-Control"] = "no-store"
    try:
        wanted = S.parse_ids(ids, 3)
    except ValueError as exc:
        raise C.err(422, "BAD_QUERY", "Podaj od 1 do 3 numerów klipów (ids=1,2,3).") from exc
    with S.timed("vl_clips", real.judge_id) as t:
        t.note(n=len(wanted))
        out: List[Dict[str, Any]] = []
        stop: Optional[Dict[str, Any]] = None
        for cid in wanted:
            if stop:
                out.append({"clip_id": cid, "ok": False, **stop})
                continue
            try:
                out.append({"clip_id": cid, "ok": True, "clip": await _clip(real, cid, prefetch=True)})
            except HTTPException as exc:
                detail = exc.detail if isinstance(exc.detail, dict) else {}
                err = {"status": exc.status_code, "code": str(detail.get("code") or "ERROR")}
                out.append({"clip_id": cid, "ok": False, **err})
                if exc.status_code in (409, 429, 503) or err["code"] in ("BASTION_DISABLED", "BASTION_SCOPE_DISABLED"):
                    stop = err
        return {"clips": out}


class AnswerBody(BaseModel):
    selected: List[int] = Field(default_factory=list)


def _after_write(real: Actor, clip_id: int) -> None:
    """Zapis osoby w portalu (odpowiedź, gwiazdka): jej listy i ten klip znikają z pamięci (także pobrania w locie)."""
    if S.fast_on():
        S.VL_LISTS.forget_judge(real.judge_id)
        S.VL_CLIPS.forget_item(clip_id, real.judge_id)


def _after_answer_cache(real: Actor, clip_id: int, scope: str,
                        answer_body: Optional[Dict[str, Any]]) -> Tuple[Optional[Dict[str, int]], bool]:
    """Po odpowiedzi: listy osoby wypadają z pamięci, a znana lista „Do rozwiązania” zostaje poprawiona (bez klipu,
    liczniki -1/+1, ten sam wiek) - następne wejście jest natychmiastowe i zgodne. Zwraca te liczniki albo None,
    gdy listy w pamięci nie było (klient odświeża wtedy sam). Klip po odpowiedzi trafia do pamięci tej osoby. Drugi
    element: lista „Do rozwiązania” z licznikiem portalu właśnie się opróżniła (wszystko rozwiązane)."""
    if not S.fast_on():
        return None, False
    try:
        cfg = S.load_config()
        scopes = _scopes(real)
        judge = real.judge_id
        todo_key = S.list_key("vl", judge, scopes, {"tab": "todo"})
        hit, _state, _age = S.VL_LISTS.get(todo_key, cfg.list_stale_s)
        at = S.VL_LISTS.stored_at(todo_key)
        patched = S.patch_answered(hit[0], clip_id) if hit else None
        _after_write(real, clip_id)
        counts = None
        done = False
        if patched is not None:
            S.VL_LISTS.put(todo_key, (patched, hit[1]), at=at)
            counts = VR.list_view(patched)["counts"]
            raw = hit[0].get("counts") if isinstance(hit[0].get("counts"), Mapping) else {}
            done = raw.get("todo") is not None and VR.all_done(patched)  # licznik z portalu, nie z długości listy
        if answer_body is not None and answer_body.get("solved") and _embed(answer_body):
            S.VL_CLIPS.put(S.item_key("vl_clip", judge, scopes, clip_id), (answer_body, scope),
                           max_age_s=S.embed_ttl(_embed(answer_body), cfg.vl_clip_ttl_s, margin_s=cfg.embed_margin_s))
        return counts, done
    except Exception:  # noqa: BLE001 - pamięć to dodatek
        logger.warning("wideoteka: pamięć po odpowiedzi", exc_info=True)
        _after_write(real, clip_id)
        return None, False


@router.post("/bastion/video-library/clips/{clip_id}/answer")
async def vl_answer(clip_id: int, body: AnswerBody, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie, jednorazowy (nigdy z pamięci). Zwraca klip po odpowiedzi; gdy odpowiedziano już wcześniej
    (np. w portalu), zwraca bieżący stan klipu z `already_answered: true` zamiast błędu. `counts` = liczniki zakładek
    po odpowiedzi (lista „Do rozwiązania” w pamięci serwera bez tego klipu) albo null, gdy serwer ich nie zna."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("vl_answer", real.judge_id) as t:
        try:
            selected = VR.check_selected(body.selected)
        except VR.VlRuleError as exc:
            raise C.err(exc.status, exc.code, exc.message) from exc
        reply, scope = await _call(real, lambda cl, s, o: cl.vl_answer(s, o, clip_id, selected))
        if reply.status != 200:  # VL_ALREADY_ANSWERED
            t.note(already=1)
            counts, _done = _after_answer_cache(real, clip_id, scope, None)
            return {**await _clip(real, clip_id, fresh=True), "already_answered": True, "counts": counts}
        logger.info("wideoteka: odpowiedz judge=%s scope=%s clip=%s", real.judge_id, scope, clip_id)
        counts, done = _after_answer_cache(real, clip_id, scope, reply.body)
        view = VR.clip_view(reply.body, _frame_url(real, scope))
        judge = real.judge_id
        await S.defer(judge, "pamiec-klipu", lambda: _store_clip(real, view))
        await S.defer(judge, "odpowiedzi-osoby", lambda: _record_answers(judge, view))
        await S.defer(judge, "wyscig-odpowiedz", lambda: _race_clip(judge, view, answered_now=True))
        await S.defer(judge, "dziennik-odpowiedz", lambda: _log_answer(judge, clip_id, view.get("score")))
        if done:
            await S.defer(judge, "dzien-ukonczony", lambda: mark_done_day(judge))
        return {**view, "connection_scope": scope, "already_answered": False, "counts": counts}


async def _log_answer(judge_id: str, clip_id: int, score: Optional[Dict[str, int]]) -> None:
    """Odpowiedź z BAZY = dzisiejszy wpis dziennika (gdy osoba ma już linię bazową; inaczej pierwszy odczyt
    podsumowania zrobi ją razem z tym klipem)."""
    try:
        if not await C.one(select(VA.c.clip_id).where(VA.c.judge_id == judge_id).limit(1)):
            return
        if await C.one(select(VA.c.clip_id).where(VA.c.judge_id == judge_id, VA.c.clip_id == clip_id)):
            return
        await C.database.execute(VA.insert().values(judge_id=judge_id, clip_id=clip_id, day=_today(),
                                                    hits=(score or {}).get("right"), marks=(score or {}).get("total"),
                                                    source="baza", created_at=C.now()))
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: wpis dziennika po odpowiedzi", exc_info=True)


class FavouriteBody(BaseModel):
    favourite: bool


@router.post("/bastion/video-library/clips/{clip_id}/favourite")
async def vl_favourite(clip_id: int, body: FavouriteBody, response: Response, real: Actor = Depends(base_actor)):
    response.headers["Cache-Control"] = "no-store"
    with S.timed("vl_favourite", real.judge_id):
        _, scope = await _call(real, lambda cl, s, o: cl.vl_favourite(s, o, clip_id, body.favourite))
        _after_write(real, clip_id)
        return {"ok": True, "favourite": body.favourite, "connection_scope": scope}


@router.get("/bastion/video-library/frame")
async def vl_frame(p: str, s: str, j: str, e: int, sig: str):
    """Obraz klatki wykładni przez connector. Bez nagłówka autoryzacji (to `<img>`), ale tylko z podpisem wydanym
    przy odczycie klipu (ścieżka + konto + termin, ważny godzinę)."""
    secret = MB._flags().connector_token
    if s not in ("default", "personal") or not VR.frame_ok(secret, p, s, j, e, sig):
        raise C.err(403, "FRAME_LINK", "Link do klatki wygasł. Odśwież klip.")
    flags = MB._flags()
    MB._need_enabled(flags, s)
    try:
        status, data, ctype = await MB._client().vl_frame(s, j if s == "personal" else None, p)
    except CL.ConnectorUnavailable as exc:
        raise MB._unavailable(exc.reason) from exc
    if status != 200 or not ctype.startswith("image/"):
        raise C.err(404, "FRAME_NOT_FOUND", "Nie udało się wczytać klatki.")
    return Response(content=data, media_type=ctype, headers={"Cache-Control": "private, max-age=3600"})


# ─── Dawne „Poleć parze” = dyskusje (16.12.2026) ────────────────────────────
# Starsze klienty wołają nadal `/pairs/{id}/video-library/shares`. Polecenie to teraz dyskusja klipu
# (`app/mentor_vl_discuss.py`): POST dopisuje/zakłada dyskusję, GET mapuje dyskusje na kształt polecenia,
# DELETE usuwa dyskusję (autor albo mentor z prawem edycji).


@router.get("/pairs/{pair_id}/video-library/shares")
async def list_shares(pair_id: str, actor: Actor = Depends(mentor_actor)):
    """Dyskusje Wideoteki pary w kształcie dawnych poleceń: `{shares: [{id, clip_id, clip_code, note, shared_by,
    created_at, can_delete}]}` (`id` = id wątku dyskusji)."""
    from app import mentor_vl_discuss as VD

    ctx = await C.pair_context(pair_id, actor)
    return {"shares": await VD.shares_for(ctx, actor)}


class ShareBody(BaseModel):
    clip_id: int = Field(gt=0, lt=10**12)
    clip_code: str = Field(min_length=1, max_length=40)
    note: Optional[str] = Field(default=None, max_length=500)


@router.post("/pairs/{pair_id}/video-library/shares")
async def create_share(pair_id: str, body: ShareBody, actor: Actor = Depends(mentor_actor)):
    """Zgodność: zakłada dyskusję klipu (notatka = pierwsza wiadomość); istniejąca dyskusja = `created: false`
    (notatka, jeśli jest, trafia do niej jako kolejna wiadomość)."""
    from app import mentor_vl_discuss as VD
    from app import mentor_vl_discuss_rules as DR

    ctx = await VD.space(pair_id, actor, write=True)
    await VD.migrate_shares(ctx)
    code = DR.clean_code(body.clip_code)
    note = (body.note or "").strip() or None
    thread = await VD._thread(ctx["pair_id"], body.clip_id)
    created = thread is None
    if created or note:
        thread, _ = await VD.start_or_reply(ctx, actor, body.clip_id, code, DR.share_text(code, note))
    shares = {s["id"]: s for s in await VD.shares_for(ctx, actor)}
    return {"share": shares.get(thread["id"]), "created": created}


@router.delete("/pairs/{pair_id}/video-library/shares/{share_id}")
async def delete_share(pair_id: str, share_id: str, actor: Actor = Depends(mentor_actor)):
    from app import mentor_vl_discuss as VD
    from app import mentor_vl_discuss_rules as DR
    from app.db import mentor_comments, mentor_threads

    ctx = await C.pair_context(pair_id, actor, action="create")
    row = await C.one(select(mentor_threads).where(mentor_threads.c.id == share_id, mentor_threads.c.pair_id == ctx["pair_id"],
                                                   mentor_threads.c.target_kind == DR.KIND))
    if not row:
        raise C.err(404, "NOT_FOUND", "Nie ma takiej dyskusji.")
    if not VD.share_shape(row, None, ctx, actor)["can_delete"]:
        raise C.err(403, "FORBIDDEN", "Dyskusję może usunąć tylko jej autor albo mentor pary.")
    await C.database.execute(delete(mentor_comments).where(mentor_comments.c.thread_id == share_id))
    await C.database.execute(delete(mentor_threads).where(mentor_threads.c.id == share_id))
    await C.touch(ctx, actor.judge_id, "vl_discussion_deleted", "video_library", None, {"clip_id": int(row["target_id"])})
    return {"ok": True}


# --- Wyscig w parze (liczby z ostatniego odczytu kazdej osoby) ---


def race_row(judge_id: str, person: Dict[str, Any], stats: Optional[Dict[str, Any]], last7: int, role: str) -> Dict[str, Any]:
    st = stats or {}
    solved, todo = int(st.get("solved") or 0), int(st.get("todo") or 0)
    return {"judge_id": judge_id, "name": person.get("full_name") or f"Sędzia {judge_id}", "photo_url": person.get("photo_url"),
            "role": role, "known": stats is not None, "solved": solved, "todo": todo, "all": solved + todo,
            "full": int(st.get("full") or 0), "accuracy": st.get("accuracy"),
            "progress": round(solved / (solved + todo), 4) if solved + todo else None, "last7": last7,
            "updated_at": MB._iso(st.get("updated_at"))}


@router.get("/pairs/{pair_id}/video-library/race")
async def pair_race(pair_id: str, actor: Actor = Depends(mentor_actor)):
    """Wyścig Wideoteki w parze: ile kto rozwiązał, z jaką skutecznością, ile w ostatnich 7 dniach. Same liczby z
    ostatniego odczytu Wideoteki każdej osoby (bez odpowiedzi w klipach). Mentorzy pary, gdy mają własne liczby."""
    ctx = await C.pair_context(pair_id, actor)
    judges_ids = list(ctx["judge_ids"])
    mentors = [m for m in ctx["mentor_ids"] if m not in judges_ids]
    ids = judges_ids + mentors
    stats = {R.s(r["judge_id"]): r for r in await C.rows(select(VS).where(VS.c.judge_id.in_(ids)))}
    since = _today() - dt.timedelta(days=6)
    week: Dict[str, int] = {}
    for r in await C.rows(select(VA.c.judge_id, VA.c.day).where(VA.c.judge_id.in_(ids), VA.c.day.isnot(None), VA.c.day >= since)):
        week[R.s(r["judge_id"])] = week.get(R.s(r["judge_id"]), 0) + 1
    names = await C.people(ids)
    out = [race_row(j, names.get(j) or {}, stats.get(j), week.get(j, 0), "judge") for j in judges_ids]
    out += [race_row(m, names.get(m) or {}, stats.get(m), week.get(m, 0), "mentor") for m in mentors if m in stats]
    return {"people": out, "me": actor.judge_id}


# --- Miniatury klipow (staly, podpisany adres; plik w magazynie BAZY) ---


def _thumb_sig(clip_id: int) -> str:
    from app.mentor_panel_auth import _secret

    return hmac.new(_secret().encode(), f"vlthumb:{int(clip_id)}".encode(), hashlib.sha256).hexdigest()[:20]


def thumb_url(clip_id: int) -> str:
    return f"{THUMB_PATH}/{int(clip_id)}.jpg?s={_thumb_sig(clip_id)}"


THUMB_PATH = "/mentor-panel/bastion/video-library/thumb"


@router.get("/bastion/video-library/thumb/{clip_id}.jpg")
async def vl_thumb(clip_id: int, s: str = ""):
    """Miniatura klipu: podpis w `s`, przekierowanie na krótko ważny adres pliku (obrazek w `<img>`, bez logowania)."""
    from app import mentor_panel_media as M

    if not hmac.compare_digest(s or "", _thumb_sig(clip_id)):
        return Response(status_code=404)
    row = await C.one(select(VC.c.thumb_status, VC.c.thumb_key).where(VC.c.clip_id == clip_id))
    url = M.presign_get(row.get("thumb_key"), 3600) if row and row.get("thumb_status") == "ready" else None
    if not url:
        return Response(status_code=404)
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "public, max-age=1800"})


# --- Petla w tle: pytanie i miniatura klipu (jeden klip naraz, osobiste polaczenie zlecajacego) ---

MAX_ATTEMPTS = 5
BACKOFF_S = 300
IDLE_S = 30.0
_wake: Optional[asyncio.Event] = None


def wake() -> None:
    if _wake is not None:
        _wake.set()


async def _fetch_info(client: CL.ConnectorClient, row: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    judge = R.s(row.get("requested_by"))
    if not judge:
        return False, "NO_REQUESTER"
    reply = await client.vl_clip("personal", judge, int(row["clip_id"]))
    if reply.status != 200:
        return False, str(reply.body.get("error") or reply.status)[:80]
    view = VR.clip_view(reply.body, lambda _p: None)
    fields = VR.cache_from_clip(view)
    if row.get("has_reveal") and not fields.get("has_reveal"):
        fields = {k: v for k, v in fields.items() if k in ("clip_code", "question", "options")}
    await C.database.execute(update(VC).where(VC.c.clip_id == row["clip_id"]).values(
        info_status="ready", error=None, updated_at=C.now(), **fields))
    return True, None


async def _fetch_thumb(client: CL.ConnectorClient, row: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    from app import mentor_panel_media as M

    judge = R.s(row.get("requested_by"))
    if not judge or not M.storage_ready():
        return False, "NO_STORAGE" if judge else "NO_REQUESTER"
    reply = await client.vl_thumb("personal", judge, int(row["clip_id"]))
    if reply.status != 200 or not isinstance(reply.body.get("jpeg_b64"), str):
        return False, str(reply.body.get("error") or reply.status)[:80]
    key = M.object_key("bastion", "vl-thumbs", f"{int(row['clip_id'])}.jpg")
    fd, path = tempfile.mkstemp(suffix=".jpg")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(base64.b64decode(reply.body["jpeg_b64"]))
        await asyncio.to_thread(M.put_file, path, key, "image/jpeg")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    await C.database.execute(update(VC).where(VC.c.clip_id == row["clip_id"]).values(
        thumb_status="ready", thumb_key=key, duration_s=reply.body.get("duration_s"), error=None, updated_at=C.now()))
    return True, None


async def run_once() -> bool:
    """Jeden krok: najpierw pytanie (szybkie), potem miniatura. Zwraca True, gdy było co robić."""
    flags = BR.load_flags()
    if not flags.enabled or not flags.configured or not flags.scope_on("personal"):
        return False
    now = C.now()
    # Termin ponowienia filtruje SQL (wcześniej 20 najstarszych w odstępie blokowało resztę kolejki - pętla stała).
    row = await C.one(select(VC).where((VC.c.info_status == "pending") | (VC.c.thumb_status == "pending"))
                      .where((VC.c.next_attempt_at.is_(None)) | (VC.c.next_attempt_at <= now))
                      .order_by(VC.c.info_status.asc(), VC.c.updated_at.asc()).limit(1))
    if row is None:
        return False
    try:
        client = CL.get_client()
    except CL.ConnectorUnavailable:
        return False
    kind = "info" if row.get("info_status") == "pending" else "thumb"
    try:
        ok, error = await (_fetch_info if kind == "info" else _fetch_thumb)(client, row)
    except CL.ConnectorUnavailable:
        ok, error = False, "BASTION_UNAVAILABLE"
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: pamięć podręczna klipu %s (%s)", row["clip_id"], kind, exc_info=True)
        ok, error = False, "ERROR"
    if not ok:
        logger.info("wideoteka: %s klipu %s nieudane: %s", kind, row["clip_id"], error)
        attempts = int(row.get("attempts") or 0) + 1
        failed = attempts >= MAX_ATTEMPTS or error in ("VL_NOT_FOUND", "BASTION_NO_EMBED")
        values: Dict[str, Any] = {"attempts": attempts, "error": (error or "")[:200], "updated_at": C.now(),
                                  "next_attempt_at": C.now() + timedelta(seconds=BACKOFF_S * (2 ** min(attempts, 5)))}
        if failed:
            values["info_status" if kind == "info" else "thumb_status"] = "failed"
            if kind == "info":
                values["thumb_status"] = "failed"
        await C.database.execute(update(VC).where(VC.c.clip_id == row["clip_id"]).values(**values))
    elif kind == "info":
        await C.database.execute(update(VC).where(VC.c.clip_id == row["clip_id"]).values(attempts=0, next_attempt_at=None))
    return True


async def _retry_failed_thumbs() -> None:
    """Po wdrożeniu (np. nowy sposób pobierania miniatur) nieudane miniatury dostają jeszcze jedną serię prób."""
    try:
        await C.database.execute(update(VC).where(VC.c.thumb_status == "failed", VC.c.info_status == "ready",
                                                  VC.c.thumb_key.is_(None))
                                 .values(thumb_status="pending", attempts=0, next_attempt_at=None))
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: ponowienie miniatur", exc_info=True)


async def run_vl_cache_worker() -> None:
    """Pętla w tle (jeden klip naraz): budzi ją nowy klip w kolejce, inaczej sprawdza co 30 s."""
    global _wake
    if _wake is None:
        _wake = asyncio.Event()
    await asyncio.sleep(45)
    await _retry_failed_thumbs()
    while True:
        try:
            from app import mentor_klip

            # Kolejność: skróty Klipoteki (szybki odczyt) -> pytania i kadry Wideoteki -> kadry Klipoteki.
            busy = (await mentor_klip.run_preview_once("preview") or await run_once()
                    or await mentor_klip.run_preview_once("thumb"))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("wideoteka: pętla pamięci podręcznej")
            busy = False
        if not busy:
            try:
                await asyncio.wait_for(_wake.wait(), IDLE_S)
            except asyncio.TimeoutError:
                pass
            _wake.clear()
        else:
            await asyncio.sleep(1.5)
