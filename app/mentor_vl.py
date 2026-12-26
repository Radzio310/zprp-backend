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
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update

from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app import mentor_vl_rules as VR
from app.db import mentor_vl_activity, mentor_vl_clip_cache, mentor_vl_user_stats
from app.mentor_panel_auth import bastion_actor as base_actor, mentor_actor

logger = logging.getLogger("app.mentor_vl")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Wideoteka"])
Actor = C.MentorActor
VC = mentor_vl_clip_cache
VA = mentor_vl_activity
VS = mentor_vl_user_stats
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


async def _call(real: Actor, op) -> Tuple[CL.Reply, str]:
    """Wywołanie Wideoteki po kolei na kontach z `_scopes`. Brak połączenia albo wygasła sesja = następne konto;
    każdy inny wynik (także odmowa portalu) jest ostateczny - nie mieszamy kont w jednej operacji."""
    client = MB._client()
    tried: List[str] = []
    for scope in _scopes(real):
        owner = MB._scope_judge(scope, real)
        try:
            reply = await op(client, scope, owner)
        except CL.ConnectorUnavailable as exc:
            raise MB._unavailable(exc.reason) from exc
        code = str(reply.body.get("error") or reply.body.get("code") or "")
        if reply.status == 200:
            await MB.apply_verdict(scope, owner, BR.PlaybackVerdict("ok", "OK"))
            return reply, scope
        if code in ("BASTION_NOT_CONNECTED", "BASTION_AUTH_REQUIRED"):
            if code == "BASTION_AUTH_REQUIRED":
                await MB.apply_verdict(scope, owner, BR.PlaybackVerdict("auth_required", code))
            tried.append(scope)
            continue
        if code == "BASTION_RATE_LIMITED" or reply.status == 429:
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


@router.get("/bastion/video-library")
async def vl_list(response: Response, tab: str = "todo", season_id: Optional[int] = None, q: str = "",
                  favourite: bool = False, quiz: List[str] = Query(default=[]), video_tags: List[str] = Query(default=[]),
                  educational_level: List[str] = Query(default=[]), real: Actor = Depends(base_actor)):
    """Lista Wideoteki: `{tab, counts:{todo,solved}, filters, items[], connection_scope}`. Filtry Quiz/tagi/poziom
    tylko w zakładce Rozwiązane (jak w portalu). Wiersz ma dodatki kafla z pamięci podręcznej (pytanie, odpowiedzi
    do wyboru, tematy, miniatura); `q` szuka w BAZIE: kody, drużyny, pytanie, odpowiedzi, a w rozwiązanych także
    wykładnia i prawidłowa decyzja (`match` mówi, gdzie trafiło)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        query = VR.list_query(tab, season_id, "", favourite, quiz, video_tags, educational_level)
        VR.list_query(tab, None, q, False, [], [], [])  # ta sama walidacja frazy
    except VR.VlRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_list(s, o, query))
    view = VR.list_view(reply.body)
    await _race_open(real.judge_id, "vl_open", {"tab": tab, "filtered": bool(season_id or favourite or quiz or video_tags or educational_level or q)})
    if season_id is None and not favourite and not quiz and not video_tags and not educational_level:
        await _sync_counts(real.judge_id, view["counts"])
    view["items"] = await _tiles(real, view["items"], solved=tab == "solved", q=q)
    return {**view, "connection_scope": scope}


async def _cache_rows(ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
    ids = [int(i) for i in ids]
    out: Dict[int, Dict[str, Any]] = {}
    for i in range(0, len(ids), 500):
        for r in await C.rows(select(VC).where(VC.c.clip_id.in_(ids[i:i + 500]))):
            out[int(r["clip_id"])] = r
    return out


async def _tiles(real: Actor, items: List[Dict[str, Any]], *, solved: bool, q: str) -> List[Dict[str, Any]]:
    """Kafle + wyszukiwanie. Brakujące klipy trafiają do kolejki pamięci podręcznej (pobierze je pętla w tle osobistym
    połączeniem tej osoby). Błąd pamięci podręcznej nigdy nie psuje listy."""
    try:
        cache = await _cache_rows(r["clip_id"] for r in items)
        missing = [r for r in items if r["clip_id"] not in cache]
        if missing:
            await _enqueue(real.judge_id, missing[:60])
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
    now = C.now()
    for r in rows:
        try:
            await C.database.execute(VC.insert().values(
                clip_id=int(r["clip_id"]), clip_code=r.get("clip_code"), game_code=r.get("game_code"), date=r.get("date"),
                home_team=r.get("home_team"), away_team=r.get("away_team"), info_status="pending", thumb_status="pending",
                attempts=0, requested_by=judge_id, created_at=now, updated_at=now))
        except Exception:  # noqa: BLE001 - wyścig: ktoś już dodał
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
    return view, stats, ok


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
    return {**VR.heatmap(rows, _today()), "tracking_since": MB._iso((since or {}).get("created_at"))}


@router.get("/bastion/video-library/summary")
async def vl_summary(response: Response, real: Actor = Depends(base_actor)):
    """Skuteczność z rozwiązanych (bez filtrów): `{counts, stats, activity, connection_scope}`. `activity` to mapa dni
    (jak w GitHubie) z dziennika BAZY - portal nie podaje dnia rozwiązania, więc dziennik liczy od pierwszego odczytu."""
    response.headers["Cache-Control"] = "no-store"
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_list(s, o, {"tab": "solved"}))
    await _race_open(real.judge_id, "summary_open")
    view, stats, _ = await store_summary(real.judge_id, reply.body)
    return {"counts": view["counts"], "stats": stats, "activity": await _heatmap(real.judge_id), "connection_scope": scope}


async def _clip(real: Actor, clip_id: int) -> Dict[str, Any]:
    if not 0 < clip_id < 10**12:
        raise C.err(404, "VL_NOT_FOUND", VR.MSG_NOT_FOUND)
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_clip(s, o, clip_id))
    view = VR.clip_view(reply.body, _frame_url(real, scope))
    await _store_clip(real, view)
    await _record_answers(real.judge_id, view)
    await _race_clip(real.judge_id, view, answered_now=False)
    return {**view, "connection_scope": scope}


async def _race_open(judge_id: str, kind: str, payload: Optional[Dict[str, Any]] = None) -> None:
    """Rejestr ruchu wyścigu po wiedzę (`app/mentor_race.py`); nigdy nie rzuca."""
    from app import mentor_race as RC

    await RC.record_open(judge_id, kind, payload)


async def _race_clip(judge_id: str, view: Dict[str, Any], *, answered_now: bool) -> None:
    from app import mentor_race as RC

    await RC.on_clip(judge_id, view, answered_now=answered_now)


async def _record_answers(judge_id: str, view: Dict[str, Any]) -> None:
    from app.mentor_vl_pair import record_answers

    await record_answers(judge_id, view)


@router.get("/bastion/video-library/clips/{clip_id}")
async def vl_clip(clip_id: int, response: Response, real: Actor = Depends(base_actor)):
    """Klip: przed odpowiedzią pytanie i odpowiedzi bez klucza; po odpowiedzi `results` (z `state`), `score`, `reveal`.
    `embed_url` (Bunny, czasowy) tylko tutaj, `no-store`, nigdy w bazie ani logach."""
    response.headers["Cache-Control"] = "no-store"
    return await _clip(real, clip_id)


class AnswerBody(BaseModel):
    selected: List[int] = Field(default_factory=list)


@router.post("/bastion/video-library/clips/{clip_id}/answer")
async def vl_answer(clip_id: int, body: AnswerBody, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie, jednorazowy. Zwraca klip po odpowiedzi; gdy odpowiedziano już wcześniej (np. w portalu),
    zwraca bieżący stan klipu z `already_answered: true` zamiast błędu."""
    response.headers["Cache-Control"] = "no-store"
    try:
        selected = VR.check_selected(body.selected)
    except VR.VlRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_answer(s, o, clip_id, selected))
    if reply.status != 200:  # VL_ALREADY_ANSWERED
        return {**await _clip(real, clip_id), "already_answered": True}
    logger.info("wideoteka: odpowiedz judge=%s scope=%s clip=%s", real.judge_id, scope, clip_id)
    view = VR.clip_view(reply.body, _frame_url(real, scope))
    await _store_clip(real, view)
    await _record_answers(real.judge_id, view)
    await _race_clip(real.judge_id, view, answered_now=True)
    await _log_answer(real.judge_id, clip_id, view.get("score"))
    return {**view, "connection_scope": scope, "already_answered": False}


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
    _, scope = await _call(real, lambda cl, s, o: cl.vl_favourite(s, o, clip_id, body.favourite))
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
