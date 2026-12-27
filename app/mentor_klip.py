"""Klipoteka Bastionu w Mentorze (Handball Bastion 2.0, 06.12.2026, za flagą `BASTION_ENABLED`). Kontrakt: `docs/mentor-panel.md` §20.

Klipoteka czyta i zapisuje przez connector sesją OSOBISTEGO konta Bastionu prawdziwego użytkownika (`base_actor`, nigdy
`act_as`; połączenie domyślne nigdy tu nie odpowiada). Ocena wstępna klipu (EWALUACJA) idzie do portalu tak, jak
wysyła ją strona klipu: szkic, wysłanie do oceny, do uzgodnienia w parze; zgoda z oceną z pary; wysłanie bez uzgodnienia.
Para widzi stan klipów drugiej strony z ostatniego odczytu (`mentor_klip_status`), nigdy treść jej oceny.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import tempfile
from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import and_, delete, or_, select, update

from app import bastion_speed as S
from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_klip_rules as KR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app.db import mentor_klip_preview, mentor_klip_status, mentor_klip_thumbs
from app.mentor_panel_auth import bastion_actor as base_actor, mentor_actor

logger = logging.getLogger("app.mentor_klip")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Klipoteka"])
Actor = C.MentorActor
KS = mentor_klip_status
KP = mentor_klip_preview
KT = mentor_klip_thumbs


def _need_scope() -> None:
    flags = MB._flags()
    MB._need_enabled(flags)
    if not flags.scope_on("personal"):
        raise MB.berr(404, "BASTION_SCOPE_DISABLED", BR.MSG_SCOPE_OFF["personal"])
    if not flags.configured:
        raise MB._unavailable()


def _need_auth() -> Exception:
    return MB.berr(409, "BASTION_AUTH_REQUIRED", KR.MSG_CONNECT, connections={"personal": "auth_required"},
                   can_connect_personal=True, can_renew_default=False)


async def _call(real: Actor, op, *, prefetch: bool = False) -> CL.Reply:
    """Jedno wywołanie Klipoteki osobistym kontem. Odmowa portalu wraca z polskim komunikatem i kluczem `portal_error`.
    `prefetch`: jak w Wideotece (w przerwie po 429 od razu 429, najwyżej jedno naraz)."""
    _need_scope()
    client = MB._client()
    if prefetch and S.prefetch_blocked(real.judge_id):
        raise MB.berr(429, "BASTION_RATE_LIMITED", BR.MSG_RATE_LIMITED)
    try:
        with S.span("portal"):
            async with S.gate(real.judge_id, prefetch):
                reply = await op(client, "personal", real.judge_id)
    except CL.ConnectorUnavailable as exc:
        raise MB._unavailable(exc.reason) from exc
    if reply.status == 200:
        await MB.verdict_ok("personal", real.judge_id)
        return reply
    code = str(reply.body.get("error") or reply.body.get("code") or "")
    detail = reply.body.get("detail")
    portal_error = detail.get("portal_error") if isinstance(detail, dict) else None
    portal_msg = detail.get("message") if isinstance(detail, dict) else None
    if code in ("BASTION_NOT_CONNECTED", "BASTION_AUTH_REQUIRED"):
        if code == "BASTION_AUTH_REQUIRED":
            await MB.apply_verdict("personal", real.judge_id, BR.PlaybackVerdict("auth_required", code))
        raise _need_auth()
    if code == "BASTION_RATE_LIMITED" or reply.status == 429:
        S.note_rate_limited(real.judge_id)
        raise MB.berr(429, "BASTION_RATE_LIMITED", BR.MSG_RATE_LIMITED)
    if code == "BASTION_RESOURCE_FORBIDDEN":
        raise MB.berr(403, code, "To konto Bastionu nie ma dostępu do tego klipu.")
    if code in ("CL_NOT_FOUND", "CL_GONE", "CL_CONFLICT", "CL_INVALID", "BAD_QUERY", "BAD_CLIP_ID"):
        status = {"CL_NOT_FOUND": 404, "CL_GONE": 410, "CL_CONFLICT": 409, "BAD_CLIP_ID": 404}.get(code, 422)
        raise MB.berr(status, code, KR.refusal_message(portal_error, portal_msg, code), portal_error=portal_error,
                      stale=portal_error in KR.STALE)
    if code == "CL_PERSONAL_ONLY":
        raise _need_auth()
    raise MB._unavailable(code)


# ─── Stan klipów dla pary ───────────────────────────────────────────────────


async def _remember(judge_id: str, rows: List[Dict[str, Any]], *, full_section: bool) -> None:
    """Zapisuje ostatni znany stan klipów osoby. Pełna lista „Wszystkie” bez wyszukiwania zastępuje stare wiersze."""
    try:
        now = C.now()
        ids = [r["clip_id"] for r in rows]
        if full_section:
            await C.database.execute(delete(KS).where(and_(KS.c.judge_id == judge_id, KS.c.clip_id.notin_(ids or [-1]))))
        if ids:
            await C.database.execute(delete(KS).where(and_(KS.c.judge_id == judge_id, KS.c.clip_id.in_(ids))))
            await C.database.execute_many(KS.insert(), [{
                "judge_id": judge_id, "clip_id": r["clip_id"], "clip_code": r.get("clip_code"), "game_code": r.get("game_code"),
                "date": r.get("date"), "home_team": r.get("home_team"), "away_team": r.get("away_team"),
                "review_state": r.get("review_state"), "my_task": r.get("my_task"), "my_status": r.get("my_status"),
                "updated_at": now} for r in rows])
    except Exception:  # noqa: BLE001 - stan dla pary to dodatek, nie psuje listy
        logger.warning("klipoteka: zapis stanu nieudany", exc_info=True)


# Szybkość (27.12.2026, `app/bastion_speed.py`, docs/mentor-panel.md §22): lista z pamięci procesu (krótko, odświeżenie w
# tle), kontekst klipu najwyżej 60 s; każdy zapis czyści listy osoby i ten klip u wszystkich. `BASTION_FAST=0` = jak dawniej.


def _cache_info(state: str, age: float) -> Dict[str, Any]:
    return {"state": state, "age_s": round(age, 1)}


async def _list_body(real: Actor, query: Dict[str, Any], after=None, *, fresh: bool = False) -> Tuple[Dict[str, Any], str, float]:
    """Surowa lista portalu: `(body, cache, age_s)` (cache = off | miss | hit | stale). `after(body)` po każdym
    pobraniu z portalu (także odświeżeniu w tle) - zapis stanu dla pary; odczyt z pamięci niczego nie zapisuje."""
    _need_scope()

    async def fetch(key=None) -> Dict[str, Any]:
        stamp = S.CL_LISTS.stamp(key) if key else None
        reply = await _call(real, lambda cl, s, o: cl.cl_list(s, o, query))
        if key is not None:
            S.CL_LISTS.put(key, reply.body, stamp=stamp)
        if after is not None:
            await after(reply.body)
        return reply.body

    if not S.fast_on():
        return await fetch(), "off", 0.0
    cfg = S.load_config()
    key = S.list_key("cl", real.judge_id, "personal", query)
    if not fresh:
        hit, state, age = S.CL_LISTS.get(key, cfg.list_fresh_s, cfg.list_stale_s)
        if state == "fresh":
            return hit, "hit", age
        if state == "stale":
            S.FLIGHT.start(key + S.CL_LISTS.stamp(key), lambda: fetch(key), label="klip_list")
            return hit, "stale", age
    return await S.FLIGHT.run(key + S.CL_LISTS.stamp(key), lambda: fetch(key)), "miss", 0.0


@router.get("/bastion/clips")
async def klip_list(response: Response, section: str = "", season_id: Optional[int] = None, q: str = "", offset: int = 0,
                    limit: int = 50, my_task: List[str] = Query(default=[]), done_state: List[str] = Query(default=[]),
                    situation_type: List[str] = Query(default=[]), video_tags: List[str] = Query(default=[]),
                    fresh: bool = False, real: Actor = Depends(base_actor)):
    """Lista Klipoteki: `{sections[{key,label,count}], seasons, season_id, items[], paging, cache}`. Wiersz ma `my_status`
    (todo / with_pair / sent / done) i `state_label` jak w portalu. `fresh=true` omija pamięć serwera."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("klip_list", real.judge_id) as t:
        try:
            query = KR.list_query(section, season_id, q, offset, limit, my_task, done_state, situation_type, video_tags)
        except KR.KlipRuleError as exc:
            raise C.err(exc.status, exc.code, exc.message) from exc
        judge = real.judge_id
        filtered = bool(q or offset or my_task or done_state or situation_type or video_tags)

        async def after(body: Dict[str, Any]) -> None:
            items = KR.list_view(body)["items"]
            full = not filtered and len(items) < limit
            mine = [r for r in items if r.get("review_state")]
            await S.defer(judge, "klipoteka-stan", lambda: _remember(judge, mine, full_section=not section and full))
            turn = next((s["count"] for s in KR.list_view(body)["sections"] if s["key"] == "my_action"), None)
            if section == "my_action" and full:
                ids = [r["clip_id"] for r in items]
                await S.defer(judge, "klipoteka-moja-kolej", lambda: _settle_todo(judge, ids))
            elif turn == 0:
                await S.defer(judge, "klipoteka-moja-kolej", lambda: _settle_todo(judge, []))

        body, state, age = await _list_body(real, query, after, fresh=fresh)
        t.note(cache=state)
        view = KR.list_view(body)
        with S.span("db"):
            await _decorate(judge, view["items"])
        return {**view, "connection_scope": "personal", "cache": _cache_info(state, age)}


async def _settle_todo(judge_id: str, my_turn: List[int]) -> None:
    """„Do zrobienia” w stanie pary = dokładnie sekcja „Moja kolej” portalu. Klip zapamiętany jako `todo`, którego
    portal już tam nie pokazuje, traci ten stan (dokładny poznamy przy następnym odczycie „Wszystkich”)."""
    try:
        await C.database.execute(KS.update().where(and_(KS.c.judge_id == judge_id, KS.c.my_status == "todo",
                                                        KS.c.clip_id.notin_(my_turn or [-1])))
                                 .values(my_status=None, my_task=None))
    except Exception:  # noqa: BLE001 - stan dla pary to dodatek
        logger.warning("klipoteka: uzgodnienie stanu nieudane", exc_info=True)


# ─── Klipy meczu i indeks (szczegóły meczu w aplikacji, 09.12.2026) ─────────

#: Strony listy (po 100) przeglądane, gdy wyszukiwanie portalu nie znajdzie meczu po kodzie.
MATCH_PAGES = 3


async def _drop_stale_of_match(judge_id: str, code: str, keep_ids: List[int]) -> None:
    """Lista meczu z portalu jest prawda o tym meczu: wpisy stanu tej osoby z tym kodem, ktorych portal juz nie zwraca
    (np. klip zastapiony nowa wersja), nie wchodza do indeksu (znacznik meczu = to, co widac w Klipotece)."""
    try:
        rows = await C.rows(select(KS.c.clip_id, KS.c.game_code).where(KS.c.judge_id == judge_id))
        stale = KR.stale_clip_ids(rows, code, keep_ids)
        if stale:
            await C.database.execute(delete(KS).where(and_(KS.c.judge_id == judge_id, KS.c.clip_id.in_(stale))))
    except Exception:  # noqa: BLE001 - stan dla pary to dodatek
        logger.warning("klipoteka: czyszczenie stanu meczu nieudane", exc_info=True)


@router.get("/bastion/clips/match")
async def klip_match(response: Response, game_code: str = "", real: Actor = Depends(base_actor)):
    """Klipy jednego meczu (wiersz Handball Bastion w szczegółach meczu): `{game_code, items[]}`. Najpierw wyszukiwanie
    portalu po kodzie meczu; gdy nic nie trafi - pierwsze strony listy bieżącego sezonu. Wiersze jak w liście."""
    response.headers["Cache-Control"] = "no-store"
    code = KR.norm_game_code(game_code)
    if not code:
        raise C.err(422, "BAD_QUERY", KR.MSG_BAD_QUERY)
    first, _state, _age = await _list_body(real, KR.list_query("", None, code, 0, 100, [], [], [], []))
    found = KR.of_match(KR.list_view(first)["items"], code)
    #: Odczyt jest wiarygodny (wolno uzgodnic stan pary), gdy wyszukiwanie cos trafilo albo przejrzano cala liste.
    complete = bool(found)
    page = 0
    while not found and page < MATCH_PAGES:
        query = KR.list_query("", None, "", page * 100, 100, [], [], [], [])
        reply = await _call(real, lambda cl, s, o: cl.cl_list(s, o, query))
        items = KR.list_view(reply.body)["items"]
        found = KR.of_match(items, code)
        if len(items) < 100:
            complete = True
            break
        page += 1
    await _decorate(real.judge_id, found)
    judge = real.judge_id
    mine = [r for r in found if r.get("review_state")]
    await S.defer(judge, "klipoteka-stan", lambda: _remember(judge, mine, full_section=False))
    if complete:
        keep = [r["clip_id"] for r in found]
        await S.defer(judge, "klipoteka-mecz", lambda: _drop_stale_of_match(judge, code, keep))
    return {"game_code": code, "items": found, "connection_scope": "personal"}


@router.get("/bastion/clips/index")
async def klip_index(response: Response, real: Actor = Depends(base_actor)):
    """Ostatni znany stan moich klipów pogrupowany po meczach (znaczniki na kafelkach meczów), bez portalu:
    `{matches:[{game_code, date, todo, with_pair, sent, done, total}]}`."""
    response.headers["Cache-Control"] = "no-store"
    if not MB._flags().enabled:
        return {"matches": []}
    rows = await C.rows(select(KS).where(KS.c.judge_id == real.judge_id))
    return {"matches": KR.index_view(rows)}


async def _context_body(real: Actor, clip_id: int, *, fresh: bool = False, prefetch: bool = False) -> Tuple[Dict[str, Any], str]:
    """Surowy kontekst klipu: `(body, cache)`. Pamięć per osoba, najwyżej `BASTION_KLIP_CTX_TTL_S` (60 s) i nie dłużej
    niż ważność adresu filmu; zapis kogokolwiek przy tym klipie (w tej instancji) ją czyści."""
    def op(cl, s, o):
        return cl.cl_context(s, o, clip_id)

    if not S.fast_on():
        return (await _call(real, op, prefetch=prefetch)).body, "off"
    _need_scope()
    cfg = S.load_config()
    key = S.item_key("cl_ctx", real.judge_id, "personal", clip_id)
    if not fresh:
        hit, state, _age = S.CL_CTX.get(key, cfg.klip_ctx_ttl_s)
        if state == "fresh":
            return hit, "hit"

    async def fetch() -> Dict[str, Any]:
        stamp = S.CL_CTX.stamp(key)
        reply = await _call(real, op, prefetch=prefetch)
        video = reply.body.get("video") if isinstance(reply.body.get("video"), dict) else {}
        S.CL_CTX.put(key, reply.body, stamp=stamp,
                     max_age_s=S.embed_ttl(video.get("embed_url"), cfg.klip_ctx_ttl_s, margin_s=cfg.embed_margin_s))
        return reply.body

    return await S.FLIGHT.run(key + S.CL_CTX.stamp(key), fetch), "miss"


async def _context(real: Actor, clip_id: int, *, fresh: bool = False, prefetch: bool = False) -> Dict[str, Any]:
    if not 0 < clip_id < 10**12:
        raise C.err(404, "CL_NOT_FOUND", KR.MSG_NOT_FOUND)
    body, state = await _context_body(real, clip_id, fresh=fresh, prefetch=prefetch)
    S.note(cache=state)
    ctx = KR.context_view(body)
    judge = real.judge_id
    if ctx.get("superseded_by"):
        # Stara wersja klipu (nowa ma inny clip_id): nie zostaje w indeksie obok nowej.
        await S.defer(judge, "klipoteka-stara-wersja", lambda: _drop_old_version(judge, clip_id))
    with S.span("db"):
        ctx["match_view"] = await _match_view(judge, clip_id, body)
    if state != "hit":
        snapshot = dict(ctx)
        await S.defer(judge, "klipoteka-podglad", lambda: _store_preview(judge, clip_id, snapshot))
    return {**ctx, "can_edit": KR.can_edit(ctx), "connection_scope": "personal"}


async def _drop_old_version(judge_id: str, clip_id: int) -> None:
    try:
        await C.database.execute(delete(KS).where(and_(KS.c.judge_id == judge_id, KS.c.clip_id == clip_id)))
    except Exception:  # noqa: BLE001 - stan dla pary to dodatek
        logger.warning("klipoteka: usuniecie starej wersji nieudane", exc_info=True)


async def _context_checked(real: Actor, clip_id: int, ok) -> Dict[str, Any]:
    """Kontekst do sprawdzenia przed zapisem: z pamięci (to, co osoba właśnie widzi), a gdy nie przechodzi `ok` -
    jeszcze raz prosto z portalu, zanim odmówimy. Portal i tak sprawdza zapis sam."""
    ctx = await _context(real, clip_id)
    if not ok(ctx) and S.fast_on():
        ctx = await _context(real, clip_id, fresh=True)
    return ctx


def _forget_after_write(judge_id: str, *clip_ids: int) -> None:
    """Zapis w Klipotece: listy osoby i kontekst tych klipów (u wszystkich, także partnera z pary) znikają z pamięci."""
    if not S.fast_on():
        return
    S.CL_LISTS.forget_judge(judge_id)
    for cid in clip_ids:
        if cid:
            S.CL_CTX.forget_item(int(cid))


@router.get("/bastion/clips/{clip_id}")
async def klip_context(clip_id: int, response: Response, prefetch: bool = False, real: Actor = Depends(base_actor)):
    """Klip: arkusz delegata, film (`embed_url`, czasowy, tylko tutaj), mój formularz, moja ocena, para, inne oceny.
    `prefetch=true` = wczytanie z wyprzedzeniem (najwyżej jedno naraz, w przerwie po 429 od razu 429)."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("klip_context", real.judge_id) as t:
        t.note(prefetch=1 if prefetch else None)
        return await _context(real, clip_id, prefetch=prefetch)


class ReviewBody(BaseModel):
    mode: str
    evaluability: Optional[str] = None
    description: Optional[str] = None
    decisionEvaluation: Optional[str] = None
    criteriaMet: Optional[str] = None
    comment: Optional[str] = None
    reclip: Optional[str] = None
    situationType: Optional[str] = None
    inReplyToSeq: Optional[int] = None
    basedOnUserId: Optional[Any] = None


async def _after_write(real: Actor, clip_id: int, result: Dict[str, Any], what: str) -> Dict[str, Any]:
    _forget_after_write(real.judge_id, clip_id)
    ctx = await _context(real, clip_id, fresh=True)
    logger.info("klipoteka: %s judge=%s clip=%s status=%s", what, real.judge_id, clip_id, result.get("status"))
    await S.defer(real.judge_id, "klipoteka-stan-po-zapisie", lambda: _status_after_write(real.judge_id, clip_id, ctx))
    return {"result": {"status": result.get("status") if result.get("status") in ("DRAFT", "FINAL", "PROPOSED") else None,
                       "updated": bool(result.get("updated")), "reclip_pending": bool(result.get("reclip_pending"))},
            "clip": ctx}


async def _status_after_write(judge_id: str, clip_id: int, ctx: Dict[str, Any]) -> None:
    try:
        mine = await C.one(select(KS).where(KS.c.judge_id == judge_id, KS.c.clip_id == clip_id))
        if mine:
            er = ctx.get("existing_review") or {}
            pen = (ctx.get("pair") or {}).get("pen")
            status = "with_pair" if pen == "partner" else ("sent" if er.get("status") == "FINAL" else "todo")
            await C.database.execute(KS.update().where(KS.c.judge_id == judge_id, KS.c.clip_id == clip_id)
                                     .values(my_status=status, my_task=None if status != "todo" else mine.get("my_task"),
                                             updated_at=C.now()))
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: stan po zapisie nieudany", exc_info=True)


@router.post("/bastion/clips/{clip_id}/review")
async def klip_review(clip_id: int, body: ReviewBody, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie: ocena wstępna. `mode`: draft (szkic, można zmienić), submit (wysłanie do oceny, blokuje),
    propose (do uzgodnienia w parze). Zwraca `{result:{status}, clip}` - klip odczytany po zapisie."""
    response.headers["Cache-Control"] = "no-store"
    ctx = await _context_checked(real, clip_id, lambda c: c.get("review_form") == "nominee")
    if ctx.get("review_form") != "nominee":
        raise C.err(403, "CL_NO_FORM", "Ten klip nie czeka na Twoją ocenę.")
    try:
        payload = KR.review_body(clip_id, body.model_dump(), range_asked=bool(ctx.get("range_asked")))
    except KR.KlipRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
    with S.timed("klip_review", real.judge_id):
        reply = await _call(real, lambda cl, s, o: cl.cl_write(s, o, "review", payload))
        return await _after_write(real, clip_id, reply.body, f"ocena:{body.mode}")


class AgreeBody(BaseModel):
    concurs_with_user_id: Any
    seq: Optional[int] = None
    comment: Optional[str] = None
    situationType: Optional[str] = None


@router.post("/bastion/clips/{clip_id}/agree")
async def klip_agree(clip_id: int, body: AgreeBody, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie: zgoda z oceną z pary (albo z oceną innej osoby, gdy portal na to pozwala)."""
    response.headers["Cache-Control"] = "no-store"
    who = KR._ident(body.concurs_with_user_id)
    if who is None:
        raise C.err(422, "CL_INVALID", KR.MSG_GENERIC)
    payload: Dict[str, Any] = {"clip_id": clip_id, "concurs_with_user_id": who, "seq": body.seq}
    comment = (body.comment or "").strip()
    if comment:
        payload["comment"] = comment[: KR.MAX_TEXT]
    if body.situationType:
        if body.situationType not in KR.SITUATION:
            raise C.err(422, "CL_INVALID", "Nieznany typ sytuacji.")
        payload["situationType"] = body.situationType
    with S.timed("klip_agree", real.judge_id):
        reply = await _call(real, lambda cl, s, o: cl.cl_write(s, o, "agree", payload))
        return await _after_write(real, clip_id, {"status": "FINAL", **reply.body}, "zgoda")


@router.post("/bastion/clips/{clip_id}/push")
async def klip_push(clip_id: int, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie: moja propozycja idzie dalej bez uzgodnienia w parze."""
    response.headers["Cache-Control"] = "no-store"
    with S.timed("klip_push", real.judge_id):
        reply = await _call(real, lambda cl, s, o: cl.cl_write(s, o, "push", {"clip_id": clip_id}))
        return await _after_write(real, clip_id, {"status": "FINAL", **reply.body}, "bez-uzgodnienia")


# ─── Ponowne cięcie (07.12.2026) ────────────────────────────────────────────
# Jak `/game?bunny_item_id=…&at=…&supersedes=…` portalu: pełny mecz, z którego wycięto klip, nowy zakres i
# `POST /api/game-submit {supersedes_clip_id}`. Film źródłowy i pozwolenie bierzemy z kontekstu klipu (serwer),
# nigdy od klienta. Przed cięciem - jak strona klipu - zapisuje się szkic oceny, żeby nic z formularza nie zginęło.


async def _reclip_source(real: Actor, clip_id: int, body: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], int]:
    if not 0 < clip_id < 10**12:
        raise C.err(404, "CL_NOT_FOUND", KR.MSG_NOT_FOUND)
    if body is None:
        body, _state = await _context_body(real, clip_id)
        if not (KR.context_view(body).get("can_reclip") and KR.source_item(body)) and S.fast_on():
            body, _state = await _context_body(real, clip_id, fresh=True)  # z pamięci nie przeszło: portal decyduje
    ctx = KR.context_view(body)
    item = KR.source_item(body)
    if not ctx.get("can_reclip") or not item:
        raise C.err(409, "CL_NO_RECLIP", KR.MSG_NO_RECLIP)
    return ctx, item


async def _proel_hint(real: Actor, pair_id: str, item: int, ctx: Dict[str, Any], raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Oś ProEla meczu pary, z którego jest klip (+ synchronizacja nagrania tego filmu Bastionu, gdy para ją ma).
    Dodatek: każdy błąd = brak podpowiedzi, nigdy błąd przycinania."""
    if not pair_id:
        return None
    try:
        from app.db import mentor_match_videos as MV
        from app.mentor_panel import _timeline
        from app.mentor_proel_link import timeline_target

        pctx = await C.pair_context(pair_id, real)
        mv = KR.match_view(raw)
        card = KR.pick_card(await C.pair_match_cards(pctx["judge_ids"]), mv.get("game_code"), mv.get("date"))
        if not card:
            return None
        target = await timeline_target(pctx, card)
        timeline = await _timeline(target["match_id"], target["code"], trusted=target["trusted"], owner_ids=target["owner_ids"])
        rec = await C.one(select(MV.c.sync_json).where(MV.c.match_id == str(card.get("match_id")), MV.c.external_id == str(item),
                                                       MV.c.deleted_at.is_(None), MV.c.sync_json.is_not(None)))
        sync = R.json_value(rec.get("sync_json"), None) if rec else None
        return KR.proel_hint(timeline, (ctx.get("sheet") or {}).get("game_sec"), sync if isinstance(sync, dict) else None)
    except Exception:  # noqa: BLE001 - podpowiedź to dodatek
        logger.warning("klipoteka: podpowiedz ProEla nieczytelna", exc_info=True)
        return None


@router.get("/bastion/clips/{clip_id}/source")
async def klip_source(clip_id: int, response: Response, pair_id: str = "", real: Actor = Depends(base_actor)):
    """Pełny mecz do przycięcia klipu: `{embed_url, duration_s, range:{start_s,end_s}, clip_code, proel}`. embed_url
    czasowy. `proel` (lekka podpowiedź, może być null): zdarzenia protokołu wokół czasu z arkusza i - gdy para ma
    to nagranie w pokoju meczu - jego synchronizacja; klient liczy z tego sekundę filmu tą samą arytmetyką co pokój."""
    response.headers["Cache-Control"] = "no-store"
    raw = None
    if 0 < clip_id < 10**12:
        raw = (await _context_body(real, clip_id))[0]
        if not (KR.context_view(raw).get("can_reclip") and KR.source_item(raw)) and S.fast_on():
            raw = (await _context_body(real, clip_id, fresh=True))[0]
    ctx, item = await _reclip_source(real, clip_id, raw)
    reply = await _call(real, lambda cl, s, o: cl.playback(s, o, item))
    embed = reply.body.get("embed_url")
    if not isinstance(embed, str) or not embed.startswith("https://"):
        raise MB._unavailable("no_embed")
    dur = KR._i(reply.body.get("duration_s"))
    proel = await _proel_hint(real, pair_id, item, ctx, raw or {})
    return {"clip_id": clip_id, "clip_code": ctx.get("clip_code"), "embed_url": embed,
            "duration_s": dur if dur and dur > 0 else None, "range": ctx.get("range"), "proel": proel,
            "connection_scope": "personal"}


class ReclipBody(BaseModel):
    start_s: int
    end_s: int
    draft: Optional[ReviewBody] = None


@router.post("/bastion/clips/{clip_id}/reclip")
async def klip_reclip(clip_id: int, body: ReclipBody, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie: ponowne cięcie. Najpierw (gdy podany i formularz otwarty) szkic oceny, potem nowa wersja
    klipu z nowym zakresem. Zwraca `{clip_id, clip_code}` nowej wersji."""
    response.headers["Cache-Control"] = "no-store"
    ctx, item = await _reclip_source(real, clip_id)
    try:
        start, end = KR.reclip_range(body.start_s, body.end_s)
    except KR.KlipRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
    if body.draft is not None and ctx.get("review_form") == "nominee" and KR.can_edit(ctx):
        try:
            payload = KR.review_body(clip_id, {**body.draft.model_dump(), "mode": "draft"},
                                     range_asked=bool(ctx.get("range_asked")))
        except KR.KlipRuleError:
            payload = None  # szkic niekompletny - cięcie i tak idzie (strona portalu pyta wtedy o zgodę)
        if payload:
            await _call(real, lambda cl, s, o: cl.cl_write(s, o, "review", payload))
            _forget_after_write(real.judge_id, clip_id)
    reply = await _call(real, lambda cl, s, o: cl.cl_write(s, o, "reclip", {"clip_id": clip_id, "bunny_item_id": item,
                                                                         "start_s": start, "end_s": end}))
    out = KR.reclip_result(reply.body)
    _forget_after_write(real.judge_id, clip_id, (out or {}).get("clip_id") or 0)
    logger.info("klipoteka: ciecie judge=%s clip=%s -> %s (%s-%s s)", real.judge_id, clip_id,
                out and out.get("clip_id"), start, end)
    if not out:
        raise MB._unavailable("reclip_no_id")
    return {**out, "replaces": clip_id, "start_s": start, "end_s": end}


# ─── Para: stan klipów obu stron ────────────────────────────────────────────


async def _names(ids: List[str]) -> Dict[str, Dict[str, Any]]:
    try:
        return await C.people(ids)
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: nazwiska pary", exc_info=True)
        return {}


def pair_board(judge_ids: List[str], rows: List[Dict[str, Any]], names: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Klipy obu sędziów pary obok siebie: jeden wiersz na klip, stan każdej osoby (albo brak odczytu)."""
    clips: Dict[int, Dict[str, Any]] = {}
    seen: Dict[str, Optional[str]] = {j: None for j in judge_ids}
    for r in rows:
        j = R.s(r["judge_id"])
        if j not in seen:
            continue
        ts = MB._iso(r.get("updated_at"))
        if ts and (seen[j] is None or ts > seen[j]):
            seen[j] = ts
        c = clips.setdefault(int(r["clip_id"]), {
            "clip_id": int(r["clip_id"]), "clip_code": r.get("clip_code") or "", "game_code": r.get("game_code"),
            "date": r.get("date"), "home_team": r.get("home_team"), "away_team": r.get("away_team"), "by": {}})
        c["by"][j] = {"my_status": r.get("my_status"), "my_task": r.get("my_task"), "review_state": r.get("review_state")}
    items = sorted(clips.values(), key=lambda c: (c.get("date") or "", c.get("clip_code") or ""), reverse=True)
    people = [{"judge_id": j, "name": (names.get(j) or {}).get("full_name") or f"Sędzia {j}",
               "photo_url": (names.get(j) or {}).get("photo_url"), "seen_at": seen[j]} for j in judge_ids]
    return {"people": people, "items": items[:200]}


@router.get("/pairs/{pair_id}/bastion/clips-status")
async def pair_clips_status(pair_id: str, actor: Actor = Depends(mentor_actor)):
    """Stan klipów Klipoteki obu sędziów pary z ich ostatniego odczytu (nie treść ocen): `{people, items}`."""
    ctx = await C.pair_context(pair_id, actor)
    ids = list(ctx["judge_ids"])
    rows = await C.rows(select(KS).where(KS.c.judge_id.in_(ids)).order_by(KS.c.updated_at.desc()).limit(600))
    return pair_board(ids, rows, await _names(ids))


# ─── Podgląd kafli: skrót kontekstu i kadr klipu (runda 3, 06.12.2026) ─────────


def _thumb_sig(clip_id: int) -> str:
    from app.mentor_panel_auth import _secret

    return hmac.new(_secret().encode(), f"klthumb:{int(clip_id)}".encode(), hashlib.sha256).hexdigest()[:20]


THUMB_PATH = "/mentor-panel/bastion/clip-thumb"


def thumb_url(clip_id: int) -> str:
    return f"{THUMB_PATH}/{int(clip_id)}.jpg?s={_thumb_sig(clip_id)}"


@router.get("/bastion/clip-thumb/{clip_id}.jpg")
async def klip_thumb(clip_id: int, s: str = ""):
    """Kadr klipu Klipoteki: podpis w `s`, przekierowanie na krótko ważny adres pliku (obrazek w `<img>`)."""
    from app import mentor_panel_media as M

    if not hmac.compare_digest(s or "", _thumb_sig(clip_id)):
        return Response(status_code=404)
    row = await C.one(select(KT.c.status, KT.c.thumb_key).where(KT.c.clip_id == clip_id))
    url = M.presign_get(row.get("thumb_key"), 3600) if row and row.get("status") == "ready" else None
    if not url:
        return Response(status_code=404)
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "public, max-age=1800"})


_MATCH_KEYS_LOGGED = False


async def _match_view(judge_id: str, clip_id: int, body: Any) -> Dict[str, Any]:
    """Mecz w jednym kształcie (drużyny, wynik, numer, data) + herby z bazy; brakujące pola z listy Klipoteki."""
    global _MATCH_KEYS_LOGGED
    body = body if isinstance(body, dict) else {}
    if not _MATCH_KEYS_LOGGED and isinstance(body.get("match"), dict):
        _MATCH_KEYS_LOGGED = True
        logger.info("klipoteka: pola meczu w kontekście portalu: %s", sorted(str(k)[:40] for k in body["match"].keys())[:40])
    row = None
    try:
        row = await C.one(select(KS).where(KS.c.judge_id == judge_id, KS.c.clip_id == clip_id))
    except Exception:  # noqa: BLE001 - zapas z listy to dodatek
        row = None
    mv = KR.match_view(body, dict(row) if row else None)
    try:
        from app.mentor_bastion_search import attach_crests
        await attach_crests([mv], (("home_team", "home_crest"), ("away_team", "away_crest")))
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: herby meczu nieudane", exc_info=True)
    return mv


async def _store_preview(judge_id: str, clip_id: int, ctx: Dict[str, Any]) -> None:
    """Po każdym odczycie kontekstu: świeży skrót na kafel i kolejka kadru (gdy klip ma film)."""
    try:
        prev = KR.preview_from_context(ctx)
        now = C.now()
        values = {"preview": json.dumps(prev, ensure_ascii=False), "status": "ready", "attempts": 0, "error": None,
                  "next_attempt_at": None, "fetched_at": now, "updated_at": now}
        if await C.one(select(KP.c.clip_id).where(KP.c.judge_id == judge_id, KP.c.clip_id == clip_id)):
            await C.database.execute(update(KP).where(KP.c.judge_id == judge_id, KP.c.clip_id == clip_id).values(**values))
        else:
            await C.database.execute(KP.insert().values(judge_id=judge_id, clip_id=clip_id, **values))
        if prev.get("has_video") and not await C.one(select(KT.c.clip_id).where(KT.c.clip_id == clip_id)):
            await C.database.execute(KT.insert().values(clip_id=clip_id, status="pending", requested_by=judge_id, updated_at=now))
            _wake_worker()
    except Exception:  # noqa: BLE001 - podgląd to dodatek
        logger.warning("klipoteka: zapis podglądu nieudany", exc_info=True)


async def _decorate(judge_id: str, items: List[Dict[str, Any]]) -> None:
    """Dokłada do wierszy listy herby drużyn, skrót kontekstu (`preview`) i kadr (`thumb_url`); brakujące albo stare
    skróty idą do kolejki w tle. Nigdy nie rzuca."""
    if not items:
        return
    try:
        from app.mentor_bastion_search import attach_crests

        await attach_crests(items, (("home_team", "home_crest"), ("away_team", "away_crest")))
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: herby nieudane", exc_info=True)
    try:
        ids = [int(r["clip_id"]) for r in items]
        prev = {int(r["clip_id"]): r for r in await C.rows(select(KP).where(KP.c.judge_id == judge_id, KP.c.clip_id.in_(ids)))}
        thumbs = {int(r["clip_id"]) for r in await C.rows(select(KT.c.clip_id).where(KT.c.clip_id.in_(ids), KT.c.status == "ready"))}
        now = C.now()
        missing: List[int] = []
        stale: List[int] = []
        for it in items:
            cid = int(it["clip_id"])
            row = prev.get(cid)
            it["preview"] = None
            it["thumb_url"] = thumb_url(cid) if cid in thumbs else None
            if row is None:
                missing.append(cid)
                continue
            if row.get("preview"):
                try:
                    it["preview"] = json.loads(row["preview"])
                except ValueError:
                    pass
            fetched = R.aware(row["fetched_at"]) if row.get("fetched_at") else None
            if row.get("status") == "ready" and (fetched is None or (now - fetched).total_seconds() > KR.PREVIEW_TTL_S):
                stale.append(cid)
        if missing or stale:
            await S.defer(judge_id, "klipoteka-kolejka-podgladow", lambda: _queue_previews(judge_id, missing[:200], stale, now))
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: podglądy listy nieudane", exc_info=True)


async def _queue_previews(judge_id: str, missing: List[int], stale: List[int], now: Any) -> None:
    """Brakujące i stare skróty kafli -> kolejka w tle (po odpowiedzi listy)."""
    try:
        if missing:
            await C.database.execute_many(KP.insert(), [{"judge_id": judge_id, "clip_id": c, "status": "pending", "updated_at": now}
                                                        for c in missing])
        if stale:
            await C.database.execute(update(KP).where(KP.c.judge_id == judge_id, KP.c.clip_id.in_(stale))
                                     .values(status="pending", attempts=0, next_attempt_at=None))
        _wake_worker()
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: kolejka podglądów nieudana", exc_info=True)


def _wake_worker() -> None:
    try:
        from app import mentor_vl

        mentor_vl.wake()
    except Exception:  # noqa: BLE001
        pass


PREVIEW_ATTEMPTS = 4
PREVIEW_BACKOFF_S = 120


async def _next(table, *cond):
    now = C.now()
    return await C.one(select(table).where(*cond, or_(table.c.next_attempt_at.is_(None), table.c.next_attempt_at <= now))
                       .order_by(table.c.updated_at.asc()).limit(1))


async def _failed(table, where, attempts: int, error: str, status_col: str, final: bool) -> None:
    values: Dict[str, Any] = {"attempts": attempts, "error": (error or "")[:200], "updated_at": C.now(),
                              "next_attempt_at": C.now() + timedelta(seconds=PREVIEW_BACKOFF_S * (2 ** min(attempts, 6)))}
    if final:
        values[status_col] = "failed"
    await C.database.execute(update(table).where(*where).values(**values))


async def run_preview_once(kind: str = "preview") -> bool:
    """Jeden krok kolejki Klipoteki: `preview` = skrót kontekstu (szybki odczyt), `thumb` = kadr (zrzut klatki).
    True = była praca."""
    flags = BR.load_flags()
    if not flags.enabled or not flags.configured or not flags.scope_on("personal"):
        return False
    row = await (_next(KP, KP.c.status == "pending") if kind == "preview" else _next(KT, KT.c.status == "pending"))
    if row is None:
        return False
    try:
        client = CL.get_client()
    except CL.ConnectorUnavailable:
        return False
    try:
        if kind == "preview":
            ok, err = await _fetch_preview(client, row)
        else:
            ok, err = await _fetch_thumb(client, row)
    except CL.ConnectorUnavailable:
        ok, err = False, "BASTION_UNAVAILABLE"
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: kolejka podglądu %s (%s)", row.get("clip_id"), kind, exc_info=True)
        ok, err = False, "ERROR"
    if not ok:
        attempts = int(row.get("attempts") or 0) + 1
        final = attempts >= PREVIEW_ATTEMPTS or err in ("CL_NOT_FOUND", "CL_GONE", "BASTION_NO_EMBED", "BASTION_RESOURCE_FORBIDDEN")
        logger.info("klipoteka: %s klipu %s nieudany: %s", kind, row.get("clip_id"), err)
        if kind == "preview":
            await _failed(KP, (KP.c.judge_id == row["judge_id"], KP.c.clip_id == row["clip_id"]), attempts, err or "", "status", final)
        else:
            await _failed(KT, (KT.c.clip_id == row["clip_id"],), attempts, err or "", "status", final)
    return True


async def _fetch_preview(client: CL.ConnectorClient, row: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    judge = R.s(row.get("judge_id"))
    reply = await client.cl_context("personal", judge, int(row["clip_id"]))
    if reply.status != 200:
        return False, str((reply.body or {}).get("error") or reply.status)[:80]
    ctx = KR.context_view(reply.body)
    await _store_preview(judge, int(row["clip_id"]), ctx)
    return True, None


async def _fetch_thumb(client: CL.ConnectorClient, row: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    from app import mentor_panel_media as M

    judge = R.s(row.get("requested_by"))
    if not judge or not M.storage_ready():
        return False, "NO_STORAGE" if judge else "NO_REQUESTER"
    reply = await client.cl_thumb("personal", judge, int(row["clip_id"]))
    if reply.status != 200 or not isinstance((reply.body or {}).get("jpeg_b64"), str):
        return False, str((reply.body or {}).get("error") or reply.status)[:80]
    key = M.object_key("bastion", "klip-thumbs", f"{int(row['clip_id'])}.jpg")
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
    await C.database.execute(update(KT).where(KT.c.clip_id == row["clip_id"]).values(
        status="ready", thumb_key=key, error=None, attempts=0, next_attempt_at=None, updated_at=C.now()))
    return True, None
