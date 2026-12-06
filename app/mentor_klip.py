"""Klipoteka Bastionu w Mentorze (Handball Bastion 2.0, 06.12.2026, za flagą `BASTION_ENABLED`). Kontrakt: `docs/mentor-panel.md` §20.

Klipoteka czyta i zapisuje przez connector sesją OSOBISTEGO konta Bastionu prawdziwego użytkownika (`base_actor`, nigdy
`act_as`; połączenie domyślne nigdy tu nie odpowiada). Ocena wstępna klipu (EWALUACJA) idzie do portalu tak, jak
wysyła ją strona klipu: szkic, wysłanie do oceny, do uzgodnienia w parze; zgoda z oceną z pary; wysłanie bez uzgodnienia.
Para widzi stan klipów drugiej strony z ostatniego odczytu (`mentor_klip_status`), nigdy treść jej oceny.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel
from sqlalchemy import and_, delete, select

from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_klip_rules as KR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app.db import mentor_klip_status
from app.mentor_panel_auth import base_actor, mentor_actor

logger = logging.getLogger("app.mentor_klip")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Klipoteka"])
Actor = C.MentorActor
KS = mentor_klip_status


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


async def _call(real: Actor, op) -> CL.Reply:
    """Jedno wywołanie Klipoteki osobistym kontem. Odmowa portalu wraca z polskim komunikatem i kluczem `portal_error`."""
    _need_scope()
    client = MB._client()
    try:
        reply = await op(client, "personal", real.judge_id)
    except CL.ConnectorUnavailable as exc:
        raise MB._unavailable(exc.reason) from exc
    if reply.status == 200:
        await MB.apply_verdict("personal", real.judge_id, BR.PlaybackVerdict("ok", "OK"))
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


@router.get("/bastion/clips")
async def klip_list(response: Response, section: str = "", season_id: Optional[int] = None, q: str = "", offset: int = 0,
                    limit: int = 50, my_task: List[str] = Query(default=[]), done_state: List[str] = Query(default=[]),
                    situation_type: List[str] = Query(default=[]), video_tags: List[str] = Query(default=[]),
                    real: Actor = Depends(base_actor)):
    """Lista Klipoteki: `{sections[{key,label,count}], seasons, season_id, items[], paging}`. Wiersz ma `my_status`
    (todo / with_pair / sent / done) i `state_label` jak w portalu."""
    response.headers["Cache-Control"] = "no-store"
    try:
        query = KR.list_query(section, season_id, q, offset, limit, my_task, done_state, situation_type, video_tags)
    except KR.KlipRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
    reply = await _call(real, lambda cl, s, o: cl.cl_list(s, o, query))
    view = KR.list_view(reply.body)
    await _remember(real.judge_id, [r for r in view["items"] if r.get("review_state")],
                    full_section=not section and not q and not offset and not (my_task or done_state or situation_type or video_tags)
                    and len(view["items"]) < limit)
    return {**view, "connection_scope": "personal"}


async def _context(real: Actor, clip_id: int) -> Dict[str, Any]:
    if not 0 < clip_id < 10**12:
        raise C.err(404, "CL_NOT_FOUND", KR.MSG_NOT_FOUND)
    reply = await _call(real, lambda cl, s, o: cl.cl_context(s, o, clip_id))
    ctx = KR.context_view(reply.body)
    return {**ctx, "can_edit": KR.can_edit(ctx), "connection_scope": "personal"}


@router.get("/bastion/clips/{clip_id}")
async def klip_context(clip_id: int, response: Response, real: Actor = Depends(base_actor)):
    """Klip: arkusz delegata, film (`embed_url`, czasowy, tylko tutaj), mój formularz, moja ocena, para, inne oceny."""
    response.headers["Cache-Control"] = "no-store"
    return await _context(real, clip_id)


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
    ctx = await _context(real, clip_id)
    logger.info("klipoteka: %s judge=%s clip=%s status=%s", what, real.judge_id, clip_id, result.get("status"))
    try:
        mine = await C.one(select(KS).where(KS.c.judge_id == real.judge_id, KS.c.clip_id == clip_id))
        if mine:
            er = ctx.get("existing_review") or {}
            pen = (ctx.get("pair") or {}).get("pen")
            status = "with_pair" if pen == "partner" else ("sent" if er.get("status") == "FINAL" else "todo")
            await C.database.execute(KS.update().where(KS.c.judge_id == real.judge_id, KS.c.clip_id == clip_id)
                                     .values(my_status=status, my_task=None if status != "todo" else mine.get("my_task"),
                                             updated_at=C.now()))
    except Exception:  # noqa: BLE001
        logger.warning("klipoteka: stan po zapisie nieudany", exc_info=True)
    return {"result": {"status": result.get("status") if result.get("status") in ("DRAFT", "FINAL", "PROPOSED") else None,
                       "updated": bool(result.get("updated")), "reclip_pending": bool(result.get("reclip_pending"))},
            "clip": ctx}


@router.post("/bastion/clips/{clip_id}/review")
async def klip_review(clip_id: int, body: ReviewBody, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie: ocena wstępna. `mode`: draft (szkic, można zmienić), submit (wysłanie do oceny, blokuje),
    propose (do uzgodnienia w parze). Zwraca `{result:{status}, clip}` - klip odczytany po zapisie."""
    response.headers["Cache-Control"] = "no-store"
    ctx = await _context(real, clip_id)
    if ctx.get("review_form") != "nominee":
        raise C.err(403, "CL_NO_FORM", "Ten klip nie czeka na Twoją ocenę.")
    try:
        payload = KR.review_body(clip_id, body.model_dump(), range_asked=bool(ctx.get("range_asked")))
    except KR.KlipRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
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
    reply = await _call(real, lambda cl, s, o: cl.cl_write(s, o, "agree", payload))
    return await _after_write(real, clip_id, {"status": "FINAL", **reply.body}, "zgoda")


@router.post("/bastion/clips/{clip_id}/push")
async def klip_push(clip_id: int, response: Response, real: Actor = Depends(base_actor)):
    """ZAPIS w Bastionie: moja propozycja idzie dalej bez uzgodnienia w parze."""
    response.headers["Cache-Control"] = "no-store"
    reply = await _call(real, lambda cl, s, o: cl.cl_write(s, o, "push", {"clip_id": clip_id}))
    return await _after_write(real, clip_id, {"status": "FINAL", **reply.body}, "bez-uzgodnienia")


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
