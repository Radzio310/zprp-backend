"""Wideoteka Bastionu w Mentorze (06.12.2026, za flagą `BASTION_ENABLED`). Kontrakt: `docs/mentor-panel.md` §19.

Wideoteka czyta i zapisuje przez connector sesją konta Bastionu PRAWDZIWEGO użytkownika (`base_actor`, nigdy `act_as`):
administrator najpierw połączeniem domyślnym (to jego konto), każdy inny wyłącznie swoim osobistym - wyniki
i lista „Do rozwiązania” są per konto, a odpowiedź jest jednorazowa. Błędy Bastionu nigdy nie są 401.
Polecenia klipów parze (`mentor_vl_shares`) trzymają tylko id i kod klipu; każdy rozwiązuje go swoim kontem.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select

from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app import mentor_vl_rules as VR
from app.db import mentor_vl_shares
from app.mentor_panel_auth import base_actor, mentor_actor

logger = logging.getLogger("app.mentor_vl")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Wideoteka"])
Actor = C.MentorActor
SH = mentor_vl_shares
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
    scopes = VR.scopes_for(is_admin=bool(real.is_admin), default_on=flags.scope_on("default"),
                           personal_on=flags.scope_on("personal"))
    if not scopes:
        raise MB.berr(404, "BASTION_SCOPE_DISABLED", BR.MSG_SCOPE_OFF["personal"])
    if not flags.configured:
        raise MB._unavailable()
    return scopes


def _need_auth(real: Actor, tried: List[str]) -> Exception:
    return MB.berr(409, "BASTION_AUTH_REQUIRED", VR.MSG_CONNECT, connections={s: "auth_required" for s in tried},
                   can_connect_personal=MB._flags().scope_on("personal"),
                   can_renew_default=bool(real.is_admin and "default" in tried))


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
    tylko w zakładce Rozwiązane (jak w portalu); w Do rozwiązania wiersz ma sam kod (nic nie podpowiada odpowiedzi)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        query = VR.list_query(tab, season_id, q, favourite, quiz, video_tags, educational_level)
    except VR.VlRuleError as exc:
        raise C.err(exc.status, exc.code, exc.message) from exc
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_list(s, o, query))
    return {**VR.list_view(reply.body), "connection_scope": scope}


@router.get("/bastion/video-library/summary")
async def vl_summary(response: Response, real: Actor = Depends(base_actor)):
    """Skuteczność z rozwiązanych (bez filtrów): `{counts, stats, connection_scope}`."""
    response.headers["Cache-Control"] = "no-store"
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_list(s, o, {"tab": "solved"}))
    view = VR.list_view(reply.body)
    return {"counts": view["counts"], "stats": VR.stats(view["items"]), "connection_scope": scope}


async def _clip(real: Actor, clip_id: int) -> Dict[str, Any]:
    if not 0 < clip_id < 10**12:
        raise C.err(404, "VL_NOT_FOUND", VR.MSG_NOT_FOUND)
    reply, scope = await _call(real, lambda cl, s, o: cl.vl_clip(s, o, clip_id))
    return {**VR.clip_view(reply.body, _frame_url(real, scope)), "connection_scope": scope}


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
    return {**VR.clip_view(reply.body, _frame_url(real, scope)), "connection_scope": scope, "already_answered": False}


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


# ─── Polecenia klipów parze ─────────────────────────────────────────────────


def _share_out(row: Dict[str, Any], ctx: Dict[str, Any], actor: Actor) -> Dict[str, Any]:
    return {"id": row["id"], "clip_id": int(row["clip_id"]), "clip_code": row["clip_code"], "note": row.get("note"),
            "shared_by": row["shared_by"], "created_at": MB._iso(row.get("created_at")),
            "can_delete": bool(actor.is_admin or R.s(row.get("shared_by")) == actor.judge_id or C.may(ctx, "edit"))}


@router.get("/pairs/{pair_id}/video-library/shares")
async def list_shares(pair_id: str, actor: Actor = Depends(mentor_actor)):
    """Klipy Wideoteki polecone parze (najnowsze najpierw): `{shares: [{id, clip_id, clip_code, note, shared_by,
    created_at, can_delete}]}`. Rozwiązanie otwiera klip we własnej Wideotece patrzącego."""
    ctx = await C.pair_context(pair_id, actor)
    rows = await C.rows(select(SH).where(SH.c.pair_id == ctx["pair_id"]).order_by(SH.c.created_at.desc()).limit(200))
    return {"shares": [_share_out(r, ctx, actor) for r in rows]}


class ShareBody(BaseModel):
    clip_id: int = Field(gt=0, lt=10**12)
    clip_code: str = Field(min_length=1, max_length=40)
    note: Optional[str] = Field(default=None, max_length=500)


@router.post("/pairs/{pair_id}/video-library/shares")
async def create_share(pair_id: str, body: ShareBody, actor: Actor = Depends(mentor_actor)):
    """Polecenie klipu parze (uprawnienie `create`); ten sam klip drugi raz = istniejące polecenie (`created: false`)."""
    ctx = await C.pair_context(pair_id, actor, action="create")
    C.check(ctx, "create")
    found = await C.one(select(SH).where(SH.c.pair_id == ctx["pair_id"], SH.c.clip_id == body.clip_id))
    if found:
        return {"share": _share_out(found, ctx, actor), "created": False}
    note = (body.note or "").strip() or None
    row = {"id": R.new_id(), "pair_id": ctx["pair_id"], "clip_id": body.clip_id, "clip_code": body.clip_code.strip(),
           "note": note, "shared_by": actor.judge_id, "acted_by": actor.acted_by, "created_at": C.now()}
    await C.database.execute(SH.insert().values(**row))
    await C.touch(ctx, actor.judge_id, "vl_share", "video_library", None, {"clip_id": body.clip_id, "code": row["clip_code"]})
    try:
        from app import mentor_panel_notify as N

        await N.notify(ctx, actor.judge_id, "Wideoteka: klip do rozwiązania",
                       f"Polecono parze klip {row['clip_code']}" + (f": {note[:80]}" if note else "."),
                       target="video_library", tag=f"mentor-vl-{ctx['pair_id']}",
                       extra={"vlClipId": str(body.clip_id)})
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: powiadomienie o poleceniu nieudane", exc_info=True)
    return {"share": _share_out(row, ctx, actor), "created": True}


@router.delete("/pairs/{pair_id}/video-library/shares/{share_id}")
async def delete_share(pair_id: str, share_id: str, actor: Actor = Depends(mentor_actor)):
    ctx = await C.pair_context(pair_id, actor, action="create")
    row = await C.one(select(SH).where(SH.c.id == share_id, SH.c.pair_id == ctx["pair_id"]))
    if not row:
        raise C.err(404, "NOT_FOUND", "Nie ma takiego polecenia.")
    if not _share_out(row, ctx, actor)["can_delete"]:
        raise C.err(403, "FORBIDDEN", "Polecenie może usunąć tylko jego autor albo mentor pary.")
    await C.database.execute(delete(SH).where(SH.c.id == share_id))
    await C.touch(ctx, actor.judge_id, "vl_unshare", "video_library", None, {"clip_id": int(row["clip_id"])})
    return {"ok": True}
