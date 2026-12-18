"""Szturchnij partnera (07.12.2026) - zaczepka z Wideoteki albo Klipoteki do osoby z pary jako push BAZY.

- `GET  /pairs/{p}/nudge?area=vl|klip&seed=` - komu można szturchnąć (pozostali sędziowie pary; mentor - obaj),
  podpowiedzi treści ze stanu wyścigu / Klipoteki (`app/mentor_nudge_rules.py`), ikony, limity i ostatnie szturchnięcia,
- `POST /pairs/{p}/nudge` `{to, area, text, key}` - wysyłka: uprawnienie `create`, osoba z pary, raz na 10 min tej
  osobie w dziale, 12 na dobę; `key` od klienta = ponowienie zwraca to samo szturchnięcie bez drugiego pusha.
Dotknięcie powiadomienia otwiera Wideotekę albo Klipotekę pary (`target=video_library`, `dzial`).
Zapis w bazie BAZY (limity, historia); Bastion nie jest tu w ogóle wołany.
"""

from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from app import mentor_inbox_rules as IR
from app import mentor_nudge_rules as NR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app.db import (
    mentor_klip_status,
    mentor_nudges,
    mentor_vl_activity,
    mentor_vl_user_stats,
)
from app.mentor_panel_auth import mentor_actor

logger = logging.getLogger("app.mentor_nudge")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Szturchnij"])
Actor = C.MentorActor
NU = mentor_nudges
VS = mentor_vl_user_stats
VA = mentor_vl_activity
KS = mentor_klip_status
WEB = "https://www.bazapodreka.app/mentor"


def _err(exc: NR.NudgeError) -> Exception:
    return C.err(exc.status, exc.code, exc.message)


def _area(area: str) -> str:
    if area not in NR.AREAS:
        raise C.err(422, "BAD_AREA", "Szturchać można z Wideoteki albo z Klipoteki.")
    return area


def _targets(ctx: dict[str, Any], me: str) -> list[str]:
    """Pozostali sędziowie pary (mentor widzi obu)."""
    return [j for j in ctx["judge_ids"] if j and j != me]


def _members(ctx: dict[str, Any]) -> list[str]:
    """Kogo wolno szturchnąć: sędziów pary (mentora nie)."""
    return list(ctx["judge_ids"])


async def _race(ids: list[str]) -> dict[str, dict[str, Any]]:
    """Liczby wyścigu Wideoteki jak w `/video-library/race` (ostatni odczyt każdej osoby)."""
    stats = {R.s(r["judge_id"]): r for r in await C.rows(select(VS).where(VS.c.judge_id.in_(ids)))}
    since = dt.date.today() - dt.timedelta(days=6)
    week: dict[str, int] = {}
    for r in await C.rows(select(VA.c.judge_id).where(VA.c.judge_id.in_(ids), VA.c.day.isnot(None), VA.c.day >= since)):
        week[R.s(r["judge_id"])] = week.get(R.s(r["judge_id"]), 0) + 1
    out: dict[str, dict[str, Any]] = {}
    for j in ids:
        st = stats.get(j)
        out[j] = {"known": st is not None, "solved": int((st or {}).get("solved") or 0), "todo": int((st or {}).get("todo") or 0),
                  "accuracy": (st or {}).get("accuracy"), "last7": week.get(j, 0)}
    return out


async def _board(ids: list[str]) -> dict[str, Any]:
    from app import mentor_klip as K

    rows = await C.rows(select(KS).where(KS.c.judge_id.in_(ids)).order_by(KS.c.updated_at.desc()).limit(600))
    return K.pair_board(ids, rows, {})


async def _last(me: str, to: str, area: str) -> dt.datetime | None:
    row = await C.one(select(func.max(NU.c.created_at).label("at")).where(NU.c.from_id == me, NU.c.to_id == to, NU.c.area == area))
    at = (row or {}).get("at")
    if isinstance(at, dt.datetime) and at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    return at


async def _today(me: str, pair_id: str, now: dt.datetime) -> int:
    since = now - dt.timedelta(hours=24)
    return int(await C.database.fetch_val(select(func.count()).select_from(NU).where(NU.c.from_id == me, NU.c.pair_id == pair_id,
                                                                                  NU.c.created_at >= since)) or 0)


def _out(row: dict[str, Any], me: str) -> dict[str, Any]:
    at = row.get("created_at")
    return {"id": row["id"], "from_id": row["from_id"], "to_id": row["to_id"], "area": row["area"], "text": row["text"],
            "created_at": at.isoformat() if isinstance(at, dt.datetime) else at, "mine": row["from_id"] == me}


async def _recent(pair_id: str, me: str) -> list[dict[str, Any]]:
    rows = await C.rows(select(NU).where(NU.c.pair_id == pair_id, or_(NU.c.from_id == me, NU.c.to_id == me))
                        .order_by(NU.c.created_at.desc()).limit(6))
    return [_out(r, me) for r in rows]


@router.get("/pairs/{pair_id}/nudge")
async def nudge_options(pair_id: str, response: Response, area: str = Query("vl"), seed: int = Query(0, ge=0, le=1_000_000),
                        actor: Actor = Depends(mentor_actor)):
    """Komu i czym szturchnąć: `{area, targets:[{judge_id,name,photo_url,cooldown_s,suggestions}], emojis, text_max,
    sent_today, day_max, can_send, recent}`."""
    response.headers["Cache-Control"] = "no-store"
    area = _area(area)
    ctx = await C.pair_context(pair_id, actor)
    me = R.s(actor.judge_id)
    targets = _targets(ctx, me)
    people = await C.people(targets)
    now = C.now()
    state = await (_race([me, *targets]) if area == "vl" else _board([me, *targets]))
    out_targets = []
    for k, to in enumerate(targets):
        if area == "vl":
            spec = NR.vl_suggestions(state.get(me), state.get(to))
        else:
            spec = NR.klip_suggestions(me, to, state)
        person = people.get(to) or {}
        out_targets.append({"judge_id": to, "name": person.get("full_name") or f"Sędzia {to}", "photo_url": person.get("photo_url"),
                            "cooldown_s": NR.cooldown_left(await _last(me, to, area), now),
                            "suggestions": NR.pick(spec, area, seed + k)})
    return {"area": area, "targets": out_targets, "emojis": NR.EMOJIS, "text_max": NR.TEXT_MAX,
            "sent_today": await _today(me, ctx["pair_id"], now), "day_max": NR.DAY_MAX,
            "can_send": C.may(ctx, "create"), "recent": await _recent(ctx["pair_id"], me)}


class NudgeBody(BaseModel):
    to: str = Field(..., min_length=1, max_length=20)
    area: str = Field(..., max_length=8)
    text: str = Field(..., max_length=400)
    key: str | None = Field(None, max_length=64)


@router.post("/pairs/{pair_id}/nudge")
async def send_nudge(pair_id: str, body: NudgeBody, actor: Actor = Depends(mentor_actor)):
    """Szturchnięcie: zapis + push do adresata. Ten sam `key` drugi raz = to samo szturchnięcie (`created: false`)."""
    ctx = await C.pair_context(pair_id, actor, action="create")
    C.check(ctx, "create")
    me, to, area = R.s(actor.judge_id), R.s(body.to), body.area
    if body.key:
        found = await C.one(select(NU).where(NU.c.from_id == me, NU.c.key == body.key))
        if found:
            return {"nudge": _out(found, me), "created": False, "recent": await _recent(ctx["pair_id"], me)}
    now = C.now()
    try:
        text = NR.clean_text(body.text)
        NR.check_send(me, to, _members(ctx), area, await _last(me, to, area), await _today(me, ctx["pair_id"], now), now)
    except NR.NudgeError as exc:
        raise _err(exc) from exc
    row = {"id": R.new_id(), "pair_id": ctx["pair_id"], "from_id": me, "to_id": to, "area": area, "text": text,
           "key": body.key or None, "acted_by": actor.acted_by, "created_at": now}
    await C.database.execute(NU.insert().values(**row))
    await C.touch(ctx, me, "nudge", "bastion", None, {"to": to, "area": area})
    try:
        from app import mentor_panel_notify as N

        dzial = "klipoteka" if area == "klip" else "wideoteka"
        await N.notify(ctx, me, NR.push_title(actor.display_name, area), text, recipients=[to], target="video_library",
                       tag=IR.inbox_tag("klipoteka" if area == "klip" else "wideoteka", ctx["pair_id"]), link=f"{WEB}/{ctx['pair_id']}/bastion" + ("?dzial=klipoteka" if area == "klip" else ""),
                       extra={"dzial": dzial, "nudge": "1", "nudgeId": row["id"],
                              "inbox": "klipoteka" if area == "klip" else "wideoteka"})
    except Exception:
        logger.warning("szturchnij: powiadomienie nieudane", exc_info=True)
    return {"nudge": _out(row, me), "created": True, "recent": await _recent(ctx["pair_id"], me)}

