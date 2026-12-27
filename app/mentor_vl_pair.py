"""Wideoteka w parze i lekcje (runda 2, 06.12.2026). Reguły: `app/mentor_vl_pair_rules.py`.

- `GET /pairs/{p}/video-library/compare` - wynik każdej osoby pary per klip i jej odpowiedzi (cudze dopiero przy
  klipach rozwiązanych przez patrzącego),
- lekcje (tylko własne): lista, utworzenie z wyboru (lasso), lekcja dnia, zakończenie i usunięcie,
- `GET /pairs/{p}/bastion/connections` - sam stan kont Bastionu osób z pary (bez nazwy konta).
Zapisy dotyczą wyłącznie bazy BAZY; Bastion jest tu tylko czytany.
"""

from __future__ import annotations

import logging
import random
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update

from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app import mentor_vl as V
from app import mentor_vl_pair_rules as PR
from app import mentor_vl_rules as VR
from app.db import mentor_vl_activity, mentor_vl_answers, mentor_vl_lessons
from app.mentor_panel_auth import bastion_actor as base_actor, mentor_actor

logger = logging.getLogger("app.mentor_vl_pair")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Wideoteka"])
Actor = C.MentorActor
VA = mentor_vl_activity
VN = mentor_vl_answers
VL = mentor_vl_lessons


def _rule(exc: PR.PairRuleError) -> Exception:
    return C.err(exc.status, exc.code, exc.message)


# --- Porównanie w parze ---


@router.get("/pairs/{pair_id}/video-library/compare")
async def pair_compare(pair_id: str, response: Response, actor: Actor = Depends(mentor_actor)):
    """`{people:[{judge_id,name,photo_url,me}], items, totals, both, differ, me}`. Dane z dziennika rozwiązań BAZY
    (osoba musi choć raz otworzyć Wideotekę w BAZIE) i z odpowiedzi zapisanych przy otwarciu rozwiązanego klipu."""
    response.headers["Cache-Control"] = "no-store"
    ctx = await C.pair_context(pair_id, actor)
    judges = [R.s(j) for j in ctx["judge_ids"]]
    viewer = R.s(actor.judge_id)
    order = ([viewer] if viewer in judges else []) + [j for j in judges if j != viewer]
    activity = await C.rows(select(VA.c.judge_id, VA.c.clip_id, VA.c.hits, VA.c.marks).where(VA.c.judge_id.in_(order)))
    answers = await C.rows(select(VN).where(VN.c.judge_id.in_(order)))
    ids = {int(a["clip_id"]) for a in activity} | {int(a["clip_id"]) for a in answers}
    cache = await V._cache_rows(ids) if ids else {}
    out = PR.compare(viewer, order, activity, answers, cache)
    names = await C.people(order)
    known = {R.s(a["judge_id"]) for a in activity}
    people = [{"judge_id": j, "name": (names.get(j) or {}).get("full_name") or f"Sędzia {j}",
               "photo_url": (names.get(j) or {}).get("photo_url"), "me": j == viewer, "known": j in known} for j in order]
    return {**out, "people": people, "me": viewer}


async def record_answers(judge_id: str, view: Dict[str, Any]) -> None:
    """Odpowiedzi osoby w rozwiązanym klipie (wołane przy odczycie klipu i po odpowiedzi). Nigdy nie rzuca."""
    try:
        got = PR.chosen_from_view(view)
        cid = int(view.get("clip_id") or 0)
        if not got or cid <= 0:
            return
        values = {"chosen": PR.lessons_json(got["chosen"]), "hits": got["hits"], "marks": got["marks"], "updated_at": C.now()}
        if await C.one(select(VN.c.clip_id).where(VN.c.judge_id == judge_id, VN.c.clip_id == cid)):
            await C.database.execute(update(VN).where(VN.c.judge_id == judge_id, VN.c.clip_id == cid).values(**values))
        else:
            await C.database.execute(VN.insert().values(judge_id=judge_id, clip_id=cid, **values))
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: zapis odpowiedzi osoby", exc_info=True)


# --- Lekcje ---


async def _solved_ids(judge_id: str) -> List[int]:
    return [int(r["clip_id"]) for r in await C.rows(select(VA.c.clip_id).where(VA.c.judge_id == judge_id))]


async def _lesson(judge_id: str, lesson_id: str) -> Dict[str, Any]:
    row = await C.one(select(VL).where(VL.c.id == lesson_id, VL.c.judge_id == judge_id))
    if not row:
        raise C.err(404, "VL_LESSON_NOT_FOUND", PR.MSG_LESSON_NOT_FOUND)
    return row


@router.get("/bastion/video-library/lessons")
async def list_lessons(response: Response, real: Actor = Depends(base_actor)):
    """Moje lekcje (najnowsze najpierw, do 12): postęp liczony z dziennika rozwiązań."""
    response.headers["Cache-Control"] = "no-store"
    rows = await C.rows(select(VL).where(VL.c.judge_id == real.judge_id).order_by(VL.c.created_at.desc()).limit(12))
    solved = await _solved_ids(real.judge_id)
    return {"lessons": [PR.lesson_out(r, solved, MB._iso) for r in rows]}


class LessonBody(BaseModel):
    clips: List[Dict[str, Any]] = Field(default_factory=list)
    title: Optional[str] = None


async def _insert_lesson(judge_id: str, clips: List[Dict[str, Any]], title: str, kind: str) -> Dict[str, Any]:
    row = {"id": R.new_id(), "judge_id": judge_id, "title": title, "kind": kind, "clips": PR.lessons_json(clips),
           "created_at": C.now(), "finished_at": None}
    await C.database.execute(VL.insert().values(**row))
    return PR.lesson_out(row, await _solved_ids(judge_id), MB._iso)


@router.post("/bastion/video-library/lessons")
async def create_lesson(body: LessonBody, real: Actor = Depends(base_actor)):
    """Lekcja z wybranych klipów (lasso), w podanej kolejności."""
    try:
        clips, title = PR.check_lesson(body.clips, body.title)
    except PR.PairRuleError as exc:
        raise _rule(exc) from exc
    return await _insert_lesson(real.judge_id, clips, title or f"Lekcja · {len(clips)} klipów", "manual")


class DailyBody(BaseModel):
    topics: List[str] = Field(default_factory=list, max_length=30)
    size: Optional[int] = None
    random: bool = False


@router.get("/bastion/video-library/topics")
async def topic_stats(response: Response, real: Actor = Depends(base_actor)):
    """Skuteczność per temat z moich rozwiązań (bez Bastionu): `{topics, accuracy:{temat: 0..1}, weakest, sizes}`."""
    response.headers["Cache-Control"] = "no-store"
    solved = await C.rows(select(VA.c.clip_id, VA.c.hits, VA.c.marks).where(VA.c.judge_id == real.judge_id))
    acc = PR.topic_accuracy(solved, await V._cache_rows({int(r["clip_id"]) for r in solved}))
    return {"topics": list(PR.TOPIC_LABELS), "accuracy": acc, "weakest": PR.weakest(acc), "sizes": list(PR.DAILY_SIZES), "max": PR.DAILY_MAX}


@router.post("/bastion/video-library/lessons/daily")
async def daily_lesson(real: Actor = Depends(base_actor), body: Optional[DailyBody] = None):
    """Lekcja dnia: klipy „Do rozwiązania” z tematów o najniższej skuteczności (czyta listę osobistym kontem).
    Okno wyboru (08.12.2026): `{topics, size, random}` - tylko te tematy, 5/7/10 klipów; puste = jak dotąd;
    `random` bez tematów = losowe klipy ze wszystkich (domyślny tryb okna od 09.12.2026)."""
    topics, size = PR.daily_args(body.topics if body else [], body.size if body else None)
    listed, _scope, _cache, _age = await V._list_body(real, {"tab": "todo"})  # z pamięci listy, gdy świeża (§22)
    todo = VR.list_view(listed)["items"]
    solved = await C.rows(select(VA.c.clip_id, VA.c.hits, VA.c.marks).where(VA.c.judge_id == real.judge_id))
    cache = await V._cache_rows({int(r["clip_id"]) for r in todo} | {int(r["clip_id"]) for r in solved})
    try:
        draw = random.Random() if body and body.random and not topics else None
        clips, weak = PR.pick_daily(todo, cache, PR.topic_accuracy(solved, cache), size=size, topics=topics, draw=draw)
    except PR.PairRuleError as exc:
        raise _rule(exc) from exc
    title = "Lekcja dnia" + (": losowe klipy" if draw else f": {', '.join(weak)}" if weak else "")
    return await _insert_lesson(real.judge_id, clips, title[:PR.TITLE_MAX], "daily")


@router.post("/bastion/video-library/lessons/{lesson_id}/finish")
async def finish_lesson(lesson_id: str, real: Actor = Depends(base_actor)):
    row = await _lesson(real.judge_id, lesson_id)
    await C.database.execute(update(VL).where(VL.c.id == row["id"]).values(finished_at=C.now()))
    return PR.lesson_out({**row, "finished_at": C.now()}, await _solved_ids(real.judge_id), MB._iso)


@router.delete("/bastion/video-library/lessons/{lesson_id}")
async def delete_lesson(lesson_id: str, real: Actor = Depends(base_actor)):
    row = await _lesson(real.judge_id, lesson_id)
    await C.database.execute(delete(VL).where(VL.c.id == row["id"]))
    return {"ok": True}


# --- Połączenie pary ---


@router.get("/pairs/{pair_id}/bastion/connections")
async def pair_connections(pair_id: str, response: Response, actor: Actor = Depends(mentor_actor)):
    """Sam stan osobistych kont Bastionu osób pary (i mentorów): `{service, people:[{judge_id,name,photo_url,role,me,
    status,last_validated_at}]}`. Stan odświeżany z connectora (krótki cache), bez nazwy konta."""
    response.headers["Cache-Control"] = "no-store"
    ctx = await C.pair_context(pair_id, actor)
    judges = [R.s(j) for j in ctx["judge_ids"]]
    mentors = [R.s(m) for m in ctx["mentor_ids"] if R.s(m) not in judges]
    flags = MB._flags()
    service = "ok" if flags.enabled and flags.configured and flags.scope_on("personal") else "disabled"
    client: Optional[CL.ConnectorClient] = None
    if service == "ok":
        try:
            client = CL.get_client()
        except CL.ConnectorUnavailable:
            service = "unavailable"
    rows: Dict[str, Optional[Dict[str, Any]]] = {}
    for j in judges + mentors:
        rows[j] = await MB.get_connection(BR.connection_key("personal", j))
        if client is not None and rows[j] is not None:
            try:
                rows[j] = await MB.sync_connection(client, "personal", j) or rows[j]
            except CL.ConnectorUnavailable:
                service = "unavailable"
                client = None
            except Exception:  # noqa: BLE001
                logger.warning("wideoteka: stan połączenia osoby z pary", exc_info=True)
    names = await C.people(judges + mentors)
    viewer = R.s(actor.judge_id)
    people = [PR.connection_person(j, names.get(j) or {}, rows[j], "judge", viewer, MB._iso) for j in judges]
    people += [PR.connection_person(m, names.get(m) or {}, rows[m], "mentor", viewer, MB._iso) for m in mentors if rows[m]]
    return {"service": service, "people": people}
