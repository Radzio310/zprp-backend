"""Dyskusje Wideoteki (16.12.2026) - wspólna przestrzeń pary i jej mentorów nad klipami Wideoteki Bastionu.

Zastępuje „Poleć klip parze”. Jedna rozmowa na klip w parze: to zwykły wątek pary (`mentor_threads.target_kind = "vl"`,
`target_id` = id klipu), więc liczy się do kropek nieprzeczytanych i widać go w wątkach pary. Do tego tematy klipu
(kategorie pary, jak przy nagraniach) i osobisty znacznik „Do weryfikacji”, który para i mentorzy widzą z nazwiskiem.

Trasy siedzą pod `/mentor-panel/bastion/video-library/*` i używają prawdziwego użytkownika (`bastion_actor`), żeby
działały wszędzie, gdzie działa Wideoteka: panel mentora (web i aplikacja), ogólny ekran Handball Bastion
i sesja komputera. Dostęp do rozmowy ma tylko osoba z pary albo jej aktywny mentor (zwykły sędzia nie ma przestrzeni).
Treść rozmowy przychodzi w całości; zakrycie do rozwiązania klipu robi klient na podstawie `solved_by_me`.
Kontrakt: `docs/mentor-panel.md` §21.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update

from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app import mentor_vl_discuss_rules as D
from app.db import (
    mentor_comments,
    mentor_thread_prefs,
    mentor_threads,
    mentor_vl_activity,
    mentor_vl_answers,
    mentor_vl_clip_cache,
    mentor_vl_flags,
    mentor_vl_pair_clips,
    mentor_vl_shares,
    mentor_thread_reads,
    mentoring_assignments,
    mentoring_pairs,
)
from app.mentor_panel_auth import bastion_actor as base_actor

logger = logging.getLogger("app.mentor_vl_discuss")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Wideoteka"])
Actor = C.MentorActor
T = mentor_threads
CM = mentor_comments
PC = mentor_vl_pair_clips
FL = mentor_vl_flags
SH = mentor_vl_shares
VC = mentor_vl_clip_cache
MEMBER_ROLES = ("pair", "mentor")


# ─── Przestrzenie (pary, w których mogę rozmawiać) ──────────────────────────


def _member(ctx: Dict[str, Any]) -> bool:
    return ctx["role"] in MEMBER_ROLES


def can_discuss(ctx: Dict[str, Any]) -> bool:
    return _member(ctx) and C.may(ctx, "create")


async def space(pair_id: str, real: Actor, *, write: bool = False) -> Dict[str, Any]:
    """Kontekst pary dla dyskusji. Czytać może każdy z dostępem do panelu pary, pisać - para i jej mentorzy."""
    ctx = await C.pair_context(pair_id, real, action="create" if write else "view")
    if write and not (_member(ctx) or real.is_admin):
        raise C.err(403, "VL_DISCUSS_MEMBERS", "Dyskusję prowadzą sędziowie pary i ich mentorzy.")
    return ctx


async def my_spaces(real: Actor) -> List[Dict[str, Any]]:
    """Aktywne pary z włączonym panelem, w których jestem sędzią albo aktywnym mentorem."""
    me = real.judge_id
    mentor_of = {R.s(r["pair_id"]) for r in await C.rows(select(mentoring_assignments.c.pair_id)
                                                          .where(mentoring_assignments.c.mentor_id == me)
                                                          .where(mentoring_assignments.c.ended_at.is_(None)))}
    candidates: List[str] = []
    for pair in await C.rows(select(mentoring_pairs.c.id, mentoring_pairs.c.judge_ids, mentoring_pairs.c.ended_at)):
        if pair.get("ended_at") is not None:
            continue
        judges = [R.s(j) for j in R.json_value(pair.get("judge_ids"), [])]
        if me in judges or R.s(pair["id"]) in mentor_of:
            candidates.append(R.s(pair["id"]))
    out = []
    for pair_id in candidates:
        try:
            ctx = await C.pair_context(pair_id, real)
        except Exception:  # noqa: BLE001 - brak dostępu do jednej pary nie psuje reszty
            continue
        if _member(ctx) and ctx["enabled"]:
            out.append(ctx)
    return out


async def _categories(ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = await C.categories(ctx)
    return [C.category_shape(r) for r in rows if not r.get("archived") and not R.verdict_of_key(r.get("key"))]


async def _space_shape(ctx: Dict[str, Any], names: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    judges = [{"judge_id": j, "full_name": (names.get(j) or {}).get("full_name") or f"Sędzia {j}"} for j in ctx["judge_ids"]]
    people = [{"judge_id": j["judge_id"], "name": j["full_name"], "role": "judge"} for j in judges]
    people += [{"judge_id": m, "name": (names.get(m) or {}).get("full_name") or f"Sędzia {m}", "role": "mentor"}
               for m in ctx["mentor_ids"] if m not in ctx["judge_ids"]]
    return {"pair_id": ctx["pair_id"], "label": D.space_label(judges), "role": ctx["role"],
            "can_discuss": can_discuss(ctx), "people": people, "categories": await _categories(ctx)}


# ─── Przeniesienie dawnych poleceń („Poleć parze”) ──────────────────────────


async def migrate_shares(ctx: Dict[str, Any]) -> int:
    """Każde dawne polecenie staje się dyskusją klipu; notatka = pierwsza wiadomość autora z datą polecenia."""
    rows = await C.rows(select(SH).where(SH.c.pair_id == ctx["pair_id"]).order_by(SH.c.created_at.asc()))
    for row in rows:
        try:
            code = D.clean_code(row.get("clip_code"))
            thread = await _thread(ctx["pair_id"], int(row["clip_id"]))
            text = D.share_text(code, row.get("note"))
            stamp = row.get("created_at") or C.now()
            if thread is None:
                await _insert_thread(ctx, int(row["clip_id"]), code, R.s(row["shared_by"]), row.get("acted_by"), stamp, text)
            elif row.get("note"):
                await _insert_comment(thread["id"], R.s(row["shared_by"]), row.get("acted_by"), stamp, text)
            await C.database.execute(delete(SH).where(SH.c.id == row["id"]))
        except Exception:  # noqa: BLE001 - jedno uszkodzone polecenie nie blokuje dyskusji
            logger.warning("wideoteka: przeniesienie polecenia %s nieudane", row.get("id"), exc_info=True)
    return len(rows)


# ─── Wątki ──────────────────────────────────────────────────────────────────


async def _thread(pair_id: str, clip_id: int) -> Optional[Dict[str, Any]]:
    return await C.one(select(T).where(T.c.pair_id == pair_id, T.c.target_kind == D.KIND, T.c.target_id == str(clip_id)))


async def _insert_comment(thread_id: str, author: str, acted_by: Optional[str], stamp: Any, body: str,
                          mentions: Optional[List[str]] = None, client_id: Optional[str] = None,
                          reply_to: Optional[str] = None) -> str:
    comment_id = R.new_id()
    await C.database.execute(CM.insert().values(id=comment_id, thread_id=thread_id, author_id=author, acted_by=acted_by,
                                                created_at=stamp, body=body, mentions=C.dumps(mentions or []),
                                                client_id=client_id, reply_to=reply_to))
    await C.database.execute(update(T).where(T.c.id == thread_id).values(last_comment_at=stamp, updated_at=stamp))
    return comment_id


async def _insert_thread(ctx: Dict[str, Any], clip_id: int, code: str, author: str, acted_by: Optional[str], stamp: Any,
                         body: str, mentions: Optional[List[str]] = None, client_id: Optional[str] = None) -> Dict[str, Any]:
    thread = {"id": R.new_id(), "pair_id": ctx["pair_id"], "target_kind": D.KIND, "target_id": str(clip_id), "match_id": None,
              "title": D.title_for(code), "kind": "question", "status": "open", "created_by": author, "acted_by": acted_by,
              "created_at": stamp, "updated_at": stamp, "last_comment_at": stamp,
              "event_json": C.dumps({"clip_id": clip_id, "clip_code": code})}
    await C.database.execute(T.insert().values(**thread))
    comment_id = await _insert_comment(thread["id"], author, acted_by, stamp, body, mentions, client_id)
    thread["first_comment_id"] = comment_id
    return thread


def thread_code(thread: Optional[Dict[str, Any]]) -> str:
    if not thread:
        return ""
    return D.clean_code(R.json_value(thread.get("event_json"), {}).get("clip_code"))


async def solved_ids(judge_id: str, clip_ids: List[int]) -> set:
    """Klipy, które osoba rozwiązała (dziennik rozwiązań albo zapisane odpowiedzi)."""
    if not clip_ids:
        return set()
    out = set()
    for table in (mentor_vl_activity, mentor_vl_answers):
        for r in await C.rows(select(table.c.clip_id).where(table.c.judge_id == judge_id).where(table.c.clip_id.in_(clip_ids))):
            out.add(int(r["clip_id"]))
    return out


async def start_or_reply(ctx: Dict[str, Any], real: Actor, clip_id: int, code: str, body: str,
                         mentions: Optional[List[str]] = None, client_id: Optional[str] = None,
                         reply_to: Optional[str] = None, out: Optional[Dict[str, Any]] = None) -> tuple:
    """Dopisuje wiadomość do dyskusji klipu (zakłada ją przy pierwszej). Zwraca (wątek, nowy?).
    `out` dostaje `comment_id` i `duplicate` (ten sam `client_id` autora był już wysłany: bez nowej wiadomości i pusha)."""
    out = out if out is not None else {}
    text = R.plain(body, R.MAX_BODY)
    if not text:
        raise C.err(422, "COMMENT_EMPTY", "Wiadomość nie może być pusta.")
    clean_mentions = R.clean_mentions(mentions or [], [*ctx["judge_ids"], *ctx["mentor_ids"]])
    stamp = C.now()
    thread = await _thread(ctx["pair_id"], clip_id)
    cid = D.clean_client_id(client_id)
    if cid:
        dup = await C.one(select(CM).where(CM.c.author_id == real.judge_id, CM.c.client_id == cid).order_by(CM.c.created_at.asc()).limit(1))
        dup_thread = await C.one(select(T).where(T.c.id == dup["thread_id"])) if dup else None
        if dup and dup_thread and dup_thread.get("target_kind") == D.KIND and dup_thread["id"] == (thread or {}).get("id"):
            out.update(comment_id=dup["id"], duplicate=True)
            return thread, False
    reply_id = None
    if reply_to:
        target = await C.one(select(CM).where(CM.c.id == reply_to)) if thread else None
        if not target or target["thread_id"] != thread["id"] or target.get("deleted_at") is not None:
            raise C.err(400, "VL_REPLY_INVALID", "Nie można odpowiedzieć na tę wiadomość.")
        reply_id = target["id"]
    new = thread is None
    out["duplicate"] = False
    if new:
        thread = await _insert_thread(ctx, clip_id, code, real.judge_id, real.acted_by, stamp, text, clean_mentions, cid)
        out["comment_id"] = thread["first_comment_id"]
    else:
        if not thread_code(thread) and code:
            await C.database.execute(update(T).where(T.c.id == thread["id"]).values(
                event_json=C.dumps({"clip_id": clip_id, "clip_code": code}), title=D.title_for(code)))
        if thread.get("status") != "open":
            await C.database.execute(update(T).where(T.c.id == thread["id"]).values(status="open"))
        out["comment_id"] = await _insert_comment(thread["id"], real.judge_id, real.acted_by, stamp, text, clean_mentions,
                                                  cid, reply_id)
    await C.touch(ctx, real.judge_id, "vl_discussion", "video_library", None, {"clip_id": clip_id, "thread_id": thread["id"]})
    await _notify(ctx, real, thread, clip_id, code or thread_code(thread), new=new)
    from app.mentor_panel_library import mark_thread_read

    await mark_thread_read(thread["id"], real.judge_id)
    return thread, new


async def _notify(ctx: Dict[str, Any], real: Actor, thread: Dict[str, Any], clip_id: int, code: str, *, new: bool) -> None:
    """Push do pary i mentorów (bez wyciszonych), bez treści wiadomości - może zdradzić rozwiązanie."""
    try:
        from app import mentor_panel_notify as N

        muted = {R.s(p["judge_id"]) for p in await C.rows(select(mentor_thread_prefs).where(mentor_thread_prefs.c.thread_id == thread["id"]))
                 if p["mode"] == "mute"}
        recipients = [r for r in N.recipients_for(ctx, real.judge_id) if r not in muted]
        if not recipients:
            return
        title = ("Nowa dyskusja: " if new else "Dyskusja: ") + (code or "klip Wideoteki")
        await N.notify(ctx, real.judge_id, title, D.push_body(real.display_name or "Ktoś", code), recipients=recipients,
                       thread_id=thread["id"], target="video_library", tag=f"mentor-vl-thread-{thread['id']}",
                       link=f"{C.WEB_BASE}/{ctx['pair_id']}/wideoteka?klip={clip_id}&dyskusja=1",
                       extra={"vlClipId": str(clip_id), "vlDiscussion": "1"})
    except Exception:  # noqa: BLE001
        logger.warning("wideoteka: powiadomienie o dyskusji nieudane", exc_info=True)


# ─── Znaczniki i dyskusje do kafli ──────────────────────────────────────────


async def marks_payload(real: Actor, spaces: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Wszystko, czego potrzebują kafle i filtry: moje „Do weryfikacji”, dyskusje, tematy i znaczniki osób z pary."""
    me = real.judge_id
    for ctx in spaces:
        await migrate_shares(ctx)
    pair_ids = [ctx["pair_id"] for ctx in spaces]
    members = sorted({me} | {j for ctx in spaces for j in [*ctx["judge_ids"], *ctx["mentor_ids"]]})
    names = await C.people(members)
    clips: Dict[int, Dict[str, Any]] = {}

    def entry(clip_id: int, code: Any = None) -> Dict[str, Any]:
        e = clips.setdefault(int(clip_id), {"clip_id": int(clip_id), "clip_code": None, "discussions": [], "categories": [],
                                            "flags": []})
        if code and not e["clip_code"]:
            e["clip_code"] = D.clean_code(code) or None
        return e

    if pair_ids:
        threads = await C.rows(select(T).where(T.c.pair_id.in_(pair_ids)).where(T.c.target_kind == D.KIND))
        ids = [t["id"] for t in threads]
        counts: Dict[str, Dict[str, Any]] = {}
        if ids:
            for r in await C.rows(select(CM.c.thread_id, func.count().label("n"), func.max(CM.c.created_at).label("last_at"))
                                  .where(CM.c.thread_id.in_(ids)).where(CM.c.deleted_at.is_(None)).group_by(CM.c.thread_id)):
                counts[r["thread_id"]] = r
        unread = set()
        for pair_id in pair_ids:
            unread |= set(await C.unread_threads(pair_id, me))
        for t in threads:
            try:
                clip_id = int(t["target_id"])
            except (TypeError, ValueError):
                continue
            n = counts.get(t["id"]) or {}
            if not int(n.get("n") or 0):
                continue
            entry(clip_id, thread_code(t))["discussions"].append({
                "pair_id": t["pair_id"], "thread_id": t["id"], "count": int(n.get("n") or 0), "unread": t["id"] in unread,
                "last_at": n.get("last_at") or t.get("last_comment_at"), "status": t.get("status"),
                "started_by": C.person(names, t.get("created_by"))})
        for r in await C.rows(select(PC).where(PC.c.pair_id.in_(pair_ids))):
            cats = [R.s(c) for c in R.json_value(r.get("category_ids"), []) if R.s(c)]
            if cats:
                entry(r["clip_id"], r.get("clip_code"))["categories"].append({"pair_id": r["pair_id"], "category_ids": cats})
    seen_in = {}
    for ctx in spaces:
        for j in [*ctx["judge_ids"], *ctx["mentor_ids"]]:
            seen_in.setdefault(j, []).append(ctx["pair_id"])
    for r in await C.rows(select(FL).where(FL.c.judge_id.in_(members))):
        judge = R.s(r["judge_id"])
        entry(r["clip_id"], r.get("clip_code"))["flags"].append({
            "judge_id": judge, "name": (names.get(judge) or {}).get("full_name") or f"Sędzia {judge}", "mine": judge == me,
            "note": r.get("note"), "pair_ids": sorted(set(seen_in.get(judge, []))), "created_at": r.get("updated_at") or r.get("created_at")})
    solved = await solved_ids(me, list(clips))
    for e in clips.values():
        e["solved_by_me"] = e["clip_id"] in solved
        e["flagged_by_me"] = any(f["mine"] for f in e["flags"])
        e["discussions"].sort(key=lambda d: R.s(d.get("last_at")), reverse=True)
    space_shapes = [await _space_shape(ctx, names) for ctx in spaces]
    return {"me": me, "spaces": space_shapes,
            "clips": sorted(clips.values(), key=lambda e: e["clip_id"])}


@router.get("/bastion/video-library/marks")
async def vl_marks(response: Response, pair_id: str = Query("", max_length=80), real: Actor = Depends(base_actor)):
    """Znaczniki do kafli i filtrów Wideoteki: `{me, spaces:[{pair_id, label, role, can_discuss, people, categories}],
    clips:[{clip_id, clip_code, discussions:[{pair_id, thread_id, count, unread, last_at, status, started_by}],
    categories:[{pair_id, category_ids}], flags:[{judge_id, name, mine, note, pair_ids}], solved_by_me, flagged_by_me}]}`.
    Bez `pair_id`: wszystkie moje przestrzenie (ogólny ekran Handball Bastion); z `pair_id`: tylko ta para (panel)."""
    response.headers["Cache-Control"] = "no-store"
    if pair_id:
        ctx = await space(pair_id, real)
        spaces = [ctx]
    else:
        spaces = await my_spaces(real)
    return await marks_payload(real, spaces)


# ─── Dyskusja klipu ─────────────────────────────────────────────────────────


async def _refs(bodies: List[Any]) -> List[Dict[str, Any]]:
    codes = D.ref_codes(bodies)
    if not codes:
        return []
    found = {R.s(r["clip_code"]): r for r in await C.rows(select(VC.c.clip_id, VC.c.clip_code, VC.c.question)
                                                          .where(VC.c.clip_code.in_(codes)))}
    return [{"code": c, "clip_id": int(found[c]["clip_id"]) if c in found else None,
             "question": (found.get(c) or {}).get("question")} for c in codes]


def _chat_fields(row: Dict[str, Any], names: Dict[str, Dict[str, Any]], by_id: Dict[str, Dict[str, Any]], me: str) -> Dict[str, Any]:
    """Pola czatu dołożone do wiadomości (dodatkowe, stare klienty je pomijają)."""
    def who(judge_id: Any) -> Dict[str, Any]:
        person = names.get(R.s(judge_id)) or {}
        return {"name": person.get("full_name") or f"Sędzia {R.s(judge_id)}", "photo": person.get("photo_url")}

    author = R.s(row.get("author_id"))
    deleted = row.get("removed_at") is not None
    target = by_id.get(R.s(row.get("reply_to"))) if row.get("reply_to") else None
    preview = None
    if target:
        gone = target.get("removed_at") is not None
        preview = {"id": target["id"], "author_id": R.s(target.get("author_id")), "author_name": who(target.get("author_id"))["name"],
                   "text": D.preview_text(target.get("body"), gone), "deleted": gone}
    return {"author_id": author, "author_name": who(author)["name"], "author_photo": who(author)["photo"],
            "client_id": row.get("client_id"), "reply_to": row.get("reply_to"), "reply_preview": preview,
            "deleted": deleted, "can_delete": author == me and not deleted,
            **({"body": "", "can_edit": False} if deleted else {"can_edit": author == me})}


async def decorate_thread(thread: Dict[str, Any], me: str) -> None:
    """Dokłada do `comments` pola czatu. Ślad po usuniętej wiadomości zostaje w wątku z pustą treścią."""
    rows_ = await C.rows(select(CM).where(CM.c.thread_id == thread["id"]).where(CM.c.deleted_at.is_(None)))
    by_id = {r["id"]: r for r in rows_}
    names = await C.people([r.get("author_id") for r in rows_])
    for shaped in thread.get("comments", []):
        row = by_id.get(shaped["id"])
        if row:
            shaped.update(_chat_fields(row, names, by_id, me))


async def reads_payload(ctx: Dict[str, Any], thread: Optional[Dict[str, Any]], me: str) -> List[Dict[str, Any]]:
    """Kto do której wiadomości przeczytał (osoby pary i mentorzy, bez wołającego)."""
    if not thread:
        return []
    members = [m for m in dict.fromkeys([*ctx["judge_ids"], *ctx["mentor_ids"]]) if m != me]
    if not members:
        return []
    TR = mentor_thread_reads
    found = await C.rows(select(TR).where(TR.c.thread_id == thread["id"]).where(TR.c.judge_id.in_(members))
                         .where(TR.c.last_read_id.isnot(None)))
    names = await C.people([r["judge_id"] for r in found])
    return [{"judge_id": R.s(r["judge_id"]), "name": names[R.s(r["judge_id"])]["full_name"],
             "photo": names[R.s(r["judge_id"])].get("photo_url"), "last_read_id": r["last_read_id"]} for r in found]


async def discussion_payload(ctx: Dict[str, Any], real: Actor, clip_id: int, *, code: str = "") -> Dict[str, Any]:
    thread = await _thread(ctx["pair_id"], clip_id)
    shaped = (await C.threads_payload(ctx, [thread]))[0] if thread else None
    if shaped:
        await decorate_thread(shaped, real.judge_id)
    pc = await C.one(select(PC).where(PC.c.pair_id == ctx["pair_id"], PC.c.clip_id == clip_id))
    people = [*ctx["judge_ids"], *ctx["mentor_ids"]]
    names = await C.people(people)
    flags = [{"judge_id": R.s(r["judge_id"]), "name": (names.get(R.s(r["judge_id"])) or {}).get("full_name") or f"Sędzia {r['judge_id']}",
              "mine": R.s(r["judge_id"]) == real.judge_id, "note": r.get("note"), "created_at": r.get("updated_at") or r.get("created_at")}
             for r in await C.rows(select(FL).where(FL.c.clip_id == clip_id).where(FL.c.judge_id.in_(people or [""])))]
    if not any(f["mine"] for f in flags):
        mine = await C.one(select(FL).where(FL.c.clip_id == clip_id, FL.c.judge_id == real.judge_id))
        if mine:
            flags.append({"judge_id": real.judge_id, "name": real.display_name, "mine": True, "note": mine.get("note"),
                          "created_at": mine.get("updated_at") or mine.get("created_at")})
    cached = await C.one(select(VC.c.clip_code, VC.c.question).where(VC.c.clip_id == clip_id))
    clip_code = thread_code(thread) or D.clean_code((pc or {}).get("clip_code")) or D.clean_code((cached or {}).get("clip_code")) or code
    return {
        "pair_id": ctx["pair_id"], "clip_id": clip_id, "clip_code": clip_code or None, "question": (cached or {}).get("question"),
        "thread": shaped, "category_ids": [R.s(c) for c in R.json_value((pc or {}).get("category_ids"), []) if R.s(c)],
        "flags": flags, "solved_by_me": clip_id in await solved_ids(real.judge_id, [clip_id]),
        "can_discuss": can_discuss(ctx),
        "refs": await _refs([c.get("body") for c in (shaped or {}).get("comments", []) if not c.get("deleted")]),
        "reads": await reads_payload(ctx, thread, real.judge_id),
        "my_last_read_id": ((await C.one(select(mentor_thread_reads.c.last_read_id).where(mentor_thread_reads.c.thread_id == thread["id"])
                                         .where(mentor_thread_reads.c.judge_id == real.judge_id))) or {}).get("last_read_id") if thread else None,
    }


@router.get("/bastion/video-library/discussions/{pair_id}/{clip_id}")
async def get_discussion(pair_id: str, clip_id: int, response: Response, mark_read: bool = True,
                         real: Actor = Depends(base_actor)):
    """Dyskusja klipu w parze: `{pair_id, clip_id, clip_code, question, thread|null (kształt wątku pary z `comments`),
    category_ids, flags, solved_by_me, can_discuss, refs:[{code, clip_id, question}]}`. Otwarcie oznacza przeczytanie."""
    response.headers["Cache-Control"] = "no-store"
    ctx = await space(pair_id, real)
    await migrate_shares(ctx)
    payload = await discussion_payload(ctx, real, clip_id)
    if mark_read and payload["thread"]:
        from app.mentor_panel_library import mark_thread_read

        await mark_thread_read(payload["thread"]["id"], real.judge_id)
        payload["thread"]["unread"] = False
    return payload


class DiscussBody(BaseModel):
    clip_code: str = Field(default="", max_length=40)
    body: str = Field(min_length=1, max_length=8000)
    mentions: List[str] = Field(default_factory=list, max_length=20)
    client_id: Optional[str] = Field(default=None, max_length=80)
    reply_to: Optional[str] = Field(default=None, max_length=80)


@router.post("/bastion/video-library/discussions/{pair_id}/{clip_id}/comments")
async def post_discussion(pair_id: str, clip_id: int, body: DiscussBody, real: Actor = Depends(base_actor)):
    """Wiadomość w dyskusji klipu; pierwsza zakłada dyskusję (`created: true`). Kod klipu: `#KOD` w treści to odwołanie
    do innego klipu Wideoteki. Push do pary i mentorów bez treści. Zwraca dyskusję jak GET."""
    if clip_id <= 0:
        raise C.err(422, "VL_INVALID", "Nieprawidłowy klip.")
    ctx = await space(pair_id, real, write=True)
    await migrate_shares(ctx)
    out: Dict[str, Any] = {}
    _thread_row, new = await start_or_reply(ctx, real, clip_id, D.clean_code(body.clip_code), body.body, body.mentions,
                                            body.client_id, R.s(body.reply_to) or None, out)
    payload = await discussion_payload(ctx, real, clip_id, code=D.clean_code(body.clip_code))
    message = next((c for c in (payload["thread"] or {}).get("comments", []) if c["id"] == out.get("comment_id")), None)
    return {**payload, "created": new, "message": message, "duplicate": bool(out.get("duplicate"))}


class ReadBody(BaseModel):
    last_id: str = Field(min_length=1, max_length=80)


@router.post("/bastion/video-library/discussions/{pair_id}/{clip_id}/read")
async def mark_read(pair_id: str, clip_id: int, body: ReadBody, response: Response, real: Actor = Depends(base_actor)):
    """Najdalsza przeczytana wiadomość wołającego (tylko do przodu). Odpowiedź: `{last_read_id, reads}`."""
    response.headers["Cache-Control"] = "no-store"
    ctx = await space(pair_id, real)
    thread = await _thread(ctx["pair_id"], clip_id)
    if not thread:
        raise C.err(404, "NOT_FOUND", "Nie ma takiej dyskusji.")
    rows_ = await C.rows(select(CM.c.id, CM.c.created_at).where(CM.c.thread_id == thread["id"]).where(CM.c.deleted_at.is_(None)))
    order = {r["id"]: (r["created_at"], r["id"]) for r in rows_}
    if body.last_id not in order:
        raise C.err(400, "VL_MESSAGE_INVALID", "Ta wiadomość nie należy do tej dyskusji.")
    TR = mentor_thread_reads
    where = (TR.c.thread_id == thread["id"]) & (TR.c.judge_id == real.judge_id)
    mine = await C.one(select(TR).where(where))
    current = (mine or {}).get("last_read_id")
    advance = body.last_id if not current or current not in order or order[body.last_id] > order[current] else current
    from app.mentor_panel_library import mark_thread_read

    await mark_thread_read(thread["id"], real.judge_id)
    await C.database.execute(update(TR).where(where).values(last_read_id=advance))
    return {"last_read_id": advance, "reads": await reads_payload(ctx, thread, real.judge_id)}


class CategoriesBody(BaseModel):
    clip_code: str = Field(default="", max_length=40)
    category_ids: List[str] = Field(default_factory=list, max_length=20)


@router.put("/bastion/video-library/discussions/{pair_id}/{clip_id}/categories")
async def set_categories(pair_id: str, clip_id: int, body: CategoriesBody, real: Actor = Depends(base_actor)):
    """Tematy klipu w parze (kategorie pary, najwyżej 8). Pusta lista zdejmuje tematy. Odpowiedź: `{category_ids}`."""
    ctx = await space(pair_id, real, write=True)
    allowed = [c["id"] for c in await _categories(ctx)]
    ids = R.clean_category_ids(body.category_ids, allowed)
    code = D.clean_code(body.clip_code) or None
    where = (PC.c.pair_id == ctx["pair_id"]) & (PC.c.clip_id == clip_id)
    found = await C.one(select(PC).where(where))
    values = {"category_ids": C.dumps(ids), "updated_by": real.judge_id, "updated_at": C.now()}
    if found:
        await C.database.execute(update(PC).where(where).values(**values, **({"clip_code": code} if code else {})))
    else:
        await C.database.execute(PC.insert().values(pair_id=ctx["pair_id"], clip_id=clip_id, clip_code=code, **values))
    await C.touch(ctx, real.judge_id, "vl_categories", "video_library", None, {"clip_id": clip_id, "category_ids": ids})
    return {"pair_id": ctx["pair_id"], "clip_id": clip_id, "category_ids": ids}


class FlagBody(BaseModel):
    flagged: bool
    clip_code: str = Field(default="", max_length=40)
    note: Optional[str] = Field(default=None, max_length=D.MAX_NOTE)


@router.put("/bastion/video-library/clips/{clip_id}/flag")
async def set_flag(clip_id: int, body: FlagBody, response: Response, real: Actor = Depends(base_actor)):
    """Mój znacznik „Do weryfikacji” (każdy sędzia; widać go w moich parach). `note` = dlaczego (opcjonalnie).
    Odpowiedź: `{clip_id, flagged, note}`."""
    response.headers["Cache-Control"] = "no-store"
    if clip_id <= 0:
        raise C.err(422, "VL_INVALID", "Nieprawidłowy klip.")
    where = (FL.c.judge_id == real.judge_id) & (FL.c.clip_id == clip_id)
    if not body.flagged:
        await C.database.execute(delete(FL).where(where))
        return {"clip_id": clip_id, "flagged": False, "note": None}
    note = D.clean_note(body.note)
    code = D.clean_code(body.clip_code) or None
    found = await C.one(select(FL).where(where))
    if found:
        values: Dict[str, Any] = {"updated_at": C.now()}
        if body.note is not None:
            values["note"] = note
        if code:
            values["clip_code"] = code
        await C.database.execute(update(FL).where(where).values(**values))
        note = values.get("note", found.get("note"))
    else:
        await C.database.execute(FL.insert().values(judge_id=real.judge_id, clip_id=clip_id, clip_code=code, note=note,
                                                    created_at=C.now(), updated_at=C.now()))
    return {"clip_id": clip_id, "flagged": True, "note": note}


# ─── Edycja i usuwanie własnych wiadomości (także z sesji komputera) ────────


class EditBody(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


async def _vl_comment(comment_id: str) -> Dict[str, Any]:
    row = await C.one(select(CM).where(CM.c.id == comment_id))
    thread = await C.one(select(T).where(T.c.id == row["thread_id"])) if row else None
    if not row or not thread or thread.get("target_kind") != D.KIND or row.get("deleted_at") is not None:
        raise C.err(404, "NOT_FOUND", "Nie ma takiej wiadomości.")
    return thread


async def _own_comment(comment_id: str, real: Actor) -> tuple:
    thread = await _vl_comment(comment_id)
    row = await C.one(select(CM).where(CM.c.id == comment_id))
    if row.get("removed_at") is not None:
        raise C.err(404, "NOT_FOUND", "Nie ma takiej wiadomości.")
    if R.s(row.get("author_id")) != real.judge_id:
        raise C.err(403, "COMMENT_NOT_OWN", "Możesz zmieniać tylko własne wiadomości.")
    ctx = await C.pair_context(thread["pair_id"], real, action="view")
    return ctx, thread, row


async def _message(ctx: Dict[str, Any], thread: Dict[str, Any], comment_id: str, real: Actor) -> Optional[Dict[str, Any]]:
    shaped = (await C.threads_payload(ctx, [thread]))[0]
    await decorate_thread(shaped, real.judge_id)
    return next((c for c in shaped["comments"] if c["id"] == comment_id), None)


@router.patch("/bastion/video-library/comments/{comment_id}")
async def edit_comment(comment_id: str, body: EditBody, real: Actor = Depends(base_actor)):
    """Edycja własnej wiadomości (`edited_at`). Cudza: 403 `COMMENT_NOT_OWN`. Odpowiedź: wiadomość."""
    ctx, thread, _row = await _own_comment(comment_id, real)
    text = R.plain(body.body, R.MAX_BODY)
    if not text:
        raise C.err(422, "COMMENT_EMPTY", "Wiadomość nie może być pusta.")
    await C.database.execute(update(CM).where(CM.c.id == comment_id).values(body=text, edited_at=C.now()))
    return await _message(ctx, thread, comment_id, real)


@router.delete("/bastion/video-library/comments/{comment_id}")
async def remove_comment(comment_id: str, real: Actor = Depends(base_actor)):
    """Miękkie usunięcie własnej wiadomości: zostaje w wątku (`deleted`, pusta treść). Cudza: 403 `COMMENT_NOT_OWN`.
    Gdy nie zostaje żadna żywa wiadomość, znika cała dyskusja (`thread_removed`)."""
    ctx, thread, _row = await _own_comment(comment_id, real)
    await C.database.execute(update(CM).where(CM.c.id == comment_id).values(removed_at=C.now(), body=""))
    await C.touch(ctx, real.judge_id, "comment_deleted", "threads", thread.get("match_id"), {"id": comment_id})
    left = await C.one(select(func.count().label("n")).select_from(CM).where(CM.c.thread_id == thread["id"])
                       .where(CM.c.deleted_at.is_(None)).where(CM.c.removed_at.is_(None)))
    gone = not int((left or {}).get("n") or 0)
    if gone:
        await C.database.execute(delete(CM).where(CM.c.thread_id == thread["id"]))
        await C.database.execute(delete(T).where(T.c.id == thread["id"]))
        return {"ok": True, "thread_removed": True}
    return {"ok": True, "thread_removed": False, "message": await _message(ctx, thread, comment_id, real)}


def share_shape(thread: Dict[str, Any], first: Optional[Dict[str, Any]], ctx: Dict[str, Any], actor: Actor) -> Dict[str, Any]:
    """Dyskusja w kształcie dawnego polecenia (`/pairs/{id}/video-library/shares` dla starszych klientów)."""
    return {"id": thread["id"], "clip_id": int(thread["target_id"]), "clip_code": thread_code(thread) or R.s(thread["target_id"]),
            "note": (first or {}).get("body"), "shared_by": R.s(thread.get("created_by")),
            "created_at": thread.get("created_at").isoformat() if hasattr(thread.get("created_at"), "isoformat") else thread.get("created_at"),
            "can_delete": bool(actor.is_admin or R.s(thread.get("created_by")) == actor.judge_id or C.may(ctx, "edit"))}


async def shares_for(ctx: Dict[str, Any], actor: Actor) -> List[Dict[str, Any]]:
    await migrate_shares(ctx)
    threads = await C.rows(select(T).where(T.c.pair_id == ctx["pair_id"]).where(T.c.target_kind == D.KIND)
                           .order_by(T.c.created_at.desc()).limit(200))
    out = []
    for t in threads:
        first = await C.one(select(CM).where(CM.c.thread_id == t["id"]).where(CM.c.deleted_at.is_(None))
                            .where(CM.c.removed_at.is_(None)).order_by(CM.c.created_at.asc()).limit(1))
        out.append(share_shape(t, first, ctx, actor))
    return out
