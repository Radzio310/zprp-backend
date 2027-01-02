"""Reakcje na wiadomości, zbiorcze powiadomienia i przestrzeń powiadomień panelu Mentor (18.12.2026).

- `PUT|DELETE /mentor-panel/comments/{id}/reaction` (panel, `act_as` działa) i ten sam zapis pod
  `/mentor-panel/bastion/video-library/comments/{id}/reaction` (Wideoteka, także sesja komputera): jedna reakcja
  jednej osoby na wiadomość z siedmiu kluczy; zmiana podmienia, ta sama ponownie zdejmuje.
- `unread_digest` + `push_digest`: jedno powiadomienie na źródło i parę (tag `mentor-inbox-<źródło>-<para>`),
  treść z liczbą nieprzeczytanych wiadomości i rozmów.
- `GET /mentor-panel/inbox`: lista „do zrobienia” (nieprzeczytane rozmowy, szturchnięcia, klipy do oceny).
- `POST /mentor-panel/nudges/{id}/seen`: odczytanie szturchnięcia.
Kontrakt: `docs/mentor-reakcje-odczyty-powiadomienia.md`.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import and_, or_, select, update

from app import mentor_inbox_rules as IR
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app.db import (
    mentor_clips,
    mentor_klip_thumbs,
    mentor_match_videos,
    mentor_vl_clip_cache,
    mentor_comment_reactions,
    mentor_comments,
    mentor_klip_status,
    mentor_nudges,
    mentor_thread_prefs,
    mentor_thread_reads,
    mentor_threads,
)
from app.mentor_panel_auth import bastion_actor, mentor_actor

logger = logging.getLogger("app.mentor_inbox")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor powiadomienia"])
Actor = C.MentorActor
CM, T, TR, RX = mentor_comments, mentor_threads, mentor_thread_reads, mentor_comment_reactions
WEB = "https://www.bazapodreka.app/mentor"
ITEMS_MAX = 300


# ─── Zbiorcze powiadomienia ─────────────────────────────────────────────────


async def unread_digest(pair_id: str, judge_id: str, source: str) -> Dict[str, Any]:
    """Nieprzeczytane przeze mnie wiadomości innych w parze dla źródła `wideoteka` albo `panel` (bez wyciszonych wątków).

    `{messages, threads, last, items}`: `items` = rozmowy od najnowszej (`thread`, `count`, `last_at`, `comments`)."""
    me = R.s(judge_id)
    query = (select(CM.c.id, CM.c.thread_id, CM.c.author_id, CM.c.body, CM.c.created_at, T.c.target_kind, T.c.target_id,
                    T.c.match_id, T.c.title, T.c.event_json, T.c.pair_id)
             .select_from(CM.join(T, T.c.id == CM.c.thread_id)
                          .outerjoin(TR, and_(TR.c.thread_id == CM.c.thread_id, TR.c.judge_id == me)))
             .where(T.c.pair_id == pair_id).where(CM.c.deleted_at.is_(None)).where(CM.c.removed_at.is_(None))
             .where(CM.c.author_id != me)
             .where(or_(TR.c.seen_at.is_(None), CM.c.created_at > TR.c.seen_at))
             .order_by(CM.c.created_at.asc()))
    query = query.where(T.c.target_kind == "vl") if source == "wideoteka" else query.where(T.c.target_kind != "vl")
    found = await C.rows(query)
    muted = {R.s(p["thread_id"]) for p in await C.rows(select(mentor_thread_prefs).where(mentor_thread_prefs.c.judge_id == me))
             if p["mode"] == "mute"}
    grouped: Dict[str, Dict[str, Any]] = {}
    for r in found:
        if r["thread_id"] in muted:
            continue
        g = grouped.setdefault(r["thread_id"], {"thread": r, "count": 0, "last_at": None, "comments": []})
        g["count"] += 1
        g["comments"].append(r)
        g["last_at"] = r["created_at"]
    items = sorted(grouped.values(), key=lambda g: R.aware(g["last_at"]) or C.now(), reverse=True)
    last = items[0]["comments"][-1] if items else None
    return {"messages": sum(g["count"] for g in items), "threads": len(items), "last": last, "items": items}


def thread_code(row: Dict[str, Any]) -> str:
    return R.s(R.json_value(row.get("event_json"), {}).get("clip_code")) if row.get("target_kind") == "vl" else ""


async def push_digest(ctx: Dict[str, Any], actor: Any, source: str, recipients: List[str], *, thread: Dict[str, Any],
                      fallback_body: str, link: str, target: Optional[str], match_id: Optional[str] = None,
                      clip_id: Optional[str] = None, message_id: Optional[str] = None, mentioned: Optional[Set[str]] = None,
                      extra: Optional[Dict[str, str]] = None) -> None:
    """Jedno powiadomienie na źródło i parę dla każdego odbiorcy (kolejne zastępują poprzednie: stały tag).

    Treść: „N nieprzeczytanych wiadomości w M rozmowach” + ostatnia linijka (Wideoteka bez treści wiadomości)."""
    from app import mentor_panel_notify as N

    for judge_id in recipients:
        digest = await unread_digest(ctx["pair_id"], judge_id, source)
        data_extra = {**(extra or {}), "inbox": source, "unreadMessages": str(digest["messages"]),
                      "unreadThreads": str(digest["threads"])}
        if digest["last"]:
            who = (await C.people([digest["last"]["author_id"]])).get(R.s(digest["last"]["author_id"])) or {}
            body = IR.digest_body(source, digest["messages"], digest["threads"], who.get("full_name") or "",
                                  digest["last"]["body"], thread_code(digest["last"]))
        else:
            body = fallback_body
        title = f"{actor.display_name} wspomina o Tobie" if mentioned and judge_id in mentioned else IR.digest_title(source)
        await N.notify(ctx, actor.judge_id, title[:120], body, recipients=[judge_id], match_id=match_id, clip_id=clip_id,
                       thread_id=thread["id"], message_id=message_id, target=target,
                       tag=IR.inbox_tag(source, ctx["pair_id"]), link=link, extra=data_extra)


# ─── Reakcje ────────────────────────────────────────────────────────────────


class ReactionBody(BaseModel):
    key: str = Field(max_length=20)


async def _comment_target(comment_id: str) -> tuple:
    row = await C.one(select(CM).where(CM.c.id == comment_id))
    thread = await C.one(select(T).where(T.c.id == row["thread_id"])) if row else None
    if not row or not thread or row.get("deleted_at") is not None:
        raise C.err(404, "NOT_FOUND", "Nie ma takiej wiadomości.")
    if row.get("removed_at") is not None:
        raise C.err(409, "COMMENT_DELETED", "Nie można reagować na usuniętą wiadomość.")
    return row, thread


async def _reactions_out(ctx: Dict[str, Any], comment_id: str, me: str) -> Dict[str, Any]:
    raw = (await C.reactions_for([comment_id])).get(comment_id, [])
    names = await C.people({r["judge_id"] for r in raw})
    reactions = C.reactions_shape(raw, names, me)
    return {"comment_id": comment_id, "my_reaction": next((r["emoji"] for r in raw if R.s(r["judge_id"]) == me), None),
            "reactions": reactions}


async def _react(comment_id: str, key: Optional[str], actor: Actor, *, vl: bool) -> Dict[str, Any]:
    """`key` = reakcja do ustawienia/zdjęcia (przełącznik); `None` = zdejmij moją."""
    row, thread = await _comment_target(comment_id)
    if key is not None and IR.clean_reaction(key) is None:
        raise C.err(422, "REACTION_INVALID", "Reakcja: like, ok, dislike, haha, heart, clap albo fire.")
    if vl:
        from app.mentor_vl_discuss import space

        ctx = await space(thread["pair_id"], actor, write=True)
    else:
        ctx = await C.pair_context(thread["pair_id"], actor, action="create")
    me = R.s(actor.judge_id)
    where = (RX.c.comment_id == comment_id) & (RX.c.judge_id == me)
    mine = await C.one(select(RX).where(where))
    wanted = IR.clean_reaction(key) if key is not None else None
    if mine and (wanted is None or mine["emoji"] == wanted):
        await C.database.execute(RX.delete().where(where))
    elif mine:
        await C.database.execute(update(RX).where(where).values(emoji=wanted, acted_by=actor.acted_by, created_at=C.now()))
    elif wanted:
        await C.database.execute(RX.insert().values(comment_id=comment_id, judge_id=me, emoji=wanted, acted_by=actor.acted_by,
                                                    created_at=C.now()))
    await C.touch(ctx, me, "comment_reacted", "threads", thread.get("match_id"), {"id": comment_id})
    return {**await _reactions_out(ctx, comment_id, me), "thread_id": thread["id"]}


@router.put("/comments/{comment_id}/reaction")
async def put_reaction(comment_id: str, body: ReactionBody, actor: Actor = Depends(mentor_actor)):
    """Moja reakcja na wiadomość wątku panelu: inna niż dotąd podmienia, ta sama zdejmuje. Odpowiedź:
    `{comment_id, thread_id, my_reaction, reactions}`. Usunięta wiadomość: 409 `COMMENT_DELETED`."""
    return await _react(comment_id, body.key, actor, vl=False)


@router.delete("/comments/{comment_id}/reaction")
async def delete_reaction(comment_id: str, actor: Actor = Depends(mentor_actor)):
    """Zdejmuje moją reakcję (bez błędu, gdy jej nie było)."""
    return await _react(comment_id, None, actor, vl=False)


@router.put("/bastion/video-library/comments/{comment_id}/reaction")
async def put_vl_reaction(comment_id: str, body: ReactionBody, real: Actor = Depends(bastion_actor)):
    """To samo dla wiadomości w Dyskusji klipu Wideoteki (dostęp jak do pisania w dyskusji)."""
    return await _react(comment_id, body.key, real, vl=True)


@router.delete("/bastion/video-library/comments/{comment_id}/reaction")
async def delete_vl_reaction(comment_id: str, real: Actor = Depends(bastion_actor)):
    return await _react(comment_id, None, real, vl=True)


# ─── Szturchnięcia: odczyt ──────────────────────────────────────────────────


@router.post("/nudges/{nudge_id}/seen")
async def nudge_seen(nudge_id: str, real: Actor = Depends(bastion_actor)):
    """Adresat odczytał szturchnięcie (znika z przestrzeni powiadomień). Cudze: 404."""
    row = await C.one(select(mentor_nudges).where(mentor_nudges.c.id == nudge_id, mentor_nudges.c.to_id == real.judge_id))
    if not row:
        raise C.err(404, "NOT_FOUND", "Nie ma takiego szturchnięcia.")
    if not row.get("seen_at"):
        await C.database.execute(update(mentor_nudges).where(mentor_nudges.c.id == nudge_id).values(seen_at=C.now()))
    return {"ok": True, "nudge_id": nudge_id}


# ─── Przestrzeń powiadomień ─────────────────────────────────────────────────


def _link(pair_id: str, thread: Dict[str, Any]) -> tuple:
    """(link web, dane deep-linku aplikacji) rozmowy - jak w push."""
    kind, target = thread.get("target_kind"), R.s(thread.get("target_id"))
    app: Dict[str, str] = {"pairId": pair_id, "threadId": thread["thread_id"], "target": "thread"}
    base = f"{WEB}/{pair_id}"
    if kind == "vl":
        app.update(target="video_library", vlClipId=target, vlDiscussion="1")
        return f"{base}/wideoteka?klip={target}&dyskusja=1", app
    if thread.get("match_id"):
        app["matchId"] = R.s(thread["match_id"])
    if kind == "clip":
        app["clipId"] = target
        return f"{base}/klipy?klip={target}&watek={thread['thread_id']}", app
    if kind == "shot":
        app["shotId"] = target
        return f"{base}/klipy?zrzut={target}&watek={thread['thread_id']}", app
    if kind == "event" and thread.get("match_id"):
        app["eventKey"] = target
        return f"{base}/mecz/{thread['match_id']}?zakladka=watki&watek={thread['thread_id']}", app
    return base + (f"/mecz/{thread['match_id']}" if thread.get("match_id") else ""), app


def _match_brief(card: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not card:
        return None
    return {"match_id": card.get("match_id"), "code": card.get("match_code"), "scheduled_at": card.get("scheduled_at"),
            "competition_name": card.get("competition_name"), "match_kind": card.get("match_kind"),
            "home": {"name": (card.get("home") or {}).get("name"), "logo_url": (card.get("home") or {}).get("logo_url")},
            "away": {"name": (card.get("away") or {}).get("name"), "logo_url": (card.get("away") or {}).get("logo_url")}}


async def _panel_thumbs(ctx: Dict[str, Any], group: List[Dict[str, Any]], clips: Dict[str, Dict[str, Any]]) -> Dict[str, str]:
    """Kadr pozycji panelu: klucz = `thread_id`. Klip: okładka jego nagrania; wątek zdarzenia: okładka pierwszego nagrania meczu.
    Adres to to samo źródło co w pokoju meczu (`video_shape`); nic nie jest logowane. Nigdy nie rzuca."""
    out: Dict[str, str] = {}
    try:
        from app.mentor_panel_media import _uploads_by_id, _upload_ids, video_shape

        by_match: Dict[str, str] = {}
        wanted: Dict[str, str] = {}  # thread_id -> video_id
        for g in group:
            t = g["thread"]
            if t["target_kind"] == "clip":
                vid = R.s((clips.get(R.s(t["target_id"])) or {}).get("video_id"))
                if vid:
                    wanted[t["thread_id"]] = vid
        need_match = {R.s(g["thread"]["thread_id"]): R.s(g["thread"].get("match_id")) for g in group
                      if g["thread"]["target_kind"] == "event" and g["thread"].get("match_id")}
        if need_match:
            found = await C.rows(select(mentor_match_videos.c.id, mentor_match_videos.c.match_id)
                                 .where(mentor_match_videos.c.match_id.in_(sorted(set(need_match.values()))))
                                 .where(mentor_match_videos.c.pair_key == ctx["pair_key"])
                                 .where(mentor_match_videos.c.deleted_at.is_(None)).order_by(mentor_match_videos.c.created_at.asc()))
            for v in found:
                by_match.setdefault(R.s(v["match_id"]), v["id"])
            wanted.update({tid: by_match[m] for tid, m in need_match.items() if m in by_match})
        if not wanted:
            return out
        rows_ = await C.rows(select(mentor_match_videos).where(mentor_match_videos.c.id.in_(sorted(set(wanted.values())))))
        uploads = await _uploads_by_id(_upload_ids(rows_))
        shaped = {}
        for r in rows_:
            v = video_shape(r, {}, uploads.get(r.get("upload_id")), None, uploads.get(r.get("mirror_upload_id")))
            shaped[r["id"]] = v.get("poster_url") or v.get("thumbnail_url") or None
        out = {tid: shaped[vid] for tid, vid in wanted.items() if shaped.get(vid)}
    except Exception:  # noqa: BLE001 - kadr to dodatek, lista działa bez niego
        logger.warning("inbox: kadry panelu nieodczytane", exc_info=True)
    return out


async def _vl_thumbs(group: List[Dict[str, Any]]) -> Dict[str, str]:
    """Okładka klipu Wideoteki (`thumb_url` jak na kaflu listy): klucz = `thread_id`."""
    from app.mentor_vl import thumb_url

    ids = {t["thread_id"]: int(R.s(t["target_id"])) for t in (g["thread"] for g in group)
           if t["target_kind"] == "vl" and R.s(t["target_id"]).isdigit()}
    if not ids:
        return {}
    try:
        ready = {int(r["clip_id"]) for r in await C.rows(select(mentor_vl_clip_cache.c.clip_id).where(
            mentor_vl_clip_cache.c.clip_id.in_(sorted(set(ids.values())))).where(mentor_vl_clip_cache.c.thumb_status == "ready")
            .where(mentor_vl_clip_cache.c.thumb_key.is_not(None)))}
    except Exception:  # noqa: BLE001
        logger.warning("inbox: okładki Wideoteki nieodczytane", exc_info=True)
        return {}
    return {tid: thumb_url(cid) for tid, cid in ids.items() if cid in ready}


async def _thread_items(ctx: Dict[str, Any], me: str, source: str) -> List[Dict[str, Any]]:
    digest = await unread_digest(ctx["pair_id"], me, source)
    if not digest["items"]:
        return []
    group = digest["items"][:ITEMS_MAX]
    authors = {c["author_id"] for g in group for c in g["comments"]}
    names = await C.people(authors)
    clip_ids = [R.s(g["thread"]["target_id"]) for g in group if g["thread"]["target_kind"] == "clip"]
    clips = {r["id"]: r for r in await C.rows(select(mentor_clips).where(mentor_clips.c.id.in_(clip_ids)))} if clip_ids else {}
    cards: Dict[str, Dict[str, Any]] = {}
    wanted = {R.s(g["thread"].get("match_id") or (clips.get(R.s(g["thread"]["target_id"])) or {}).get("match_id"))
              for g in group if g["thread"]["target_kind"] != "vl"} - {""}
    if wanted:
        try:
            cards = {R.s(c["match_id"]): c for c in await C.pair_match_cards(ctx["judge_ids"])}
        except Exception:  # noqa: BLE001 - karta meczu to dodatek, lista działa bez niej
            logger.warning("inbox: karty meczów pary nieodczytane", exc_info=True)
    thumbs = {**await _vl_thumbs(group), **await _panel_thumbs(ctx, group, clips)}
    out = []
    for g in group:
        t = g["thread"]
        link, app = _link(ctx["pair_id"], t)
        recent: List[Dict[str, Any]] = []
        for c in reversed(g["comments"]):
            who = C._photo(names, c["author_id"])
            if who["judge_id"] not in {r["judge_id"] for r in recent} and len(recent) < 3:
                recent.append(who)
        last = g["comments"][-1]
        clip = clips.get(R.s(t["target_id"])) if t["target_kind"] == "clip" else None
        match_id = R.s(t.get("match_id") or (clip or {}).get("match_id"))
        out.append({
            "source": source, "kind": "thread", "pair_id": ctx["pair_id"], "thread_id": t["thread_id"],
            "target_kind": t["target_kind"], "target_id": t["target_id"], "title": t.get("title"),
            "match": _match_brief(cards.get(match_id)) if match_id else None,
            "clip": {"clip_id": clip["id"], "title": clip.get("title"), "match_id": clip.get("match_id"),
                     "start_s": clip.get("start_s"), "end_s": clip.get("end_s"), "video_id": clip.get("video_id")} if clip else None,
            "vl": {"clip_id": int(t["target_id"]), "clip_code": thread_code(t) or None} if t["target_kind"] == "vl" and R.s(t["target_id"]).isdigit() else None,
            "thumb_url": thumbs.get(t["thread_id"]),
            "authors": recent,
            "last": {"author": C._photo(names, last["author_id"]), "snippet": "" if source == "wideoteka" else IR.snippet(last.get("body")),
                     "at": last["created_at"]},
            "unread_count": g["count"], "last_at": g["last_at"], "link": link, "app": app, "can_mark_seen": True})
    return out


async def _sheet_items(ctx: Dict[str, Any], me: str) -> List[Dict[str, Any]]:
    """Nowe oceny mentorów (02.01.2027): opublikowane, nieotwarte przeze mnie - te same, które liczy „nowe” na bilecie
    pary (`new_sheets`). Wcześniej bilet mówił „4 nowe”, a skrzynka była pusta, bo ocen w niej nie było."""
    if me not in [R.s(j) for j in ctx.get("judge_ids") or []]:
        return []
    unseen = await C.unseen_sheets(ctx["pair_key"], me)
    if not unseen:
        return []
    sheets = [r for r in await C.mentor_sheet_rows(ctx["pair_key"]) if r["id"] in unseen]
    names = await C.people({R.s(r.get("author_id")) for r in sheets if r.get("author_id")})
    try:
        cards = {R.s(c["match_id"]): c for c in await C.pair_match_cards(ctx["judge_ids"])}
    except Exception:  # noqa: BLE001 - karta meczu to dodatek
        cards = {}
    out = []
    for r in sheets:
        match_id = R.s(r.get("match_id"))
        who = C._photo(names, R.s(r.get("author_id"))) if r.get("author_id") else None
        at = r.get("published_at") or r.get("updated_at") or r.get("created_at")
        score = " · ".join(x for x in (f"forma {r['letter']}" if r.get("letter") else "",
                                        f"{float(r['points']):.2f} pkt".replace(".", ",") if r.get("points") is not None else "") if x)
        out.append({
            "source": "panel", "kind": "sheet", "pair_id": ctx["pair_id"], "thread_id": None,
            "target_kind": "sheet", "target_id": r["id"], "title": "Nowa ocena meczu",
            "match": _match_brief(cards.get(match_id)), "clip": None, "vl": None, "thumb_url": None,
            "authors": [who] if who else [],
            "last": {"author": who, "snippet": score, "at": at},
            "unread_count": 1, "last_at": at,
            "link": f"{WEB}/{ctx['pair_id']}/mecz/{match_id}",
            "app": {"pairId": ctx["pair_id"], "matchId": match_id, "sheetId": R.s(r["id"]), "target": "sheet"},
            "can_mark_seen": True})
    return out


async def _nudge_items(me: str, pair_ids: List[str], source: str) -> List[Dict[str, Any]]:
    area = "vl" if source == "wideoteka" else "klip"
    query = (select(mentor_nudges).where(mentor_nudges.c.to_id == me, mentor_nudges.c.area == area)
             .where(mentor_nudges.c.seen_at.is_(None)).order_by(mentor_nudges.c.created_at.desc()).limit(50))
    if pair_ids:
        query = query.where(mentor_nudges.c.pair_id.in_(pair_ids))
    found = await C.rows(query)
    names = await C.people({r["from_id"] for r in found})
    return [{"source": source, "kind": "nudge", "pair_id": r["pair_id"], "nudge_id": r["id"], "thread_id": None,
             "authors": [C._photo(names, r["from_id"])],
             "last": {"author": C._photo(names, r["from_id"]), "snippet": "" if source == "wideoteka" else IR.snippet(r.get("text")),
                      "at": r["created_at"]},
             "unread_count": 1, "last_at": r["created_at"],
             "link": f"{WEB}/{r['pair_id']}/bastion" + ("?dzial=klipoteka" if area == "klip" else ""),
             "app": {"pairId": r["pair_id"], "target": "video_library", "dzial": "klipoteka" if area == "klip" else "wideoteka",
                     "nudge": "1"}, "can_mark_seen": True} for r in found]


async def _klip_items(me: str) -> List[Dict[str, Any]]:
    found = await C.rows(select(mentor_klip_status).where(mentor_klip_status.c.judge_id == me)
                         .where(mentor_klip_status.c.my_status == "todo").order_by(mentor_klip_status.c.updated_at.desc()).limit(30))
    ready: Set[int] = set()
    try:
        ids = [int(r["clip_id"]) for r in found if R.s(r["clip_id"]).isdigit()]
        if ids:
            ready = {int(r["clip_id"]) for r in await C.rows(select(mentor_klip_thumbs.c.clip_id).where(
                mentor_klip_thumbs.c.clip_id.in_(ids)).where(mentor_klip_thumbs.c.status == "ready"))}
    except Exception:  # noqa: BLE001
        logger.warning("inbox: kadry Klipoteki nieodczytane", exc_info=True)
    from app.mentor_klip import thumb_url as klip_thumb

    return [{"source": "klipoteka", "kind": "klip_todo", "pair_id": None, "thread_id": None, "clip_id": r["clip_id"],
             "title": r.get("clip_code"), "authors": [],
             "thumb_url": klip_thumb(int(r["clip_id"])) if R.s(r["clip_id"]).isdigit() and int(r["clip_id"]) in ready else None,
             "match": {"code": r.get("game_code"), "date": r.get("date"), "home": {"name": r.get("home_team"), "logo_url": None},
                       "away": {"name": r.get("away_team"), "logo_url": None}},
             "last": None, "unread_count": 1, "last_at": r.get("updated_at"), "link": None,
             "app": {"type": "handball_bastion", "target": "klip", "gameCode": R.s(r.get("game_code")),
                     "clipId": R.s(r["clip_id"])}, "can_mark_seen": False} for r in found]


@router.get("/inbox")
async def inbox(response: Response, pair_id: str = Query("", max_length=80), source: str = Query("", max_length=12),
                real: Actor = Depends(bastion_actor)):
    """Przestrzeń powiadomień: `{me, counts:{źródło:{items, messages}}, items:[...]}` od najnowszej. `pair_id` puste =
    wszystkie moje pary; `source` puste = wszystkie źródła (`wideoteka|klipoteka|panel`). Pozycja ma `source`, `kind`
    (`thread|nudge|klip_todo`), cel (`match`, `clip`, `vl`), `authors`, `last`, `unread_count`, `last_at`, `link`, `app`."""
    response.headers["Cache-Control"] = "no-store"
    if source and source not in IR.SOURCES:
        raise C.err(422, "INBOX_SOURCE", "Źródło: wideoteka, klipoteka albo panel.")
    from app import mentor_vl_discuss as VD

    spaces = [await VD.space(pair_id, real)] if pair_id else await VD.my_spaces(real)
    me = R.s(real.judge_id)
    items: List[Dict[str, Any]] = []
    for ctx in spaces:
        if not VD._member(ctx):
            continue
        for src in ("panel", "wideoteka"):
            if not source or source == src:
                items += await _thread_items(ctx, me, src)
        if not source or source == "panel":
            items += await _sheet_items(ctx, me)
    pairs = [c["pair_id"] for c in spaces]
    for src in ("wideoteka", "klipoteka"):
        if not source or source == src:
            items += await _nudge_items(me, pairs if pair_id else [], src)
    if not source or source == "klipoteka":
        items += await _klip_items(me)
    items.sort(key=lambda i: R.aware(i.get("last_at")) or C.now(), reverse=True)
    counts = {s: {"items": 0, "messages": 0} for s in IR.SOURCES}
    for i in items:
        counts[i["source"]]["items"] += 1
        counts[i["source"]]["messages"] += int(i["unread_count"])
    return {"me": me, "counts": counts, "items": items[:ITEMS_MAX]}
