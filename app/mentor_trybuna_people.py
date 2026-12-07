"""Trybuna Mentora - twarze i przebieg kariery (08.12.2026, przebudowa „Trybuna ma robić WOW").

Trzy rzeczy, tylko do odczytu:
- `faces(refs)` / `follow_people(follows)`: zdjęcia sędziów (`province_judges.photo_url`) przy obsadach meczów z Trybuny,
  obserwowanych osobach i parach (para: każda osoba osobno, w kolejności nazwisk).
- `GET /mentor-panel/trybuna/referees/timeline`: CAŁA kariera osoby z hurtowni ZPRP jako zwarte punkty (data, rola,
  drużyny, wynik, partner, tanie sygnały nagrania) - pod interaktywną oś czasu i siatkę dni na karcie sędziego.
  `partner_id` zawęża do wspólnych meczów pary (obie osoby w obsadzie sędziowskiej).
- `GET /mentor-panel/trybuna/pairs/card`: karta pary - obie twarze, obserwowanie, wspólne mecze (liczby, sezony,
  ostatnie i nadchodzące), rozgrywki, nagrania z Meczoteki z obojgiem i moje klipy z obojgiem.

Aktor i zasady szukania osoby jak w karcie sędziego (`/trybuna/referees/card`).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import and_, or_, select

from app import mentor_bastion_search as S
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app import mentor_trybuna_feed as FD
from app import mentor_trybuna_rules as T
from app.db import (
    match_streams,
    mentor_watched_matches,
    province_judges,
    saved_matches,
    zprp_public_matches,
)
from app.mentor_panel_auth import base_actor

router = APIRouter(prefix="/mentor-panel", tags=["Mentor Trybuna"])
Actor = C.MentorActor
M = zprp_public_matches
W = mentor_watched_matches

#: Najwięcej punktów osi (kariera dłuższa = najnowsze).
TIMELINE_MAX = 3000
#: Kolumny meczu potrzebne osi i karcie pary - bez `source_json` (ciężki zrzut strony ZPRP: przy setkach meczów to on
#: zjadał czas odpowiedzi).
LEAN = [c for c in M.c if c.name not in ("source_json", "source_hash", "comment", "tickets_url")]
ROLE_LABELS = {"referee": "sędzia", "delegate": "delegat"}


# ─── Twarze ─────────────────────────────────────────────────────────────────


async def faces(refs: Iterable[Dict[str, Any]]) -> None:
    """Dokłada `photo_url` (albo null) każdemu wpisowi z `judge_id`; na miejscu. Błąd odczytu zostawia bez zdjęć."""
    refs = [r for r in refs if isinstance(r, dict)]
    ids = {R.s(r.get("judge_id")) for r in refs if R.s(r.get("judge_id"))}
    if not ids:
        return
    try:
        who = await C.people(ids)
    except Exception:  # noqa: BLE001
        C.logger.warning("trybuna: zdjęcia sędziów nieczytelne", exc_info=True)
        return
    for r in refs:
        jid = R.s(r.get("judge_id"))
        if jid:
            r["photo_url"] = (who.get(jid) or {}).get("photo_url") or None


def align_people(names: List[str], ids: List[str], who: Mapping[str, Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Osoby obserwowanego wpisu w kolejności nazwisk: numer po zgodnym nazwisku z listy sędziów, a gdy nazwiska
    w liście brak - po kolejności (tyle samo numerów co nazwisk)."""
    out: List[Dict[str, Any]] = []
    free = list(ids)
    for n in names:
        hit = next((i for i in free if T.name_key((who.get(i) or {}).get("full_name")) == T.name_key(n)), None)
        out.append({"name": T.display_name(n), "judge_id": hit, "photo_url": None})
        if hit:
            free.remove(hit)
    blanks = [p for p in out if not p["judge_id"]]
    if blanks and len(blanks) == len(free):
        for p, i in zip(blanks, free):
            p["judge_id"] = i
    for p in out:
        if p["judge_id"]:
            p["photo_url"] = (who.get(p["judge_id"]) or {}).get("photo_url") or None
    return out


async def follow_people(follows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """`people` przy każdym obserwowanym (sędzia: jedna osoba, para: dwie) - zdjęcia i numery w kolejności nazwisk."""
    ids = {i for f in follows for i in f.get("judge_ids") or []}
    who: Dict[str, Dict[str, Any]] = {}
    if ids:
        try:
            who = await C.people(ids)
        except Exception:  # noqa: BLE001
            C.logger.warning("trybuna: zdjęcia obserwowanych nieczytelne", exc_info=True)
    for f in follows:
        names = [n for n in f.get("names") or [] if n] or ([f["name"]] if f.get("name") else [])
        f["people"] = align_people(names, list(f.get("judge_ids") or []), who)
    return follows


async def person(judge_id: str, name: str) -> Dict[str, Any]:
    """Osoba karty: imię i nazwisko razem, zdjęcie, okręg (herb jak na ekranach egzaminu)."""
    out: Dict[str, Any] = {"name": T.display_name(name), "judge_id": judge_id or None, "photo_url": None, "province": None}
    if not judge_id:
        return out
    row = await C.one(select(province_judges.c.full_name, province_judges.c.photo_url, province_judges.c.province)
                      .where(province_judges.c.judge_id == judge_id))
    if row:
        out["photo_url"] = row.get("photo_url") or None
        if not out["name"] and row.get("full_name"):
            out["name"] = T.display_name(row["full_name"])
        if row.get("province"):
            from app import exam_live_brand as EB
            from app.mentor_trybuna_suggest import province_display

            palette = EB.palette_for("province", row["province"])
            out["province"] = {"name": province_display(row["province"]),
                               "crest": f"/exam-live/assets/img/{EB.crest_name(palette)}" if palette.get("kind") == "province" else None}
    return out


async def who_is(name: str, judge_id: str) -> Dict[str, Any]:
    """Nazwisko i numer jak w karcie sędziego: numer bez nazwiska -> nazwisko z listy; nazwisko bez numeru -> numer, gdy jednoznaczny."""
    name, judge_id = R.plain(name, 80), R.s(judge_id)
    if judge_id and not name:
        name = ((await C.people([judge_id])).get(judge_id) or {}).get("full_name") or ""
    if not judge_id and name:
        judge_id = await FD.resolve_judge(name) or ""
    return {"name": T.display_name(name), "judge_id": judge_id or None}


# ─── Oś kariery ─────────────────────────────────────────────────────────────


def both_refs(a: str, b: str):
    """Wspólne mecze pary: obie osoby w obsadzie sędziowskiej."""
    return and_(or_(M.c.referee_1_id == a, M.c.referee_2_id == a), or_(M.c.referee_1_id == b, M.c.referee_2_id == b))


def anyone(judge_id: str):
    return or_(M.c.referee_1_id == judge_id, M.c.referee_2_id == judge_id, M.c.delegate_1_id == judge_id, M.c.delegate_2_id == judge_id)


def point(r: Mapping[str, Any], me: Mapping[str, Any], now: datetime) -> Dict[str, Any]:
    """Jeden mecz na osi: krótko (kariera bywa długa)."""
    card = R.card_from_public(r)
    crew = [x for x in T.referees_of_zprp_row(r) if x["role"] in ("referee", "delegate")]
    mine = next((x for x in crew if T.same_referee(x, me)), None)
    role = (mine or {}).get("role") or "referee"
    partner = None
    if role == "referee":
        partner = next((x for x in crew if x["role"] == "referee" and x is not mine and not T.same_referee(x, me)), None)
    home, away = card.get("home") or {}, card.get("away") or {}
    when = r.get("scheduled_at")
    return {"id": R.s(r["match_id"]), "date": FD._iso(card.get("scheduled_at")),
            "day": when.strftime("%Y-%m-%d") if isinstance(when, datetime) else None, "season": card.get("season") or None,
            "role": role, "home": home.get("name"), "away": away.get("name"), "hs": home.get("score"), "as": away.get("score"),
            "comp": card.get("competition_name"), "code": card.get("match_code"),
            "partner": partner["name"] if partner else None, "partner_id": (partner or {}).get("judge_id") or None,
            "upcoming": bool(isinstance(when, datetime) and when >= now)}


async def signals(real: Actor, items: List[Dict[str, Any]]) -> None:
    """Tanie sygnały nagrania na osi (bez Bastionu): `yt` transmisja, `proel` protokół, `baza` mecz w BAZIE moich par."""
    ids = [i["id"] for i in items]
    yt: set = set()
    proel: set = set()
    baza: Dict[str, Dict[str, str]] = {}
    pair_ids = [p["id"] for p in await FD._my_pairs(real)]
    for k in range(0, len(ids), 800):
        chunk = ids[k:k + 800]
        try:
            yt |= {R.s(s["match_id"]) for s in await C.rows(select(match_streams.c.match_id).where(match_streams.c.match_id.in_(chunk))
                                                                .where(match_streams.c.platform == "youtube").where(match_streams.c.hidden.is_(False)))}
            proel |= {R.s(f["zprp_match_id"]) for f in await C.rows(select(saved_matches.c.zprp_match_id).where(saved_matches.c.zprp_match_id.in_(chunk)))}
            if pair_ids:
                for w in await C.rows(select(W.c.pair_id, W.c.match_id, W.c.zprp_match_id).where(W.c.pair_id.in_(pair_ids))
                                      .where(W.c.zprp_match_id.in_(chunk)).where(W.c.deleted_at.is_(None))):
                    baza.setdefault(R.s(w["zprp_match_id"]), {"pair_id": w["pair_id"], "match_id": w["match_id"]})
        except Exception:  # noqa: BLE001
            C.logger.warning("trybuna: sygnały osi nieczytelne", exc_info=True)
    for i in items:
        i["yt"] = i["id"] in yt
        i["proel"] = i["id"] in proel
        i["baza"] = baza.get(i["id"])


async def partner_names(items: List[Dict[str, Any]]) -> None:
    """Partner z samym numerem (hurtownia bez nazwiska) dostaje imię i nazwisko z listy sędziów - jak w historii."""
    bare = {i["partner_id"] for i in items if i.get("partner_id") and re.match(r"^(Sędzia|Delegat) \S+$", i.get("partner") or "")}
    if not bare:
        return
    who = await C.people(bare)
    for i in items:
        full = (who.get(i.get("partner_id") or "") or {}).get("full_name")
        if i.get("partner_id") in bare and full and full != f"Sędzia {i['partner_id']}":
            i["partner"] = T.display_name(full)


def season_start(now: datetime) -> datetime:
    """1 września bieżącego sezonu (czas polski bez strefy, jak `scheduled_at` w hurtowni)."""
    return datetime(now.year if now.month >= 9 else now.year - 1, 9, 1)


@router.get("/trybuna/referees/timeline")
async def referee_timeline(response: Response, name: str = Query("", max_length=80), judge_id: str = Query("", max_length=20),
                           partner_id: str = Query("", max_length=20), part: str = Query("", pattern="^(|current|older)$"),
                           real: Actor = Depends(base_actor)):
    """Cała kariera osoby (albo wspólne mecze pary z `partner_id`) jako punkty osi, od najstarszego. Nadchodzące też
    (`upcoming`). Bez numeru sędziego hurtownia nic nie powie: `unresolved: true` i pusta oś.
    `part`: `current` - tylko bieżący sezon (od 1 września, z nadchodzącymi; szybki pierwszy obraz), `older` - reszta
    (doczytywana w tle); pusty - całość."""
    response.headers["Cache-Control"] = "no-store"
    if not R.plain(name, 80) and not R.s(judge_id):
        raise C.err(422, "BAD_QUERY", "Podaj nazwisko albo numer sędziego.")
    me = await who_is(name, judge_id)
    partner_id = R.s(partner_id)
    out: Dict[str, Any] = {"referee": me, "partner_id": partner_id or None, "items": [], "total": 0, "truncated": False}
    if not me["judge_id"]:
        out["unresolved"] = True
        return out
    now = FD._naive_local_now()
    cond = [both_refs(me["judge_id"], partner_id) if partner_id else anyone(me["judge_id"]), M.c.scheduled_at.isnot(None)]
    start = season_start(now)
    if part == "current":
        cond.append(M.c.scheduled_at >= start)
    elif part == "older":
        cond.append(M.c.scheduled_at < start)
    out["part"] = part or None
    out["season_start"] = start.strftime("%Y-%m-%d")
    rows = await C.rows(select(*LEAN).where(*cond).order_by(M.c.scheduled_at.desc()).limit(TIMELINE_MAX + 1))
    out["truncated"] = len(rows) > TIMELINE_MAX
    items = [point(r, me, now) for r in rows[:TIMELINE_MAX]][::-1]
    await partner_names(items)
    await signals(real, items)
    out.update({"items": items, "total": len(items), "generated_at": datetime.now(timezone.utc).isoformat()})
    return out


# ─── Karta pary ─────────────────────────────────────────────────────────────


@router.get("/trybuna/pairs/card")
async def pair_card(response: Response, judge_ids: str = Query("", max_length=60), names: str = Query("", max_length=170),
                    real: Actor = Depends(base_actor)):
    """Karta pary: `judge_ids=a,b` i/lub `names=Jan Kowalski,Adam Nowak` (w tej samej kolejności)."""
    response.headers["Cache-Control"] = "no-store"
    ids = [R.s(x) for x in judge_ids.split(",")][:2] if judge_ids else []
    nms = [R.plain(x, 80) for x in names.split(",")][:2] if names else []
    ids, nms = (ids + ["", ""])[:2], (nms + ["", ""])[:2]
    if not all(ids[k] or nms[k] for k in range(2)):
        raise C.err(422, "BAD_QUERY", "Podaj dwie osoby pary.")
    a, b = await who_is(nms[0], ids[0]), await who_is(nms[1], ids[1])
    people = [await person(a["judge_id"] or "", a["name"]), await person(b["judge_id"] or "", b["name"])]
    follows = await FD.my_follows(real.judge_id)
    mine = next((f for f in follows if f["kind"] == "pair" and T.follow_matches(f, [{**a, "role": "referee"}, {**b, "role": "referee"}])), None)

    zprp: Dict[str, Any] = {"matches": 0, "season_matches": 0, "seasons": [], "recent": [], "upcoming": []}
    comps: Dict[str, int] = {}
    if a["judge_id"] and b["judge_id"]:
        rows = await C.rows(select(*LEAN).where(both_refs(a["judge_id"], b["judge_id"])).where(M.c.scheduled_at.isnot(None))
                            .order_by(M.c.scheduled_at.desc()).limit(TIMELINE_MAX))
        now = FD._naive_local_now()
        current = R.season_key(datetime.now(timezone.utc))
        seasons: Dict[str, int] = {}
        for r in rows:
            card = R.card_from_public(r)
            key = R.season_key(R._local_naive_to_utc(r["scheduled_at"]))
            if key:
                seasons[key] = seasons.get(key, 0) + 1
            if card.get("competition_name"):
                comps[card["competition_name"]] = comps.get(card["competition_name"], 0) + 1
            home, away = card.get("home") or {}, card.get("away") or {}
            entry = {"zprp_match_id": R.s(r["match_id"]), "date": FD._iso(card.get("scheduled_at")), "home": home.get("name"), "away": away.get("name"),
                     "competition": card.get("competition_name"), "code": card.get("match_code"),
                     "score": f"{home['score']}:{away['score']}" if home.get("score") is not None and away.get("score") is not None else None}
            if r["scheduled_at"] >= now:
                zprp["upcoming"].append(entry)
            elif len(zprp["recent"]) < 8:
                zprp["recent"].append(entry)
        zprp["upcoming"] = zprp["upcoming"][-5:][::-1]
        zprp["matches"] = len(rows)
        zprp["season_matches"] = seasons.get(current, 0)
        zprp["seasons"] = [{"season": s, "matches": n} for s, n in sorted(seasons.items(), reverse=True)]
        await S.attach_crests(zprp["recent"] + zprp["upcoming"])

    # Nagrania z obojgiem: kasety Meczoteki pierwszej osoby (pamięć karty sędziego), w obsadzie także druga.
    available: Dict[str, Any] = {"games": [], "bastion": FD.bastion_block("ok")}
    mz, state = S._setup(real)
    if mz is None:
        available["bastion"] = FD.bastion_block(state or "unconfigured")
    elif a["name"]:
        async def load():
            found, _meta = await mz.scan(referee=a["name"], video="any")
            return found, mz.scope

        try:
            (games, scope), _info = await S.swr_get(("card", real.judge_id, T.name_key(a["name"]), "any"), load)
            both = [g for g in games if g.get("bunny_item_id") and any(T.same_referee(x, b) for x in T.clean_referees(g.get("referees") or []))]
            pair_ids = [p["id"] for p in await FD._my_pairs(real)]
            got = await FD.watched_by_item(pair_ids, [int(g["bunny_item_id"]) for g in both])
            marks = {item: mid for (_, item), mid in got.items()}
            available["games"] = [FD.game_row(g, marks) for g in both][:12]
            await S.enrich_media(real, scope, available["games"])
            available["bastion"] = FD.bastion_block("ok", scope)
        except S._Stop as stop:
            available["bastion"] = FD.bastion_block(await FD.stop_state(stop), mz.scope)

    clips_a = await FD.clips_with_referee(real, a, T.referee_key(a["name"], a["judge_id"]))
    clips_b = {c["id"] for c in await FD.clips_with_referee(real, b, T.referee_key(b["name"], b["judge_id"]))}
    return {"people": people, "follow": mine, "zprp": zprp, "available": available,
            "competitions": [{"name": n, "count": c} for n, c in sorted(comps.items(), key=lambda x: -x[1])[:5]],
            "my_clips": [c for c in clips_a if c["id"] in clips_b]}
