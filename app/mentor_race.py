"""Wyścig po wiedzę w Wideotece Bastionu (10.12.2026, za flagą `BASTION_ENABLED`). Reguły: `app/mentor_race_rules.py`.

Udział jest dobrowolny i domyślnie wyłączony. Uczestnicy widzą się nawzajem (nazwisko, zdjęcie, postęp); kto nie
dołączył, nie widzi nikogo i nie jest widoczny. Miejsce na trasie = liczba rozwiązanych klipów (migawka statystyk
portalu `mentor_vl_user_stats`, zapisywana przy każdym odczycie Wideoteki przez BAZĘ); rekordy, sprint tygodnia, serie
i „głos sali" liczymy z odpowiedzi złożonych w BAZIE (`mentor_race_answers`, `source=answer`).
Admin widzi statystyki wszystkich sędziów z połączonym kontem, niezależnie od zgody; liczby osób, które nie otwierają
Wideoteki w BAZIE, odświeża zbieracz w tle (`app/mentor_vl_collect.py`), a dziennik `mentor_vl_activity` rozdziela je
na „przed apką” i „w apce”. Nic tu nie woła Bastionu:
zapisy dotyczą wyłącznie bazy BAZY. Trasy bazują na `base_actor` (prawdziwy użytkownik, nigdy `act_as`).
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update

from app import mentor_bastion as MB
from app import mentor_bastion_rules as BR
from app import mentor_panel_core as C
from app import mentor_journey_rules as JR
from app import mentor_race_nudge_rules as NR
from app import mentor_race_rules as RR
from app import mentor_vl_collect_rules as CR
from app.db import (
    login_records,
    mentor_bastion_connections,
    mentor_race_answers,
    mentor_race_events,
    mentor_race_members,
    mentor_race_reminders,
    mentor_vl_activity,
    mentor_vl_clip_cache,
    mentor_vl_done_days,
    mentor_vl_user_stats,
    mentoring_pairs,
    province_judges,
    zprp_judges_seen,
)
from app.mentor_panel_auth import bastion_actor as base_actor

logger = logging.getLogger("app.mentor_race")
router = APIRouter(prefix="/mentor-panel", tags=["Mentor Wyścig po wiedzę"])
Actor = C.MentorActor
M = mentor_race_members
EV = mentor_race_events
AN = mentor_race_answers
RM = mentor_race_reminders
VS = mentor_vl_user_stats
VA = mentor_vl_activity
VD = mentor_vl_done_days
CC = mentor_vl_clip_cache
CONN = mentor_bastion_connections
PJ = province_judges
LR = login_records
JS = zprp_judges_seen


def _need_enabled() -> None:
    MB._need_enabled(MB._flags())


def _chunks(ids: List[str], size: int = 400) -> Iterable[List[str]]:
    for i in range(0, len(ids), size):
        yield ids[i:i + size]


def _today() -> dt.date:
    return RR.day_of(C.now())


def _rule(exc: RR.RaceRuleError) -> Exception:
    return C.err(exc.status, exc.code, exc.message)


# ─── Zapis zdarzeń i odpowiedzi (wołane z `app/mentor_vl.py`, nigdy nie rzucają) ──────────────────────


async def record_event(judge_id: str, kind: str, clip_id: Optional[int] = None, payload: Optional[Dict[str, Any]] = None,
                       *, source: str = "server", ts: Optional[dt.datetime] = None) -> None:
    try:
        await C.database.execute(EV.insert().values(
            judge_id=str(judge_id), ts=ts or C.now(), kind=kind, clip_id=clip_id, source=source,
            payload=json.dumps(payload, ensure_ascii=False, separators=(",", ":")) if payload else None))
    except Exception:  # noqa: BLE001
        logger.warning("wyścig: zapis zdarzenia %s", kind, exc_info=True)


async def record_open(judge_id: str, kind: str, payload: Optional[Dict[str, Any]] = None) -> None:
    await record_event(judge_id, kind, None, payload)


async def on_clip(judge_id: str, view: Dict[str, Any], *, answered_now: bool, event: bool = True) -> None:
    """Odczyt klipu (`clip_open`) albo odpowiedź z BAZY (`clip_answer`): zdarzenie, zapis wyboru i trafności, a przy
    nowej odpowiedzi także podbicie migawki statystyk. Klipy własne (wyłączone z quizu) pomijamy. `event=False` =
    wczytanie z wyprzedzeniem (bez zdarzenia `clip_open`; wybór i trafność zapisujemy jak przy odczycie)."""
    try:
        cid = int(view.get("clip_id") or 0)
        if cid <= 0:
            return
        results = [r for r in (view.get("results") or []) if isinstance(r, dict) and r.get("id") is not None]
        score = view.get("score") if isinstance(view.get("score"), dict) else None
        selected = [int(r["id"]) for r in results if r.get("chosen")]
        hits = int(score["right"]) if score and score.get("right") is not None else None
        marks = int(score["total"]) if score and score.get("total") is not None else None
        full = bool(marks) and hits == marks
        if answered_now:
            await record_event(judge_id, "clip_answer", cid, {"selected": selected, "hits": hits, "marks": marks, "full": full})
        elif event:
            await record_event(judge_id, "clip_open", cid, {"solved": bool(view.get("solved"))})
        if view.get("exempt") or not view.get("solved") or not results or not selected:
            return
        options = [{"id": int(r["id"]), "text": str(r.get("text") or "")[:300], "correct": bool(r.get("correct"))} for r in results]
        source = "answer" if answered_now else "read"
        now = C.now()
        values = {"selected": json.dumps(selected), "options": json.dumps(options, ensure_ascii=False), "hits": hits, "marks": marks,
                  "full": full}
        old = await C.one(select(AN.c.source).where(AN.c.judge_id == judge_id, AN.c.clip_id == cid))
        if old and old["source"] == "answer":
            return
        if old and source == "read":
            await C.database.execute(update(AN).where(AN.c.judge_id == judge_id, AN.c.clip_id == cid).values(**values))
            return
        extra = {"source": source, "answered_at": now, "day": RR.day_of(now) if source == "answer" else None}
        if old:
            await C.database.execute(update(AN).where(AN.c.judge_id == judge_id, AN.c.clip_id == cid).values(**values, **extra))
        else:
            try:
                await C.database.execute(AN.insert().values(judge_id=judge_id, clip_id=cid, **values, **extra))
            except Exception:  # noqa: BLE001
                # Równoległy odczyt tego klipu (inna instancja, praca po odpowiedzi) zdążył wstawić wiersz `read`:
                # odpowiedź z BAZY i tak musi wygrać, inaczej znika z serii i rekordów.
                if source != "answer":
                    return
                await C.database.execute(update(AN).where(AN.c.judge_id == judge_id, AN.c.clip_id == cid).values(**values, **extra))
        if source == "answer":
            await _bump_snapshot(judge_id, hits, marks, full)
    except Exception:  # noqa: BLE001
        logger.warning("wyścig: zapis odpowiedzi", exc_info=True)


async def _bump_snapshot(judge_id: str, hits: Optional[int], marks: Optional[int], full: bool) -> None:
    """Odpowiedź z BAZY podbija migawkę od razu (następny odczyt portalu ją i tak wyrówna)."""
    row = await C.one(select(VS).where(VS.c.judge_id == judge_id))
    if not row:
        return
    h, m = int(row.get("hits") or 0) + int(hits or 0), int(row.get("marks") or 0) + int(marks or 0)
    await C.database.execute(update(VS).where(VS.c.judge_id == judge_id).values(
        solved=int(row.get("solved") or 0) + 1, todo=max(int(row.get("todo") or 0) - 1, 0),
        full=int(row.get("full") or 0) + (1 if full else 0), hits=h, marks=m, accuracy=round(h / m, 4) if m else None,
        updated_at=C.now()))


# ─── Stan uczestników ───────────────────────────────────────────────────────


async def _member(judge_id: str) -> Optional[Dict[str, Any]]:
    return await C.one(select(M).where(M.c.judge_id == judge_id))


async def _lib_total() -> int:
    value = await C.database.fetch_val(select(func.max(VS.c.solved + VS.c.todo)))
    return int(value or 0)


async def _states(ids: List[str], today: dt.date) -> Dict[str, Dict[str, Any]]:
    """Postęp, rekordy i dane osoby dla podanych sędziów (bez sprawdzania zgody - to robi wołający)."""
    ids = sorted({str(i) for i in ids if i})
    stats: Dict[str, Dict[str, Any]] = {}
    people: Dict[str, Dict[str, Any]] = {}
    answers: Dict[str, List[Dict[str, Any]]] = {}
    members: Dict[str, Dict[str, Any]] = {}
    logins: Dict[str, Dict[str, Any]] = {}
    seen: Dict[str, Dict[str, Any]] = {}
    for part in _chunks(ids):
        for r in await C.rows(select(M.c.judge_id, M.c.joined_at, M.c.solved_at_join, M.c.stage_at_join).where(M.c.judge_id.in_(part))):
            members[str(r["judge_id"])] = r
        for r in await C.rows(select(VS).where(VS.c.judge_id.in_(part))):
            stats[str(r["judge_id"])] = r
        for r in await C.rows(select(PJ.c.judge_id, PJ.c.full_name, PJ.c.photo_url, PJ.c.province).where(PJ.c.judge_id.in_(part))):
            people[str(r["judge_id"])] = r
        # Spoza listy okręgu (np. sędzia z innego okręgu bez wpisu w rejestrze): imię i zdjęcie z logowania do BAZY,
        # a w ostateczności nazwisko z obsady meczów ZPRP. Dopiero bez żadnego z nich zostaje „Sędzia {numer}".
        for r in await C.rows(select(LR.c.judge_id, LR.c.full_name, LR.c.photo_url, LR.c.province).where(LR.c.judge_id.in_(part))):
            logins[str(r["judge_id"])] = r
        for r in await C.rows(select(JS.c.judge_id, JS.c.full_name).where(JS.c.judge_id.in_(part))):
            seen[str(r["judge_id"])] = r
        for r in await C.rows(select(AN.c.judge_id, AN.c.clip_id, AN.c.day, AN.c.full, AN.c.hits, AN.c.marks, AN.c.answered_at).where(AN.c.judge_id.in_(part),
                                                                                                 AN.c.source == "answer")):
            answers.setdefault(str(r["judge_id"]), []).append({"day": r["day"], "full": r["full"], "at": r["answered_at"],
                                                               "hits": r["hits"], "marks": r["marks"], "clip_id": r["clip_id"]})
    out: Dict[str, Dict[str, Any]] = {}
    for j in ids:
        st, who, login = stats.get(j), people.get(j) or {}, logins.get(j) or {}
        name = _txt(who.get("full_name")) or _txt(login.get("full_name")) or _txt((seen.get(j) or {}).get("full_name"))
        out[j] = {
            "judge_id": j, "name": name or f"Sędzia {j}", "photo_url": who.get("photo_url") or _txt(login.get("photo_url")) or None,
            "province": _txt(who.get("province")) or _txt(login.get("province")) or None, "known": st is not None,
            "solved": int((st or {}).get("solved") or 0), "todo": int((st or {}).get("todo") or 0),
            "hits": int((st or {}).get("hits") or 0), "marks": int((st or {}).get("marks") or 0),
            "accuracy": (st or {}).get("accuracy"), "updated_at": MB._iso((st or {}).get("updated_at")),
            "rec": RR.person_records(answers.get(j, []), today), "rows": answers.get(j, []),
            "member": members.get(j),
        }
    return out


def _txt(value: Any) -> str:
    return str(value).strip() if value is not None else ""


async def _field(today: dt.date) -> Dict[str, Dict[str, Any]]:
    """Wszyscy uczestnicy wyścigu (zgoda włączona)."""
    members = await C.rows(select(M.c.judge_id).where(M.c.opted_in.is_(True)))
    return await _states([str(r["judge_id"]) for r in members], today)


def _need_opt_in(member: Optional[Dict[str, Any]]) -> None:
    if not member or not member.get("opted_in"):
        raise C.err(403, "RACE_NOT_OPTED_IN", RR.MSG_NOT_OPTED)


def _scope(scope: str) -> str:
    if scope not in RR.SCOPES:
        raise C.err(422, "BAD_SCOPE", RR.MSG_BAD_SCOPE)
    return scope


def _scoped(field: Dict[str, Dict[str, Any]], scope: str, me: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    if scope == "all":
        return field
    if not me.get("province"):
        raise C.err(422, "NO_PROVINCE", RR.MSG_NO_PROVINCE)
    return {j: s for j, s in field.items() if s.get("province") == me["province"]}


def _start(st: Dict[str, Any], route: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Blok `start` osoby (null bez dołączenia): `{joined_at, solved_at_join, stage_at_join, solved_since}`."""
    return RR.start_block(st.get("member"), st["solved"], route, MB._iso)


def _person(st: Dict[str, Any], me_id: str, route: Optional[List[Dict[str, Any]]] = None, **extra: Any) -> Dict[str, Any]:
    return {"judge_id": st["judge_id"], "name": st["name"], "photo_url": st["photo_url"], "province": st["province"],
            "solved": st["solved"], "accuracy": st["accuracy"], "me": st["judge_id"] == me_id,
            "start": _start(st, route) if route is not None else None, **extra}


def _board_rows(board: str, field: Dict[str, Dict[str, Any]], me_id: str, lib_total: int, today: dt.date) -> List[Dict[str, Any]]:
    if board == "province":
        entries = [{"province": s["province"], "solved": s["solved"], "last_day": s["rec"]["last_day"]} for s in field.values()]
        return RR.province_table(entries, lib_total, today)
    rows: List[Dict[str, Any]] = []
    route = RR.stages(max([lib_total] + [s["solved"] + s["todo"] for s in field.values()]))
    for st in field.values():
        rec = st["rec"]
        extra: Dict[str, Any] = {}
        if board == "solved":
            value = st["solved"]
        elif board == "week":
            value = rec["week"]
        elif board == "day_record":
            value, extra = rec["day_record"]["value"], {"day": rec["day_record"]["day"]}
        elif board == "flawless":
            value, extra = rec["flawless"]["best"], {"current": rec["flawless"]["current"]}
        else:
            value, extra = rec["day_streak"]["best"], {"current": rec["day_streak"]["current"]}
        if board != "solved" and value <= 0:
            continue
        rows.append(_person(st, me_id, route, value=value, **extra))
    return RR.order_rows(rows)


async def _ghost(me: Dict[str, Any], field: Dict[str, Dict[str, Any]], route: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Duch pary: partner z pary w panelu Mentora, jeśli też bierze udział w wyścigu; inaczej None. `diff` = klipy partnera
    minus moje (dodatnia: partner jest przede mną)."""
    me_id = me["judge_id"]
    for pair in await C.rows(select(mentoring_pairs).where(mentoring_pairs.c.ended_at.is_(None))):
        ids = [str(j) for j in (pair.get("judge_ids") if isinstance(pair.get("judge_ids"), list) else json.loads(pair.get("judge_ids") or "[]"))]
        if me_id in ids:
            others = [j for j in ids if j != me_id and j in field]
            if others:
                p = field[others[0]]
                return {"judge_id": p["judge_id"], "name": p["name"], "photo_url": p["photo_url"], "solved": p["solved"],
                        "accuracy": p["accuracy"], "stage": RR.stage_for(p["solved"], route), "diff": p["solved"] - me["solved"]}
    return None


async def _summary_state(member: Optional[Dict[str, Any]], mine: Dict[str, Any], today: dt.date) -> Dict[str, Any]:
    """Czy czeka nieobejrzane podsumowanie minionego tygodnia (tylko gdy w tamtym tygodniu coś rozwiązano)."""
    prev = RR.week_bounds(today)[0] - dt.timedelta(days=7)
    seen = RR.to_day((member or {}).get("summary_seen"))
    answered = RR.week_counts(mine["rows"], prev) > 0
    return {"pending": bool(answered and (seen is None or seen < prev)), "week_start": prev.isoformat()}


async def _my_days(judge_id: str, mine: Dict[str, Any], today: dt.date) -> Dict[str, Any]:
    """Moja seria i kratki (27.12.2026): dni z odpowiedzi w BAZIE razem z dziennikiem Wideoteki (klip rozwiązany
    gdziekolwiek - też w portalu Bastionu - liczy się raz, `RR.merge_days`) i dni „wszystko rozwiązane” (zamrożone).
    Tylko dla widoku osoby (ekran główny, seria w `GET /me`); rankingi liczą dalej same odpowiedzi z BAZY.
    Błąd odczytu dziennika = same odpowiedzi z BAZY (jak przed zmianą)."""
    journal: List[Dict[str, Any]] = []
    done: set = set()
    try:
        journal = await C.rows(select(VA.c.clip_id, VA.c.day).where(VA.c.judge_id == judge_id, VA.c.day.isnot(None)))
        done = {RR.to_day(r["day"]) for r in await C.rows(select(VD.c.day).where(VD.c.judge_id == judge_id))} - {None}
    except Exception:  # noqa: BLE001
        logger.warning("wyścig: dziennik do serii", exc_info=True)
    rows = RR.merge_days(mine["rows"], journal)
    cal = RR.streak_calendar({r["day"] for r in rows}, today, done)
    today_n = sum(1 for r in rows if r["day"] == today)
    return {"rows": rows, "cal": cal, "today": today_n, "today_frozen": bool(not today_n and today in done)}


# ─── Ja ─────────────────────────────────────────────────────────────────────


async def _me(real: Actor) -> Dict[str, Any]:
    today = _today()
    member = await _member(real.judge_id)
    lib_total = await _lib_total()
    mine = (await _states([real.judge_id], today))[real.judge_id]
    total = max(mine["solved"] + mine["todo"], 0) or lib_total
    route = RR.stages(max(lib_total, total))
    stage = RR.stage_for(mine["solved"], route)
    nxt = RR.next_stage(mine["solved"], route)
    rec = mine["rec"]
    my = (await _my_days(real.judge_id, mine, today))["cal"]
    out: Dict[str, Any] = {
        "asked": bool(member and member.get("asked_at")), "opted_in": bool(member and member.get("opted_in")),
        "reminders": bool(member and member.get("opted_in") and member.get("reminders")),
        "opted_at": MB._iso((member or {}).get("opted_at")),
        "known": mine["known"], "solved": mine["solved"], "todo": mine["todo"], "total": total,
        "accuracy": mine["accuracy"], "hits": mine["hits"], "marks": mine["marks"], "updated_at": mine["updated_at"],
        "answered_in_app": rec["answered"], "today_solved": rec["today"], "week_solved": rec["week"],
        # Moja seria = wszystko, co rozwiązałem, gdziekolwiek (`_my_days`); `records.day_streak` i tabela serii = BAZA.
        "streak": my["current"], "best_streak": my["best"],
        "freeze_available": my["freeze_available"], "freeze_used_on": my["freeze_used_on"],
        "streak_history": my["history"], "week_summary": await _summary_state(member, mine, today),
        "ghost": None,
        "stage": stage, "next_stage": nxt, "stages_total": len(route) - 1,
        "badges": RR.badges(mine["solved"], rec, max(lib_total, total), mine["accuracy"]),
        "records": {"day_record": rec["day_record"], "flawless": rec["flawless"], "day_streak": rec["day_streak"]},
        "week": dict(zip(("start", "end"), (d.isoformat() for d in RR.week_bounds(today)))),
        "ranks": None, "participants": None, "province": mine["province"],
        "start": _start(mine, route) if member and member.get("opted_in") else None,
        "can_nudge": bool(real.is_admin),
    }
    if out["opted_in"]:
        field = await _field(today)
        field.setdefault(real.judge_id, mine)
        ranks: Dict[str, Any] = {}
        for board in RR.BOARDS[:-1]:
            ranks[board] = {}
            for scope in RR.SCOPES:
                scoped = field if scope == "all" else {j: s for j, s in field.items() if s.get("province") and s["province"] == mine["province"]}
                rows = _board_rows(board, scoped, real.judge_id, lib_total, today)
                row = RR.place_of(rows, real.judge_id)
                ranks[board][scope] = {"place": row["place"], "value": row["value"], "of": len(rows)} if row else \
                    {"place": None, "value": 0, "of": len(rows)}
        out["ranks"] = ranks
        out["participants"] = len(field)
        out["ghost"] = await _ghost(mine, field, route)
    return out


@router.get("/bastion/race/me")
async def race_me(response: Response, real: Actor = Depends(base_actor)):
    """Mój stan: zgoda (`asked`, `opted_in`, `reminders`), postęp, serie, etap, odznaki, rekordy i miejsca w rankingach
    (`ranks` tylko po zgodzie). Zawsze dostępne - na tym ekranie aplikacja pyta o udział."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    await record_open(real.judge_id, "race_open")
    return await _me(real)


class ConsentBody(BaseModel):
    opted_in: bool
    reminders: bool = False


@router.post("/bastion/race/consent")
async def race_consent(body: ConsentBody, response: Response, real: Actor = Depends(base_actor)):
    """Zgoda na udział w wyścigu i na przypomnienia (przypomnienia tylko przy udziale). Pierwsze wywołanie zamyka
    pytanie (`asked: true`) - także gdy odpowiedź brzmi „nie". Zwraca stan jak `GET /me`."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    now = C.now()
    old = await _member(real.judge_id)
    reminders = bool(body.opted_in and body.reminders)
    values = {"opted_in": body.opted_in, "reminders": reminders, "updated_at": now,
              "asked_at": (old or {}).get("asked_at") or now}
    if not old or bool(old.get("opted_in")) != body.opted_in:
        values["opted_at"] = now
    if body.opted_in and not (old or {}).get("joined_at"):  # pierwszy start: tylko raz, ponowne dołączenie go nie rusza
        mine = (await _states([real.judge_id], _today()))[real.judge_id]
        route = RR.stages(max(await _lib_total(), mine["solved"] + mine["todo"]))
        values.update(joined_at=now, solved_at_join=mine["solved"], stage_at_join=RR.stage_for(mine["solved"], route)["at"])
    if old:
        await C.database.execute(update(M).where(M.c.judge_id == real.judge_id).values(**values))
    else:
        await C.database.execute(M.insert().values(judge_id=real.judge_id, **values))
    await record_event(real.judge_id, "race_consent", None, {"opted_in": body.opted_in, "reminders": reminders})
    return await _me(real)


# ─── Ekran główny BAZY (14.12.2026) ─────────────────────────────────────────


async def _light_field() -> List[Dict[str, Any]]:
    """Uczestnicy do miejsca na ekranie głównym: tylko klipy i trafność z migawki oraz nazwisko do kolejności remisów
    (bez odpowiedzi i rekordów - `_field` czyta wszystkie odpowiedzi wszystkich, za drogo na start aplikacji)."""
    ids = [str(r["judge_id"]) for r in await C.rows(select(M.c.judge_id).where(M.c.opted_in.is_(True)))]
    stats: Dict[str, Dict[str, Any]] = {}
    names: Dict[str, str] = {}
    for part in _chunks(ids):
        for r in await C.rows(select(VS.c.judge_id, VS.c.solved, VS.c.accuracy).where(VS.c.judge_id.in_(part))):
            stats[str(r["judge_id"])] = r
        for r in await C.rows(select(LR.c.judge_id, LR.c.full_name).where(LR.c.judge_id.in_(part))):
            names.setdefault(str(r["judge_id"]), _txt(r["full_name"]))
        for r in await C.rows(select(PJ.c.judge_id, PJ.c.full_name).where(PJ.c.judge_id.in_(part))):
            if _txt(r["full_name"]):
                names[str(r["judge_id"])] = _txt(r["full_name"])
    return [{"judge_id": j, "value": int((stats.get(j) or {}).get("solved") or 0), "accuracy": (stats.get(j) or {}).get("accuracy"),
             "name": names.get(j) or ""} for j in ids]


def _home_face(st: Dict[str, Any], place: Optional[int], mine: int) -> Dict[str, Any]:
    return {"name": st["name"], "photo_url": st["photo_url"], "solved": st["solved"], "place": place, "diff": st["solved"] - mine}


@router.get("/bastion/race/home")
async def race_home(response: Response, real: Actor = Depends(base_actor)):
    """Lekkie podsumowanie na ekran główny BAZY (mały kafelek przy plusie, kapsuła-zaproszenie): `{enabled, connected,
    asked, opted_in, day, me:{name,photo_url,solved,accuracy}, today_solved, streak, best_streak, place, participants,
    above, below, would_place, grid, today_frozen}`. `grid` = kratki aktywności 4 tygodni (`RR.day_grid`). `above`/`below` (sąsiedzi na trasie, `diff` = ich klipy minus moje) tylko dla
    uczestnika; `would_place` („Byłbyś na N. miejscu”) tylko dla połączonego konta bez udziału. Nie zapisuje zdarzeń.

    Seria, dziś i kratki (27.12.2026) = moje dni ze wszystkich źródeł (`_my_days`: odpowiedzi z BAZY + dziennik Wideoteki,
    jak kafel „Aktywność”), z zamrożeniem dni „wszystko rozwiązane” (`frozen`/`all_done` w kratce; `today_frozen` = dziś
    nic, ale też nic nie zostało do rozwiązania - seria nie jest zagrożona). Miejsce na trasie bez zmian."""
    response.headers["Cache-Control"] = "no-store"
    if not MB._flags().enabled:
        return {"enabled": False}
    today = _today()
    conn = await MB.get_connection(BR.connection_key("personal", real.judge_id))
    member = await _member(real.judge_id)
    mine = (await _states([real.judge_id], today))[real.judge_id]
    opted = bool(member and member.get("opted_in"))
    my = await _my_days(real.judge_id, mine, today)
    cal = my["cal"]
    out: Dict[str, Any] = {
        "enabled": True, "connected": bool(conn and conn.get("status") == "ready"),
        "asked": bool(member and member.get("asked_at")), "opted_in": opted, "day": today.isoformat(),
        "me": {"name": mine["name"], "photo_url": mine["photo_url"], "solved": mine["solved"], "accuracy": mine["accuracy"]},
        "today_solved": my["today"], "streak": cal["current"], "best_streak": cal["best"], "today_frozen": my["today_frozen"],
        "place": None, "participants": 0, "above": None, "below": None, "would_place": None,
        "grid": RR.day_grid(my["rows"], today, cal["history"]),
    }
    field = await _light_field()
    if opted:
        if not any(r["judge_id"] == real.judge_id for r in field):
            field.append({"judge_id": real.judge_id, "value": mine["solved"], "accuracy": mine["accuracy"], "name": mine["name"]})
        rows = RR.order_rows(field)
        row = RR.place_of(rows, real.judge_id)
        near = RR.neighbors(rows, real.judge_id)
        out["participants"], out["place"] = len(rows), (row or {}).get("place")
        ids = [n["judge_id"] for n in near.values() if n]
        faces = await _states(ids, today) if ids else {}
        for key, n in near.items():
            if n and n["judge_id"] in faces:
                out[key] = _home_face(faces[n["judge_id"]], n.get("place"), mine["solved"])
    else:
        others = [r for r in field if r["judge_id"] != real.judge_id]
        out["participants"] = len(others)
        if out["connected"] and mine["known"]:
            out["would_place"] = RR.would_place((r["value"] for r in others), mine["solved"])
    return out


# ─── Trasa, etap, rankingi ──────────────────────────────────────────────────


async def _viewer(real: Actor, scope: str):
    """(zgoda sprawdzona) -> pole w zakresie, ja, trasa, lib_total, dziś."""
    _need_enabled()
    _need_opt_in(await _member(real.judge_id))
    scope = _scope(scope)
    today = _today()
    field = await _field(today)
    me = field.get(real.judge_id) or (await _states([real.judge_id], today))[real.judge_id]
    field.setdefault(real.judge_id, me)
    lib_total = max(await _lib_total(), me["solved"] + me["todo"])
    return _scoped(field, scope, me), me, RR.stages(lib_total), lib_total, today


@router.get("/bastion/race/track")
async def race_track(response: Response, scope: str = Query("all"), real: Actor = Depends(base_actor)):
    """Trasa pionowo: `{scope, province, participants, total, stages:[{index,at,label,final,count,me,people[≤5]}], me,
    neighbors:{above,below}, ghost}`. `people` to czołówka etapu (po klipach, potem trafności)."""
    response.headers["Cache-Control"] = "no-store"
    field, me, route, lib_total, today = await _viewer(real, scope)
    rows = _board_rows("solved", field, real.judge_id, lib_total, today)
    buckets: Dict[int, List[Dict[str, Any]]] = {s["index"]: [] for s in route}
    for r in rows:
        buckets[RR.stage_for(r["solved"], route)["index"]].append(r)
    my_row = RR.place_of(rows, real.judge_id)
    stages = [{**s, "count": len(buckets[s["index"]]), "people": buckets[s["index"]][:5],
               "me": bool(my_row and RR.stage_for(my_row["solved"], route)["index"] == s["index"])} for s in route]
    full_field = await _field(today)
    full_field.setdefault(real.judge_id, me)
    return {"scope": scope, "province": me.get("province") if scope == "province" else None, "participants": len(rows),
            "total": lib_total, "stages": stages, "me": my_row, "neighbors": RR.neighbors(rows, real.judge_id),
            "ghost": await _ghost(me, full_field, route)}


@router.get("/bastion/race/stage")
async def race_stage(response: Response, at: int = Query(..., ge=0), scope: str = Query("all"),
                     offset: int = Query(0, ge=0), limit: int = Query(30, ge=1, le=100), real: Actor = Depends(base_actor)):
    """Osoby na etapie `at` (próg klipów z `track.stages[].at`), stronicowane: `{at, label, count, items, offset, limit,
    next_offset}`."""
    response.headers["Cache-Control"] = "no-store"
    field, _me_state, route, lib_total, today = await _viewer(real, scope)
    stage = next((s for s in route if s["at"] == at), None)
    if not stage:
        raise C.err(422, "BAD_STAGE", RR.MSG_BAD_STAGE)
    rows = [r for r in _board_rows("solved", field, real.judge_id, lib_total, today) if RR.stage_for(r["solved"], route)["index"] == stage["index"]]
    page = rows[offset:offset + limit]
    return {"scope": scope, "at": at, "label": stage["label"], "count": len(rows), "items": page, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < len(rows) else None}


@router.get("/bastion/race/rank")
async def race_rank(response: Response, board: str = Query("solved"), scope: str = Query("all"), offset: int = Query(0, ge=0),
                    limit: int = Query(50, ge=1, le=100), real: Actor = Depends(base_actor)):
    """Ranking `board` = solved | week | day_record | flawless | day_streak | province: `{board, title, unit, scope,
    rows:[{place,judge_id,name,photo_url,province,value,accuracy,solved,me,...}], me, participants, next_offset}`.
    Miejsca ex aequo (1, 1, 3). `province` to tabela okręgów (wiersze `{place,province,value=średnie klipy,
    avg_progress,participants,active}`) i nie zależy od `scope`."""
    response.headers["Cache-Control"] = "no-store"
    if board not in RR.BOARDS:
        raise C.err(422, "BAD_BOARD", RR.MSG_BAD_BOARD)
    field, me, _route, lib_total, today = await _viewer(real, "all" if board == "province" else scope)
    rows = _board_rows(board, field, real.judge_id, lib_total, today)
    if board == "province":
        mine = next((r for r in rows if r["province"] == me.get("province")), None)
        items = [{**r, "me": r["province"] == me.get("province")} for r in rows[offset:offset + limit]]
        mine = {**mine, "me": True} if mine else None
    else:
        mine = RR.place_of(rows, real.judge_id)
        items = rows[offset:offset + limit]
    out: Dict[str, Any] = {"board": board, "title": RR.BOARD_TITLES[board], "unit": RR.BOARD_UNITS[board], "scope": scope,
                           "rows": items, "me": mine, "participants": len(rows), "offset": offset, "limit": limit,
                           "next_offset": offset + limit if offset + limit < len(rows) else None}
    if board == "week":
        out["week"] = dict(zip(("start", "end"), (d.isoformat() for d in RR.week_bounds(today))))
    return out


# ─── Podsumowanie tygodnia ──────────────────────────────────────────────────


async def _week_topics(rows: List[Dict[str, Any]]):
    from app import mentor_vl as V
    from app import mentor_vl_pair_rules as PR
    from app import mentor_vl_rules as VR

    cache = await V._cache_rows({int(r["clip_id"]) for r in rows}) if rows else {}

    def topics_of(clip_id: Any) -> List[str]:
        c = cache.get(int(clip_id)) if clip_id is not None else None
        return VR.topics(VR.json_list((c or {}).get("options")), (c or {}).get("question")) if c else []

    return topics_of, PR


async def week_digest(judge_id: str, mine: Dict[str, Any], start: dt.date, today: dt.date, field: Dict[str, Dict[str, Any]],
                      lib_total: int) -> Dict[str, Any]:
    """Treść podsumowania tygodnia `start` dla osoby (liczby, odznaki, rekordy, sprint, najsłabszy temat, porównanie)."""
    rows = mine["rows"]
    out = RR.week_view(rows, start, mine["solved"], max(lib_total, mine["solved"] + mine["todo"]), mine["accuracy"], today)
    board = RR.order_rows([{"judge_id": j, "name": s["name"], "value": RR.week_counts(s["rows"], start), "accuracy": s["accuracy"]}
                           for j, s in field.items() if RR.week_counts(s["rows"], start) > 0])
    row = RR.place_of(board, judge_id)
    out["sprint"] = {"place": row["place"] if row else None, "participants": len(board), "value": row["value"] if row else 0}
    topics_of, _PR = await _week_topics([r for r in rows if RR.to_day(r.get("day")) and start <= RR.to_day(r["day"]) <= start + dt.timedelta(days=6)])
    out["weakest_topic"] = RR.weakest_topic(RR._in_week(rows, start), topics_of)
    return out


@router.get("/bastion/race/week")
async def race_week(response: Response, offset: int = Query(0, ge=-RR.MAX_WEEKS_BACK, le=0), real: Actor = Depends(base_actor)):
    """„Twój tydzień" (pon-niedz czasu polskiego; `offset` 0 = bieżący, -1 = miniony): `{start, end, current, solved,
    accuracy, active_days, sprint:{place,participants,value}, badges[], records[{key,from,to}], weakest_topic:{id,label,
    accuracy,answers}|null, previous:{solved,accuracy,active_days}, delta:{solved,accuracy,active_days}, opted_in,
    compare:{place,of,better_than_pct,solved_avg}|null, seen}`. Dla każdego z połączonym kontem (własne dane); `compare` tylko
    ze zgodą na wyścig i przy co najmniej 3 uczestnikach. `weakest_topic.id` wolno wysłać jako `topics:[id]` do
    `POST /video-library/lessons/daily`."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    member = await _member(real.judge_id)
    opted = bool(member and member.get("opted_in"))
    today = _today()
    field = await _field(today) if opted else {}
    me = field.get(real.judge_id) or (await _states([real.judge_id], today))[real.judge_id]
    lib_total = max(await _lib_total(), me["solved"] + me["todo"])
    start = RR.week_bounds(today)[0] + dt.timedelta(days=7 * offset)
    out = await week_digest(real.judge_id, me, start, today, field, lib_total)
    compare = RR.field_compare([RR.week_counts(s["rows"], start) for s in field.values()], RR.week_counts(me["rows"], start)) if opted else None
    seen = RR.to_day((member or {}).get("summary_seen"))
    return {**out, "opted_in": opted, "compare": compare, "seen": bool(seen and seen >= start)}


class SeenBody(BaseModel):
    offset: int = Field(-1, ge=-RR.MAX_WEEKS_BACK, le=0)


@router.post("/bastion/race/week/seen")
async def race_week_seen(response: Response, body: Optional[SeenBody] = None, real: Actor = Depends(base_actor)):
    """Oznacza podsumowanie tygodnia (domyślnie minionego, `offset` -1) jako obejrzane; `GET /me` przestaje je zgłaszać."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    start = RR.week_bounds(_today())[0] + dt.timedelta(days=7 * (body.offset if body else -1))
    member = await _member(real.judge_id)
    old = RR.to_day((member or {}).get("summary_seen"))
    if old is None or old < start:
        if member:
            await C.database.execute(update(M).where(M.c.judge_id == real.judge_id).values(summary_seen=start))
        else:  # bez zgody: tylko ślad „obejrzane", bez udziału w wyścigu (opted_in=False, asked_at puste)
            await C.database.execute(M.insert().values(judge_id=real.judge_id, opted_in=False, reminders=False,
                                                       updated_at=C.now(), summary_seen=start))
    return {"ok": True, "week_start": start.isoformat()}


# ─── Mój przebieg ───────────────────────────────────────────────────────────


@router.get("/bastion/race/journey")
async def race_journey(response: Response, real: Actor = Depends(base_actor)):
    """Mój przebieg (23.12.2026): pasek odpowiedzi, serie (bez błędu i dni), słupki dni, trafność krocząca i kalendarz -
    tylko własne odpowiedzi złożone w BAZIE. Zawsze dostępne, bez zgody na wyścig (nikt inny tego nie widzi).
    Kształt: app/mentor_journey_rules.py, docs/moj-przebieg-api.md."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    rows = [{"clip_id": r["clip_id"], "day": r["day"], "at": r["answered_at"], "full": r["full"], "hits": r["hits"], "marks": r["marks"],
             "options": r["options"], "selected": r["selected"]}
            for r in await C.rows(select(AN.c.clip_id, AN.c.day, AN.c.answered_at, AN.c.full, AN.c.hits, AN.c.marks, AN.c.options,
                                         AN.c.selected).where(AN.c.judge_id == real.judge_id, AN.c.source == "answer"))]
    from app import mentor_vl as MV

    codes: Dict[int, Optional[str]] = {}
    extra: Dict[int, Dict[str, Any]] = {}
    ids = sorted({int(r["clip_id"]) for r in rows if r.get("clip_id") is not None})
    for i in range(0, len(ids), 500):
        for r in await C.rows(select(CC.c.clip_id, CC.c.clip_code, CC.c.question, CC.c.thumb_status, CC.c.thumb_key, CC.c.home_team,
                                     CC.c.away_team, CC.c.date, CC.c.duration_s).where(CC.c.clip_id.in_(ids[i:i + 500]))):
            cid = int(r["clip_id"])
            codes[cid] = _txt(r.get("clip_code")) or None
            home, away = _txt(r.get("home_team")), _txt(r.get("away_team"))
            extra[cid] = {
                "question": _txt(r.get("question")) or None,
                "thumb": MV.thumb_url(cid) if r.get("thumb_status") == "ready" and r.get("thumb_key") else None,
                "game": {"home": home or None, "away": away or None, "date": _txt(r.get("date")) or None} if home or away else None,
                "duration_s": r.get("duration_s"),
            }
    # Dyskusje pary przy moich klipach (subtelny znacznik na pasku): liczba wiadomości, nieprzeczytane, mój ⚑.
    try:
        from app import mentor_vl_discuss as VD

        marks = await VD.marks_payload(real, await VD.my_spaces(real))
        wanted = set(ids)
        for e in marks.get("clips") or []:
            cid = int(e.get("clip_id") or 0)
            if cid not in wanted:
                continue
            ds = e.get("discussions") or []
            slot = extra.setdefault(cid, {})
            if ds:
                top = ds[0]
                slot["discussion"] = {"count": sum(int(d.get("count") or 0) for d in ds), "unread": any(d.get("unread") for d in ds),
                                      "pair_id": top.get("pair_id"), "last_at": MB._iso(top.get("last_at"))}
            if e.get("flagged_by_me"):
                slot["flagged"] = True
    except Exception:  # noqa: BLE001
        logger.warning("mój przebieg: znaczniki dyskusji", exc_info=True)
    out = JR.journey(rows, _today(), codes, extra)
    # Na tle innych: uczestnicy wyścigu + ja, zbiorczo (cała Polska i mój okręg).
    try:
        today = _today()
        field = await _field(today)
        participants = list(field)  # `_field` = sami uczestnicy wyścigu (zgoda), zanim dopiszę siebie
        joined = real.judge_id in field
        if not joined:
            field.update(await _states([real.judge_id], today))
        metrics = {j: JR.person_metrics(st.get("rows") or [], st.get("accuracy")) for j, st in field.items()}
        # Twarze na podium: te same warunki co trasa i rankingi (widz w wyścigu, osoba w wyścigu) - JR.visible_people.
        visible = JR.visible_people(field, real.judge_id, participants, joined)
        mine = field.get(real.judge_id) or {}
        prov = mine.get("province")
        out["compare"] = {
            "all": JR.compare(metrics, real.judge_id, visible),
            "province": JR.compare({j: m for j, m in metrics.items() if field[j].get("province") == prov}, real.judge_id, visible) if prov else None,
            "province_name": prov,
            "opted_in": joined,
        }
    except Exception:  # noqa: BLE001
        logger.warning("mój przebieg: zestawienie z innymi", exc_info=True)
        out["compare"] = None
    await record_open(real.judge_id, "journey_open")
    return out


# ─── Głos sali ──────────────────────────────────────────────────────────────


@router.get("/bastion/race/crowd")
async def race_crowd(response: Response, clip_id: int = Query(..., gt=0, lt=10**12), real: Actor = Depends(base_actor)):
    """Głos sali: jaki odsetek uczestników wskazał każdą odpowiedź i ilu trafiło (zbiorczo, bez nazwisk). Dopiero po
    WŁASNEJ odpowiedzi na klip (inaczej 403 `CROWD_ANSWER_REQUIRED`); przy mniej niż 3 osobach `enough: false`
    i brak procentów. Liczą się odpowiedzi uczestników wyścigu."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    _need_opt_in(await _member(real.judge_id))
    mine = await C.one(select(AN).where(AN.c.judge_id == real.judge_id, AN.c.clip_id == clip_id))
    if not mine:
        raise C.err(403, "CROWD_ANSWER_REQUIRED", RR.MSG_CROWD_LOCKED)
    members = {str(r["judge_id"]) for r in await C.rows(select(M.c.judge_id).where(M.c.opted_in.is_(True)))}
    rows = [{"selected": json.loads(r["selected"] or "[]"), "full": r["full"]}
            for r in await C.rows(select(AN.c.judge_id, AN.c.selected, AN.c.full).where(AN.c.clip_id == clip_id))
            if str(r["judge_id"]) in members]
    options = json.loads(mine.get("options") or "[]")
    my_ids = json.loads(mine["selected"] or "[]")
    out = RR.crowd(rows, options, my_ids)
    return {"clip_id": clip_id, **out, "mine": {"selected": my_ids, "hits": mine["hits"], "marks": mine["marks"], "full": bool(mine["full"])},
            "min_n": RR.MIN_CROWD}


# ─── Zdarzenia interfejsu ───────────────────────────────────────────────────


class EventsBody(BaseModel):
    events: List[Dict[str, Any]] = Field(default_factory=list)


@router.post("/bastion/race/events")
async def race_events(body: EventsBody, real: Actor = Depends(base_actor)):
    """Paczka zdarzeń interfejsu (do 50, każde `{kind, clip_id?, at?, data?}`; `kind` z listy `CLIENT_KINDS`, `data` do
    600 znaków). Dostępne bez zgody na udział (analiza ruchu). Zwraca `{accepted, dropped}`; dobowy limit 3000."""
    _need_enabled()
    try:
        rows, dropped = RR.clean_events(body.events, C.now())
    except RR.RaceRuleError as exc:
        raise _rule(exc) from exc
    used = int(await C.database.fetch_val(select(func.count()).select_from(EV).where(
        EV.c.judge_id == real.judge_id, EV.c.source == "app", EV.c.ts >= C.now() - dt.timedelta(hours=24))) or 0)
    room = max(RR.EVENT_DAY_MAX - used, 0)
    if len(rows) > room:
        dropped += len(rows) - room
        rows = rows[:room]
    if rows:
        await C.database.execute_many(EV.insert(), [{"judge_id": real.judge_id, "source": "app", **r} for r in rows])
    return {"accepted": len(rows), "dropped": dropped}


# ─── Admin ──────────────────────────────────────────────────────────────────


def _need_admin(real: Actor) -> None:
    if not real.is_admin:
        raise C.err(403, "ADMIN_ONLY", RR.MSG_ADMIN_ONLY)


async def _admin_ids() -> List[str]:
    ids = {str(r["owner_judge_id"]) for r in await C.rows(select(CONN.c.owner_judge_id).where(
        CONN.c.scope == "personal", CONN.c.owner_judge_id.isnot(None)))}
    ids |= {str(r["judge_id"]) for r in await C.rows(select(EV.c.judge_id).distinct())}
    return sorted(ids)


async def _vl_numbers(ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Przed apką / w apce z dziennika Wideoteki (`CR.numbers`) dla podanych sędziów, jednym zapytaniem na paczkę."""
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for part in _chunks(ids):
        for r in await C.rows(select(VA.c.judge_id, VA.c.source, func.count().label("n"), func.min(VA.c.created_at).label("first"))
                              .where(VA.c.judge_id.in_(part)).group_by(VA.c.judge_id, VA.c.source)):
            groups.setdefault(str(r["judge_id"]), []).append(r)
    return {j: CR.numbers(groups.get(j, [])) for j in ids}


def _data_fields(st: Dict[str, Any], conn_status: Optional[str], nums: Dict[str, Any]) -> Dict[str, Any]:
    """Pola danych osoby w statystykach admina (bez wpływu na wyścig): stan danych, przed apką / w apce, od kiedy liczymy,
    ostatni odczyt liczb."""
    nums = CR.reconcile(nums, st["solved"], st["known"])
    return {"data_status": CR.data_status(conn_status, st["known"]), "before_app": nums["before_app"], "in_app": nums["in_app"],
            "in_app_baza": nums["in_app_baza"], "data_since": MB._iso(nums["data_since"]), "synced_at": st["updated_at"]}


@router.get("/bastion/race/admin/stats")
async def race_admin_stats(response: Response, q: str = Query("", max_length=60), sort: str = Query("last_activity"),
                           offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
                           province: str = Query("", max_length=60), data: str = Query("all", max_length=12),
                           real: Actor = Depends(base_actor)):
    """Statystyki wszystkich sędziów z połączonym kontem Bastionu (niezależnie od zgody na wyścig), tylko administrator.
    `{summary, items:[{judge_id,name,province,photo_url,connection,opted_in,reminders,solved,todo,total,accuracy,stage,
    opens,clip_opens,answers_app,events_7d,events_30d,active_days_30,streak,streak_best,last_activity,last_answer,
    reminders_sent}], offset, limit, next_offset}`. `summary` liczy całą populację połączonych kont (bez `q`, `province`,
    sortu i strony): connected, tracked, asked, opted_in, left, reminders, active_today/7d/30d, answers, correct, accuracy,
    events_30d, solved_sum, total_clips, days_30:[{d,active,answers}], provinces:[{province,connected,opted_in,active_7d,
    solved_since}]. `province` filtruje tylko listę (422 BAD_PROVINCE dla nieznanego). `sort`: last_activity | solved | solved_since (przyrost od dołączenia, bez startu na końcu) | accuracy | events_30d | in_app (przyrost w apce) | name.

    Dane Wideoteki każdej osoby (26.12.2026, niezależnie od wyścigu): `data_status` (ok | pending | auth_required |
    not_connected), `before_app` (rozwiązane przed apką = linia bazowa dziennika), `in_app` (doszło później, także
    w portalu; `in_app_baza` = odpowiedzi złożone w BAZIE), `data_since` (od kiedy liczymy), `synced_at` (ostatni odczyt
    liczb). Przy każdym sorcie osoby `not_connected` idą na koniec. `data`: all (domyślnie) | with_data (znane liczby)
    | no_data (422 BAD_DATA_FILTER dla innych). `summary` dokłada: before_app_sum, in_app_sum, with_data, pending,
    auth_required, not_connected (cała populacja)."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    _need_admin(real)
    try:
        data = CR.data_filter(data)
    except ValueError:
        raise C.err(422, "BAD_DATA_FILTER", CR.MSG_BAD_DATA) from None
    province = province.strip() if isinstance(province, str) else ""
    if province:
        known = {_txt(r["province"]) for r in await C.rows(select(PJ.c.province).distinct())}
        if province not in known:
            raise C.err(422, "BAD_PROVINCE", RR.MSG_BAD_PROVINCE)
    now, today = C.now(), _today()
    ids = await _admin_ids()
    lib_total = await _lib_total()
    route = RR.stages(lib_total)
    conn = {str(r["owner_judge_id"]): r for r in await C.rows(select(CONN.c.owner_judge_id, CONN.c.status, CONN.c.last_validated_at).where(
        CONN.c.scope == "personal", CONN.c.owner_judge_id.isnot(None)))}
    members = {str(r["judge_id"]): r for r in await C.rows(select(M))}
    states = await _states(ids, today)
    numbers = await _vl_numbers(ids)
    per: Dict[str, Dict[str, Any]] = {j: {"kinds": Counter(), "last": None, "first": None, "e7": 0, "e30": 0, "days": set(),
                                          "ev_days": set()} for j in ids}
    since7, since30 = now - dt.timedelta(days=7), now - dt.timedelta(days=30)
    since_days = min(since30, dt.datetime.combine(today - dt.timedelta(days=RR.SUMMARY_DAYS - 1), dt.time.min, tzinfo=RR.WARSAW))
    for part in _chunks(ids):
        for r in await C.rows(select(EV.c.judge_id, EV.c.kind, func.count().label("n"), func.max(EV.c.ts).label("last"),
                           func.min(EV.c.ts).label("first")).where(EV.c.judge_id.in_(part)).group_by(EV.c.judge_id, EV.c.kind)):
            d = per[str(r["judge_id"])]
            d["kinds"][r["kind"]] += int(r["n"])
            last = RR.aware(r["last"])
            if last and (d["last"] is None or last > d["last"]):
                d["last"] = last
            first = RR.aware(r["first"])
            if first and (d["first"] is None or first < d["first"]):
                d["first"] = first
        for r in await C.rows(select(EV.c.judge_id, EV.c.ts, EV.c.kind).where(EV.c.judge_id.in_(part), EV.c.ts >= since_days)):
            ts = RR.aware(r["ts"])
            d = per[str(r["judge_id"])]
            d["ev_days"].add(RR.day_of(ts))
            if ts < since30:
                continue
            d["e30"] += 1
            d["e7"] += 1 if ts >= since7 else 0
            if r["kind"] in RR.ACTIVE_KINDS:
                d["days"].add(RR.day_of(ts))
    answers_last: Dict[str, Any] = {}
    sent: Dict[str, int] = {}
    for part in _chunks(ids):
        for r in await C.rows(select(AN.c.judge_id, func.max(AN.c.answered_at).label("last")).where(
                AN.c.judge_id.in_(part), AN.c.source == "answer").group_by(AN.c.judge_id)):
            answers_last[str(r["judge_id"])] = MB._iso(r["last"])
        for r in await C.rows(select(RM.c.judge_id, func.count().label("n")).where(RM.c.judge_id.in_(part)).group_by(RM.c.judge_id)):
            sent[str(r["judge_id"])] = int(r["n"])
    items = []
    for j in ids:
        st, d, mem = states[j], per[j], members.get(j) or {}
        items.append({
            "judge_id": j, "name": st["name"], "province": st["province"], "photo_url": st["photo_url"],
            "connection": (conn.get(j) or {}).get("status"), "opted_in": bool(mem.get("opted_in")),
            "reminders": bool(mem.get("opted_in") and mem.get("reminders")), "known": st["known"],
            "solved": st["solved"], "todo": st["todo"], "total": st["solved"] + st["todo"], "accuracy": st["accuracy"],
            "stage": RR.stage_for(st["solved"], route),
            "start": _start({**st, "member": members.get(j)}, route),
            "first_seen_at": None if members.get(j, {}).get("joined_at") else MB._iso(d["first"]),
            "opens": d["kinds"]["vl_open"] + d["kinds"]["summary_open"], "clip_opens": d["kinds"]["clip_open"],
            "answers_app": st["rec"]["answered"], "events_7d": d["e7"], "events_30d": d["e30"], "active_days_30": len(d["days"]),
            "streak": st["rec"]["day_streak"]["current"], "streak_best": st["rec"]["day_streak"]["best"],
            "last_activity": MB._iso(d["last"]), "last_answer": answers_last.get(j), "reminders_sent": sent.get(j, 0),
            **_data_fields(st, (conn.get(j) or {}).get("status"), numbers[j])})
    conn_ids = [j for j in ids if j in conn]
    by_id = {i["judge_id"]: i for i in items}
    people = []
    for j in conn_ids:
        st, d, mem, it = states[j], per[j], members.get(j) or {}, by_id[j]
        rows = st["rows"]
        people.append({
            "province": st["province"], "asked": bool(mem.get("asked_at")), "opted_in": bool(mem.get("opted_in")),
            "joined": bool(mem.get("joined_at")), "days": d["ev_days"] | {x for x in (RR.to_day(r.get("day")) for r in rows) if x},
            "answers": len(rows), "correct": sum(1 for r in rows if r.get("full")), "events_30d": d["e30"],
            "answer_days": Counter(x for x in (RR.to_day(r.get("day")) for r in rows) if x),
            "solved_since": (it["start"] or {}).get("solved_since", 0)})
    summary = {**RR.admin_summary(people, today), "tracked": len(ids),
               "reminders": sum(1 for j in conn_ids if (members.get(j) or {}).get("opted_in") and (members.get(j) or {}).get("reminders")),
               "solved_sum": sum(states[j]["solved"] for j in conn_ids), "total_clips": lib_total, **CR.data_summary(items)}
    if province:
        items = [i for i in items if i["province"] == province]
    if q:
        items = [i for i in items if q.lower() in f"{i['name']} {i['judge_id']}".lower()]
    if data != "all":
        items = [i for i in items if CR.matches_data(i, data)]
    keys = {"solved": lambda i: -i["solved"], "accuracy": lambda i: -(i["accuracy"] if i["accuracy"] is not None else -1),
            "events_30d": lambda i: -i["events_30d"],
            "solved_since": lambda i: (i["start"] is None, -(i["start"] or {}).get("solved_since", 0)), "name": lambda i: i["name"].lower(),
            "in_app": lambda i: (-i["in_app"], i["name"].lower())}
    if sort in keys:
        items.sort(key=keys[sort])
    else:
        items.sort(key=lambda i: i["last_activity"] or "", reverse=True)
    items.sort(key=lambda i: i["data_status"] == "not_connected")  # stabilnie: bez połączenia zawsze na końcu
    page = items[offset:offset + limit]
    return {"summary": summary, "items": page, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < len(items) else None}


@router.get("/bastion/race/admin/stats/{judge_id}")
async def race_admin_person(judge_id: str, response: Response, real: Actor = Depends(base_actor)):
    """Szczegóły jednej osoby (tylko administrator): zgoda, postęp, rekordy, odznaki, zdarzenia wg rodzaju, dni z ostatnich
    30, ostatnie 50 zdarzeń, ostatnie 30 odpowiedzi z BAZY i dziennik przypomnień. Dane Wideoteki jak w liście:
    `connection`, `data_status`, `before_app`, `in_app`, `in_app_baza`, `data_since`, `synced_at`."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    _need_admin(real)
    judge_id = str(judge_id)[:20]
    today = _today()
    st = (await _states([judge_id], today))[judge_id]
    lib_total = await _lib_total()
    route = RR.stages(max(lib_total, st["solved"] + st["todo"]))
    mem = await _member(judge_id) or {}
    conn_row = await C.one(select(CONN.c.status).where(CONN.c.scope == "personal", CONN.c.owner_judge_id == judge_id))
    conn_status = (conn_row or {}).get("status")
    nums = (await _vl_numbers([judge_id]))[judge_id]
    kinds = {r["kind"]: int(r["n"]) for r in await C.rows(select(EV.c.kind, func.count().label("n")).where(EV.c.judge_id == judge_id).group_by(EV.c.kind))}
    first_ev = await C.database.fetch_val(select(func.min(EV.c.ts)).where(EV.c.judge_id == judge_id))
    since = C.now() - dt.timedelta(days=30)
    per_day: Counter = Counter()
    for r in await C.rows(select(EV.c.ts).where(EV.c.judge_id == judge_id, EV.c.ts >= since)):
        per_day[RR.day_of(RR.aware(r["ts"])).isoformat()] += 1
    events = [{"ts": MB._iso(r["ts"]), "kind": r["kind"], "clip_id": r["clip_id"], "source": r["source"],
               "payload": json.loads(r["payload"]) if r["payload"] else None}
              for r in await C.rows(select(EV).where(EV.c.judge_id == judge_id).order_by(EV.c.ts.desc(), EV.c.id.desc()).limit(50))]
    answers = [{"clip_id": r["clip_id"], "selected": json.loads(r["selected"] or "[]"), "hits": r["hits"], "marks": r["marks"],
                "full": bool(r["full"]), "source": r["source"], "at": MB._iso(r["answered_at"])}
               for r in await C.rows(select(AN).where(AN.c.judge_id == judge_id).order_by(AN.c.answered_at.desc()).limit(30))]
    reminders = [{"sent_at": MB._iso(r["sent_at"]), "kind": r["kind"], "text": r["text"], "accepted": bool(r["accepted"])}
                 for r in await C.rows(select(RM).where(RM.c.judge_id == judge_id).order_by(RM.c.sent_at.desc()).limit(20))]
    rec = st["rec"]
    return {"judge_id": judge_id, "name": st["name"], "province": st["province"], "photo_url": st["photo_url"],
            "opted_in": bool(mem.get("opted_in")), "reminders": bool(mem.get("opted_in") and mem.get("reminders")),
            "asked_at": MB._iso(mem.get("asked_at")), "opted_at": MB._iso(mem.get("opted_at")),
            "solved": st["solved"], "todo": st["todo"], "accuracy": st["accuracy"], "known": st["known"],
            "start": _start(st, route),
            "first_seen_at": None if st["member"] and st["member"].get("joined_at") else MB._iso(first_ev),
            "stage": RR.stage_for(st["solved"], route), "next_stage": RR.next_stage(st["solved"], route),
            "records": {"day_record": rec["day_record"], "flawless": rec["flawless"], "day_streak": rec["day_streak"],
                        "week": rec["week"], "today": rec["today"], "answered": rec["answered"]},
            "badges": RR.badges(st["solved"], rec, max(lib_total, st["solved"] + st["todo"]), st["accuracy"]),
            "event_kinds": kinds, "days_30": dict(sorted(per_day.items())), "events": events, "answers": answers,
            "reminders_log": reminders, "connection": conn_status, **_data_fields(st, conn_status, nums)}


# ─── Szturchnij wyścigu (11.12.2026, tylko administrator) ───────────────────


def _nudge_rule(exc: NR.NudgeRuleError) -> Exception:
    return C.err(exc.status, exc.code, exc.message)


async def _nudge_people(today: dt.date) -> List[Dict[str, Any]]:
    """Uczestnicy z tym, czego potrzebuje tekst szturchnięcia: etap, seria, sprint (miejsce i brak do podium), dziś."""
    field = await _field(today)
    lib_total = await _lib_total()
    week_rows = _board_rows("week", field, "", lib_total, today)
    third = week_rows[2]["value"] if len(week_rows) >= 3 else None
    day = today
    nudged = {str(r["judge_id"]) for r in await C.rows(select(RM.c.judge_id).where(RM.c.day == day, RM.c.kind == NR.KIND))}
    out: List[Dict[str, Any]] = []
    for j, st in field.items():
        rec = st["rec"]
        route = RR.stages(max(lib_total, st["solved"] + st["todo"]))
        nxt = RR.next_stage(st["solved"], route)
        row = RR.place_of(week_rows, j)
        week = rec["week"]
        out.append({
            "judge_id": j, "name": st["name"], "photo_url": st["photo_url"], "province": st["province"], "known": st["known"],
            "solved": st["solved"], "todo": st["todo"], "total": st["solved"] + st["todo"], "week": week,
            "week_place": row["place"] if row else None, "week_gap": (third - week + 1) if third is not None and week < third else None,
            "streak": rec["day_streak"]["current"], "active_today": rec["today"] > 0,
            "next_missing": nxt["missing"] if nxt else None, "next_label": nxt["label"] if nxt else None,
            "nudged_today": j in nudged,
        })
    out.sort(key=lambda p: (-p["solved"], p["name"]))
    return out


async def _nudge_sent_today(sender: str, today: dt.date) -> Optional[Dict[str, Any]]:
    start = dt.datetime.combine(today, dt.time.min, tzinfo=RR.WARSAW).astimezone(dt.timezone.utc)
    row = await C.one(select(EV).where(EV.c.judge_id == sender, EV.c.kind == NR.SENT_EVENT, EV.c.ts >= start)
                      .order_by(EV.c.ts.desc()).limit(1))
    if not row:
        return None
    data = json.loads(row["payload"]) if row.get("payload") else {}
    return {"at": MB._iso(row["ts"]), **data}


@router.get("/bastion/race/nudge")
async def race_nudge_options(response: Response, tone: str = Query("auto", max_length=12), real: Actor = Depends(base_actor)):
    """Szturchnij wyścigu (tylko administrator): `{tones, groups:[{key,label,count}], people:[{judge_id,name,photo_url,
    province,solved,total,week,full,inactive,nudged_today,preview:{kind,title,body}}], sent_today, last, manual_max}`.
    `preview` = zdanie, które ta osoba dostanie przy wybranym tonie."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    _need_admin(real)
    try:
        NR.check_tone(tone)
    except NR.NudgeRuleError as exc:
        raise _nudge_rule(exc) from exc
    today = _today()
    me = str(real.judge_id)
    people = await _nudge_people(today)
    left = NR.days_left(today)
    group_counts = NR.counts(people, me)
    last = await _nudge_sent_today(me, today)
    return {
        "tones": [{"key": k, "label": NR.TONE_LABELS[k]} for k in NR.TONES],
        "groups": [{"key": g, "label": NR.GROUP_LABELS[g], "count": group_counts.get(g)} for g in NR.GROUPS],
        "people": [{"judge_id": p["judge_id"], "name": p["name"], "photo_url": p["photo_url"], "province": p["province"],
                    "solved": p["solved"], "total": p["total"], "week": p["week"], "full": NR.is_full(p),
                    "inactive": NR.is_inactive(p), "nudged_today": p["nudged_today"], "preview": NR.text_for(p, tone, left)}
                   for p in people if p["judge_id"] != me],
        "sent_today": last is not None, "last": last, "manual_max": NR.MANUAL_MAX,
    }


class RaceNudgeBody(BaseModel):
    group: str = Field(..., max_length=12)
    tone: str = Field("auto", max_length=12)
    ids: List[str] = Field(default_factory=list, max_length=NR.MANUAL_MAX)
    key: Optional[str] = Field(None, max_length=64)


async def _race_push(judge_id: str, text: Dict[str, str]) -> bool:
    try:
        from app.mentor_race_watch import PREFERENCE_KEY
        from app.push.push import send_push_to_judges_report

        report = await send_push_to_judges_report([judge_id], text["title"], text["body"], NR.push_data(),
                                                  app_variant="baza", preference_key=PREFERENCE_KEY)
        return bool((report or {}).get("acceptedJudges"))
    except Exception:  # noqa: BLE001 - push to grzeczność
        logger.warning("wyścig: push szturchnięcia nieudany", exc_info=True)
        return False


@router.post("/bastion/race/nudge")
async def race_nudge_send(body: RaceNudgeBody, response: Response, real: Actor = Depends(base_actor)):
    """Wysyłka (tylko administrator, raz na dobę): każdemu odbiorcy jego zdanie i push. Odbiorca najwyżej jedno
    szturchnięcie wyścigu na dobę. Ten sam `key` drugi raz zwraca pierwszy wynik bez ponownej wysyłki.
    `{sent, pushed, skipped:[{judge_id, reason}], at}`."""
    response.headers["Cache-Control"] = "no-store"
    _need_enabled()
    _need_admin(real)
    today, now, me = _today(), C.now(), str(real.judge_id)
    last = await _nudge_sent_today(me, today)
    if last is not None:
        if body.key and last.get("key") == body.key:
            return {k: last.get(k) for k in ("sent", "pushed", "skipped", "at")}
        raise C.err(429, "NUDGE_DAY_LIMIT", NR.MSG_DAY_LIMIT)
    try:
        tone = NR.check_tone(body.tone)
        people = await _nudge_people(today)
        ids = NR.recipients(people, body.group, body.ids, me)
    except NR.NudgeRuleError as exc:
        raise _nudge_rule(exc) from exc
    by_id = {p["judge_id"]: p for p in people}
    left = NR.days_left(today)
    sent, pushed, skipped = 0, 0, []
    todo: List[tuple] = []
    for j in ids:
        p = by_id[j]
        if p["nudged_today"]:
            skipped.append({"judge_id": j, "reason": "already_today"})
            continue
        todo.append((j, NR.text_for(p, tone, left)))
    result = {"sent": len(todo), "pushed": 0, "skipped": skipped, "at": MB._iso(now)}
    # Ślad wysyłki najpierw: limit dzienny trzyma nawet przy przerwanej wysyłce.
    await record_event(me, NR.SENT_EVENT, None, {"key": body.key, "group": body.group, "tone": tone, **result}, ts=now)
    for j, text in todo:
        ok = await _race_push(j, text)
        pushed += 1 if ok else 0
        sent += 1
        await C.database.execute(RM.insert().values(judge_id=j, sent_at=now, day=today, kind=NR.KIND,
                                                     text=f"{text['title']} | {text['body']}"[:400], todo=by_id[j]["todo"], accepted=bool(ok)))
    result.update(sent=sent, pushed=pushed)
    await C.database.execute(update(EV).where(EV.c.judge_id == me, EV.c.kind == NR.SENT_EVENT, EV.c.ts == now).values(
        payload=json.dumps({"key": body.key, "group": body.group, "tone": tone, **result}, ensure_ascii=False, separators=(",", ":"))))
    return result
