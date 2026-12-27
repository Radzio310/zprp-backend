"""Wyścig po wiedzę: automatyczne przypomnienia (10.12.2026, decyzja właściciela).

Co `BASTION_RACE_REMIND_SECONDS` (domyślnie 20 min) pętla przegląda uczestników z włączonymi przypomnieniami i wysyła
push osobie, której wolno (reguły: `mentor_race_rules.pick_reminder`): okno 16-20 czasu polskiego, nie w dniu aktywności,
najwyżej 3 na tydzień ISO, co najmniej 1 dzień przerwy, tylko gdy coś czeka; nie w dniu zamrożonym (wszystko
rozwiązane), a seria i aktywność liczą też klipy rozwiązane w portalu. Każda wysyłka trafia do dziennika
`mentor_race_reminders` (limity i wykrywanie nowych klipów). Nic tu nie woła Bastionu.
Push: `type=handball_bastion`, `target=race|wideoteka`, osobny klucz preferencji `handballBastionRace`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import os
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

logger = logging.getLogger("app.mentor_race_watch")

REMIND_S = 20 * 60
FIRST_RUN_S = 600
STAGGER_S = 0.5
PREFERENCE_KEY = "handballBastionRace"


def interval() -> float:
    try:
        return float(os.environ.get("BASTION_RACE_REMIND_SECONDS", REMIND_S))
    except ValueError:
        return float(REMIND_S)


async def _send(judge_id: str, reminder: Dict[str, Any]) -> bool:
    try:
        from app import mentor_race_rules as RR
        from app.push.push import send_push_to_judges_report

        report = await send_push_to_judges_report([judge_id], reminder["title"], reminder["body"], RR.push_data(reminder),
                                                  app_variant="baza", preference_key=PREFERENCE_KEY)
        return bool((report or {}).get("acceptedJudges"))
    except Exception:  # noqa: BLE001 - push to grzeczność
        logger.warning("wyścig: push przypomnienia nieudany", exc_info=True)
        return False


async def remind_once(now: Optional[dt.datetime] = None, send=None) -> List[Dict[str, Any]]:
    """Jeden przebieg. Zwraca wysłane przypomnienia `[{judge_id, kind, title, body}]`. `send` podmienia wysyłkę w testach."""
    from app import mentor_race as RC
    from app import mentor_race_rules as RR
    from app import mentor_panel_core as C
    from app.db import mentor_race_events as EV, mentor_race_members as M, mentor_race_reminders as RM

    now = now or C.now()
    local = now.astimezone(RR.WARSAW)
    if not RR.REMIND_FROM_HOUR <= local.hour < RR.REMIND_TO_HOUR:
        return []
    today = local.date()
    week_start, _ = RR.week_bounds(today)
    members = await C.rows(select(M.c.judge_id, M.c.summary_seen).where(M.c.opted_in.is_(True), M.c.reminders.is_(True)))
    if not members:
        return []
    field = await RC._field(today)
    lib_total = await RC._lib_total()
    week_rows = RC._board_rows("week", field, "", lib_total, today)
    third = next((r["value"] for r in week_rows if r["place"] == 3), None)
    if third is None and len(week_rows) >= 3:
        third = week_rows[2]["value"]
    prev_start = week_start - dt.timedelta(days=7)
    prev_board = RR.order_rows([{"judge_id": k, "name": v["name"], "value": RR.week_counts(v["rows"], prev_start), "accuracy": v["accuracy"]}
                                for k, v in field.items() if RR.week_counts(v["rows"], prev_start) > 0]) if today.weekday() == 0 else []
    day_start = dt.datetime.combine(today, dt.time.min, tzinfo=RR.WARSAW).astimezone(dt.timezone.utc)
    sent: List[Dict[str, Any]] = []
    for m in members:
        j = str(m["judge_id"])
        st = field.get(j)
        if not st:
            continue
        try:
            logs = await C.rows(select(RM.c.day, RM.c.todo).where(RM.c.judge_id == j).order_by(RM.c.sent_at.desc()).limit(10))
            days = [RR.to_day(r["day"]) for r in logs]
            active = int(await C.database.fetch_val(select(func.count()).select_from(EV).where(
                EV.c.judge_id == j, EV.c.ts >= day_start, EV.c.kind.in_(RR.ACTIVE_KINDS))) or 0) > 0
            route = RR.stages(max(lib_total, st["solved"] + st["todo"]))
            nxt = RR.next_stage(st["solved"], route)
            week_gap = None
            if third is not None and st["rec"]["week"] < third:
                week_gap = third - st["rec"]["week"]
            wk = None
            seen = RR.to_day(m.get("summary_seen"))
            if today.weekday() == 0 and (seen is None or seen < prev_start):
                tot = RR.week_totals(st["rows"], prev_start)
                row = RR.place_of(prev_board, j)
                wk = {**tot, "place": row["place"] if row else None}
            # Moja seria jak na ekranie głównym (27.12.2026): klipy rozwiązane gdziekolwiek (też w portalu) i dni
            # zamrożone („wszystko rozwiązane”). Rozwiązanie dziś poza BAZĄ też liczy się jako aktywność.
            my = await RC._my_days(j, st, today)
            ctx = {
                "now": now, "judge_id": j, "solved": st["solved"], "todo": st["todo"],
                "prev_todo": logs[0]["todo"] if logs else None, "active_today": active or my["today"] > 0,
                "today_frozen": my["today_frozen"],
                "streak_current": my["cal"]["current"],
                "next_missing": nxt["missing"] if nxt else None, "next_label": nxt["label"] if nxt else None,
                "week_gap": week_gap, "sent_this_week": sum(1 for d in days if d and d >= week_start),
                "last_sent_day": max((d for d in days if d), default=None), "sent_today": today in days,
                "week_summary": wk,
            }
            pick = RR.pick_reminder(ctx)
            if not pick:
                continue
            ok = await (send or _send)(j, pick)
            await C.database.execute(RM.insert().values(judge_id=j, sent_at=now, day=today, kind=pick["kind"],
                                                         text=f"{pick['title']} | {pick['body']}"[:400], todo=st["todo"], accepted=bool(ok)))
            sent.append({"judge_id": j, **pick})
        except Exception:  # noqa: BLE001
            logger.warning("wyścig: przypomnienie dla %s nieudane", j, exc_info=True)
        await asyncio.sleep(0 if send else STAGGER_S)
    return sent


async def run_race_reminders() -> None:
    """Pętla w tle (start z main.py). `BASTION_RACE_REMIND_SECONDS=0` wyłącza."""
    wait = interval()
    if wait <= 0:
        return
    await asyncio.sleep(FIRST_RUN_S)
    while True:
        try:
            sent = await remind_once()
            if sent:
                logger.info("wyścig: wysłano %s przypomnień", len(sent))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.warning("wyścig: przebieg przypomnień nieudany", exc_info=True)
        await asyncio.sleep(wait)
