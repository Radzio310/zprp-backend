"""Klipoteka: powiadomienie o nowym klipie do oceny (09.12.2026, decyzja właściciela).

Co `BASTION_KLIP_WATCH_SECONDS` (domyślnie 30 min) serwer czyta sekcję „Moja kolej” Klipoteki każdego OSOBISTEGO
połączenia z sesją (`ready`). Klip, który właśnie trafił do mojej kolejki (teraz `todo`, w ostatnim znanym stanie
`mentor_klip_status` nie), daje JEDEN push (kilka naraz - jeden zbiorczy). Stuknięcie otwiera klip w szczegółach
meczu w aplikacji (`type=handball_bastion`, `target=klip`, `gameCode`, `clipId`).

Pierwszy odczyt osoby (bez żadnego znanego stanu) tylko zapamiętuje stan - bez pusha o klipach, które już czekały.
Awaria connectora albo odmowa portalu nic nie zmienia (to nie dowód, że klip zniknął).
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any, Dict, List

from sqlalchemy import select

logger = logging.getLogger("app.mentor_klip_watch")

WATCH_S = 30 * 60
FIRST_RUN_S = 900
STAGGER_S = 4.0
PREFERENCE_KEY = "handballBastion"


def watch_interval() -> float:
    try:
        return float(os.environ.get("BASTION_KLIP_WATCH_SECONDS", WATCH_S))
    except ValueError:
        return float(WATCH_S)


def push_data(items: List[Dict[str, Any]]) -> Dict[str, str]:
    """Ładunek push (FCM: same napisy). Jeden klip - prosto do klipu; kilka - do meczu pierwszego z nich."""
    first = items[0]
    data = {
        "type": "handball_bastion", "kind": "handball_bastion", "target": "klip",
        "gameCode": str(first.get("game_code") or ""), "date": str(first.get("date") or ""),
        # Jedno powiadomienie źródła „Klipoteka” (bez pary: klip należy do osoby); `inbox` otwiera przestrzeń powiadomień.
        "tag": "mentor-inbox-klipoteka-all", "notificationTag": "mentor-inbox-klipoteka-all", "inbox": "klipoteka",
    }
    if len(items) == 1:
        data["clipId"] = str(first.get("clip_id"))
    return {k: v for k, v in data.items() if v}


async def notify(judge_id: str, items: List[Dict[str, Any]]) -> None:
    try:
        from app import mentor_klip_rules as KR
        from app.push.push import send_push_to_judges_report

        title, body = KR.push_text(items)
        await send_push_to_judges_report([judge_id], title, body, push_data(items), app_variant="baza",
                                         preference_key=PREFERENCE_KEY)
    except Exception:  # noqa: BLE001 - push to grzeczność
        logger.warning("klipoteka: push o nowym klipie nieudany", exc_info=True)


async def watch_judge(client: Any, judge_id: str) -> int:
    """Jedna osoba: odczyt „Mojej kolei”, porównanie ze znanym stanem, zapis stanu i push. Zwraca liczbę nowych."""
    from app import mentor_klip as MK
    from app import mentor_klip_rules as KR
    from app.db import database, mentor_klip_status as KS

    known = {int(r["clip_id"]): r["my_status"] for r in await database.fetch_all(
        select(KS.c.clip_id, KS.c.my_status).where(KS.c.judge_id == judge_id))}
    reply = await client.cl_list("personal", judge_id, KR.list_query("my_action", None, "", 0, 50, [], [], [], []))
    if reply.status != 200:
        return 0
    items = KR.list_view(reply.body)["items"]
    fresh = KR.fresh_turns(items, known)
    await MK._remember(judge_id, [r for r in items if r.get("review_state")], full_section=False)
    if len(items) < 50:
        await MK._settle_todo(judge_id, [r["clip_id"] for r in items])
    if fresh and known:
        await notify(judge_id, fresh)
    return len(fresh) if known else 0


async def watch_once() -> int:
    from app import mentor_bastion_client as CL
    from app import mentor_bastion_rules as BR
    from app.db import database, mentor_bastion_connections as CONN

    flags = BR.load_flags()
    if not flags.enabled or not flags.configured or not flags.scope_on("personal"):
        return 0
    try:
        client = CL.get_client()
    except CL.ConnectorUnavailable:
        return 0
    rows = await database.fetch_all(select(CONN).where(CONN.c.scope == "personal", CONN.c.status == "ready"))
    total = 0
    for raw in rows:
        owner = str(dict(raw).get("owner_judge_id") or "")
        if not owner:
            continue
        try:
            total += await watch_judge(client, owner)
        except CL.ConnectorUnavailable:
            logger.info("klipoteka: connector niedostępny, przebieg przerwany")
            break
        except Exception:  # noqa: BLE001
            logger.warning("klipoteka: odczyt kolejki %s nieudany", owner, exc_info=True)
        await asyncio.sleep(STAGGER_S)
    return total


async def run_klip_watch() -> None:
    """Pętla w tle (start z main.py). `BASTION_KLIP_WATCH_SECONDS=0` wyłącza."""
    interval = watch_interval()
    if interval <= 0:
        return
    await asyncio.sleep(FIRST_RUN_S)
    while True:
        try:
            n = await watch_once()
            if n:
                logger.info("klipoteka: %s nowych klipów do oceny", n)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.warning("klipoteka: przebieg nieudany", exc_info=True)
        await asyncio.sleep(interval)
