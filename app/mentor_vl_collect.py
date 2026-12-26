"""Zbieracz liczb Wideoteki w tle (26.12.2026, za flagą `BASTION_ENABLED`). Reguły: `app/mentor_vl_collect_rules.py`.

Co `BASTION_VL_COLLECT_SECONDS` (domyślnie 10 min) jeden przebieg czyta zakładkę „Rozwiązane” Wideoteki osobistym
połączeniem kolejnych osób, których liczb nie znamy albo których pełny odczyt jest starszy niż 6 h - najwyżej
`BASTION_VL_COLLECT_BATCH` (12) osób, kilka sekund odstępu. Udany odczyt robi dokładnie to, co podsumowanie Wideoteki
(`mentor_vl.store_summary`: dziennik `mentor_vl_activity` + liczby `mentor_vl_user_stats`), ale bez zdarzeń wyścigu:
odczyt w tle nie jest aktywnością osoby i nie zmienia zasad wyścigu. Wygasła sesja = werdykt jak w `mentor_vl._call`
(stan `reauth_required`, push „Bastion się rozłączył” przy przejściu z `ready`) i osoba wypada z kolejki do odnowy.
Limit portalu przerywa przebieg i wydłuża przerwę; niedostępny connector przerywa przebieg bez zmian stanu.
Kilka instancji: jeden przebieg naraz dzięki advisory lockowi Postgresa (jak `app/zprp_comment_resync.py`).

Linia bazowa założona przez zbieracz (osoba nigdy nie otworzyła Wideoteki w BAZIE) to także „przed apką”: liczba
rozwiązanych w chwili, gdy BAZA pierwszy raz zobaczyła liczby tej osoby.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections import Counter
from typing import Any, Awaitable, Callable, Dict, List, Optional

from sqlalchemy import select, text

from app import mentor_bastion as MB
from app import mentor_bastion_client as CL
from app import mentor_bastion_rules as BR
from app import mentor_panel_core as C
from app import mentor_vl_collect_rules as CR
from app.db import mentor_bastion_connections, mentor_vl_user_stats

logger = logging.getLogger("app.mentor_vl_collect")
CONN = mentor_bastion_connections
VS = mentor_vl_user_stats


class _State:
    """Pamięć między przebiegami w tej instancji: przerwy osób po nieudanych odczytach i seria limitów portalu."""

    def __init__(self) -> None:
        self.cooldown: Dict[str, dt.datetime] = {}
        self.fails: Counter = Counter()
        self.rate_streak = 0


STATE = _State()


def _chunks(ids: List[str], size: int = 400):
    for i in range(0, len(ids), size):
        yield ids[i:i + size]


async def candidates() -> List[Dict[str, Any]]:
    """Osoby z żywym połączeniem osobistym i chwila ich ostatniego pełnego odczytu."""
    conns = await C.rows(select(CONN.c.owner_judge_id, CONN.c.status).where(
        CONN.c.scope == "personal", CONN.c.owner_judge_id.isnot(None), CONN.c.status.in_(CR.COLLECT_STATES)))
    status = {str(r["owner_judge_id"]): r["status"] for r in conns}
    ids = sorted(status)
    synced: Dict[str, Any] = {}
    for part in _chunks(ids):
        for r in await C.rows(select(VS.c.judge_id, VS.c.activity_synced_at).where(VS.c.judge_id.in_(part))):
            synced[str(r["judge_id"])] = r["activity_synced_at"]
    return [{"judge_id": j, "status": status[j], "has_stats": j in synced, "synced_at": synced.get(j)} for j in ids]


async def collect_person(client: CL.ConnectorClient, judge_id: str) -> str:
    """Odczyt jednej osoby -> wynik z `CR.OUTCOMES`. `ConnectorUnavailable` leci wyżej (przerywa przebieg)."""
    from app import mentor_vl as VL

    reply = await client.vl_list("personal", judge_id, {"tab": "solved"})
    outcome = CR.classify(reply.status, reply.body)
    if outcome == "ok":
        await MB.apply_verdict("personal", judge_id, BR.PlaybackVerdict("ok", "OK"))
        _, _, stored = await VL.store_summary(judge_id, reply.body)
        return "ok" if stored else "error"
    if outcome == "auth_required":
        await MB.apply_verdict("personal", judge_id, BR.PlaybackVerdict("auth_required", "BASTION_AUTH_REQUIRED"))
    return outcome


async def sweep(*, now: Optional[dt.datetime] = None, client: Optional[CL.ConnectorClient] = None,
                cfg: Optional[CR.Config] = None, sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
                state: Optional[_State] = None) -> Dict[str, Any]:
    """Jeden przebieg (bez locka - to robi `collect_once`). Zwraca `{due, done, outcomes, stopped}`."""
    cfg = cfg or CR.load_config()
    state = state or STATE
    now = now or C.now()
    report: Dict[str, Any] = {"due": 0, "done": 0, "outcomes": {}, "stopped": None}
    due = CR.pick_due(await candidates(), now, cfg, state.cooldown)
    report["due"] = len(due)
    if not due:
        return report
    if client is None:
        try:
            client = CL.get_client()
        except CL.ConnectorUnavailable:
            report["stopped"] = "connector"
            return report
    outcomes: Counter = Counter()
    errors_in_row = 0
    for i, judge in enumerate(due):
        if i:
            await sleep(cfg.stagger_s)
        try:
            outcome = await collect_person(client, judge)
        except CL.ConnectorUnavailable:
            report["stopped"] = "connector"
            break
        except Exception:  # noqa: BLE001 - jedna osoba nie może zatrzymać pętli
            logger.warning("wideoteka-zbieracz: odczyt %s nieudany", judge, exc_info=True)
            outcome = "error"
        outcomes[outcome] += 1
        if outcome == "ok":
            report["done"] += 1
            state.fails.pop(judge, None)
            state.cooldown.pop(judge, None)
        elif outcome not in ("rate_limited", "unavailable"):
            state.fails[judge] += 1
            pause = CR.person_cooldown(outcome, state.fails[judge])
            if pause:
                state.cooldown[judge] = now + dt.timedelta(seconds=pause)
        errors_in_row = errors_in_row + 1 if outcome == "error" else 0
        stop = CR.stops_sweep(outcome, errors_in_row)
        if stop:
            report["stopped"] = stop
            break
    report["outcomes"] = dict(outcomes)
    return report


async def collect_once(**kw: Any) -> Dict[str, Any]:
    """Przebieg za flagami Bastionu i pod advisory lockiem (inna instancja w trakcie = `stopped: locked`)."""
    flags = BR.load_flags()
    if not flags.enabled or not flags.configured or not flags.scope_on("personal"):
        return {"due": 0, "done": 0, "outcomes": {}, "stopped": "disabled"}
    from app.db import DATABASE_URL

    if not str(DATABASE_URL).startswith("postgres"):
        return await sweep(**kw)
    async with C.database.connection() as conn:
        got = await conn.fetch_val(text("SELECT pg_try_advisory_lock(:k)").bindparams(k=CR.LOCK_ID))
        if not got:
            return {"due": 0, "done": 0, "outcomes": {}, "stopped": "locked"}
        try:
            return await sweep(**kw)
        finally:
            try:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)").bindparams(k=CR.LOCK_ID))
            except Exception:  # noqa: BLE001 - lock i tak zwolni się z zamknięciem połączenia
                pass


async def run_vl_collector() -> None:
    """Pętla w tle (start z main.py). `BASTION_VL_COLLECT_SECONDS=0` wyłącza."""
    cfg = CR.load_config()
    if cfg.interval_s <= 0:
        return
    await asyncio.sleep(CR.FIRST_RUN_S)
    while True:
        delay = cfg.interval_s
        try:
            report = await collect_once(cfg=cfg)
            if report.get("stopped") == "rate_limited":
                STATE.rate_streak += 1
            elif report.get("stopped") not in ("locked", "disabled"):
                STATE.rate_streak = 0
            delay = CR.next_delay(cfg, report.get("stopped"), STATE.rate_streak)
            if report.get("due") or report.get("stopped") not in (None, "disabled", "locked"):
                logger.info("wideoteka-zbieracz: do odczytu %s, odczytano %s, wyniki %s, przerwa: %s, następny za %.0f s",
                            report.get("due"), report.get("done"), report.get("outcomes"), report.get("stopped"), delay)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.warning("wideoteka-zbieracz: przebieg nieudany", exc_info=True)
        await asyncio.sleep(delay)
