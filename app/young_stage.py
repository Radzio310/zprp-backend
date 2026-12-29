"""
Etap na liście Młodych: `course` (kurs sędziowski) albo `young` (młody sędzia).

Decyzja właściciela z 29.12.2026: badge „Kurs🎓” przestaje być odznaką, a staje
się etapem na liście `young_referees`. Osoba na kursie JEST na liście Młodych
(oceny, zakaz oceniania i obsada traktują ją jak młodego), a awans to zmiana etapu.

ADRESOWANIE BEZ ZMIAN. Wydarzenia, egzaminy, formularze i oferty mają w bazie
zapisane nazwy odznak. Dlatego osobom na kursie doklejamy w odczytach WIRTUALNĄ
odznakę o tej samej nazwie (tak jak od dawna „Młodzi sędziowie okręgowi”):
stare zaproszenia, starsza aplikacja i nowe ekrany liczą tych samych ludzi.

Część bez bazy jest na górze (testy), `app.db` wchodzi dopiero w funkcjach.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

logger = logging.getLogger("app.young_stage")

COURSE = "course"
YOUNG = "young"
STAGES = (COURSE, YOUNG)
#: Nazwa wirtualnej odznaki = nazwa dawnego badge'a (zapisane adresy zostają ważne).
COURSE_BADGE = "Kurs🎓"
RESERVED_MSG = "Kurs sędziowski to teraz etap na liście Młodych sędziów, a nie odznaka."

_ALIASES = {"kurs", "kurs sędziowski", "kurs sedziowski"}


def clean_stage(value: Any, default: str = YOUNG) -> str:
    text = str(value or "").strip().lower()
    return text if text in STAGES else default


def is_course_badge(name: Any) -> bool:
    text = re.sub(r"[^\w ]+", "", str(name or "").lower(), flags=re.UNICODE)
    return " ".join(text.split()) in _ALIASES


def _as_badges(raw: Any) -> Any:
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "ignore")
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return {}
    return raw if raw is not None else {}


def split_badges(raw: Any) -> Tuple[Any, bool]:
    """(odznaki bez kursu, czy kurs był WŁĄCZONY). Kształt (słownik / lista) zostaje."""
    badges = _as_badges(raw)
    if isinstance(badges, Mapping):
        rest = {k: v for k, v in badges.items() if not is_course_badge(k)}
        return rest, any(is_course_badge(k) and v for k, v in badges.items())
    if isinstance(badges, (list, tuple)):
        rest_list = [b for b in badges if not is_course_badge(b)]
        return rest_list, len(rest_list) != len(badges)
    return badges, False


def with_course(raw: Any, on: bool) -> Any:
    """Odznaki z doklejoną wirtualną „Kurs🎓” (do odczytu, nigdy do zapisu)."""
    if not on:
        return raw
    badges = _as_badges(raw)
    if isinstance(badges, Mapping):
        return {**badges, COURSE_BADGE: True}
    return list(dict.fromkeys([*(badges or []), COURSE_BADGE]))


# ── baza ────────────────────────────────────────────────────────────────────


async def stages_by_judge(ids: Optional[Iterable[str]] = None) -> Dict[str, str]:
    """{numer sędziego: etap} dla aktywnych z listy Młodych."""
    from sqlalchemy import select

    from app.db import database, young_referees as T

    query = select(T.c.base_judge_id, T.c.stage).where(T.c.is_active.is_(True)).where(T.c.base_judge_id.isnot(None))
    if ids is not None:
        wanted = [str(i) for i in ids if str(i or "").strip()]
        if not wanted:
            return {}
        query = query.where(T.c.base_judge_id.in_(wanted))
    out: Dict[str, str] = {}
    for row in await database.fetch_all(query):
        jid = str(row["base_judge_id"] or "").strip()
        if jid:
            out[jid] = clean_stage(row["stage"])
    return out


async def course_ids(ids: Optional[Iterable[str]] = None) -> Set[str]:
    return {jid for jid, stage in (await stages_by_judge(ids)).items() if stage == COURSE}


async def put_on_course(judge_id: str, full_name: str, province: str) -> None:
    """Osoba na liście Młodych z etapem `course` (dopisuje albo przestawia etap)."""
    from sqlalchemy import func, select

    from app.db import database, young_referees as T

    row = await database.fetch_one(
        select(T.c.id, T.c.stage).where(T.c.base_judge_id == judge_id).order_by(T.c.is_active.desc(), T.c.id.asc())
    )
    if row is None:
        # Wpis bez numeru, ale z tym samym nazwiskiem w okręgu: to ta sama osoba.
        row = await database.fetch_one(
            select(T.c.id, T.c.stage)
            .where(T.c.province == province.strip().upper())
            .where(func.lower(T.c.full_name) == full_name.strip().lower())
            .where(T.c.base_judge_id.is_(None))
        )
    if row is None:
        await database.execute(T.insert().values(
            full_name=full_name, base_judge_id=judge_id, province=province.strip().upper(),
            is_active=True, stage=COURSE, stage_at=func.now(),
        ))
        return
    await database.execute(T.update().where(T.c.id == row["id"]).values(
        base_judge_id=judge_id, is_active=True, stage=COURSE, stage_at=func.now()))


async def absorb(badges: Any, *, judge_id: str, full_name: str, province: str) -> Any:
    """Zapis odznak ze starszej aplikacji: „Kurs🎓” zamienia się w etap, reszta zostaje."""
    rest, on = split_badges(badges)
    if on:
        await put_on_course(judge_id, full_name, province)
    return rest


async def convert_badges() -> List[str]:
    """Start serwera: badge „Kurs🎓” -> etap. Powtarzalne - drugi przebieg nic nie znajduje."""
    from app.db import badges as B, database, province_judges as J

    moved: List[str] = []
    async with database.transaction():
        for row in await database.fetch_all(J.select()):
            raw = _as_badges(row["badges"])
            names = list(raw) if isinstance(raw, (Mapping, list, tuple)) else []
            if not any(is_course_badge(n) for n in names):
                continue
            rest = await absorb(raw, judge_id=str(row["judge_id"]), full_name=row["full_name"], province=row["province"])
            await database.execute(J.update().where(J.c.judge_id == row["judge_id"]).values(badges=rest))
            moved.append(str(row["judge_id"]))
        for row in await database.fetch_all(B.select()):
            if is_course_badge(row["name"]):
                logger.info("Badge %r -> etap kursu (definicja: %s)", row["name"], row["meta_json"])
                await database.execute(B.delete().where(B.c.id == row["id"]))
    if moved:
        logger.info("Kurs sędziowski: %s osób przeniesionych z badge'a na etap", len(moved))
    return moved
