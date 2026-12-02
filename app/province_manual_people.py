"""
Kartoteka osób dodanych ręcznie, bez numeru ZPRP - warstwa HTTP.

Reguła (tryby podatku, klucz `mp:<id>`) siedzi w liściu `manual_people_rules`.
Osoba z kartoteki wchodzi do ręcznych meczów i turniejów
(`province_manual_charges`) jak sędzia z listy okręgu, a przez nie do wszystkich
wyjść rozliczeń: zestawienia, przejazdów, PDF-ów, podziału, pliku księgowej
i rejestru dokumentów.

Kasowanie: osoba bez pozycji znika, osoba z pozycjami jest ARCHIWIZOWANA
(znika z wyboru, jej rozliczenia zostają). Archiwum można cofnąć (`archived: false`).

Zapis przechodzi przez tę samą bramkę co panel klubów (VIP z uprawnieniem
„Rozliczenia") - patrz `province_panel_guard`.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import and_, delete, insert, select, update

from app import manual_charge_rules as M
from app import manual_people_rules as MP
from app.province_panel_access import PANEL_SETTLEMENTS
from app.province_panel_guard import panel_read_gate

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/province/manual-people",
    tags=["province_manual_people"],
    # Kartoteka to dane prywatnych osób (nazwisko, miasto, notatka), więc także
    # odczyt wymaga zalogowania i dostępu do Rozliczeń, nie tylko zapis.
    dependencies=[Depends(panel_read_gate(PANEL_SETTLEMENTS, "Kartoteka osób ręcznych"))],
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _s(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _require(province: str) -> str:
    from app.province_settlements import require_province

    return require_province(province)


class PersonIn(BaseModel):
    province: str
    name: str = ""
    home_city: Optional[str] = None
    note: Optional[str] = None
    #: "judge" (domyślnie) | "gross" | "net" - patrz `manual_people_rules`.
    tax_mode: Optional[str] = None
    #: Tylko zmiana (PUT): true = do archiwum, false = przywróć.
    archived: Optional[bool] = None
    user: Optional[str] = None


def _usage(records: list[dict]) -> dict[str, int]:
    """Ile pozycji (meczów i turniejów) ma każda osoba z kartoteki."""
    out: dict[str, int] = {}
    for record in records:
        for judge_id in {_s(item.get("judge_id")) for item in M.officials_of(record)}:
            if MP.is_person_id(judge_id):
                out[judge_id] = out.get(judge_id, 0) + 1
    return out


def person_json(row: dict, used: int = 0) -> dict:
    def iso(value: Any) -> Optional[str]:
        return value.isoformat() if hasattr(value, "isoformat") else (value or None)

    mode = MP.clean_tax_mode(row.get("tax_mode")) or MP.TAX_JUDGE
    return {
        "id": int(row["id"]),
        "judge_id": MP.person_id(row["id"]),
        "manual_person": True,
        "name": _s(row.get("name")),
        "home_city": _s(row.get("home_city")),
        "note": _s(row.get("note")),
        "tax_mode": mode,
        "tax_mode_label": MP.tax_mode_label(mode),
        "archived": bool(row.get("archived")),
        "items_count": used,
        "created_by": _s(row.get("created_by")) or None,
        "created_at": iso(row.get("created_at")),
        "updated_by": _s(row.get("updated_by")) or None,
        "updated_at": iso(row.get("updated_at")),
    }


async def _usage_of(key: str) -> dict[str, int]:
    from app.province_manual_charges import _records

    return _usage(await _records(key))


async def _duplicate(key: str, name: str, *, ignore: Optional[int] = None) -> bool:
    from app.province_manual_charges import people_of

    wanted = name.casefold()
    for row in (await people_of(key, include_archived=False)).values():
        if ignore is not None and int(row["id"]) == ignore:
            continue
        if _s(row["name"]).casefold() == wanted:
            return True
    return False


@router.get("", summary="Kartoteka osób ręcznych okręgu")
async def list_people(
    province: str = Query(...),
    include_archived: bool = Query(True, description="Dołącz osoby z archiwum (pole `archived`)"),
):
    from app.province_manual_charges import people_of

    key = _require(province)
    used = await _usage_of(key)
    rows = (await people_of(key, include_archived=include_archived)).values()
    return {"province": key, "items": [person_json(row, used.get(row["judge_id"], 0)) for row in rows]}


@router.post("", summary="Dodaj osobę do kartoteki")
async def create_person(payload: PersonIn):
    from app.db import database, province_manual_people as P

    key = _require(payload.province)
    clean, problems = MP.clean_person(payload.model_dump() if hasattr(payload, "model_dump") else payload.dict())
    if not problems and await _duplicate(key, clean["name"]):
        problems.append(f"{clean['name']} jest już w kartotece.")
    if problems:
        raise HTTPException(400, " ".join(problems))
    now = _now()
    new_id = await database.execute(
        insert(P).values(
            province=key,
            created_by=_s(payload.user) or None,
            created_at=now,
            updated_by=_s(payload.user) or None,
            updated_at=now,
            archived=False,
            **clean,
        )
    )
    return {"success": True, **person_json({"id": new_id, "archived": False, **clean, "created_at": now, "updated_at": now})}


@router.put("/{person_id}", summary="Popraw osobę (także archiwizacja i przywrócenie)")
async def update_person(person_id: int, payload: PersonIn):
    from app.db import database, province_manual_people as P
    from app.province_manual_charges import people_of

    key = _require(payload.province)
    current = (await people_of(key)).get(MP.person_id(person_id))
    if current is None:
        raise HTTPException(404, "Nie ma takiej osoby w kartotece")
    clean, problems = MP.clean_person(payload.model_dump() if hasattr(payload, "model_dump") else payload.dict())
    archived = bool(current["archived"]) if payload.archived is None else bool(payload.archived)
    if not problems and not archived and await _duplicate(key, clean["name"], ignore=person_id):
        problems.append(f"{clean['name']} jest już w kartotece.")
    if problems:
        raise HTTPException(400, " ".join(problems))
    await database.execute(
        update(P)
        .where(and_(P.c.id == person_id, P.c.province == current["province"]))
        .values(updated_by=_s(payload.user) or None, updated_at=_now(), archived=archived, **clean)
    )
    used = (await _usage_of(key)).get(MP.person_id(person_id), 0)
    return {"success": True, **person_json({**current, **clean, "archived": archived}, used)}


@router.delete("/{person_id}", summary="Usuń osobę (z pozycjami: archiwizuj)")
async def delete_person(person_id: int, province: str = Query(...)):
    from app.db import database, province_manual_people as P
    from app.province_manual_charges import people_of

    key = _require(province)
    current = (await people_of(key)).get(MP.person_id(person_id))
    if current is None:
        raise HTTPException(404, "Nie ma takiej osoby w kartotece")
    used = (await _usage_of(key)).get(MP.person_id(person_id), 0)
    where = and_(P.c.id == person_id, P.c.province == current["province"])
    if used:
        await database.execute(update(P).where(where).values(archived=True, updated_at=_now()))
        return {"success": True, "archived": True, "deleted": False, "items_count": used}
    await database.execute(delete(P).where(where))
    return {"success": True, "archived": False, "deleted": True, "items_count": 0}
