# app/province_judges.py
from datetime import datetime, timezone
import logging
import traceback
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select, func
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.db import database, province_judges, province_settlement_judges
from app.deps import get_jwt_payload
from app.province_judge_status import inactive_by_judge
from app.province_panel_access import PANEL_PROVINCE_JUDGES
from app.province_panel_guard import ensure_panel_write
from app.settlement_province import display, spellings
from app.young_stage import absorb
from app.schemas import (
    CreateProvinceJudgeRequest,
    UpdateProvinceJudgeRequest,
    ProvinceJudgeItem,
    ListProvinceJudgesResponse,
)

logger = logging.getLogger(__name__)

async def _refresh_assignment_board(request: Request):
    """
    Po każdym zapisie w rejestrze sędziów gotowy stan Obsady 2.0 idzie do
    przebudowy (`assignment_board_cache`). Kod po `yield` biegnie po obsłudze
    trasy; odczyty niczego nie unieważniają.
    """
    yield
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        from app.assignment_board_cache import bump_all

        bump_all()


router = APIRouter(
    prefix="/province_judges",
    tags=["ProvinceJudges"],
    dependencies=[Depends(_refresh_assignment_board)],
)


def _norm_province(p: str) -> str:
    return (p or "").strip().upper()


def _badges_or_default(badges: Any | None) -> Any:
    return badges if badges is not None else {}


def _photo_or_none(photo_url: Any | None) -> str | None:
    # ✅ pusty string traktujemy jako "nie przesłano" (None) dla UPSERT/COALESCE
    s = (photo_url or "").strip()
    return s if s else None


def _row_to_item(row, inactive: dict | None = None) -> ProvinceJudgeItem:
    d = dict(row)
    if inactive is not None:
        from app.province_judge_status import is_inactive_in

        d["inactive"] = is_inactive_in(inactive, d.get("judge_id"), d.get("province"))
    if d.get("photo_url") is None:
        d["photo_url"] = ""
    if d.get("badges") is None:
        d["badges"] = {}
    return ProvinceJudgeItem(**d)


async def _require_write(payload: dict, province: str, action: str) -> None:
    await ensure_panel_write(
        payload,
        province=province,
        panel=PANEL_PROVINCE_JUDGES,
        action=action,
    )


async def _existing(judge_id: str):
    return await database.fetch_one(
        select(province_judges).where(province_judges.c.judge_id == judge_id)
    )


async def _backfill_settlement_judges(province: str) -> None:
    """Dopisuje brakujące osoby z pełnej listy ZPRP do katalogu badge'y.

    Konflikt oznacza, że rekord jest już zarządzany w panelu — wtedy nie
    dotykamy badge'y, zdjęcia ani ręcznie poprawionego nazwiska.
    """
    rows = await database.fetch_all(
        select(
            province_settlement_judges.c.judge_id,
            province_settlement_judges.c.full_name,
        ).where(province_settlement_judges.c.province.in_(spellings(province)))
    )
    candidates: dict[str, str] = {}
    for row in rows:
        judge_id = str(row["judge_id"] or "").strip()
        full_name = str(row["full_name"] or "").strip()
        if judge_id and full_name:
            candidates.setdefault(judge_id, full_name)
    if not candidates:
        return
    # Najpierw JEDNO pytanie, kogo w katalogu brakuje. Wcześniej każdy odczyt
    # listy wysyłał osobny INSERT dla każdej osoby z rozliczenia (setki rund do
    # bazy przy każdym otwarciu wyboru sędziego), choć prawie zawsze wszyscy
    # już tam byli. Teraz w zwykłym dniu nie leci żaden zapis.
    known = {
        str(r["judge_id"] or "").strip()
        for r in await database.fetch_all(
            select(province_judges.c.judge_id).where(
                province_judges.c.judge_id.in_(list(candidates))
            )
        )
    }
    missing = [(jid, name) for jid, name in candidates.items() if jid not in known]
    if not missing:
        return
    now = datetime.now(timezone.utc)
    province_name = display(province)
    for judge_id, full_name in missing:
        await database.execute(
            pg_insert(province_judges)
            .values(
                judge_id=judge_id,
                full_name=full_name,
                province=province_name,
                photo_url="",
                badges={},
                updated_at=now,
            )
            .on_conflict_do_nothing(index_elements=[province_judges.c.judge_id])
        )


@router.post("/", response_model=dict, summary="Upsert sędziego w tabeli province_judges")
async def upsert_province_judge(
    req: CreateProvinceJudgeRequest,
    payload: dict = Depends(get_jwt_payload),
):
    """
    Upsert:
    - judge_id = PK
    - zawsze nadpisuje full_name, province
    - photo_url: nadpisuje TYLKO jeśli przesłano niepuste (inaczej zostawia)
    - badges: jeśli nie podano -> {}
    """
    now = datetime.now(timezone.utc)
    prov = _norm_province(req.province)
    existing = await _existing(str(req.judge_id))
    if existing:
        await _require_write(payload, str(existing["province"]), "Edycja sedziego wojewodzkiego")
    await _require_write(payload, prov, "Edycja sedziego wojewodzkiego")
    # „Kurs🎓” ze starszej aplikacji to dziś etap na liście Młodych.
    badges = await absorb(_badges_or_default(req.badges), judge_id=str(req.judge_id), full_name=req.full_name, province=prov)
    photo_url = _photo_or_none(getattr(req, "photo_url", None))

    try:
        stmt = (
            pg_insert(province_judges)
            .values(
                judge_id=req.judge_id,
                full_name=req.full_name,
                province=prov,
                photo_url=photo_url,   # ✅ None jeśli puste
                badges=badges,
                updated_at=now,
            )
            .on_conflict_do_update(
                index_elements=[province_judges.c.judge_id],
                set_={
                    "full_name": req.full_name,
                    "province": prov,
                    "photo_url": func.coalesce(
                        pg_insert(province_judges).excluded.photo_url,
                        province_judges.c.photo_url,
                    ),
                    "badges": badges,
                    "updated_at": now,
                },
            )
        )

        await database.execute(stmt)
        return {"success": True}

    except Exception as e:
        logger.error("upsert_province_judge failed: %s\n%s", e, traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"upsert_province_judge failed: {e}")


@router.get("/", response_model=ListProvinceJudgesResponse, summary="Lista wszystkich sędziów (province_judges)")
async def list_province_judges():
    q = select(province_judges).order_by(province_judges.c.province.asc(), province_judges.c.full_name.asc())
    rows = await database.fetch_all(q)
    gone = await inactive_by_judge()
    return ListProvinceJudgesResponse(records=[_row_to_item(r, gone) for r in rows])


@router.get("/province/{province}", response_model=ListProvinceJudgesResponse, summary="Lista sędziów dla wybranego województwa")
async def list_province_judges_by_province(province: str):
    prov = _norm_province(province)
    await _backfill_settlement_judges(province)
    q = (
        select(province_judges)
        .where(func.upper(province_judges.c.province) == prov)
        .order_by(province_judges.c.full_name.asc())
    )
    rows = await database.fetch_all(q)
    gone = await inactive_by_judge()
    return ListProvinceJudgesResponse(records=[_row_to_item(r, gone) for r in rows])


@router.get("/{judge_id}", response_model=ProvinceJudgeItem, summary="Pobierz sędziego po judge_id (province_judges)")
async def get_province_judge(judge_id: str):
    row = await database.fetch_one(
        select(province_judges).where(province_judges.c.judge_id == judge_id)
    )
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono sędziego")
    return _row_to_item(row, await inactive_by_judge())


@router.patch("/{judge_id}", response_model=ProvinceJudgeItem, summary="Częściowa edycja sędziego (province_judges)")
async def patch_province_judge(
    judge_id: str,
    body: UpdateProvinceJudgeRequest,
    payload: dict = Depends(get_jwt_payload),
):
    existing = await _existing(judge_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Nie znaleziono sędziego")

    await _require_write(payload, str(existing["province"]), "Edycja sedziego wojewodzkiego")
    if body.province is not None:
        await _require_write(payload, body.province, "Przeniesienie sedziego do wojewodztwa")

    update_data = {}
    if body.full_name is not None:
        update_data["full_name"] = body.full_name
    if body.province is not None:
        update_data["province"] = _norm_province(body.province)

    # ✅ PATCH: pozwalamy wyczyścić zdjęcie pustym stringiem
    if getattr(body, "photo_url", None) is not None:
        update_data["photo_url"] = (body.photo_url or "").strip()

    if body.badges is not None:
        update_data["badges"] = await absorb(
            body.badges, judge_id=judge_id,
            full_name=body.full_name or existing["full_name"],
            province=update_data.get("province") or str(existing["province"]),
        )

    if not update_data:
        raise HTTPException(status_code=400, detail="Brak pól do aktualizacji")

    update_data["updated_at"] = datetime.now(timezone.utc)

    await database.execute(
        province_judges.update()
        .where(province_judges.c.judge_id == judge_id)
        .values(**update_data)
    )

    row = await database.fetch_one(
        select(province_judges).where(province_judges.c.judge_id == judge_id)
    )
    return _row_to_item(row)


@router.put("/{judge_id}", response_model=ProvinceJudgeItem, summary="Upsert sędziego po judge_id (province_judges)")
async def put_province_judge(
    judge_id: str,
    req: CreateProvinceJudgeRequest,
    payload: dict = Depends(get_jwt_payload),
):
    now = datetime.now(timezone.utc)
    prov = _norm_province(req.province)
    existing = await _existing(judge_id)
    if existing:
        await _require_write(payload, str(existing["province"]), "Edycja sedziego wojewodzkiego")
    await _require_write(payload, prov, "Edycja sedziego wojewodzkiego")
    # „Kurs🎓” ze starszej aplikacji to dziś etap na liście Młodych.
    badges = await absorb(_badges_or_default(req.badges), judge_id=judge_id, full_name=req.full_name, province=prov)
    photo_url = _photo_or_none(getattr(req, "photo_url", None))

    stmt = (
        pg_insert(province_judges)
        .values(
            judge_id=judge_id,
            full_name=req.full_name,
            province=prov,
            photo_url=photo_url,  # ✅ None jeśli puste
            badges=badges,
            updated_at=now,
        )
        .on_conflict_do_update(
            index_elements=[province_judges.c.judge_id],
            set_={
                "full_name": req.full_name,
                "province": prov,
                "photo_url": func.coalesce(
                    pg_insert(province_judges).excluded.photo_url,
                    province_judges.c.photo_url,
                ),
                "badges": badges,
                "updated_at": now,
            },
        )
    )

    await database.execute(stmt)

    row = await database.fetch_one(
        select(province_judges).where(province_judges.c.judge_id == judge_id)
    )
    return _row_to_item(row)


@router.delete("/{judge_id}", response_model=dict, summary="Usuń sędziego (province_judges)")
async def delete_province_judge(
    judge_id: str,
    payload: dict = Depends(get_jwt_payload),
):
    existing = await _existing(judge_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Nie znaleziono sedziego")
    await _require_write(payload, str(existing["province"]), "Usuniecie sedziego wojewodzkiego")
    await database.execute(
        province_judges.delete().where(province_judges.c.judge_id == judge_id)
    )
    return {"success": True}
