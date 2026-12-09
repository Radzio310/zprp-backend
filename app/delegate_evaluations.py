"""Trwały, autoryzowany magazyn ocen sędziów wystawianych przez delegatów."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.admin_alerts import admin_judge_ids
from app.delegate_evaluation_utils import (
    GRADE_POINTS,
    MIN_SEASON_START,
    WEB_SURFACE,
    absorb_evaluation,
    allowed_season,
    canonical_hash,
    finalize_bucket,
    grade_values,
    hidden_summary,
    new_bucket,
    pair_names,
    resolve_access,
    restrict_to_district,
    safe_source_fingerprint,
    season_start,
    partner_opt_outs,
    pair_status_blocked,
    sealed_summary,
    split_shared,
)
from app.delegate_evaluation_comparisons import comparisons_for_form
from app.admin_guard import admin_write_guard
from app.db import (
    database,
    delegate_evaluation_access,
    delegate_evaluation_sharing,
    delegate_evaluation_versions,
    delegate_evaluations,
    baza_vips,
    province_judges,
)
from app.delegate_sharing import drop_blocked_pairs, opted_out_judges  # noqa: F401 (drop_blocked_pairs - dla innych modułów)
from app.deps import get_jwt_payload
from app.province_access import normalize_province
from app.province_panel_access import choose_vip_row, vip_covers_province
from app.settlement_province import spellings

router = APIRouter(prefix="/delegate-evaluations", tags=["Delegate evaluations"])
admin_router = APIRouter(
    prefix="/admin/delegate-evaluations",
    tags=["Delegate evaluations admin"],
    dependencies=[Depends(admin_write_guard)],
)

# Reguły skali, sezonów i odcisków mieszkają w `app/delegate_evaluation_utils.py`.
# Ten moduł miał ich WŁASNE kopie, więc poprawka w jednym miejscu nie docierała
# do drugiego - a testy sprawdzały akurat tę kopię, której API nie używało.


class EvaluationIn(BaseModel):
    match_id: str = Field(min_length=1, max_length=160)
    season: str = Field(min_length=4, max_length=24)
    province: str = Field(min_length=2, max_length=80)
    match_number: str = Field(default="", max_length=160)
    match_date: str = Field(default="", max_length=80)
    referee_ids: List[str] = Field(default_factory=list, max_length=4)
    referee_names: List[str] = Field(default_factory=list, max_length=4)
    delegate_name: str = Field(default="", max_length=240)
    source_kind: Literal["html", "legacy_pdf"] = "html"
    source_url: str = Field(default="", max_length=2048)
    evaluation: Dict[str, Any] = Field(default_factory=dict)


class SyncIn(BaseModel):
    evaluations: List[EvaluationIn] = Field(default_factory=list, max_length=100)


class SharingIn(BaseModel):
    enabled: bool


class AccessIn(BaseModel):
    can_view_stats: bool = False
    can_view_full: bool = False
    updated_by: str = ""


def _actor(payload: Dict[str, Any], judge_required: bool = False) -> str:
    judge_id = str(payload.get("judge_id") or "").strip()
    if judge_id:
        return judge_id
    if not judge_required and str(payload.get("account_type") or "") == "org":
        login = str(payload.get("sub") or "").strip()
        if login:
            return f"org:{login}"
    if not judge_id:
        raise HTTPException(403, "Konto nie ma numeru sędziego")
    return judge_id


async def _is_admin(judge_id: str) -> bool:
    if judge_id.startswith("org:"):
        return False
    return judge_id in await admin_judge_ids()


async def _access(judge_id: str, province: str, surface: str = "") -> Dict[str, Any]:
    """Dostęp do ocen okręgu - reguła w `resolve_access`, tu tylko dane z bazy.

    `surface="web"` wysyła BAZA_web: tam oceny okręgu widzą wyłącznie admin
    i konta VIP z uprawnieniem, a dostęp nadany sędziemu zostaje dla aplikacji.
    """
    if judge_id.startswith("org:"):
        login = judge_id[4:]
        rows = await database.fetch_all(
            select(baza_vips.c.username, baza_vips.c.province, baza_vips.c.permissions_json).where(
                func.lower(baza_vips.c.username) == login.lower()
            )
        )
        row = choose_vip_row(rows, login)
        return resolve_access(
            surface=surface,
            is_org=True,
            same_province=bool(
                row and vip_covers_province(row["province"], row["permissions_json"], province)
            ),
            permissions=row["permissions_json"] if row else None,
        )
    if await _is_admin(judge_id):
        return resolve_access(surface=surface, is_org=False, is_admin=True)
    if surface == WEB_SURFACE:
        return resolve_access(surface=surface, is_org=False)
    row = await database.fetch_one(
        select(delegate_evaluation_access).where(
            and_(
                delegate_evaluation_access.c.province == normalize_province(province),
                delegate_evaluation_access.c.judge_id == judge_id,
            )
        )
    )
    return resolve_access(surface=surface, is_org=False, grant=dict(row) if row else None)


async def can_view_province_evaluations(payload: Optional[Dict[str, Any]], province: str) -> bool:
    """Czy ten token widzi oceny delegatów okręgu w BAZA_web (np. w Analizie obsad).

    Brak tokenu, konto bez numeru i awaria bazy = nie widzi. Wołający chowa
    wtedy same oceny, a nie całą odpowiedź.
    """
    if not payload:
        return False
    try:
        actor = _actor(payload)
        return bool((await _access(actor, province, "web")).get("stats"))
    except Exception:
        return False


async def upsert_evaluation(item: EvaluationIn, actor: str) -> str:
    """Zapis jednego arkusza: "inserted", "updated", "unchanged" albo "skipped".

    Wspólny dla synchronizacji z telefonu i archiwum pobieranego w tle -
    ta sama tożsamość (`source_key`) i te same wersje treści.
    """
    if not allowed_season(item.season) or actor not in {str(x).strip() for x in item.referee_ids}:
        return "skipped"
    source_key = canonical_hash([item.season, item.match_id, sorted(item.referee_ids)])
    content_hash = canonical_hash(item.evaluation)
    existing = await database.fetch_one(
        select(delegate_evaluations.c.id, delegate_evaluations.c.content_hash).where(
            delegate_evaluations.c.source_key == source_key
        )
    )
    values = {
        "source_key": source_key,
        "match_id": item.match_id,
        "season": item.season,
        "province": normalize_province(item.province),
        "match_number": item.match_number,
        "match_date": item.match_date,
        "referee_ids": [str(x).strip() for x in item.referee_ids if str(x).strip()],
        "referee_names": item.referee_names,
        "delegate_name": item.delegate_name,
        "source_kind": item.source_kind,
        "source_fingerprint": safe_source_fingerprint(item.source_url),
        "content_hash": content_hash,
        "evaluation_json": item.evaluation,
        "submitted_by": actor,
    }
    evaluation_id = await database.execute(
        pg_insert(delegate_evaluations).values(**values).on_conflict_do_update(
            index_elements=[delegate_evaluations.c.source_key], set_=values
        ).returning(delegate_evaluations.c.id)
    )
    await database.execute(
        pg_insert(delegate_evaluation_versions).values(
            evaluation_id=evaluation_id,
            content_hash=content_hash,
            evaluation_json=item.evaluation,
        ).on_conflict_do_nothing()
    )
    if not existing:
        # Pierwsza ocena tego meczu: zdarzenie dla pary (jedno na mecz, także
        # gdy tę samą ocenę zgłosi później druga droga albo monitor).
        from app.delegate_evaluation_notice import notify_first_evaluation

        await notify_first_evaluation(item)
        return "inserted"
    return "updated" if existing["content_hash"] != content_hash else "unchanged"


@router.post("/sync")
async def sync(req: SyncIn, payload: dict = Depends(get_jwt_payload)):
    actor = _actor(payload, judge_required=True)
    totals = {"inserted": 0, "updated": 0, "unchanged": 0, "skipped": 0}
    for item in req.evaluations:
        totals[await upsert_evaluation(item, actor)] += 1
    return {"ok": True, **totals}


#: Które oceny oddać: same arkusze delegatów (domyślnie - stare wersje aplikacji
#: i BAZA_web nie znają ocen mentora), same oceny mentora albo wszystkie razem.
SOURCES = {"delegate", "mentor", "all"}


async def district_judge_ids(province: str) -> set:
    """Numery sędziów okręgu (`province_judges`, pisownia odporna przez `spellings`)."""
    names = spellings(province)
    if not names:
        return set()
    rows = await database.fetch_all(
        select(province_judges.c.judge_id).where(province_judges.c.province.in_(names))
    )
    return {str(row["judge_id"]).strip() for row in rows}


@router.get("/sharing")
async def get_sharing(payload: dict = Depends(get_jwt_payload)):
    actor = _actor(payload, judge_required=True)
    row = await database.fetch_one(
        select(delegate_evaluation_sharing).where(delegate_evaluation_sharing.c.judge_id == actor)
    )
    opted_out = await opted_out_judges()
    own = await database.fetch_all(
        select(delegate_evaluations.c.referee_ids).where(delegate_evaluations.c.referee_ids.contains([actor]))
    )
    return {
        "enabled": True if row is None else bool(row["sharing_enabled"]),
        "updated_at": row["updated_at"].isoformat() if row and row["updated_at"] else None,
        # Ilu partnerów już wyłączyło (bez nazwisk) - "brakuje Twojej zgody".
        "partners_opted_out": partner_opt_outs([dict(r) for r in own], actor, opted_out),
    }


@router.get("/sharing/pair-status")
async def get_pair_status(judge_ids: str = Query("", max_length=200), payload: dict = Depends(get_jwt_payload)):
    """Tylko {blocked}: czy obaj sędziowie pary wyłączyli udostępnianie (bez innych danych)."""
    return {"blocked": pair_status_blocked(judge_ids, await opted_out_judges())}


@router.put("/sharing")
async def put_sharing(req: SharingIn, payload: dict = Depends(get_jwt_payload)):
    """Włącza/wyłącza udostępnianie arkuszy. Nic nie kasuje - arkusze zostają na serwerze."""
    actor = _actor(payload, judge_required=True)
    await database.execute(
        pg_insert(delegate_evaluation_sharing).values(
            judge_id=actor, sharing_enabled=bool(req.enabled), updated_at=func.now()
        ).on_conflict_do_update(
            index_elements=[delegate_evaluation_sharing.c.judge_id],
            set_={"sharing_enabled": bool(req.enabled), "updated_at": func.now()},
        )
    )
    return {"ok": True, "enabled": bool(req.enabled)}


async def _all_rows(
    judge_id: str, province: str, season: str, source: str, district_ids: Optional[set] = None,
    opted_out: Optional[set] = None,
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Arkusze delegatów i/lub opublikowane oceny mentora w JEDNYM kształcie wiersza.

    Ocena mentora niesie `kind: "mentor"` i `source_kind: "mentor"` - ekrany
    liczą ją tak samo, a rysują z innym oznaczeniem. Drugi element to licznik
    arkuszy ukrytych filtrem okręgu (`None`, gdy filtra nie ma - admin, własne).
    Trzeci - pary z pieczęcią: obaj sędziowie wyłączyli udostępnianie, więc
    zamiast ocen idą same nazwiska i liczba arkuszy (dla każdego, także admina).
    """
    source = source if source in SOURCES else "delegate"
    rows: List[Dict[str, Any]] = []
    if source in ("delegate", "all"):
        rows = [{**dict(row), "kind": "delegate"} for row in await _rows_for(judge_id, province, season)]
    if source in ("mentor", "all"):
        from app.mentor_evaluations import mentor_form_rows

        rows += await mentor_form_rows(judge_id, province, season)
        rows.sort(key=lambda r: str(r.get("match_date") or ""), reverse=True)
    rows, sealed = split_shared(rows, opted_out or set(), judge_id)
    hidden = None
    if district_ids is not None:
        hidden = hidden_summary(rows, district_ids)
        rows = restrict_to_district(rows, district_ids)
        sealed = [p for p in sealed if district_ids & set(p["judge_ids"])]
    return rows, hidden, sealed


async def _national_rows(judge_id: str, season: str, source: str) -> List[Dict[str, Any]]:
    """All forms for an administrator-only national comparison."""
    source = source if source in SOURCES else "delegate"
    rows: List[Dict[str, Any]] = []
    if source in ("delegate", "all"):
        query = select(delegate_evaluations)
        if season:
            query = query.where(delegate_evaluations.c.season == season)
        rows = [{**dict(row), "kind": "delegate"} for row in await database.fetch_all(query)]
    if source in ("mentor", "all"):
        from app.mentor_evaluations import mentor_form_rows

        rows += await mentor_form_rows(judge_id, season=season, all_provinces=True)
    return split_shared(rows, await opted_out_judges())[0]


async def _rows_for(judge_id: str, province: str, season: str = ""):
    conditions = []
    if province:
        conditions.append(delegate_evaluations.c.province == normalize_province(province))
    else:
        conditions.append(delegate_evaluations.c.referee_ids.contains([judge_id]))
    if season:
        conditions.append(delegate_evaluations.c.season == season)
    return await database.fetch_all(
        select(delegate_evaluations).where(and_(*conditions)).order_by(delegate_evaluations.c.match_date.desc())
    )


@router.get("/overview")
async def overview(
    province: str = Query(""),
    season: str = Query(""),
    surface: str = Query(""),
    source: str = Query("delegate"),
    payload: dict = Depends(get_jwt_payload),
):
    actor = _actor(payload)
    access = await _access(actor, province, surface) if province else {"stats": True, "full": True, "admin": await _is_admin(actor)}
    if province and not access["stats"]:
        raise HTTPException(403, access.get("reason") or "Brak dostępu do statystyk ocen")
    # Okręg widzi tylko pary ze swoim sędzią; administrator - wszystko.
    district_ids = await district_judge_ids(province) if province and not access.get("admin") else None
    opted_out = await opted_out_judges()
    rows, hidden, sealed = await _all_rows(actor, province, season, source, district_ids, opted_out)
    people: Dict[str, Dict[str, Any]] = {}
    pairs: Dict[str, Dict[str, Any]] = {}
    # Worek „Łącznie": WSZYSTKIE arkusze z tego zapytania w jednym zbiorze, więc
    # każdy oceniony element waży tyle samo co w średniej pojedynczej pary. Para
    # z dziesięcioma arkuszami wpływa na wynik okręgu mocniej niż para z jednym -
    # to nie „przeciętna para", to średnia sędziowania w okręgu.
    total = new_bucket()
    available_seasons = set()
    for row in rows:
        data = dict(row)
        available_seasons.add(str(data.get("season") or ""))
        evaluation = data.get("evaluation_json") or {}
        scores = grade_values(evaluation)
        ids, names = data.get("referee_ids") or [], data.get("referee_names") or []
        clean_ids = [str(value).strip() for value in ids if str(value).strip()]
        absorb_evaluation(total, evaluation, scores)
        is_mentor = data.get("kind") == "mentor"
        if clean_ids:
            pair_key = "|".join(sorted(clean_ids))
            if pair_key not in pairs:
                pairs[pair_key] = new_bucket(
                    key=pair_key,
                    judge_ids=sorted(clean_ids),
                    names=pair_names(ids, names),
                )
            absorb_evaluation(pairs[pair_key], evaluation, scores)
            # Ile z tych arkuszy to oceny mentora - ekran pokazuje to osobno.
            pairs[pair_key]["mentor_evaluations"] = pairs[pair_key].get("mentor_evaluations", 0) + int(is_mentor)
        for index, judge_id in enumerate(ids):
            if not province and str(judge_id) != actor:
                continue
            if district_ids is not None and str(judge_id).strip() not in district_ids:
                continue
            key = str(judge_id)
            if key not in people:
                people[key] = new_bucket(
                    judge_id=key,
                    name=str(names[index]) if index < len(names) else key,
                )
            absorb_evaluation(people[key], evaluation, scores)

    output = [finalize_bucket(person) for person in people.values()]
    output.sort(key=lambda item: str(item["name"]))
    pair_output = [finalize_bucket(pair) for pair in pairs.values()]
    pair_output.sort(key=lambda item: " ".join(item.get("names") or []))
    result = {
        "access": access,
        "people": output,
        "pairs": pair_output,
        "total": finalize_bucket(total),
        "evaluations": len(rows),
        "mentor_evaluations": sum(1 for r in rows if r.get("kind") == "mentor"),
        "source": source if source in SOURCES else "delegate",
        "seasons": sorted((value for value in available_seasons if value), reverse=True),
        "grade_scale": GRADE_POINTS,
        "sealed": sealed_summary(sealed),
        "sharing_enabled": actor not in opted_out,
        "partners_opted_out": partner_opt_outs(rows, actor, opted_out),
    }
    if hidden is not None:
        result["hidden"] = hidden
    if access.get("admin"):
        # Licznik arkuszy w każdym okręgu - z tego admin składa wybór województw.
        # Liczymy BEZ filtra sezonu: inaczej okręg mający arkusze tylko w innym
        # sezonie wyglądałby na pusty i admin nie miałby po co tam wchodzić.
        counted = await database.fetch_all(
            select(
                delegate_evaluations.c.province,
                func.count().label("sheets"),
            ).group_by(delegate_evaluations.c.province)
        )
        result["provinces"] = [
            {"province": str(row["province"] or ""), "sheets": int(row["sheets"] or 0)}
            for row in counted
            if str(row["province"] or "").strip()
        ]
    return result


@router.get("/access/me")
async def my_access(
    province: str = Query(""), surface: str = Query(""), payload: dict = Depends(get_jwt_payload)
):
    actor = _actor(payload)
    if not province:
        return {"stats": True, "full": True, "self": True, "admin": await _is_admin(actor)}
    return await _access(actor, province, surface)


@router.get("/forms")
async def forms(
    province: str = Query(""),
    season: str = Query(""),
    surface: str = Query(""),
    source: str = Query("delegate"),
    comparisons: bool = Query(False),
    payload: dict = Depends(get_jwt_payload),
):
    actor = _actor(payload)
    access = await _access(actor, province, surface) if province else {"full": True}
    if province and not access["full"]:
        raise HTTPException(403, access.get("reason") or "Brak dostępu do pełnych arkuszy")
    district_ids = await district_judge_ids(province) if province and not access.get("admin") else None
    opted_out = await opted_out_judges()
    rows, hidden, sealed = await _all_rows(actor, province, season, source, district_ids, opted_out)
    items = [dict(row) for row in rows]
    if comparisons:
        national = await _national_rows(actor, season, source) if province and access.get("admin") else None
        metric_cache: Dict[str, Dict[str, Any]] = {}
        for item in items:
            item["comparisons"] = comparisons_for_form(
                item,
                pair_rows=items,
                district_rows=items if province else None,
                national_rows=national,
                include_combined=source == "all",
                metric_cache=metric_cache,
            )
    result: Dict[str, Any] = {
        "items": items,
        "sealed": sealed_summary(sealed),
        "sharing_enabled": actor not in opted_out,
    }
    if hidden is not None:
        result["hidden"] = hidden
    return result


@admin_router.get("/access/{province}")
async def list_access(province: str, payload: dict = Depends(get_jwt_payload)):
    if not await _is_admin(_actor(payload)):
        raise HTTPException(403, "Tylko administrator może zarządzać dostępem")
    rows = await database.fetch_all(select(delegate_evaluation_access).where(delegate_evaluation_access.c.province == normalize_province(province)))
    return {"province": normalize_province(province), "items": [dict(row) for row in rows]}


@admin_router.put("/access/{province}/{judge_id}")
async def put_access(province: str, judge_id: str, req: AccessIn, payload: dict = Depends(get_jwt_payload)):
    actor = _actor(payload)
    if not await _is_admin(actor):
        raise HTTPException(403, "Tylko administrator moze zarzadzac dostepem")
    stats = bool(req.can_view_stats or req.can_view_full)
    await database.execute(
        pg_insert(delegate_evaluation_access).values(
            province=normalize_province(province), judge_id=judge_id,
            can_view_stats=stats, can_view_full=bool(req.can_view_full), updated_by=actor,
        ).on_conflict_do_update(
            index_elements=[delegate_evaluation_access.c.province, delegate_evaluation_access.c.judge_id],
            set_={"can_view_stats": stats, "can_view_full": bool(req.can_view_full), "updated_by": actor},
        )
    )
    return {"ok": True, "can_view_stats": stats, "can_view_full": bool(req.can_view_full)}


@admin_router.delete("/access/{province}/{judge_id}")
async def remove_access(province: str, judge_id: str, payload: dict = Depends(get_jwt_payload)):
    if not await _is_admin(_actor(payload)):
        raise HTTPException(403, "Tylko administrator moze zarzadzac dostepem")
    await database.execute(delete(delegate_evaluation_access).where(and_(delegate_evaluation_access.c.province == normalize_province(province), delegate_evaluation_access.c.judge_id == judge_id)))
    return {"ok": True}
