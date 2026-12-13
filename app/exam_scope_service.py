"""
Zakresy pytań egzaminu (13.12.2026): nazwane zestawy WYŁĄCZEŃ okręgu + rozwijanie ich do migawki egzaminu.

Zarządzanie: admin wszystkimi, komisja okręgu i Teach Master tylko zakresami swojego okręgu
(te same reguły co zarządzanie egzaminem okręgowym - `exam_service.manage_refusal`).
Egzamin NIE trzyma odwołania na żywo: `expand_scope` zapisuje w `config.scope` migawkę
(`preset_id`, `preset_name`, `exclude`), więc edycja zakresu nie rusza istniejących egzaminów.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from sqlalchemy import and_, func, insert, select, update

from app import exam_rules as X
from app import exam_service as S
from app import province_event_rules as R
from app.exam_rules import ExamError
from app.settlement_province import DISPLAY, display

NAME_MIN, NAME_MAX = 2, 60


def _province(value: Any) -> Optional[str]:
    raw = S._s(value)
    if not raw:
        return None
    shown = display(raw)
    if shown not in DISPLAY.values():
        raise ExamError("BAD_SCOPE_PRESET", "Podaj okręg zakresu (nie znam takiego województwa).")
    return shown


def clean_name(value: Any) -> str:
    name = " ".join(S._s(value).split())
    if not NAME_MIN <= len(name) <= NAME_MAX:
        raise ExamError("BAD_SCOPE_PRESET", f"Nazwa zakresu ma mieć od {NAME_MIN} do {NAME_MAX} znaków.")
    return name


def _need_table(st: S.Store) -> Any:
    if st.t.scopes is None:
        raise ExamError("SCOPE_PRESET_UNAVAILABLE", "Zakresy pytań nie są tu dostępne.", 503)
    return st.t.scopes


async def _live_row(st: S.Store, scope_id: int) -> Dict[str, Any]:
    t = _need_table(st)
    row = await st.database.fetch_one(select(t).where(and_(t.c.id == scope_id, t.c.deleted_at.is_(None))))
    if not row:
        raise ExamError("SCOPE_PRESET_NOT_FOUND", "Nie znaleziono takiego zakresu pytań (mógł zostać usunięty).", 404)
    return S._row(row)


def _exclude_of(row: Mapping[str, Any]) -> Dict[str, List[Any]]:
    return X.clean_exclude(S._loads(row.get("exclude_json"), {}))


def view(row: Mapping[str, Any], bank: Optional[Mapping[str, Mapping[str, Any]]], can_edit: bool) -> Dict[str, Any]:
    exclude = _exclude_of(row)
    return {"id": int(row["id"]), "name": row["name"], "province": row.get("province"),
            "is_default": bool(row.get("is_default")), "exclude": exclude,
            "excluded_count": X.excluded_count(exclude, (bank or {}).values()),
            "updated_at": S._iso(row.get("updated_at")), "can_edit": can_edit}


async def _bank(st: S.Store) -> Dict[str, Dict[str, Any]]:
    return await S.load_bank(st, await S.ensure_bank(st))


async def _can_edit(who: S.Who, province: Any) -> bool:
    return not await S.manage_refusal(who, "province", province)


async def _name_taken(st: S.Store, province: Optional[str], name: str, skip_id: Optional[int] = None) -> bool:
    t = st.t.scopes
    rows = await st.database.fetch_all(select(t.c.id, t.c.name).where(and_(t.c.province == province, t.c.deleted_at.is_(None))))
    return any(int(r["id"]) != skip_id and S._s(r["name"]).casefold() == name.casefold() for r in rows)


async def list_scopes(st: S.Store, who: S.Who, province: Optional[str]) -> Dict[str, Any]:
    t = _need_table(st)
    prov = _province(province)
    await S.require_any_manage(who, prov)
    if not who.is_admin:
        prov = prov or display(who.province)
        await S.require_manage(who, "province", prov)
    q = select(t).where(t.c.deleted_at.is_(None))
    if prov:
        q = q.where(t.c.province == prov)
    rows = [S._row(r) for r in await st.database.fetch_all(q.order_by(t.c.province, t.c.name, t.c.id))]
    bank = await _bank(st)
    return {"scopes": [view(r, bank, await _can_edit(who, r.get("province"))) for r in rows]}


async def _unset_default(st: S.Store, province: str, keep_id: Optional[int], now: Any) -> None:
    t = st.t.scopes
    cond = and_(t.c.province == province, t.c.is_default.is_(True), t.c.deleted_at.is_(None))
    if keep_id is not None:
        cond = and_(cond, t.c.id != keep_id)
    await st.database.execute(update(t).where(cond).values(is_default=False, updated_at=now))


async def create_scope(st: S.Store, who: S.Who, body: Mapping[str, Any], now: Any = None) -> Dict[str, Any]:
    t = _need_table(st)
    now = now or S.utcnow()
    prov = _province(body.get("province") or (None if who.is_admin else who.province))
    if not prov:
        raise ExamError("BAD_SCOPE_PRESET", "Podaj okręg zakresu.")
    await S.require_manage(who, "province", prov)
    name = clean_name(body.get("name"))
    exclude = X.clean_exclude(body.get("exclude"))
    default = bool(body.get("is_default"))
    if await _name_taken(st, prov, name):
        raise ExamError("SCOPE_PRESET_NAME_TAKEN", f"W okręgu {prov} jest już zakres o nazwie „{name}”.", 409)
    async with st.database.transaction():
        if default:
            await _unset_default(st, prov, None, now)
        row = await st.database.fetch_one(insert(t).values(
            name=name, province=prov, is_default=default, exclude_json=S._dumps(exclude), created_by=who.judge_id,
            created_by_name=who.name or None, created_at=now, updated_at=now).returning(t.c.id))
    return {"scope": view(await _live_row(st, int(row["id"])), await _bank(st), True)}


async def update_scope(st: S.Store, who: S.Who, scope_id: int, body: Mapping[str, Any], now: Any = None) -> Dict[str, Any]:
    t = _need_table(st)
    now = now or S.utcnow()
    cur = await _live_row(st, scope_id)
    await S.require_manage(who, "province", cur.get("province"))
    values: Dict[str, Any] = {"updated_at": now}
    prov = cur.get("province")
    if "province" in body and body["province"] is not None:
        prov = _province(body["province"])
        if not R.same_province(prov, cur.get("province")):
            await S.require_manage(who, "province", prov)
            values["province"] = prov
    name = cur["name"]
    if "name" in body:
        name = clean_name(body["name"])
        values["name"] = name
    if "exclude" in body:
        values["exclude_json"] = S._dumps(X.clean_exclude(body["exclude"]))
    default = bool(cur.get("is_default")) if "is_default" not in body else bool(body["is_default"])
    if "province" in values or "is_default" in body:
        values["is_default"] = default
    if await _name_taken(st, prov, name, scope_id):
        raise ExamError("SCOPE_PRESET_NAME_TAKEN", f"W okręgu {prov} jest już zakres o nazwie „{name}”.", 409)
    async with st.database.transaction():
        if default and prov:
            await _unset_default(st, prov, scope_id, now)
        await st.database.execute(update(t).where(t.c.id == scope_id).values(**values))
    return {"scope": view(await _live_row(st, scope_id), await _bank(st), True)}


async def delete_scope(st: S.Store, who: S.Who, scope_id: int, now: Any = None) -> Dict[str, Any]:
    t = _need_table(st)
    now = now or S.utcnow()
    cur = await _live_row(st, scope_id)
    await S.require_manage(who, "province", cur.get("province"))
    await st.database.execute(update(t).where(t.c.id == scope_id).values(deleted_at=now, is_default=False, updated_at=now))
    return {"id": scope_id, "deleted": True,
            "note": "Zakres usunięty. Egzaminy, które go użyły, zachowują własną kopię wyłączeń."}


async def default_for(st: S.Store, province: Any) -> Optional[Dict[str, Any]]:
    if st.t.scopes is None or not S._s(province):
        return None
    t = st.t.scopes
    row = await st.database.fetch_one(select(t).where(and_(
        t.c.province == display(province), t.c.is_default.is_(True), t.c.deleted_at.is_(None))))
    return S._row(row) if row else None


def _snapshot(row: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    if not row:
        return {"preset_id": None, "preset_name": None, "exclude": {"rules": [], "topics": [], "ids": []}}
    return {"preset_id": int(row["id"]), "preset_name": row["name"], "exclude": _exclude_of(row)}


async def expand_scope(st: S.Store, raw: Any, *, exam_kind: str, province: Any,
                       base: Optional[Mapping[str, Any]] = None, is_admin: bool = True) -> Dict[str, Any]:
    """Surowy `scope` z żądania -> ten sam `scope` z migawką wyłączeń (`preset_id`, `preset_name`, `exclude`).

    Wyłączeń z żądania NIGDY nie bierzemy wprost: tylko z zakresu o podanym `preset_id` (albo ze starej migawki).
    - klucz `preset_id` nieobecny: nowy egzamin okręgowy = domyślny zakres okręgu (o ile jest); edycja (`base`) =
      zostaje dotychczasowa migawka; egzamin krajowy = pełny katalog;
    - `preset_id: null` = pełny katalog; liczba = ten zakres (musi być z okręgu egzaminu);
    - ten sam `preset_id` co w `base` = stara migawka (zakres mógł się zmienić albo zniknąć).
    """
    out = dict(raw) if isinstance(raw, Mapping) else {}
    for key in ("preset_name", "exclude"):
        out.pop(key, None)
    base = base if isinstance(base, Mapping) else None
    keep = {"preset_id": (base or {}).get("preset_id"), "preset_name": (base or {}).get("preset_name"),
            "exclude": X.clean_exclude((base or {}).get("exclude"))}
    if "preset_id" not in out:
        if base is not None:
            snap = keep
        elif exam_kind == "province":
            snap = _snapshot(await default_for(st, province))
        else:
            snap = _snapshot(None)
    elif out["preset_id"] is None or out["preset_id"] == "":
        snap = _snapshot(None)
    else:
        pid = X._int(out["preset_id"], "numer zakresu pytań", 1, 2_000_000_000)
        if base is not None and base.get("preset_id") == pid:
            snap = keep
        else:
            row = await _live_row(st, pid)
            if exam_kind == "national":
                if not is_admin:
                    raise ExamError("BAD_SCOPE_PRESET", "Do egzaminu krajowego zakres okręgu może dobrać tylko administrator aplikacji.", 403)
            elif not R.same_province(row.get("province"), province):
                raise ExamError("BAD_SCOPE_PRESET", "Ten zakres należy do innego okręgu niż egzamin.", 400)
            snap = _snapshot(row)
    out.update(snap)
    return out


async def expand_config(st: S.Store, config: Any, *, exam_kind: str, province: Any,
                        base_scope: Optional[Mapping[str, Any]] = None, is_admin: bool = True,
                        only_if_present: bool = False) -> Dict[str, Any]:
    """Jak `expand_scope`, ale na całym `config` (dotyka tylko klucza `scope`). `only_if_present`: edycja bez `scope` w żądaniu nic nie rusza."""
    cfg = dict(config) if isinstance(config, Mapping) else {}
    if only_if_present and "scope" not in cfg:
        return cfg
    cfg["scope"] = await expand_scope(st, cfg.get("scope"), exam_kind=exam_kind, province=province,
                                      base=base_scope, is_admin=is_admin)
    return cfg
