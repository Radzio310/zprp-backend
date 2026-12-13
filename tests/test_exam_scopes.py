"""Zakresy pytań egzaminu (13.12.2026): reguły wyłączeń (czyste) i serwis na SQLite (bez Postgresa)."""

import json

import pytest
import pytest_asyncio
from sqlalchemy import MetaData
from sqlalchemy.schema import CreateTable
from sqlalchemy.dialects import sqlite

from app import exam_rules as X
from app import exam_scope_service as SC
from app import exam_scope_tables as ST
from app import exam_service as S
from test_exam_service import (  # noqa: F401 - fixture `st` i pomocnicze
    ADMIN, COMMISSION, OTHER_COMMISSION, PLAIN, T0, TEACH, body, st,
)

BANK = [
    {"qid": "q1-1", "number": "1.1", "rule": 1, "topics": ["a"], "kind": "single"},
    {"qid": "q2-50", "number": "2.50", "rule": 2, "topics": ["buzzer"], "kind": "single"},
    {"qid": "q2-51", "number": "2.51", "rule": 2, "topics": ["buzzer", "x"], "kind": "single"},
    {"qid": "q3-1", "number": "3.1", "rule": 3, "topics": [], "kind": "single"},
]


WIN = {"window_start": "2000-01-01T00:00:00+00:00", "window_end": "2000-01-02T00:00:00+00:00"}


def clean(cfg):
    return X.clean_config({**WIN, **cfg})


def pool(scope):
    return X.resolve_pool(clean({"scope": scope})["scope"], BANK)


def test_wylaczenia_tna_przepisy_tematy_i_pytania():
    assert pool({}) == ["q1-1", "q2-50", "q2-51", "q3-1"]
    assert pool({"exclude": {"rules": [2]}}) == ["q1-1", "q3-1"]
    assert pool({"exclude": {"topics": ["buzzer"]}}) == ["q1-1", "q3-1"]
    assert pool({"exclude": {"ids": ["q3-1", "q0-0"]}}) == ["q1-1", "q2-50", "q2-51"]  # nieznane qid ignorowane


def test_reczny_wybor_wygrywa_z_wylaczeniami():
    assert pool({"manual_ids": ["q2-50"], "exclude": {"rules": [2]}}) == ["q2-50"]


def test_clean_config_normalizuje_zakres_i_odrzuca_zle_przepisy():
    scope = clean({})["scope"]
    assert scope["preset_id"] is None and scope["exclude"] == {"rules": [], "topics": [], "ids": []}
    scope = clean({"scope": {"preset_id": "7", "exclude": {"rules": [3, 3], "ids": ["a", "a"]}}})["scope"]
    assert scope["preset_id"] == 7 and scope["exclude"]["rules"] == [3] and scope["exclude"]["ids"] == ["a"]
    with pytest.raises(X.ExamError):
        clean({"scope": {"exclude": {"rules": [500]}}})


def test_stary_egzamin_bez_exclude_nie_jest_zablokowany_przez_samo_dopelnienie():
    old = clean({})
    old["scope"] = {k: v for k, v in old["scope"].items() if k not in ("preset_id", "preset_name", "exclude")}
    assert X.locked_changes(old, clean({})) == []
    changed = clean({"scope": {"exclude": {"ids": ["q1-1"]}}})
    assert X.locked_changes(old, changed) == ["scope"]
    renamed = clean({"scope": {"preset_id": 9, "preset_name": "Inna"}})
    assert X.locked_changes(old, renamed) == []


def test_seed_slask_jest_idempotentny_i_ma_wlasciwe_pytania():
    sql = ST.SEED_STATEMENTS[0]
    assert "ON CONFLICT DO NOTHING" in sql and ST.SEED_SLASK_KEY in sql
    assert ST.SEED_SLASK_EXCLUDE == ["q2-50", "q2-51", "q2-52", "q2-55", "q2-56"]
    assert all(q in sql for q in ST.SEED_SLASK_EXCLUDE) and "'ŚLĄSKIE', TRUE" in sql


# --- serwis (SQLite) ------------------------------------------------------------


@pytest_asyncio.fixture
async def sc(st):
    meta = MetaData()
    (scopes,) = ST.define_tables(meta)
    await st.database.execute(str(CreateTable(scopes).compile(dialect=sqlite.dialect())))
    st.t.scopes = scopes
    return st


async def new_scope(st, who=COMMISSION, **kw):
    out = await SC.create_scope(st, who, {"name": "Okręg śląski", "province": "ŚLĄSKIE", **kw})
    return out["scope"]


async def test_crud_i_uprawnienia(sc):
    created = await new_scope(sc, exclude={"ids": ["q2-50", "q2-51", "zzz"]})
    assert created["excluded_count"] == 2 and created["can_edit"] is True and created["is_default"] is False
    with pytest.raises(X.ExamError) as err:
        await new_scope(sc)
    assert err.value.code == "SCOPE_PRESET_NAME_TAKEN"
    with pytest.raises(X.ExamError):
        await SC.create_scope(sc, COMMISSION, {"name": "x", "province": "ŚLĄSKIE"})
    for denied in (PLAIN, OTHER_COMMISSION):
        with pytest.raises(X.ExamError) as err:
            await new_scope(sc, who=denied, name="Inny")
        assert err.value.status == 403
    await new_scope(sc, who=TEACH, name="Teach")
    listed = await SC.list_scopes(sc, COMMISSION, None)
    assert [s["name"] for s in listed["scopes"]] == ["Okręg śląski", "Teach"]
    assert (await SC.list_scopes(sc, ADMIN, "ŚLĄSKIE"))["scopes"][0]["excluded_count"] == 2
    with pytest.raises(X.ExamError):
        await SC.list_scopes(sc, OTHER_COMMISSION, "ŚLĄSKIE")
    patched = await SC.update_scope(sc, COMMISSION, created["id"], {"exclude": {"rules": [2]}})
    assert patched["scope"]["name"] == "Okręg śląski" and patched["scope"]["excluded_count"] > 2
    with pytest.raises(X.ExamError):
        await SC.update_scope(sc, OTHER_COMMISSION, created["id"], {"name": "Hak"})
    await SC.delete_scope(sc, COMMISSION, created["id"])
    assert [s["name"] for s in (await SC.list_scopes(sc, COMMISSION, None))["scopes"]] == ["Teach"]
    with pytest.raises(X.ExamError) as err:
        await SC.delete_scope(sc, COMMISSION, created["id"])
    assert err.value.status == 404
    await new_scope(sc)  # nazwa usuniętego znów wolna


async def test_najwyzej_jeden_domyslny_na_okreg(sc):
    a = await new_scope(sc, is_default=True)
    b = await new_scope(sc, name="Drugi", is_default=True)
    scopes = {s["id"]: s for s in (await SC.list_scopes(sc, ADMIN, "ŚLĄSKIE"))["scopes"]}
    assert scopes[a["id"]]["is_default"] is False and scopes[b["id"]]["is_default"] is True
    await SC.update_scope(sc, COMMISSION, a["id"], {"is_default": True})
    scopes = {s["id"]: s for s in (await SC.list_scopes(sc, ADMIN, "ŚLĄSKIE"))["scopes"]}
    assert scopes[a["id"]]["is_default"] is True and scopes[b["id"]]["is_default"] is False


def cfg(**scope):
    return {"scope": {"manual_ids": [], **scope}, "question_count": 5, "window_start": body()["config"]["window_start"],
            "window_end": body()["config"]["window_end"]}


async def create(st, who=COMMISSION, count=5, **kw):
    b = {**body(), "config": {**cfg(**kw), "question_count": count}}
    exam, _ = await S.create_exam(st, who, b, now=T0)
    return exam


async def test_domyslny_zakres_wlacza_sie_sam_a_null_to_pelny_katalog(sc):
    s = await new_scope(sc, is_default=True, exclude={"rules": [2]})
    auto = await create(sc)
    assert auto["preset_id"] == s["id"] and auto["preset_name"] == "Okręg śląski" and auto["exclude"]["rules"] == [2]
    assert auto["config"]["scope"]["exclude"]["rules"] == [2]
    full = await create(sc, preset_id=None)
    assert full["preset_id"] is None and full["exclude"]["rules"] == []
    exam = await S._exam(sc, auto["id"])
    bank = await S.load_bank(sc, exam["bank_version"])
    assert all(bank[q]["rule"] != 2 for q in exam["question_ids"])
    # klient nie wstrzyknie wyłączeń wprost
    fake = await create(sc, preset_id=None, exclude={"rules": [1]})
    assert fake["exclude"]["rules"] == []
    # ręczny wybór wygrywa
    manual = await create(sc, count=1, manual_ids=["q2-50"], preset_id=s["id"])
    assert (await S._exam(sc, manual["id"]))["question_ids"] == ["q2-50"]


async def test_migawka_nie_zmienia_sie_po_edycji_zakresu_i_inny_okreg_jest_odrzucony(sc):
    s = await new_scope(sc, exclude={"rules": [2]})
    exam = await create(sc, preset_id=s["id"])
    await SC.update_scope(sc, COMMISSION, s["id"], {"exclude": {"rules": [3]}})
    again, _ = await S.update_exam(sc, COMMISSION, exam["id"], {"name": "Nowa", "config": {"scope": {"preset_id": s["id"]}}}, now=T0)
    assert again["exclude"]["rules"] == [2]
    switched, _ = await S.update_exam(sc, COMMISSION, exam["id"], {"config": {"scope": {"preset_id": None}}}, now=T0)
    assert switched["preset_id"] is None and switched["exclude"]["rules"] == []
    other = (await SC.create_scope(sc, ADMIN, {"name": "Opole", "province": "OPOLSKIE"}))["scope"]
    with pytest.raises(X.ExamError) as err:
        await create(sc, preset_id=other["id"])
    assert err.value.code == "BAD_SCOPE_PRESET"
    with pytest.raises(X.ExamError) as err:
        await create(sc, preset_id=99999)
    assert err.value.status == 404


async def test_zmiana_zakresu_po_starcie_jest_zablokowana(sc):
    s = await new_scope(sc, exclude={"rules": [2]})
    exam = await create(sc, preset_id=None)
    from datetime import timedelta
    from test_exam_service import OPEN
    await S.start_attempt(sc, PLAIN, exam["id"], {}, now=OPEN + timedelta(minutes=1))
    with pytest.raises(X.ExamError) as err:
        await S.update_exam(sc, COMMISSION, exam["id"], {"config": {"scope": {"preset_id": s["id"]}}}, now=OPEN)
    assert err.value.code == "EXAM_LOCKED" and "scope" in err.value.extra["locked"]


async def test_podglad_puli_i_zakres_quizu_na_zywo_uzywaja_domyslnego(sc):
    s = await new_scope(sc, is_default=True, exclude={"rules": [2]})
    preview = await S.pool_preview(sc, {}, "ŚLĄSKIE")
    full = await S.pool_preview(sc, {"preset_id": None}, "ŚLĄSKIE")
    assert preview["preset_id"] == s["id"] and preview["count"] < full["count"] and full["count"] == 432
    assert (await S.pool_preview(sc, {}, None))["count"] == 432
    raw = await SC.expand_scope(sc, {"rules": [1]}, exam_kind="province", province="ŚLĄSKIE")
    assert raw["preset_id"] == s["id"] and raw["exclude"]["rules"] == [2]
    assert (await SC.expand_scope(sc, {}, exam_kind="national", province=None))["preset_id"] is None
