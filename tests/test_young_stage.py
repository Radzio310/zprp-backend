"""Badge „Kurs🎓" -> etap na liście Młodych: czyste reguły + konwersja na bazie."""
import json

import pytest

from app import young_stage as S
from tests.conftest import requires_db


@pytest.mark.parametrize("name,expected", [
    ("Kurs🎓", True), ("kurs", True), ("Kurs sędziowski", True), (" KURS SEDZIOWSKI 🎓", True),
    ("Kursant roku", False), ("Boiskowy", False), ("", False), (None, False),
])
def test_course_badge_name(name, expected):
    assert S.is_course_badge(name) is expected


def test_split_keeps_shape_and_reads_disabled():
    assert S.split_badges({"Kurs🎓": True, "Boiskowy": True}) == ({"Boiskowy": True}, True)
    assert S.split_badges({"Kurs🎓": False}) == ({}, False)
    assert S.split_badges('{"Kurs🎓": true}') == ({}, True)
    assert S.split_badges(["Kurs🎓", "A"]) == (["A"], True)
    assert S.split_badges(None) == ({}, False)


def test_virtual_badge_never_doubles():
    assert S.with_course({"A": True}, True) == {"A": True, S.COURSE_BADGE: True}
    assert S.with_course(["A", S.COURSE_BADGE], True) == ["A", S.COURSE_BADGE]
    assert S.with_course({"A": True}, False) == {"A": True}


def test_clean_stage():
    assert S.clean_stage("COURSE") == "course"
    assert S.clean_stage("xx") == "young"


@requires_db
async def test_conversion_moves_people_once():
    from app.db import badges as B, database as db, province_judges as J, young_referees as T

    await db.connect()
    ids = ["pt-1", "pt-2", "pt-3"]

    async def clean():
        await db.execute(J.delete().where(J.c.judge_id.in_(ids)))
        await db.execute(T.delete().where(T.c.full_name.ilike("pytest%")))
        await db.execute(B.delete().where(B.c.name == S.COURSE_BADGE))

    await clean()
    try:
        await db.execute(B.insert().values(name=S.COURSE_BADGE))
        for jid, badges in (("pt-1", {S.COURSE_BADGE: True, "Inny": True}), ("pt-2", {"Inny": True}), ("pt-3", {S.COURSE_BADGE: True})):
            await db.execute(J.insert().values(judge_id=jid, full_name=f"PYTEST {jid}", province="ŚLĄSKIE", badges=badges))
        # pt-1 stoi już na liście bez numeru, pt-2 jest młodym, pt-3 nie ma go wcale.
        await db.execute(T.insert().values(full_name="Pytest PT-1", province="ŚLĄSKIE", is_active=True))
        await db.execute(T.insert().values(full_name="PYTEST pt-2", base_judge_id="pt-2", province="ŚLĄSKIE", is_active=True))

        assert sorted(await S.convert_badges()) == ["pt-1", "pt-3"]
        assert await S.convert_badges() == []
        assert await S.stages_by_judge(ids) == {"pt-1": "course", "pt-2": "young", "pt-3": "course"}
        row = await db.fetch_one(J.select().where(J.c.judge_id == "pt-1"))
        raw = row["badges"]
        assert (json.loads(raw) if isinstance(raw, str) else raw) == {"Inny": True}
        assert await db.fetch_one(B.select().where(B.c.name == S.COURSE_BADGE)) is None
        # Wpis bez numeru został uzupełniony, a nie zdublowany.
        assert await db.fetch_val("SELECT count(*) FROM young_referees WHERE lower(full_name) = 'pytest pt-1'") == 1
    finally:
        await clean()
        await db.disconnect()
