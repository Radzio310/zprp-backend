"""Mój przebieg → Na tle innych: twarze na podium tylko tam, gdzie wyścig i tak pokazuje nazwisko (trasa na atrapie)."""

from fastapi import Response

from tests.mentor_panel_support import ADMIN, JUDGES, MENTOR
from tests.test_mentor_race import FULL, WRONG, answer, join, stats
from tests.test_mentor_vl import actor, env  # noqa: F401 - fixture

A, B = JUDGES


def test_podium_twarze_dla_uczestnika_anonimowo_bez_zgody(env):  # noqa: F811 - fixture
    async def go():
        for who, solved, hits, marks in ((A, 30, 27, 30), (B, 20, 20, 30), (MENTOR, 12, 10, 12)):
            await join(env, who)
            await stats(env, who, solved, 120 - solved, hits, marks)
        await join(env, ADMIN, opted=False)
        await stats(env, ADMIN, 5, 115, 1, 5)
        await answer(env, A, FULL)
        await answer(env, B, WRONG)
        await answer(env, MENTOR, FULL)
        inside = await env.race.race_journey(Response(), real=await actor(env, A))
        outside = await env.race.race_journey(Response(), real=await actor(env, ADMIN))
        return inside, outside

    inside, outside = env.run(go)
    pod = inside["compare"]["all"]["answered"]["podium"]
    assert inside["compare"]["opted_in"] is True and len(pod) == 2  # trzy osoby z jedną odpowiedzią: ja na 1. (ex aequo)
    assert all(p["name"] and p["initials"] and p["place"] == 1 and p["value"] == 1.0 for p in pod)
    assert len({p["name"] for p in pod}) == 2  # B i MENTOR, nigdy ja
    # bez zgody: zestawienie jest, ale na podium same wyniki i miejsca
    assert outside["compare"]["opted_in"] is False
    anon = outside["compare"]["all"]["answered"]["podium"]
    assert len(anon) == 3 and all(p["name"] is None and p["initials"] is None and p["photo_url"] is None for p in anon)
    assert outside["compare"]["all"]["answered"]["values"] == [0.0, 1.0, 1.0, 1.0]
