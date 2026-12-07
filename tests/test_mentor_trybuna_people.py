"""Trybuna: twarze (zdjęcia), oś kariery osoby i pary, karta pary (mentor_trybuna_people)."""

import importlib
import sys
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException
from sqlalchemy import update

from tests.mentor_panel_support import JUDGES, PAIR, STRANGER, Env


class _Resp:
    def __init__(self):
        self.headers = {}


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = Env(monkeypatch, tmp_path)
    import app as app_package

    for name in ("app.mentor_trybuna_people", "app.mentor_trybuna_history"):
        monkeypatch.delitem(sys.modules, name, raising=False)
        monkeypatch.delattr(app_package, name.split(".")[1], raising=False)
    e.people = importlib.import_module("app.mentor_trybuna_people")
    importlib.import_module("app.mentor_bastion_search").forget_swr()
    return e


async def photo(env, judge_id, url):
    await env.db.execute(update(env.T["province_judges"]).where(env.T["province_judges"].c.judge_id == judge_id).values(photo_url=url))


async def code_of(coro):
    try:
        await coro
    except HTTPException as exc:
        return exc.status_code, (exc.detail or {}).get("code")
    raise AssertionError("oczekiwano odmowy")


def test_os_kariery_od_najstarszego_z_rola_partnerem_i_sygnalami(env):
    async def go():
        a = await env.actor(JUDGES[0])
        now = datetime.now(timezone.utc)
        await env.ins("saved_matches", match_number="ISM/1", zprp_match_id="m1", data_json={}, status="final", updated_at=now)
        await env.ins("match_streams", match_id="m5", url="https://youtu.be/xyzxyzxyz12", platform="youtube", video_id="xyzxyzxyz12",
                      title="A - B", state="vod", confidence="official", source="test")
        resp = _Resp()
        out = await env.people.referee_timeline(resp, "", JUDGES[0], "", "", a)
        pair = await env.people.referee_timeline(_Resp(), "", JUDGES[0], JUDGES[1], "", a)
        unknown = await env.people.referee_timeline(_Resp(), "Nikt Nieznany", "", "", "", a)
        empty = await code_of(env.people.referee_timeline(_Resp(), "", "", "", "", a))
        current = await env.people.referee_timeline(_Resp(), "", JUDGES[0], "", "current", a)
        older = await env.people.referee_timeline(_Resp(), "", JUDGES[0], "", "older", a)
        return resp.headers, out, pair, unknown, empty, current, older

    headers, out, pair, unknown, empty, current, older = env.run(go)
    assert headers["Cache-Control"] == "no-store"
    ids = [i["id"] for i in out["items"]]
    assert set(ids) == {"m1", "m2", "m5"} and ids.index("m1") < ids.index("m2")   # od najstarszego, nadchodzący na końcu
    by = {i["id"]: i for i in out["items"]}
    assert by["m1"]["role"] == "referee" and by["m1"]["partner"] == "Piotr Lis" and by["m1"]["partner_id"] == JUDGES[1]
    assert by["m1"]["hs"] == 30 and by["m1"]["as"] == 28 and by["m1"]["proel"] is True and by["m1"]["yt"] is False
    assert by["m5"]["yt"] is True and by["m2"]["upcoming"] is True and by["m1"]["upcoming"] is False
    assert by["m1"]["day"] and len(by["m1"]["day"]) == 10
    assert {i["id"] for i in pair["items"]} == {"m1", "m2"} and pair["partner_id"] == JUDGES[1]   # m5: inny partner
    assert unknown["unresolved"] is True and unknown["items"] == [] and empty == (422, "BAD_QUERY")
    # Bieżący sezon najpierw, starsze w tle: razem dokładnie cała oś, bez powtórek; nadchodzące w bieżącym.
    cur, old = [i["id"] for i in current["items"]], [i["id"] for i in older["items"]]
    assert sorted(cur + old) == sorted(ids) and not set(cur) & set(old) and "m2" in cur
    assert all(i["day"] >= current["season_start"] for i in current["items"]) and all(i["day"] < older["season_start"] for i in older["items"])


def test_karta_pary_wspolne_mecze_twarze_i_obserwowanie(env):
    async def go():
        a = await env.actor(JUDGES[0])
        await photo(env, JUDGES[1], "https://foto/102.jpg")
        await env.ins("mentor_trybuna_follows", id="f1", judge_id=JUDGES[0], kind="pair", ref_key="x", name="Anna Nowak + Piotr Lis",
                      judge_ids=f'["{JUDGES[0]}", "{JUDGES[1]}"]', names='["Anna Nowak", "Piotr Lis"]', created_at=datetime.now(timezone.utc))
        card = await env.people.pair_card(_Resp(), f"{JUDGES[0]},{JUDGES[1]}", "", a)
        by_name = await env.people.pair_card(_Resp(), "", "Anna Nowak,Piotr Lis", a)
        one = await code_of(env.people.pair_card(_Resp(), JUDGES[0], "", a))
        return card, by_name, one

    card, by_name, one = env.run(go)
    assert [p["name"] for p in card["people"]] == ["Anna Nowak", "Piotr Lis"]
    assert card["people"][1]["photo_url"] == "https://foto/102.jpg" and card["people"][0]["photo_url"] is None
    z = card["zprp"]
    assert z["matches"] == 2 and [m["zprp_match_id"] for m in z["recent"]] == ["m1"] and [m["zprp_match_id"] for m in z["upcoming"]] == ["m2"]
    assert z["recent"][0]["score"] == "30:28" and card["follow"]["id"] == "f1"
    assert {c["name"] for c in card["competitions"]} == {"I liga mężczyzn", "Liga juniorów"}
    assert by_name["zprp"]["matches"] == 2 and one == (422, "BAD_QUERY")


def test_obserwowani_maja_osoby_ze_zdjeciami_w_kolejnosci_nazwisk(env):
    async def go():
        await photo(env, JUDGES[0], "https://foto/101.jpg")
        await env.ins("mentor_trybuna_follows", id="f1", judge_id=STRANGER, kind="pair", ref_key="x", name="Piotr Lis + Anna Nowak",
                      # numery w innej kolejności niż nazwiska - osoby i tak po nazwiskach
                      judge_ids=f'["{JUDGES[0]}", "{JUDGES[1]}"]', names='["Piotr Lis", "Anna Nowak"]', created_at=datetime.now(timezone.utc))
        await env.ins("mentor_trybuna_follows", id="f2", judge_id=STRANGER, kind="referee", ref_key="y", name="Ktoś Bez Numeru",
                      judge_ids="[]", names='["Ktoś Bez Numeru"]', created_at=datetime.now(timezone.utc))
        return await importlib.import_module("app.mentor_trybuna_feed").my_follows(STRANGER)

    follows = {f["id"]: f for f in env.run(go)}
    p = follows["f1"]["people"]
    assert [x["judge_id"] for x in p] == [JUDGES[1], JUDGES[0]] and p[1]["photo_url"] == "https://foto/101.jpg" and p[0]["photo_url"] is None
    assert follows["f2"]["people"] == [{"name": "Ktoś Bez Numeru", "judge_id": None, "photo_url": None}]


def test_twarze_obsady(env):
    async def go():
        await photo(env, JUDGES[0], "https://foto/101.jpg")
        refs = [{"name": "Anna Nowak", "judge_id": JUDGES[0]}, {"name": "Bez Numeru", "judge_id": None}, {"name": "Piotr Lis", "judge_id": JUDGES[1]}]
        await env.people.faces(refs)
        return refs

    refs = env.run(go)
    assert refs[0]["photo_url"] == "https://foto/101.jpg" and "photo_url" not in refs[1] and refs[2]["photo_url"] is None
    assert PAIR   # para z zasiewu istnieje (moduł nie zależy od niej)
