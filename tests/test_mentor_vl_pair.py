"""Wideoteka w parze i lekcje (runda 2): reguły i trasy na atrapie connectora (bez sieci)."""

from fastapi import Response

from app import mentor_vl_pair_rules as PR
from tests.mentor_panel_support import JUDGES, MENTOR, PAIR, STRANGER
from tests.test_mentor_vl import CLIP_SOLVED, SOLVED, TODO, actor, denied, env  # noqa: F401 - fixture

A, B = JUDGES


def test_compare_hides_partner_answers_until_viewer_solved():
    activity = [{"judge_id": "a", "clip_id": 1, "hits": 2, "marks": 2}, {"judge_id": "b", "clip_id": 1, "hits": 1, "marks": 2},
                {"judge_id": "b", "clip_id": 2, "hits": 0, "marks": 1}]
    answers = [{"judge_id": "b", "clip_id": 1, "chosen": '["Rzut karny"]', "hits": 1, "marks": 2},
               {"judge_id": "b", "clip_id": 2, "chosen": '["Grać dalej"]', "hits": 0, "marks": 1}]
    out = PR.compare("a", ["a", "b"], activity, answers, {1: {"clip_code": "X1"}})
    by = {i["clip_id"]: i for i in out["items"]}
    assert by[1]["by"]["b"]["chosen"] == ["Rzut karny"] and by[1]["same"] is False and by[1]["clip_code"] == "X1"
    assert "chosen" not in by[2]["by"]["b"] and by[2]["same"] is None
    assert out["totals"]["a"] == {"solved": 1, "full": 1} and out["both"] == 1 and out["differ"] == 1
    assert by[2]["by"]["b"]["grade"] == "miss" and by[1]["by"]["a"]["grade"] == "full"


def test_chosen_from_view():
    got = PR.chosen_from_view({"results": [{"text": "A", "chosen": True}, {"text": "B", "chosen": False}],
                               "score": {"right": 1, "total": 2}})
    assert got == {"chosen": ["A"], "hits": 1, "marks": 2}
    assert PR.chosen_from_view({"results": []}) is None


def test_check_lesson_and_daily_pick():
    clips, title = PR.check_lesson([{"clip_id": 3, "clip_code": "C"}, {"clip_id": 3}, 4], "  Moja   lekcja ")
    assert clips == [{"clip_id": 3, "clip_code": "C"}, {"clip_id": 4, "clip_code": None}] and title == "Moja lekcja"
    for bad in ([], [{"clip_id": 0}], list(range(1, 40))):
        try:
            PR.check_lesson(bad, "")
        except PR.PairRuleError as exc:
            assert exc.code == "VL_LESSON_CLIPS"
        else:
            raise AssertionError(bad)
    cache = {10: {"options": '["Rzut karny dla BIAŁYCH"]'}, 11: {"options": '["Grać dalej"]'},
             1: {"options": '["Rzut karny"]'}, 2: {"options": '["Grać dalej"]'}}
    acc = PR.topic_accuracy([{"clip_id": 1, "hits": 0, "marks": 2}, {"clip_id": 2, "hits": 2, "marks": 2}], cache)
    picked, weak = PR.pick_daily([{"clip_id": 11, "clip_code": "G"}, {"clip_id": 10, "clip_code": "K"}], cache, acc, size=1)
    assert picked == [{"clip_id": 10, "clip_code": "K"}] and weak and weak[0] in ("Rzut karny",)
    only, title = PR.pick_daily([{"clip_id": 11, "clip_code": "G"}, {"clip_id": 10, "clip_code": "K"}], cache, acc, size=5,
                                topics=["Gra dalej"])
    assert only == [{"clip_id": 11, "clip_code": "G"}] and title == ["Gra dalej"]
    try:
        PR.pick_daily([{"clip_id": 10}], cache, acc, topics=["Bramkarz"])
    except PR.PairRuleError as exc:
        assert exc.code == "VL_DAILY_TOPICS"
    else:
        raise AssertionError("bez klipów w temacie")
    import random as _r
    many = [{"clip_id": i, "clip_code": f"C{i}"} for i in range(20)]
    drawn, none = PR.pick_daily(many, {}, {}, size=5, draw=_r.Random(3))
    assert len(drawn) == 5 and none == [] and len({c["clip_id"] for c in drawn}) == 5
    assert [c["clip_id"] for c in drawn] != [c["clip_id"] for c in PR.pick_daily(many, {}, {}, size=5)[0]]
    assert PR.daily_args(["Rzut karny", "Rzut karny", "Nieznany", 3], 10) == (["Rzut karny"], 10)
    assert PR.daily_args(None, 8) == ([], 8) and PR.daily_args(None, 31)[1] == PR.DAILY_SIZE and PR.daily_args(None, 0)[1] == PR.DAILY_SIZE and PR.daily_args([], True)[1] == PR.DAILY_SIZE
    assert PR.weakest({"Gra dalej": 1.0, "Rzut karny": 0.0, "Obce": 0.0}) == ["Rzut karny", "Gra dalej"]


def test_connection_person_no_label():
    p = PR.connection_person("7", {"full_name": "Jan"}, {"status": "revoked", "external_identity_label": "jan#1"}, "judge",
                             "7", lambda v: v)
    assert p["status"] == "unconfigured" and "account_label" not in p and p["me"] is True


def test_porownanie_w_parze_trasa(env):
    async def go():
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        env.fake.lists[f"personal-{B}"] = (200, SOLVED)
        await env.vl.vl_summary(Response(), real=await actor(env, A))
        await env.vl.vl_summary(Response(), real=await actor(env, B))
        env.fake.clips[f"personal-{B}"] = (200, {**CLIP_SOLVED, "clip_id": 1})
        await env.vl.vl_clip(1, Response(), real=await actor(env, B))
        out = await env.vl_pair.pair_compare(PAIR, Response(), await actor(env, A, which="mentor"))
        stranger = await denied(env.vl_pair.pair_compare(PAIR, Response(), await actor(env, STRANGER, which="mentor")))
        return out, stranger

    out, stranger = env.run(go)
    by = {i["clip_id"]: i for i in out["items"]}
    assert out["people"][0]["me"] and out["people"][0]["judge_id"] == A
    assert by[1]["by"][B]["chosen"] == ["Grać dalej", "Rzut karny"]  # A też rozwiązał klip 1
    assert stranger[0] == 403


def test_lekcje_reczna_dzienna_i_cudza(env):
    async def go():
        real = await actor(env, A)
        made = await env.vl_pair.create_lesson(env.vl_pair.LessonBody(clips=[{"clip_id": 1691, "clip_code": "E3691_4a"}]), real)
        bad = await denied(env.vl_pair.create_lesson(env.vl_pair.LessonBody(clips=[]), real))
        env.fake.lists[f"personal-{A}"] = (200, TODO)
        daily = await env.vl_pair.daily_lesson(real)
        picked = await denied(env.vl_pair.daily_lesson(real, env.vl_pair.DailyBody(topics=["Bramkarz"], size=5)))
        stats = await env.vl_pair.topic_stats(Response(), real)
        listed = await env.vl_pair.list_lessons(Response(), real)
        other = await denied(env.vl_pair.delete_lesson(made["id"], await actor(env, B)))
        done = await env.vl_pair.finish_lesson(made["id"], real)
        await env.vl_pair.delete_lesson(daily["id"], real)
        after = await env.vl_pair.list_lessons(Response(), real)
        return made, bad, daily, listed, other, done, after, stats, picked

    made, bad, daily, listed, other, done, after, stats, picked = env.run(go)
    assert picked[:2] == (409, "VL_DAILY_TOPICS")
    assert stats["sizes"] == [5, 7, 10] and stats["max"] == 30 and "Rzut karny" in stats["topics"] and isinstance(stats["accuracy"], dict)
    assert made["total"] == 1 and made["next_clip_id"] == 1691 and made["kind"] == "manual"
    assert bad[:2] == (422, "VL_LESSON_CLIPS")
    assert daily["kind"] == "daily" and daily["clips"][0]["clip_id"] == 1691 and daily["title"].startswith("Lekcja dnia")
    assert len(listed["lessons"]) == 2 and other[:2] == (404, "VL_LESSON_NOT_FOUND")
    assert done["finished_at"] and len(after["lessons"]) == 1


def test_polaczenia_pary(env):
    async def go():
        out = await env.vl_pair.pair_connections(PAIR, Response(), await actor(env, A, which="mentor"))
        mentor = await env.vl_pair.pair_connections(PAIR, Response(), await actor(env, MENTOR, which="mentor"))
        return out, mentor

    out, mentor = env.run(go)
    assert [p["judge_id"] for p in out["people"]][:2] == list(JUDGES)
    assert all("account_label" not in p for p in out["people"]) and out["people"][0]["me"]
    assert mentor["people"]
