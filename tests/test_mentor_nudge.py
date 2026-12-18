"""Szturchnij partnera - reguły podpowiedzi i limitów oraz trasy na małej bazie (bez sieci)."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import Response

from app import mentor_nudge_rules as NR
from tests.mentor_panel_support import COMMITTEE, JUDGES, MENTOR, PAIR, STRANGER
from tests.test_mentor_klip import LIST
from tests.test_mentor_vl import actor, denied, env  # noqa: F401 - fixture

A, B = JUDGES
NOW = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)


# ─── Reguły ────────────────────────────────────────────────────────────────


def test_podpowiedzi_wideoteki_ze_stanu_wyscigu():
    behind = NR.vl_suggestions({"known": True, "solved": 9}, {"known": True, "solved": 4, "last7": 0, "todo": 3})
    ids = [s["id"] for s in behind]
    assert ids[0] == "vl_behind" and "Mam już 9 klipów, Ty 4" in behind[0]["text"]
    assert "vl_idle" in ids and "vl_todo" in ids and "5 klipów przewagi" in behind[1]["text"]
    ahead = NR.vl_suggestions({"known": True, "solved": 1}, {"known": True, "solved": 2, "last7": 3})
    assert ahead[0]["id"] == "vl_ahead" and "2 klipy" in ahead[1]["text"]
    new = NR.vl_suggestions({"known": True, "solved": 1}, None)
    assert new[0]["id"] == "vl_new_me" and "1 klip " in new[0]["text"]
    assert NR.vl_suggestions({"known": True, "solved": 2, "accuracy": 0.5},
                             {"known": True, "solved": 2, "last7": 1, "accuracy": 0.8})[1]["text"].startswith("Twoja skuteczność 80%")


def test_podpowiedzi_klipoteki_z_tablicy_pary():
    board = {"people": [{"judge_id": A, "seen_at": "x"}, {"judge_id": B, "seen_at": "y"}],
             "items": [{"by": {A: {"my_status": "with_pair"}, B: {"my_status": "todo"}}},
                       {"by": {B: {"my_status": "todo"}}}, {"by": {A: {"my_status": "with_pair"}}}]}
    out = NR.klip_suggestions(A, B, board)
    assert [s["id"] for s in out] == ["kl_agree", "kl_todo", "kl_todo2"]
    assert "2 klipach" in out[0]["text"] and "2 klipy" in out[1]["text"]
    assert [s["id"] for s in NR.klip_suggestions(A, B, {"people": [], "items": []})] == ["kl_new"]


def test_dobor_losowanie_i_tekst():
    spec = NR.vl_suggestions({"known": True, "solved": 9}, {"known": True, "solved": 4, "last7": 0, "todo": 3})
    first = NR.pick(spec, "vl", 0)
    assert len(first) == NR.SUGGESTIONS and first[0]["id"] == "vl_behind" and first[-1]["id"].startswith("g_")
    assert NR.pick(spec, "vl", 5) == NR.pick(spec, "vl", 5)
    assert len({s["id"] for s in NR.pick([], "klip", 3)}) == NR.SUGGESTIONS
    assert NR.clean_text("  Hej\n\n ruszaj  🏃 ") == "Hej ruszaj 🏃"
    for bad, code in (("   ", "EMPTY"), ("x" * 161, "TOO_LONG")):
        with pytest.raises(NR.NudgeError) as exc:
            NR.clean_text(bad)
        assert exc.value.code == code
    assert NR.plural(22, "a", "b", "c") == "b" and NR.plural(12, "a", "b", "c") == "c" and NR.plural(5, "a", "b", "c") == "c"
    assert NR.push_title("Anna NOWAK", "klip") == "👉 Anna szturcha Cię · Klipoteka"


@pytest.mark.parametrize("to,area,last,today,code", [
    (A, "vl", None, 0, "SELF"), (MENTOR, "vl", None, 0, "NOT_IN_PAIR"), (B, "x", None, 0, "BAD_AREA"),
    (B, "vl", NOW - timedelta(minutes=3), 0, "COOLDOWN"), (B, "vl", None, NR.DAY_MAX, "DAY_LIMIT")])
def test_limity_wysylki(to, area, last, today, code):
    with pytest.raises(NR.NudgeError) as exc:
        NR.check_send(A, to, [A, B], area, last, today, NOW)
    assert exc.value.code == code
    NR.check_send(A, B, [A, B], "vl", NOW - timedelta(minutes=11), NR.DAY_MAX - 1, NOW)
    assert NR.cooldown_left(NOW - timedelta(minutes=9), NOW) == 60


# ─── Trasy ─────────────────────────────────────────────────────────────────


def _send(env, real, **body):
    payload = {"to": B, "area": "vl", "text": "Gonisz? 🐢"}
    payload.update(body)
    return env.nudge.send_nudge(PAIR, env.nudge.NudgeBody(**payload), actor=real)


def test_opcje_wysylka_push_i_ponowienie(env):
    async def go():
        env.fake.klist[f"personal-{B}"] = (200, LIST)
        await env.klip.klip_list(Response(), section="", season_id=None, q="", offset=0, limit=50, my_task=[],
                                 done_state=[], situation_type=[], video_tags=[], real=await actor(env, B))
        me = await actor(env, A, which="mentor")
        opts = await env.nudge.nudge_options(PAIR, Response(), area="klip", seed=0, actor=me)
        first = await _send(env, me, area="klip", text="  Masz klip  do oceny ⏰ ", key="k-1")
        again = await _send(env, me, area="klip", text="inna", key="k-1")
        cool = await denied(_send(env, me, area="klip", text="Jeszcze raz", key="k-2"))
        other_area = await _send(env, me, area="vl", key="k-3")
        after = await env.nudge.nudge_options(PAIR, Response(), area="klip", seed=1, actor=me)
        partner = await env.nudge.nudge_options(PAIR, Response(), area="vl", seed=0, actor=await actor(env, B, which="mentor"))
        return opts, first, again, cool, other_area, after, partner

    opts, first, again, cool, other_area, after, partner = env.run(go)
    assert [t["judge_id"] for t in opts["targets"]] == [B] and opts["can_send"] is True and opts["text_max"] == 160
    sug = opts["targets"][0]["suggestions"]
    assert sug[0]["id"] in ("kl_todo", "kl_todo2") and "1 klip" in sug[0]["text"]  # B ma jeden klip „do zrobienia”
    assert first["created"] is True and first["nudge"]["text"] == "Masz klip do oceny ⏰"
    assert again["created"] is False and again["nudge"]["id"] == first["nudge"]["id"]
    assert cool[0] == 429 and cool[1] == "COOLDOWN"
    assert other_area["created"] is True
    assert len(env.sent) == 2  # ponowienie i odmowa bez drugiego pusha
    push = env.sent[0]
    assert push["recipients"] == [B] and push["target"] == "video_library" and push["title"] == "👉 Anna szturcha Cię · Klipoteka"
    assert {k: push["extra"][k] for k in ("dzial", "nudge", "inbox")} == {"dzial": "klipoteka", "nudge": "1", "inbox": "klipoteka"} and push["extra"]["nudgeId"] and push["link"].endswith("/bastion?dzial=klipoteka")
    assert env.sent[1]["extra"]["dzial"] == "wideoteka" and not env.sent[1]["link"].endswith("dzial=klipoteka")
    assert after["sent_today"] == 2 and 0 < after["targets"][0]["cooldown_s"] <= 600
    assert len(after["recent"]) == 2 and all(r["mine"] for r in after["recent"])
    assert [r["mine"] for r in partner["recent"]] == [False, False] and partner["targets"][0]["judge_id"] == A


def test_odmowy(env):
    async def go():
        stranger = await denied(env.nudge.nudge_options(PAIR, Response(), area="vl", seed=0,
                                                        actor=await actor(env, STRANGER, which="mentor")))
        committee = await denied(_send(env, await actor(env, COMMITTEE, which="mentor"), key="c"))
        bad_area = await denied(env.nudge.nudge_options(PAIR, Response(), area="zly", seed=0,
                                                        actor=await actor(env, A, which="mentor")))
        mentor_target = await denied(_send(env, await actor(env, A, which="mentor"), to=MENTOR))
        mentor_opts = await env.nudge.nudge_options(PAIR, Response(), area="vl", seed=0,
                                                    actor=await actor(env, MENTOR, which="mentor"))
        return stranger, committee, bad_area, mentor_target, mentor_opts

    stranger, committee, bad_area, mentor_target, mentor_opts = env.run(go)
    assert stranger[0] == 403 and committee[0] == 403 and bad_area[1] == "BAD_AREA"
    assert mentor_target[1] == "NOT_IN_PAIR" and not env.sent
    assert sorted(t["judge_id"] for t in mentor_opts["targets"]) == [A, B]


def test_stan_do_zrobienia_jak_moja_kolej(env):
    async def go():
        real = await actor(env, A)
        env.fake.klist[f"personal-{A}"] = (200, LIST)
        await env.klip.klip_list(Response(), section="", season_id=None, q="", offset=0, limit=50, my_task=[],
                                 done_state=[], situation_type=[], video_tags=[], real=real)
        before = await env.klip.pair_clips_status(PAIR, await actor(env, B, which="mentor"))
        empty = {**LIST, "items": [], "filters": {**LIST["filters"], "section": {"sections": ["my_action", "nominee"],
                                                                                 "counts": {"my_action": 0, "nominee": 2}}}}
        env.fake.klist[f"personal-{A}"] = (200, empty)
        await env.klip.klip_list(Response(), section="my_action", season_id=None, q="", offset=0, limit=50, my_task=[],
                                 done_state=[], situation_type=[], video_tags=[], real=real)
        return before, await env.klip.pair_clips_status(PAIR, await actor(env, B, which="mentor"))

    before, after = env.run(go)
    status = lambda board: {i["clip_code"]: i["by"][A]["my_status"] for i in board["items"]}  # noqa: E731
    assert status(before)["E3821_1"] == "todo"
    assert status(after) == {"E3821_1": None, "E3821_2": "with_pair", "E3762_4b": "done"}
