"""Wideoteka Bastionu w Mentorze - reguły i trasy BAZY na atrapie connectora (bez sieci)."""

import json

import httpx
import pytest
from fastapi import HTTPException, Response
from starlette.requests import Request

from app import mentor_vl_rules as VR
from tests.mentor_panel_support import ADMIN, JUDGES, MENTOR, PAIR, STRANGER, Env

A, B = JUDGES

TODO = {"tab": "todo", "counts": {"todo": 2, "solved": 1},
        "filters": {"seasons": [{"id": 195, "name": "2026/2027"}], "video_tags": [], "educational_levels": [], "quiz": []},
        "items": [{"clip_id": 1691, "clip_code": "E3691_4a", "favourite": False}]}
SOLVED = {"tab": "solved", "counts": {"todo": 2, "solved": 3}, "filters": {"seasons": [], "quiz": ["correct", "x"]},
          "items": [
              {"clip_id": 1, "clip_code": "A", "video_tags": ["VR", "BLUE_CARD"], "result": {"right": 4, "total": 4},
               "score": {"full_home": 29, "full_away": 27, "pen_home": 0, "pen_away": 0, "missing": False}},
              {"clip_id": 2, "clip_code": "B", "video_tags": ["VR"], "result": {"right": 2, "total": 3}},
              {"clip_id": 3, "clip_code": "C", "exempt": True, "result": None}]}
CLIP_TODO = {"clip_id": 1691, "clip_code": "E3691_4a", "favourite": False, "solved": False, "exempt": False,
             "next_clip_id": None, "question": "Jaka decyzja?", "video": {"embed_url": "https://iframe.mediadelivery.net/embed/1/g?token=S"},
             "subanswers": [{"id": 1019, "text": "Grać dalej"}, {"id": 1020, "text": "Rzut karny", "correct": True}],
             "results": [], "score": None, "reveal": None}
CLIP_SOLVED = {**CLIP_TODO, "solved": True, "subanswers": [], "next_clip_id": 7, "score": {"right": 1, "total": 2},
               "results": [{"id": 1019, "text": "Grać dalej", "correct": False, "chosen": True},
                           {"id": 1020, "text": "Rzut karny", "correct": True, "chosen": True}],
               "reveal": {"game": {"game_code": "SM/58", "score": {"full_home": 1, "full_away": 2}}, "video_tags": ["VR"],
                          "description": "Opis", "interpretation": "Interp", "correct_decision": "Rzut karny",
                          "frames": [{"src": "/media/f1.jpg", "portal_path": "/media/f1.jpg", "ms": 1500, "caption": "Kontakt",
                                      "marks": [{"type": "arrow", "points": [1, 2, 3, 4], "evil": {"x": 1}}]},
                                     {"src": "https://cdn.example/f2.jpg", "portal_path": None, "ms": 2},
                                     {"src": "http://bad.example/f3.jpg", "portal_path": None}]}}


# ─── Reguły ────────────────────────────────────────────────────────────────


def test_scopes_tylko_osobiste():
    assert VR.scopes_for(personal_on=True) == ["personal"]
    assert VR.scopes_for(personal_on=False) == []


def test_list_query_solved_filters_only_on_solved():
    assert VR.list_query("todo", None, " x ", True, ["correct"], ["VR"], []) == {"tab": "todo", "q": "x", "favourite": "true"}
    q = VR.list_query("solved", 195, "", False, ["correct"], ["VR"], ["PRO2028"])
    assert q == {"tab": "solved", "season_id": 195, "quiz": ["correct"], "video_tags": ["VR"], "educational_level": ["PRO2028"]}
    for bad in (("all", None, "", [], []), ("solved", None, "", ["x"], []), ("solved", None, "a\nb", [], [])):
        with pytest.raises(VR.VlRuleError):
            VR.list_query(bad[0], bad[1], bad[2], False, bad[3], bad[4], [])


def test_check_selected():
    assert VR.check_selected([3, 1]) == [3, 1]
    for bad in ([], [1, 1], [0], [True], "1", [1.5]):
        with pytest.raises(VR.VlRuleError):
            VR.check_selected(bad)


def test_list_view_and_stats():
    v = VR.list_view(SOLVED)
    assert v["filters"]["quiz"] == ["correct"] and v["items"][0]["score"] == "29:27"
    st = VR.stats(v["items"])
    assert st["solved"] == 2 and st["full"] == 1 and st["own"] == 1 and st["right"] == 6 and st["total"] == 7
    assert st["by_tag"][0] == {"tag": "VR", "solved": 2, "full": 1}
    assert VR.stats([])["accuracy"] is None


def test_score_text_penalties():
    assert VR.score_text({"full_home": 30, "full_away": 30, "pen_home": 5, "pen_away": 4}) == "30:30 k. 5:4"
    assert VR.score_text({"missing": True, "full_home": 1, "full_away": 1}) is None


def test_clip_view_hides_key_before_answer_and_marks_after():
    todo = VR.clip_view(CLIP_TODO, lambda p: None)
    assert all("correct" not in s for s in todo["subanswers"]) and todo["reveal"] is None and todo["results"] == []
    own = VR.clip_view({**CLIP_TODO, "exempt": True}, lambda p: None)
    assert own["subanswers"][1]["correct"] is True
    done = VR.clip_view(CLIP_SOLVED, lambda p: "/signed" + p)
    assert [r["state"] for r in done["results"]] == ["incorrect_chosen", "correct_chosen"]
    frames = done["reveal"]["frames"]
    assert [f["src"] for f in frames] == ["/signed/media/f1.jpg", "https://cdn.example/f2.jpg"]  # http odrzucony
    assert frames[0]["marks"] == [{"type": "arrow", "points": [1, 2, 3, 4]}]
    assert done["reveal"]["game"]["score"] == "1:2" and done["next_clip_id"] == 7


def test_frame_signature():
    exp = 2_000_000_000
    sig = VR.sign_frame("k" * 40, "/a.jpg", "personal", "101", exp)
    assert VR.frame_ok("k" * 40, "/a.jpg", "personal", "101", exp, sig, now=1)
    assert not VR.frame_ok("k" * 40, "/a.jpg", "personal", "102", exp, sig, now=1)  # inne konto
    assert not VR.frame_ok("k" * 40, "/a.jpg", "personal", "101", exp, sig, now=exp + 1)  # po terminie
    assert not VR.frame_ok("", "/a.jpg", "personal", "101", exp, sig, now=1)


# ─── Trasy ─────────────────────────────────────────────────────────────────


class FakeConnector:
    def __init__(self):
        self.calls = []
        self.lists = {}  # klucz -> (http, body)
        self.clips = {}
        self.answer = {}
        self.frame = (200, b"JPEG", "image/jpeg")
        self.klist = {}
        self.kctx = {}
        self.kwrite = {}
        self.thumb = (200, {"jpeg_b64": "SlBFRw==", "duration_s": 12.0})
        self.play = (200, {"code": "OK", "embed_url": "https://iframe.mediadelivery.net/embed/1/full?token=S", "duration_s": 5400})

    def key(self, p):
        return "default" if p.get("scope") == "default" else f"personal-{p.get('judge_id')}"

    def handler(self, request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        body = json.loads(request.content) if request.content else {}
        self.calls.append((request.method, request.url.path, params or body))
        path = request.url.path
        not_conn = (409, {"error": "BASTION_NOT_CONNECTED"})
        if path == "/video-library":
            http, b = self.lists.get(self.key(params), not_conn)
            return httpx.Response(http, json=b)
        if path == "/video-library/clip":
            http, b = self.clips.get(self.key(params), not_conn)
            return httpx.Response(http, json=b)
        if path == "/video-library/answer":
            http, b = self.answer.get(self.key(body), not_conn)
            return httpx.Response(http, json=b)
        if path == "/video-library/favourite":
            return httpx.Response(200, json={"ok": True})
        if path == "/video-library/thumb":
            return httpx.Response(self.thumb[0], json=self.thumb[1])
        if path == "/clip-library":
            http, b = self.klist.get(self.key(params), not_conn)
            return httpx.Response(http, json=b)
        if path == "/clip-library/context":
            http, b = self.kctx.get(self.key(params), not_conn)
            return httpx.Response(http, json=b)
        if path == "/clip-library/thumb":
            return httpx.Response(self.thumb[0], json=self.thumb[1])
        if path.startswith("/clip-library/"):
            http, b = self.kwrite.get(path.rsplit("/", 1)[1], (200, {"status": "DRAFT"}))
            return httpx.Response(http, json=b)
        if path == "/playback":
            return httpx.Response(self.play[0], json=self.play[1])
        if path == "/video-library/frame":
            return httpx.Response(self.frame[0], content=self.frame[1], headers={"content-type": self.frame[2]})
        return httpx.Response(404, json={"error": "NOT_FOUND"})


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = Env(monkeypatch, tmp_path)
    monkeypatch.setenv("BASTION_ENABLED", "true")
    monkeypatch.setenv("BASTION_STATUS_CACHE_S", "0")
    monkeypatch.setenv("BASTION_CONNECTOR_URL", "http://connector")
    monkeypatch.setenv("BASTION_CONNECTOR_TOKEN", "t" * 40)
    e.fake = FakeConnector()
    e.client = e.bastion_client.ConnectorClient("http://connector", "t" * 40, transport=httpx.MockTransport(e.fake.handler),
                                                breaker=e.bastion_client.Breaker(threshold=99))
    monkeypatch.setattr(e.bastion_client, "get_client", lambda: e.client)
    e.mp = monkeypatch
    return e


async def actor(env, judge, act_as=None, which="base"):
    async def decode(_request, _token):
        return {"judge_id": judge}

    env.mp.setattr(env.auth, "_decode_bearer", decode)
    q = f"act_as={act_as}".encode() if act_as else b""
    r = Request({"type": "http", "method": "POST", "headers": [(b"authorization", b"Bearer x")], "query_string": q, "path": "/"})
    return await (env.auth.base_actor(r) if which == "base" else env.auth.mentor_actor(r))


async def denied(coro):
    try:
        await coro
    except HTTPException as exc:
        return exc.status_code, exc.detail["code"], exc.detail
    raise AssertionError("oczekiwano odmowy")


def lst(env, real, **kw):
    args = dict(tab="todo", season_id=None, q="", favourite=False, quiz=[], video_tags=[], educational_level=[])
    args.update(kw)
    return env.vl.vl_list(Response(), real=real, **args)


def test_sedzia_tylko_wlasnym_kontem_nigdy_domyslnym(env):
    async def go():
        env.fake.lists["default"] = (200, TODO)
        env.fake.lists[f"personal-{A}"] = (200, TODO)
        out = await lst(env, await actor(env, A))
        return out, [c for c in env.fake.calls if c[1] == "/video-library"]

    out, calls = env.run(go)
    assert out["connection_scope"] == "personal" and out["items"][0]["clip_code"] == "E3691_4a"
    assert [c[2]["scope"] for c in calls] == ["personal"] and calls[0][2]["judge_id"] == A


def test_sedzia_bez_polaczenia_dostaje_zaproszenie(env):
    async def go():
        env.fake.lists["default"] = (200, TODO)
        return await denied(lst(env, await actor(env, A)))

    status, code, detail = env.run(go)
    assert (status, code) == (409, "BASTION_AUTH_REQUIRED") and detail["can_connect_personal"] is True
    assert detail["can_renew_default"] is False


def test_admin_tylko_wlasnym_nigdy_domyslnym(env):
    async def go():
        env.fake.lists["default"] = (200, TODO)
        env.fake.lists[f"personal-{ADMIN}"] = (200, SOLVED)
        out = await lst(env, await actor(env, ADMIN), tab="solved", quiz=["correct"])
        return out, [c for c in env.fake.calls if c[1] == "/video-library"]

    out, calls = env.run(go)
    assert out["connection_scope"] == "personal"
    assert [c[2]["scope"] for c in calls] == ["personal"] and calls[0][2]["quiz"] == "correct"


def test_act_as_nie_pozycza_konta_mentora(env):
    async def go():
        env.fake.lists[f"personal-{MENTOR}"] = (200, TODO)
        env.fake.lists[f"personal-{ADMIN}"] = (200, TODO)
        out = await lst(env, await actor(env, ADMIN, act_as=MENTOR))
        return out, [c for c in env.fake.calls if c[1] == "/video-library"]

    out, calls = env.run(go)
    assert all(c[2].get("judge_id") in (None, ADMIN) for c in calls)


def test_summary(env):
    async def go():
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        return await env.vl.vl_summary(Response(), real=await actor(env, A))

    out = env.run(go)
    assert out["stats"]["solved"] == 2 and out["counts"]["solved"] == 3


def test_klip_i_podpisana_klatka(env):
    async def go():
        env.fake.clips[f"personal-{A}"] = (200, CLIP_SOLVED)
        real = await actor(env, A)
        clip = await env.vl.vl_clip(1691, Response(), real=real)
        src = clip["reveal"]["frames"][0]["src"]
        from urllib.parse import parse_qs, urlsplit

        q = {k: v[0] for k, v in parse_qs(urlsplit(src).query).items()}
        img = await env.vl.vl_frame(q["p"], q["s"], q["j"], int(q["e"]), q["sig"])
        bad = await denied(env.vl.vl_frame(q["p"], q["s"], "102", int(q["e"]), q["sig"]))
        return clip, src, img, bad, [c for c in env.fake.calls if c[1] == "/video-library/frame"]

    clip, src, img, bad, frame_calls = env.run(go)
    assert src.startswith("/mentor-panel/bastion/video-library/frame?")
    assert img.body == b"JPEG" and img.media_type == "image/jpeg"
    assert bad[:2] == (403, "FRAME_LINK") and len(frame_calls) == 1
    assert frame_calls[0][2] == {"scope": "personal", "judge_id": A, "path": "/media/f1.jpg"}


def test_klip_nie_istnieje(env):
    async def go():
        env.fake.clips[f"personal-{A}"] = (404, {"error": "VL_NOT_FOUND"})
        return await denied(env.vl.vl_clip(5, Response(), real=await actor(env, A)))

    assert env.run(go)[:2] == (404, "VL_NOT_FOUND")


def test_odpowiedz_i_juz_odpowiedziano(env):
    async def go():
        env.fake.answer[f"personal-{A}"] = (200, CLIP_SOLVED)
        real = await actor(env, A)
        out = await env.vl.vl_answer(1691, env.vl.AnswerBody(selected=[1020]), Response(), real=real)
        env.fake.answer[f"personal-{A}"] = (409, {"error": "VL_ALREADY_ANSWERED"})
        env.fake.clips[f"personal-{A}"] = (200, CLIP_SOLVED)
        again = await env.vl.vl_answer(1691, env.vl.AnswerBody(selected=[1020]), Response(), real=real)
        empty = await denied(env.vl.vl_answer(1691, env.vl.AnswerBody(selected=[]), Response(), real=real))
        off = None
        env.fake.answer[f"personal-{A}"] = (403, {"error": "VL_WRITES_DISABLED"})
        off = await denied(env.vl.vl_answer(1691, env.vl.AnswerBody(selected=[1]), Response(), real=real))
        return out, again, empty, off, [c for c in env.fake.calls if c[1] == "/video-library/answer"]

    out, again, empty, off, calls = env.run(go)
    assert out["already_answered"] is False and out["score"] == {"right": 1, "total": 2}
    assert again["already_answered"] is True and again["solved"] is True
    assert empty[:2] == (422, "BAD_ANSWER") and off[:2] == (503, "VL_WRITES_DISABLED")
    assert calls[0][2] == {"scope": "personal", "judge_id": A, "clip_id": 1691, "selected": [1020]}
    assert len(calls) == 3  # pusta odpowiedź nie trafia do connectora


def test_polecenia_dla_pary(env):
    async def go():
        mentor = await actor(env, MENTOR, which="mentor")
        made = await env.vl.create_share(PAIR, env.vl.ShareBody(clip_id=2310, clip_code="R3E7M", note="Zobaczcie"), mentor)
        again = await env.vl.create_share(PAIR, env.vl.ShareBody(clip_id=2310, clip_code="R3E7M"), mentor)
        judge = await actor(env, A, which="mentor")
        listed = await env.vl.list_shares(PAIR, judge)
        stranger = await denied(env.vl.list_shares(PAIR, await actor(env, STRANGER, which="mentor")))
        nope = await denied(env.vl.delete_share(PAIR, made["share"]["id"], judge))
        gone = await env.vl.delete_share(PAIR, made["share"]["id"], mentor)
        return made, again, listed, stranger, nope, gone, await env.vl.list_shares(PAIR, judge)

    made, again, listed, stranger, nope, gone, after = env.run(go)
    assert made["created"] is True and again["created"] is False and again["share"]["id"] == made["share"]["id"]
    assert [s["clip_code"] for s in listed["shares"]] == ["R3E7M"] and listed["shares"][0]["can_delete"] is False
    assert stranger[0] in (403, 404) and nope[:2] == (403, "FORBIDDEN")
    assert gone == {"ok": True} and after["shares"] == []
    assert env.sent and "R3E7M" in env.sent[0]["body"]


def test_wylaczona_integracja(env):
    async def go():
        env.mp.setenv("BASTION_ENABLED", "false")
        return await denied(lst(env, await actor(env, A)))

    assert env.run(go)[:2] == (404, "BASTION_DISABLED")


# --- Handball Bastion 2.0: kafle, wyszukiwanie, dziennik, wyscig, pamiec podreczna (06.12.2026) ---

import datetime as _dt


def test_fold_topics_and_search_rules():
    assert VR.fold("Wykluczenie ŁOKCIEM") == "wykluczenie lokciem"
    opts = ["Grać dalej, rzut od bramki dla CZERWONYCH.", "Rzut karny dla BIAŁYCH.", "Wykluczenie dla BIAŁEGO 6."]
    assert VR.topics(opts, "Jaka decyzja jest prawidłowa?") == ["Wykluczenie", "Rzut karny", "Rzut od bramki"]
    cache = {"question": "Jaka decyzja?", "options": json.dumps(opts), "has_reveal": True,
             "interpretation": "Zawodnik atakuje ramię rzucającego od tyłu - to niesportowe zachowanie.",
             "correct_decision": "Rzut karny i 2 min", "video_tags": "[]"}
    row = {"clip_code": "E3821_1", "game_code": "LCK/63", "home_team": "SPR Olkusz"}
    assert VR.search_match("olkusz", row, cache, False)["field"] == "code"
    assert VR.search_match("karny białych", row, cache, False)["field"] == "options"
    assert VR.search_match("niesportowe", row, cache, False) is None  # wykładnia nie dla nierozwiązanych
    hit = VR.search_match("niesportowe", row, cache, True)
    assert hit["field"] == "interpretation" and "niesportowe" in hit["snippet"]


def test_activity_plan_baseline_then_today():
    today = _dt.date(2026, 12, 6)
    items = [{"clip_id": 1, "result": {"right": 2, "total": 2}}, {"clip_id": 2, "result": {"right": 1, "total": 2}}]
    base = VR.activity_plan({}, items, today)
    assert [(p["clip_id"], p["day"], p["source"]) for p in base] == [(1, None, "baseline"), (2, None, "baseline")]
    more = VR.activity_plan({1: {}, 2: {}}, items + [{"clip_id": 3, "result": {"right": 3, "total": 3}}], today)
    assert [(p["clip_id"], p["day"], p["source"]) for p in more] == [(3, today, "sync")]


def test_heatmap_weeks_streak():
    today = _dt.date(2026, 12, 6)  # niedziela
    e = [{"day": today, "hits": 2, "marks": 2}, {"day": today - _dt.timedelta(days=1), "hits": 1, "marks": 2},
         {"day": today - _dt.timedelta(days=1), "hits": 3, "marks": 3}, {"day": today - _dt.timedelta(days=5), "hits": 1, "marks": 1},
         {"day": None}]
    h = VR.heatmap(e, today, weeks=2)
    assert h["start"] == "2026-11-23" and len(h["days"]) == 14
    assert h["total"] == 4 and h["active_days"] == 3 and h["streak"] == 2 and h["max"] == 2 and h["last7"] == 4
    assert h["days"][-1] == {"d": "2026-12-06", "n": 1, "full": 1}


def test_heatmap_dni_wszystko_rozwiazane_zamrazaja_serie():
    today = _dt.date(2026, 12, 27)  # niedziela
    d = lambda n: today - _dt.timedelta(days=n)  # noqa: E731
    e = [{"day": d(6)}, {"day": d(5)}, {"day": d(2)}, {"day": d(1)}]  # pn, wt, pt, sob; śr i czw bez klipu
    plain = VR.heatmap(e, today, weeks=1)
    assert (plain["streak"], plain["best_streak"]) == (2, 2) and "frozen" not in plain["days"][2]
    # śr i czw wszystko rozwiązane: pod lodem, seria trwa (bez dokładania), dziś też pod lodem
    h = VR.heatmap(e, today, weeks=1, frozen=[d(4), d(3), today, d(1)])
    assert (h["streak"], h["best_streak"], h["frozen_days"]) == (4, 4, 3)
    assert h["days"][2] == {"d": "2026-12-23", "n": 0, "full": 0, "frozen": True} and h["days"][-1]["frozen"] is True
    assert "frozen" not in h["days"][-2]  # dzień z klipem nigdy nie jest „pod lodem”
    # zamrożony tylko czw: śr dalej przerywa serię
    assert VR.heatmap(e, today, weeks=1, frozen=[d(3)])["streak"] == 2


def test_wszystko_rozwiazane_tylko_z_licznika_portalu():
    assert VR.all_done({"counts": {"todo": 0, "solved": 120}}) is True
    assert VR.all_done({"counts": {"todo": "0", "solved": "5"}}) is True
    assert VR.all_done({"counts": {"todo": 1, "solved": 120}}) is False
    assert VR.all_done({"counts": {"solved": 120}}) is False  # brak licznika = nie wiemy
    assert VR.all_done({"counts": {"todo": 0, "solved": 0}}) is False  # pusta biblioteka / brak danych
    assert VR.all_done({"items": []}) is False and VR.all_done({}) is False


def test_lista_z_kaflami_i_wyszukiwaniem(env):
    async def go():
        real = await actor(env, A)
        env.fake.lists[f"personal-{A}"] = (200, TODO)
        first = await lst(env, real)
        queued = await env.db.fetch_all(env.T["mentor_vl_clip_cache"].select())
        env.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        await env.vl.run_once()  # pytanie
        env.mp.setattr(env.media, "storage_ready", lambda: True)
        env.mp.setattr(env.media, "put_file", lambda path, key, ctype: 4)
        env.mp.setattr(env.media, "object_key", lambda *parts: "/".join(("t",) + parts))
        await env.vl.run_once()  # miniatura
        second = await lst(env, real)
        found = await lst(env, real, q="karny")
        none = await lst(env, real, q="wykluczenie")
        return first, [dict(r) for r in queued], second, found, none

    first, queued, second, found, none = env.run(go)
    assert first["items"][0]["question"] is None and first["items"][0]["info_pending"] is True
    assert queued[0]["clip_id"] == 1691 and queued[0]["requested_by"] == A
    tile = second["items"][0]
    assert tile["question"] == "Jaka decyzja?" and tile["options"] == ["Grać dalej", "Rzut karny"]
    assert tile["topics"] == ["Rzut karny", "Gra dalej"] and tile["thumb_url"].startswith("/mentor-panel/bastion/video-library/thumb/1691.jpg?s=")
    assert "correct_decision" not in tile  # nierozwiązany: bez zajawki odpowiedzi
    assert found["items"][0]["match"]["field"] == "options" and none["items"] == []


def test_podsumowanie_dziennik_i_wyscig(env):
    async def go():
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        first = await env.vl.vl_summary(Response(), real=await actor(env, A))
        more = {**SOLVED, "items": SOLVED["items"] + [{"clip_id": 9, "clip_code": "N", "result": {"right": 2, "total": 2}}]}
        env.fake.lists[f"personal-{A}"] = (200, more)
        second = await env.vl.vl_summary(Response(), real=await actor(env, A))
        race = await env.vl.pair_race(PAIR, await actor(env, B, which="mentor"))
        stranger = await denied(env.vl.pair_race(PAIR, await actor(env, STRANGER, which="mentor")))
        return first, second, race, stranger

    first, second, race, stranger = env.run(go)
    assert first["activity"]["total"] == 0 and first["activity"]["tracking_since"]  # linia bazowa bez dni
    assert second["activity"]["total"] == 1 and second["activity"]["days"][-1]["n"] == 1
    people = {p["judge_id"]: p for p in race["people"]}
    assert people[A]["known"] and people[A]["solved"] == 3 and people[A]["todo"] == 2 and people[A]["last7"] == 1
    assert people[B]["known"] is False and stranger[0] == 403


def test_wyscig_liczy_jak_zakladki(env):
    """Liczby wyscigu = liczniki zakladek z kazdego odczytu listy bez filtrow (z wlasnymi klipami bez wyniku)."""
    async def go():
        real = await actor(env, A)
        env.fake.lists[f"personal-{A}"] = (200, {**SOLVED, "counts": {"todo": 121, "solved": 7}})
        await env.vl.vl_summary(Response(), real=real)
        one = await env.vl.pair_race(PAIR, await actor(env, B, which="mentor"))
        env.fake.lists[f"personal-{A}"] = (200, {**TODO, "counts": {"todo": 120, "solved": 8}})
        await lst(env, real)
        two = await env.vl.pair_race(PAIR, await actor(env, B, which="mentor"))
        env.fake.lists[f"personal-{A}"] = (200, {**TODO, "counts": {"todo": 3, "solved": 1}})
        await lst(env, real, favourite=True)
        three = await env.vl.pair_race(PAIR, await actor(env, B, which="mentor"))
        return [{p["judge_id"]: p for p in r["people"]}[A] for r in (one, two, three)]

    one, two, three = env.run(go)
    assert (one["solved"], one["all"]) == (7, 128)
    assert (two["solved"], two["todo"], two["all"]) == (8, 120, 128) and two["accuracy"] == one["accuracy"]
    assert (three["solved"], three["all"]) == (8, 128)  # lista z filtrem nie rusza wyscigu


def test_odpowiedz_z_bazy_trafia_do_dziennika(env):
    async def go():
        real = await actor(env, A)
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        await env.vl.vl_summary(Response(), real=real)
        env.fake.answer[f"personal-{A}"] = (200, {**CLIP_SOLVED, "clip_id": 1691})
        await env.vl.vl_answer(1691, env.vl.AnswerBody(selected=[1020]), Response(), real=real)
        rows = await env.db.fetch_all(env.T["mentor_vl_activity"].select().where(env.T["mentor_vl_activity"].c.clip_id == 1691))
        cache = await env.db.fetch_one(env.T["mentor_vl_clip_cache"].select())
        return [dict(r) for r in rows], dict(cache)

    rows, cache = env.run(go)
    assert rows[0]["source"] == "baza" and rows[0]["day"] is not None and rows[0]["hits"] == 1
    assert cache["has_reveal"] and cache["correct_decision"] == "Rzut karny" and cache["info_status"] == "ready"


def test_miniatura_podpis(env):
    async def go():
        bad = await env.vl.vl_thumb(5, s="zly")
        return bad

    assert env.run(go).status_code == 404


# ─── Dni „wszystko rozwiązane” (27.12.2026) ──────────────────────────────────────────────────────


async def _done_rows(env, who=A):
    t = env.T["mentor_vl_done_days"]
    return [r["day"] for r in await env.db.fetch_all(t.select().where(t.c.judge_id == who))]


def test_licznik_do_rozwiazania_zero_zapisuje_dzien_raz_i_zamraza_mape(env):
    async def go():
        real = await actor(env, A)
        env.fake.lists[f"personal-{A}"] = (200, {**TODO, "counts": {"todo": 1, "solved": 3}})
        await lst(env, real)
        none = await _done_rows(env)
        env.fake.lists[f"personal-{A}"] = (200, {**TODO, "items": [], "counts": {"todo": 0, "solved": 4}})
        await lst(env, real)
        await lst(env, real)  # drugi odczyt tego dnia: nadal jeden wiersz
        env.fake.lists[f"personal-{A}"] = (200, {**TODO, "items": [], "counts": {"todo": 0, "solved": 4}})
        await lst(env, real, favourite=True)  # lista z filtrem nic nie mówi o całości
        env.fake.lists[f"personal-{A}"] = (200, {**SOLVED, "counts": {"todo": 0, "solved": 3}})
        summary = await env.vl.vl_summary(Response(), real=real)
        return none, await _done_rows(env), summary

    none, rows, summary = env.run(go)
    today = env.vl._today()
    assert none == [] and rows == [today]
    assert summary["activity"]["days"][-1] == {"d": today.isoformat(), "n": 0, "full": 0, "frozen": True}


def test_brak_licznika_portalu_nie_zamraza(env):
    async def go():
        real = await actor(env, A)
        env.fake.lists[f"personal-{A}"] = (200, {"tab": "todo", "items": []})
        await lst(env, real)
        return await _done_rows(env)

    assert env.run(go) == []
