"""Klipoteka Bastionu w Mentorze - reguły i trasy BAZY na atrapie connectora (bez sieci)."""

import pytest
from fastapi import Response

from app import mentor_klip_rules as KR
from tests.mentor_panel_support import ADMIN, JUDGES, PAIR, STRANGER
from tests.test_mentor_vl import actor, denied, env  # noqa: F401 - fixture

A, B = JUDGES

LIST = {
    "viewer": {"display_name": "Radek"},
    "filters": {"seasons": [{"id": 195, "name": "2026/2027"}], "selected": {"season_id": 195},
                "section": {"sections": ["my_action", "nominee", "done", "evil"], "counts": {"my_action": 2, "nominee": 3}}},
    "items": [
        {"clip_id": 3821, "clip_code": "E3821_1", "game_code": "LCK/63", "date": "2026-12-04", "home_team": "SPR Olkusz",
         "away_team": "SMS ZPRP I Płock", "score": {"full_home": 38, "full_away": 29}, "review_state": "missing_both",
         "my_task": "write", "requested_by": "Marcin Zubek", "flow": "sheet", "new": True},
        {"clip_id": 3822, "clip_code": "E3821_2", "game_code": "LCK/63", "date": "2026-12-04", "review_state": "missing_one_partner",
         "awaiting_role": "pair"},
        {"clip_id": 3762, "clip_code": "E3762_4b", "game_code": "LCK/49", "review_state": "complete", "done_state": "video_library"},
        {"clip_id": 10, "clip_code": "S1", "review_state": None},
    ],
    "paging": {"total": 4, "offset": 0},
}
CTX = {
    "clip_id": 3821, "clip": {"clip_code": "E3821_1", "situation_type": "NORMAL", "video_tags": []},
    "video": {"embed_url": "https://iframe.mediadelivery.net/embed/1/x?token=S"},
    "match": {"game_code": "LCK/63", "home_team": "SPR Olkusz", "nested": {"x": 1}},
    "zprp": {"situation_description": "Faul na rozgrywającym", "game_sec": 1820, "verdict_text": "Do oceny",
             "requester_name": "Marcin Zubek"},
    "review_required": True, "review_form": "nominee", "review_stage": "NOMINEE", "version_count": 1,
    "existing_review": None, "other_reviews": [{"role": "delegate", "reviewer_name": "Marcin Zubek", "reviewer_user_id": 77,
                                                "verdict": {"evaluability": "YES", "decisionEvaluation": "BAD", "description": "x"}}],
    "pair": {"partner_name": "Jan Nowak", "can_propose": True, "pen": None, "proposal": None}, "pair_round": False,
}
YES = {"mode": "submit", "evaluability": "YES", "description": "Sędziowie dali rzut wolny", "decisionEvaluation": "BAD",
       "criteriaMet": "Atak od tyłu na ramię rzucającego = 2 min", "reclip": "NO", "situationType": "TRAINING"}


# ─── Reguły ────────────────────────────────────────────────────────────────


def test_my_status_and_labels():
    rows = {r["clip_code"]: r for r in KR.list_view(LIST)["items"]}
    assert rows["E3821_1"]["my_status"] == "todo" and rows["E3821_1"]["state_label"] == "Moja kolej! (pełny opis)"
    assert rows["E3821_2"]["my_status"] == "with_pair" and rows["E3821_2"]["state_label"] == "Czeka na uzgodnienie w parze"
    assert rows["E3762_4b"]["my_status"] == "done" and rows["E3762_4b"]["state_label"] == "ZAKOŃCZONY · Wideoteka"
    assert rows["S1"]["my_status"] is None and rows["E3821_1"]["score"] == "38:29"
    view = KR.list_view(LIST)
    assert [s["key"] for s in view["sections"]] == ["", "my_action", "nominee", "done"]
    assert view["sections"][1] == {"key": "my_action", "label": "Moja kolej", "count": 2}


def test_context_view_shapes_and_can_edit():
    ctx = KR.context_view(CTX)
    assert ctx["clip_code"] == "E3821_1" and ctx["range_asked"] and ctx["match"] == {"game_code": "LCK/63", "home_team": "SPR Olkusz"}
    assert ctx["sheet"]["description"] == "Faul na rozgrywającym" and ctx["sheet"]["game_sec"] == 1820
    assert ctx["other_reviews"][0]["verdict"]["decisionEvaluation"] == "BAD" and KR.can_edit(ctx)
    locked = KR.context_view({**CTX, "existing_review": {"status": "FINAL", "evaluability": "YES"}})
    assert not KR.can_edit(locked)
    waiting = KR.context_view({**CTX, "pair": {**CTX["pair"], "pen": "partner"}})
    assert not KR.can_edit(waiting)


def test_review_body_like_portal():
    body = KR.review_body(3821, YES, range_asked=True)
    assert body == {"clip_id": 3821, "evaluability": "YES", "description": "Sędziowie dali rzut wolny",
                    "decisionEvaluation": "BAD", "criteriaMet": "Atak od tyłu na ramię rzucającego = 2 min", "reclip": "NO",
                    "situationType": "TRAINING", "finalize": True}
    draft = KR.review_body(3821, {**YES, "mode": "draft", "reclip": None}, range_asked=True)
    assert draft["finalize"] is False and "reclip" not in draft
    prop = KR.review_body(3821, {**YES, "mode": "propose", "inReplyToSeq": 4}, range_asked=True)
    assert prop["propose"] is True and prop["finalize"] is False and prop["inReplyToSeq"] == 4
    off = KR.review_body(3821, {"mode": "submit", "evaluability": "IMPOSSIBLE_OFFCAM", "description": "x"}, range_asked=True)
    assert off == {"clip_id": 3821, "evaluability": "IMPOSSIBLE_OFFCAM", "finalize": True}


@pytest.mark.parametrize("bad", [
    {"mode": "now"}, {"evaluability": "MAYBE"}, {"decisionEvaluation": "OK"}, {"description": ""}, {"criteriaMet": " "},
    {"reclip": None}, {"situationType": "EVIL"}, {"description": "x" * 5000},
    {"evaluability": "IMPOSSIBLE_OTHER", "comment": ""}, {"evaluability": "IMPOSSIBLE_WRONGCLIP", "mode": "propose"},
])
def test_review_body_rejects(bad):
    with pytest.raises(KR.KlipRuleError):
        KR.review_body(3821, {**YES, **bad}, range_asked=True)


# ─── Trasy ─────────────────────────────────────────────────────────────────


def test_lista_tylko_osobistym_kontem_i_stan_dla_pary(env):
    async def go():
        env.fake.klist["default"] = (200, LIST)
        env.fake.klist[f"personal-{A}"] = (200, LIST)
        out = await env.klip.klip_list(Response(), section="", season_id=None, q="", offset=0, limit=50, my_task=[],
                                       done_state=[], situation_type=[], video_tags=[], real=await actor(env, A))
        calls = [c for c in env.fake.calls if c[1] == "/clip-library"]
        board = await env.klip.pair_clips_status(PAIR, await actor(env, B, which="mentor"))
        stranger = await denied(env.klip.pair_clips_status(PAIR, await actor(env, STRANGER, which="mentor")))
        return out, calls, board, stranger

    out, calls, board, stranger = env.run(go)
    assert [c[2]["scope"] for c in calls] == ["personal"] and calls[0][2]["judge_id"] == A
    assert len(out["items"]) == 4 and out["connection_scope"] == "personal"
    by_code = {i["clip_code"]: i for i in board["items"]}
    assert set(by_code) == {"E3821_1", "E3821_2", "E3762_4b"}  # klip bez oceny nie trafia do tablicy pary
    assert by_code["E3821_1"]["by"][A]["my_status"] == "todo" and B not in by_code["E3821_1"]["by"]
    people = {p["judge_id"]: p for p in board["people"]}
    assert people[A]["seen_at"] and people[B]["seen_at"] is None
    assert stranger[0] == 403


def test_bez_polaczenia_zaproszenie(env):
    async def go():
        env.fake.klist["default"] = (200, LIST)
        return await denied(env.klip.klip_list(Response(), section="", season_id=None, q="", offset=0, limit=50, my_task=[],
                                               done_state=[], situation_type=[], video_tags=[], real=await actor(env, ADMIN)))

    status, code, detail = env.run(go)
    assert (status, code) == (409, "BASTION_AUTH_REQUIRED") and detail["can_renew_default"] is False


def test_ocena_wyslanie_i_odmowa_portalu(env):
    async def go():
        real = await actor(env, A)
        env.fake.klist[f"personal-{A}"] = (200, LIST)
        await env.klip.klip_list(Response(), section="", season_id=None, q="", offset=0, limit=50, my_task=[], done_state=[],
                                 situation_type=[], video_tags=[], real=real)
        env.fake.kctx[f"personal-{A}"] = (200, CTX)
        env.fake.kwrite["review"] = (200, {"status": "FINAL", "review_path": "QUORUM"})
        sent = await env.klip.klip_review(3821, env.klip.ReviewBody(**YES), Response(), real=real)
        writes = [c for c in env.fake.calls if c[1] == "/clip-library/review"]
        env.fake.kwrite["review"] = (409, {"error": "CL_CONFLICT", "detail": {"portal_error": "partner_proposed", "message": "x"}})
        refused = await denied(env.klip.klip_review(3821, env.klip.ReviewBody(**YES), Response(), real=real))
        invalid = await denied(env.klip.klip_review(3821, env.klip.ReviewBody(**{**YES, "criteriaMet": ""}), Response(), real=real))
        env.fake.kctx[f"personal-{A}"] = (200, {**CTX, "review_form": None})
        no_form = await denied(env.klip.klip_review(3821, env.klip.ReviewBody(**YES), Response(), real=real))
        row = await env.db.fetch_one(env.T["mentor_klip_status"].select().where(env.T["mentor_klip_status"].c.clip_id == 3821))
        return sent, writes, refused, invalid, no_form, dict(row)

    sent, writes, refused, invalid, no_form, row = env.run(go)
    assert sent["result"]["status"] == "FINAL" and sent["clip"]["clip_code"] == "E3821_1"
    assert writes[0][2]["scope"] == "personal" and writes[0][2]["body"]["finalize"] is True
    assert writes[0][2]["body"]["reclip"] == "NO" and writes[0][2]["body"]["clip_id"] == 3821
    assert refused[:2] == (409, "CL_CONFLICT") and refused[2]["portal_error"] == "partner_proposed" and refused[2]["stale"]
    assert "Ocena z pary" in refused[2]["message"]
    assert invalid[:2] == (422, "CL_INVALID") and no_form[:2] == (403, "CL_NO_FORM")
    assert row["my_status"] == "todo"  # kontekst po zapisie bez FINAL w atrapie = nadal do zrobienia


def test_zgoda_z_para(env):
    async def go():
        real = await actor(env, A)
        prop = {**CTX, "pair": {**CTX["pair"], "pen": "me", "proposal": {"seq": 3, "by": "Jan Nowak", "by_user_id": 501,
                                                                         "verdict": {"evaluability": "YES", "decisionEvaluation": "GOOD"}}}}
        env.fake.kctx[f"personal-{A}"] = (200, prop)
        out = await env.klip.klip_agree(3821, env.klip.AgreeBody(concurs_with_user_id=501, seq=3), Response(), real=real)
        calls = [c for c in env.fake.calls if c[1] == "/clip-library/agree"]
        bad = await denied(env.klip.klip_agree(3821, env.klip.AgreeBody(concurs_with_user_id="a b"), Response(), real=real))
        return out, calls, bad

    out, calls, bad = env.run(go)
    assert calls[0][2]["body"] == {"clip_id": 3821, "concurs_with_user_id": 501, "seq": 3}
    assert out["clip"]["pair"]["proposal"]["by"] == "Jan Nowak" and bad[1] == "CL_INVALID"


def test_podglad_kafla_z_kontekstu():
    ctx = KR.context_view({**CTX, "other_reviews": CTX["other_reviews"] + [
        {"own": True, "role": "referee", "verdict": {"description": "moja"}},
        {"role": "committee", "reviewer_name": "Komisja", "comment": "  Za  późno   zatrzymany czas.  " + "x" * 400}]})
    prev = KR.preview_from_context(ctx)
    assert prev["sheet"] == "Faul na rozgrywającym" and prev["requester"] == "Marcin Zubek" and prev["has_video"] is True
    assert [r["role"] for r in prev["reviews"]] == ["delegate", "committee"]  # własna ocena nie trafia na kafel
    assert prev["reviews"][0] == {"role": "delegate", "name": "Marcin Zubek", "decision": "BAD", "text": "x", "text_full": "x"}
    assert prev["reviews"][1]["text"].startswith("Za późno zatrzymany czas.") and len(prev["reviews"][1]["text"]) <= 220
    # Pełne pola obok skróconych: komentarz ponad 220 znaków zostaje w całości (do limitu pełnego pola).
    assert len(prev["reviews"][1]["text_full"]) > 220 and prev["reviews"][1]["text_full"].endswith("x" * 400)
    assert prev["sheet_full"] == "Faul na rozgrywającym"


def test_mecz_klipu_w_jednym_ksztalcie():
    # Różne nazwy pól portalu: obiekty drużyn, wynik jako para liczb albo napis.
    a = KR.match_view({"match": {"home": {"name": "SPR Olkusz"}, "away": {"name": "SMS ZPRP I Płock"}, "home_score": 38, "away_score": 29, "code": "LCK/63"}})
    assert (a["home_team"], a["away_team"], a["score"], a["game_code"]) == ("SPR Olkusz", "SMS ZPRP I Płock", "38:29", "LCK/63")
    b = KR.match_view({"match": {"home_team": "KS Azoty", "result": "27 - 27"}})
    assert b["score"] == "27:27" and b["away_team"] is None
    # Brak `match` w kontekście: wszystko z ostatniego wiersza listy Klipoteki.
    c = KR.match_view({}, {"home_team": "A", "away_team": "B", "game_code": "X/1", "date": "2026-12-04"})
    assert (c["home_team"], c["away_team"], c["game_code"], c["date"], c["score"]) == ("A", "B", "X/1", "2026-12-04", None)


def test_lista_dostaje_podglad_kadr_i_herby_w_tle(env):
    async def go():
        real = await actor(env, A)
        env.fake.klist[f"personal-{A}"] = (200, LIST)
        env.fake.kctx[f"personal-{A}"] = (200, CTX)
        call = lambda: env.klip.klip_list(Response(), section="", season_id=None, q="", offset=0, limit=50, my_task=[],  # noqa: E731
                                          done_state=[], situation_type=[], video_tags=[], real=real)
        first = await call()
        for _ in range(4):
            await env.klip.run_preview_once("preview")
        env.mp.setattr(env.media, "storage_ready", lambda: True)
        env.mp.setattr(env.media, "put_file", lambda path, key, ctype: 4)
        env.mp.setattr(env.media, "object_key", lambda *parts: "/".join(("t",) + parts))
        await env.klip.run_preview_once("thumb")
        second = await call()
        return first, second

    first, second = env.run(go)
    assert first["items"][0]["preview"] is None and first["items"][0]["thumb_url"] is None
    assert "home_crest" in first["items"][0]
    tile = second["items"][0]
    assert tile["preview"]["sheet"] == "Faul na rozgrywającym" and tile["preview"]["reviews"][0]["decision"] == "BAD"
    assert tile["thumb_url"].startswith("/mentor-panel/bastion/clip-thumb/")


RECUT = {**CTX, "can_reclip": True, "source_bunny_item_id": 6852,
         "clip": {**CTX["clip"], "time_start_sec": 3995, "time_end_sec": 4010}}


def test_kontekst_z_zakresem_i_zrodlem_tylko_na_serwerze():
    v = KR.context_view(RECUT)
    assert v["can_reclip"] and v["range"] == {"start_s": 3995, "end_s": 4010} and v["superseded_by"] is None
    assert "source_bunny_item_id" not in v and KR.source_item(RECUT) == 6852
    assert not KR.context_view({**RECUT, "source_bunny_item_id": None})["can_reclip"]
    sup = KR.context_view({**RECUT, "superseded_by": {"clip_id": 2600, "clip_code": "E3821_1b"}})
    assert not sup["can_reclip"] and sup["superseded_by"] == {"clip_id": 2600, "clip_code": "E3821_1b"}


@pytest.mark.parametrize("bad", [(10, 11), (10, 400), (-1, 5), (True, 9)])
def test_zakres_ciecia_odrzuca(bad):
    with pytest.raises(KR.KlipRuleError):
        KR.reclip_range(*bad)


def test_ponowne_ciecie_jak_portal(env):
    async def go():
        real = await actor(env, A)
        env.fake.kctx[f"personal-{A}"] = (200, RECUT)
        src = await env.klip.klip_source(3821, Response(), real=real)
        env.fake.kwrite["reclip"] = (200, {"clip_codes": ["E3821_1b"], "clip_ids": [2601]})
        draft = {k: v for k, v in YES.items() if k != "reclip"}
        out = await env.klip.klip_reclip(3821, env.klip.ReclipBody(start_s=3993, end_s=4008, draft=draft), Response(), real=real)
        writes = [(c[1], c[2]["body"]) for c in env.fake.calls if c[1] in ("/clip-library/review", "/clip-library/reclip")]
        bad = await denied(env.klip.klip_reclip(3821, env.klip.ReclipBody(start_s=3993, end_s=3994), Response(), real=real))
        env.fake.kctx[f"personal-{A}"] = (200, {**RECUT, "can_reclip": False})
        no = await denied(env.klip.klip_reclip(3821, env.klip.ReclipBody(start_s=3993, end_s=4008), Response(), real=real))
        no_src = await denied(env.klip.klip_source(3821, Response(), real=real))
        return src, out, writes, bad, no, no_src

    src, out, writes, bad, no, no_src = env.run(go)
    assert src["embed_url"].endswith("full?token=S") and src["duration_s"] == 5400 and src["range"]["start_s"] == 3995
    assert out == {"clip_id": 2601, "clip_code": "E3821_1b", "replaces": 3821, "start_s": 3993, "end_s": 4008}
    assert writes[0][0] == "/clip-library/review" and writes[0][1]["finalize"] is False  # najpierw szkic, jak portal
    assert writes[1] == ("/clip-library/reclip", {"clip_id": 3821, "bunny_item_id": 6852, "start_s": 3993, "end_s": 4008})
    assert bad[:2] == (422, "CL_INVALID") and no[:2] == (409, "CL_NO_RECLIP") and no_src[:2] == (409, "CL_NO_RECLIP")


def test_podpowiedz_proel_tylko_dla_zgodnego_meczu_i_w_okolicy():
    cards = [{"match_id": "1", "match_code": "LCK/63", "scheduled_at": "2025-12-04T18:00:00+00:00"},
             {"match_id": "2", "match_code": " LCK/63", "scheduled_at": "2026-12-04T18:00:00+00:00"}]
    assert KR.pick_card(cards, "LCK/63", "2026-12-04")["match_id"] == "2"
    assert KR.pick_card(cards, "lck/63", "2026-12-05")["match_id"] == "2"  # strefa czasu
    assert KR.pick_card(cards, "LCK/63", "2024-01-01") is None and KR.pick_card(cards, "LCK/63", None) is None
    tl = {"available": True, "events": [
        {"key": "a", "kind": "penalty", "match_ms": 2526000, "half": 2, "label": "2 min"},
        {"key": "b", "kind": "goal", "match_ms": 2300000, "half": 2, "label": "Gol"},
        {"key": "c", "kind": "goal", "match_ms": 600000, "half": 1, "label": "Gol"},
        {"key": "d", "kind": "sub", "match_ms": 2520000, "half": 2, "label": "x"}]}
    h = KR.proel_hint(tl, 2526, None)
    assert [e["key"] for e in h["events"]] == ["a", "b"] and h["sync"] is None
    assert len(KR.proel_hint(tl, None, {"match_start_s": 30})["events"]) == 3
    assert KR.proel_hint(tl, None, None) is None and KR.proel_hint({"available": False}, 2526, None) is None


# --- Klipy meczu, indeks i push o nowym klipie (09.12.2026) ---


def test_klipy_meczu_i_indeks(env):
    async def go():
        env.fake.klist[f"personal-{A}"] = (200, LIST)
        real = await actor(env, A)
        one = await env.klip.klip_match(Response(), game_code=" lck/63 ", real=real)
        none = await env.klip.klip_match(Response(), game_code="XYZ/1", real=real)
        bad = await denied(env.klip.klip_match(Response(), game_code="<script>", real=real))
        idx = await env.klip.klip_index(Response(), real=real)
        return one, none, bad, idx

    one, none, bad, idx = env.run(go)
    assert one["game_code"] == "LCK/63" and {i["clip_code"] for i in one["items"]} == {"E3821_1", "E3821_2"}
    assert none["items"] == [] and bad[0] == 422
    lck = next(m for m in idx["matches"] if m["game_code"] == "LCK/63")
    assert lck["total"] == 2 and lck["todo"] == 1 and lck["with_pair"] == 1


def test_lista_meczu_czysci_nieaktualne_wpisy_indeksu(env):
    async def go():
        env.fake.klist[f"personal-{A}"] = (200, LIST)
        real = await actor(env, A)
        from app.db import mentor_klip_status as T
        from app import mentor_panel_core as C
        await C.database.execute(T.insert().values(judge_id=real.judge_id, clip_id=999001, game_code="LCK/63",
                                                   review_state="done", my_status="done"))
        await C.database.execute(T.insert().values(judge_id=real.judge_id, clip_id=999002, game_code="OTHER/1",
                                                   review_state="done", my_status="done"))
        await env.klip.klip_match(Response(), game_code="LCK/63", real=real)
        return await env.klip.klip_index(Response(), real=real)

    idx = env.run(go)
    assert next(m for m in idx["matches"] if m["game_code"] == "LCK/63")["total"] == 2
    assert next(m for m in idx["matches"] if m["game_code"] == "OTHER/1")["total"] == 1


def test_indeks_nie_liczy_nieaktualnych_klipow_meczu():
    rows = [{"clip_id": 1, "game_code": "LCK/63", "my_status": "done"}, {"clip_id": 2, "game_code": "lck/63", "my_status": "with_pair"},
            {"clip_id": 9, "game_code": "LCK/63", "my_status": "sent"}, {"clip_id": 8, "game_code": "LCK/63", "my_status": "todo"},
            {"clip_id": 7, "game_code": "ABC/1", "my_status": "done"}]
    assert sorted(KR.stale_clip_ids(rows, "LCK/63", [1, 2])) == [8, 9]
    live = [r for r in rows if r["clip_id"] not in (8, 9)]
    lck = next(m for m in KR.index_view(live) if m["game_code"] == "LCK/63")
    assert lck["total"] == 2 and lck["done"] == 1 and lck["with_pair"] == 1 and lck["todo"] == 0
    assert KR.index_view(rows + [dict(rows[0])])[0]["total"] >= 1
    assert next(m for m in KR.index_view(rows + [dict(rows[0])]) if m["game_code"] == "LCK/63")["total"] == 4


def test_indeks_nie_liczy_starej_wersji_klipu():
    # v1 (id 10, 11) zastapione przez v2 (id 20, 21): portal zwraca tylko v2, stan w tabeli ma jeszcze v1.
    rows = [{"clip_id": 10, "game_code": "E3821", "my_status": "with_pair"}, {"clip_id": 11, "game_code": "E3821", "my_status": "done"},
            {"clip_id": 20, "game_code": "E3821", "my_status": "with_pair"}, {"clip_id": 21, "game_code": "E3821", "my_status": "done"}]
    assert KR.index_view(rows)[0]["total"] == 4
    live = [r for r in rows if r["clip_id"] in (20, 21)]
    assert sorted(KR.stale_clip_ids(rows, "E3821", [20, 21])) == [10, 11]
    left = [r for r in rows if r["clip_id"] not in KR.stale_clip_ids(rows, "E3821", [20, 21])]
    idx = KR.index_view(left)[0]
    assert {k: idx[k] for k in ("todo", "with_pair", "sent", "done", "total")} == KR.match_counts(live)
    assert idx["total"] == 2 and idx["with_pair"] == 1 and idx["done"] == 1


def test_push_tylko_o_nowym_klipie_w_mojej_kolejce(env):
    from app import mentor_klip_watch as W

    sent = []

    async def fake_notify(judge, items):
        sent.append((judge, [i["clip_id"] for i in items]))

    env.mp.setattr(W, "notify", fake_notify)

    async def go():
        turn = {**LIST, "items": [LIST["items"][0]]}
        env.fake.klist[f"personal-{A}"] = (200, turn)
        first = await W.watch_judge(env.client, A)  # pierwszy odczyt: tylko zapamiętuje
        again = await W.watch_judge(env.client, A)  # nic nowego
        new = dict(LIST["items"][0], clip_id=3900, clip_code="E3900_1")
        env.fake.klist[f"personal-{A}"] = (200, {**LIST, "items": [LIST["items"][0], new]})
        fresh = await W.watch_judge(env.client, A)
        return first, again, fresh

    first, again, fresh = env.run(go)
    assert (first, again, fresh) == (0, 0, 1) and sent == [(A, [3900])]
    data = W.push_data([{"clip_id": 3900, "game_code": "LCK/63", "date": "2026-12-04"}])
    assert data["type"] == "handball_bastion" and data["clipId"] == "3900" and data["gameCode"] == "LCK/63"
