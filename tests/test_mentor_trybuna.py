"""Trybuna Mentora: mecz z flagą w pokoju, bilet spinający, bez oceny, idempotencja, kolejka, półki, oznaczenia, głosy, obserwowani."""

import importlib
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from tests.mentor_panel_support import ADMIN, COMMITTEE, JUDGES, MENTOR, PAIR, STRANGER, Env


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = Env(monkeypatch, tmp_path)

    async def preview(url):
        return {"title": "SPR Gliwice - KS Opole", "thumbnail_url": None}

    async def start(url, timeout_s=6.0):
        return None

    monkeypatch.setattr(importlib.import_module("app.link_preview"), "preview_or_instant", preview)
    monkeypatch.setattr(importlib.import_module("app.mentor_evaluations"), "_stream_start_or_none", start)
    return e


async def code_of(coro):
    try:
        await coro
    except HTTPException as exc:
        return exc.status_code, (exc.detail or {}).get("code")
    raise AssertionError("oczekiwano odmowy")


async def m1_when(env):
    from app.streams.rules import WARSAW

    row = await env.db.fetch_one(select(env.T["zprp_public_matches"]).where(env.T["zprp_public_matches"].c.match_id == "m1"))
    card = env.core.R.card_from_public(dict(row))
    return card["scheduled_at"].astimezone(WARSAW).strftime("%Y-%m-%d %H:%M")


def body(env, **kw):
    return env.trybuna.WatchBody(**kw)


# ─── Reguły (czyste) ────────────────────────────────────────────────────────


def test_kategoria_u18_to_osobny_sygnal_i_obniza_pewnosc(env):
    S = importlib.import_module("app.mentor_bastion_search")
    card = {"match_code": "ISM/1", "home": {"name": "SPR Gliwice"}, "away": {"name": "KS Opole"}, "competition_name": "I liga mężczyzn",
            "scheduled_at": datetime(2026, 10, 12, 16, 0, tzinfo=timezone.utc)}
    senior = {"code": "ISM/1", "home": "SPR Gliwice", "away": "KS Opole", "date": "2026-10-12 18:00:00", "competition": "I Liga Mężczyzn"}
    youth = dict(senior, competition="Mistrzostwa Polski U18")
    women = dict(senior, competition="Superliga Kobiet")
    a, b, c = S.score_game(senior, card), S.score_game(youth, card), S.score_game(women, card)
    assert a["sure"] and a["signals"]["category"] == "same"
    assert b["signals"]["category"] == "diff" and not b["sure"] and b["confidence"] < a["confidence"]
    assert c["signals"]["category"] == "diff" and not c["sure"]
    assert S.category_signal({"competition": "Juniorzy młodsi"}, {"competition_name": "Liga U16"}) == "same"
    assert S.category_signal({}, {"competition_name": "x"}) is None


def test_best_wymaga_kodu_meczu(env):
    S = importlib.import_module("app.mentor_bastion_search")
    no_code = [{"bunny_item_id": 1, "added": False, "confidence": 80, "signals": {"code": None}}]
    with_code = [{"bunny_item_id": 2, "added": False, "confidence": 80, "signals": {"code": True}}]
    case_only = [{"bunny_item_id": 3, "added": False, "confidence": 80, "signals": {"code": "case"}}]
    assert S.best_of(no_code) is None and S.best_of(case_only) is None and S.best_of(with_code) == 2


def test_pick_link_auto_tylko_przy_luce(env):
    T = env.trybuna_rules
    one = T.pick_link([{"confidence": 80, "sure": False}, {"confidence": 40, "sure": False}])
    close = T.pick_link([{"confidence": 80, "sure": False}, {"confidence": 75, "sure": False}])
    two_sure = T.pick_link([{"confidence": 100, "sure": True}, {"confidence": 100, "sure": True}])
    none = T.pick_link([{"confidence": 10}])
    assert one["state"] == "auto" and close["state"] == "candidates" and two_sure["state"] == "candidates" and none["state"] == "none"


def test_nazwisko_bez_kolejnosci_i_polskich_znakow(env):
    T = env.trybuna_rules
    assert T.name_key("Łukasz Żółć") == T.name_key("zolc lukasz")
    assert T.same_referee({"name": "Jan Kowalski"}, {"name": "kowalski jan"})
    assert not T.same_referee({"name": "Jan Kowalski", "judge_id": "1"}, {"name": "Jan Kowalski", "judge_id": "2"})
    assert [r["name"] for r in T.clean_referees(["Jan Kowalski", {"name": "kowalski jan"}, "Adam Nowak"])] == ["Jan Kowalski", "Adam Nowak"]


# ─── Dodawanie, bilet, pokój ────────────────────────────────────────────────


def test_dodanie_z_youtube_spina_zprp_i_pokoj_dziala_bez_oceny(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        when = await m1_when(env)
        out = await env.trybuna.add_watched(
            PAIR, body(env, url="https://youtu.be/abcdefghijk", home="SPR Gliwice", away="KS Opole", date=when, code="ISM/1"),
            _Resp(), actor, actor, idempotency_header=None)
        mid = out["match"]["match_id"]
        room = await env.panel.match_room(PAIR, mid, actor)
        err = await code_of(env.panel.match_evaluation(PAIR, mid, actor))
        err2 = await code_of(env.panel.save_match_evaluation(PAIR, mid, env.panel.EvaluationBody(sheet={}), actor))
        listing = await env.trybuna.list_watched(PAIR, q="", referee="", origin="", season="", trashed=0, actor=actor)
        pair_matches = await env.panel.matches(PAIR, season="", starred=None, submitted=None, q="", actor=actor)
        return out, room, err, err2, listing, pair_matches

    out, room, err, err2, listing, pair_matches = env.run(go)
    assert out["created"] and out["match"]["watched"] is True and out["match"]["match_id"].startswith("tr_")
    assert out["links"]["zprp"]["state"] == "auto" and out["links"]["zprp"]["chosen"]["zprp_match_id"] == "m1"
    assert out["match"]["zprp_match_id"] == "m1" and [r["judge_id"] for r in out["match"]["referees"]] == list(JUDGES)
    assert len(out["videos"]) == 1
    assert room["match"]["watched"] and room["watched"] and len(room["videos"]) == 1
    assert room["delegate_sheets"] == [] and room["mentor_sheets"] == []
    assert err == (409, "TRYBUNA_NO_EVALUATION") and err2 == (409, "TRYBUNA_NO_EVALUATION")
    assert [m["match_id"] for m in listing["matches"]] == [out["match"]["match_id"]]
    assert out["match"]["match_id"] not in [m["match_id"] for m in pair_matches["matches"]]  # mecze pary bez Trybuny


class _Resp:
    def __init__(self):
        self.headers = {}


def test_ten_sam_adres_to_ten_sam_mecz_i_prawa(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        first = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="A", away="B"), _Resp(), actor, actor,
                                              idempotency_header=None)
        again = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk"), _Resp(), actor, actor,
                                              idempotency_header=None)
        stranger = await env.actor(STRANGER)
        committee = await env.actor(COMMITTEE)
        mentor = await env.actor(MENTOR)
        denied = await code_of(env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/zzzzzzzzzzz"), _Resp(), stranger, stranger,
                                                       idempotency_header=None))
        ro = await code_of(env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/zzzzzzzzzzz"), _Resp(), committee, committee,
                                                   idempotency_header=None))
        viewed = await env.trybuna.list_watched(PAIR, q="", referee="", origin="", season="", trashed=0, actor=mentor)
        return first, again, denied, ro, viewed

    first, again, denied, ro, viewed = env.run(go)
    assert not again["created"] and again["match"]["match_id"] == first["match"]["match_id"]
    assert denied[0] in (403, 404) and ro[0] == 403
    assert len(viewed["matches"]) == 1  # mentor widzi mecz pary


def test_klip_watek_i_zdanie_na_meczu_z_trybuny(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        out = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="A", away="B"), _Resp(), actor, actor,
                                            idempotency_header=None)
        mid, vid = out["match"]["match_id"], out["videos"][0]["id"]
        clip = await env.library.create_clip(PAIR, env.library.ClipBody(match_id=mid, video_id=vid, start_s=10, end_s=30, title="Faul"), actor)
        thread = await env.library.create_thread(PAIR, env.library.ThreadBody(target_kind="clip", target_id=clip["id"], body="Co sadzicie?", kind="question", video_s=15), actor)
        v1 = v2 = v3 = bad = gone = None
        tags = await env.trybuna.set_clip_referees(clip["id"], env.trybuna.RefereeTags(referees=[{"name": "Jan Kowalski", "role": "a", "position": "bramkowy"}]), actor)
        shown = await env.trybuna.clip_referees(clip["id"], actor)
        too_many = await code_of(env.trybuna.set_clip_referees(clip["id"], env.trybuna.RefereeTags(referees=[{"name": f"S{i}"} for i in range(5)]), actor))
        bad_role = await code_of(env.trybuna.set_clip_referees(clip["id"], env.trybuna.RefereeTags(referees=[{"name": "X", "role": "Z"}]), actor))
        room = await env.panel.match_room(PAIR, mid, actor)
        lib = await env.library.list_clips(PAIR, category="", match_id=mid, author="", q="", markers=False, actor=actor)
        return clip, v1, v2, v3, bad, gone, tags, shown, too_many, bad_role, room, lib

    clip, v1, v2, v3, bad, gone, tags, shown, too_many, bad_role, room, lib = env.run(go)
    assert tags["referees"][0]["role"] == "A" and shown["referees"][0]["position"] == "bramkowy"
    assert too_many[1] == "TAG_LIMIT" and bad_role[1] == "TAG_ROLE"
    assert [c["id"] for c in room["clips"]] == [clip["id"]]
    assert [c["id"] for c in lib["clips"]] == [clip["id"]]


def test_reczna_poprawka_biletu_jest_trwala(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        out = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="Zupelnie", away="Inny"), _Resp(), actor, actor,
                                            idempotency_header=None)
        mid = out["match"]["match_id"]
        before = out["links"]["zprp"]["state"]
        put = await env.trybuna.put_links(PAIR, mid, env.trybuna.LinkPut(zprp_match_id="m1"), _Resp(), actor)
        again = await env.trybuna.relink(PAIR, mid, _Resp(), env.trybuna.RelinkBody(kinds=["zprp"]), actor, actor)
        forced = await env.trybuna.relink(PAIR, mid, _Resp(), env.trybuna.RelinkBody(kinds=["zprp"], force=True), actor, actor)
        missing = await code_of(env.trybuna.put_links(PAIR, mid, env.trybuna.LinkPut(zprp_match_id="nie-ma"), _Resp(), actor))
        cleared = await env.trybuna.put_links(PAIR, mid, env.trybuna.LinkPut(zprp_match_id=""), _Resp(), actor)
        return before, put, again, forced, missing, cleared

    before, put, again, forced, missing, cleared = env.run(go)
    assert before in ("none", "candidates")
    assert put["links"]["zprp"]["state"] == "manual" and put["match"]["zprp_match_id"] == "m1"
    assert again["links"]["zprp"]["state"] == "manual"  # automat nie nadpisuje poprawki
    assert forced["links"]["zprp"]["state"] != "manual"
    assert missing == (404, "ZPRP_MATCH_NOT_FOUND")
    assert cleared["links"]["zprp"]["state"] == "none" and cleared["match"]["zprp_match_id"] is None


# ─── Idempotencja ───────────────────────────────────────────────────────────


def test_idempotency_key_powtorka_zwraca_to_samo(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        a = await env.media.add_video(PAIR, "m1", env.media.VideoBody(url="https://youtu.be/newvideo001"), actor, idempotency_header="11111111-aaaa")
        b = await env.media.add_video(PAIR, "m1", env.media.VideoBody(url="https://youtu.be/newvideo001"), actor, idempotency_header="11111111-aaaa")
        other_url = await code_of(env.media.add_video(PAIR, "m1", env.media.VideoBody(url="https://youtu.be/newvideo002"), actor,
                                                      idempotency_header="11111111-aaaa"))
        bad = await code_of(env.media.add_video(PAIR, "m1", env.media.VideoBody(url="https://youtu.be/newvideo003"), actor, idempotency_header="x y"))
        rows = await env.db.fetch_all(select(env.T["mentor_match_videos"]).where(env.T["mentor_match_videos"].c.idempotency_key == "11111111-aaaa"))
        from app.mentor_evaluations import insert_link_video

        # Wyścig: wiersz o tym kluczu już istnieje (wstawił go równoległy proces) - druga próba nie robi duplikatu.
        c, created = await insert_link_video("m1", "|".join(sorted(JUDGES)), "https://youtu.be/newvideo001", JUDGES[0], "11111111-aaaa")
        return a, b, other_url, bad, rows, c, created

    a, b, other_url, bad, rows, c, created = env.run(go)
    assert a["id"] == b["id"] and len(rows) == 1 and c["id"] == a["id"] and created is False
    assert other_url == (409, "IDEMPOTENCY_KEY_REUSED") and bad[1] == "BAD_IDEMPOTENCY_KEY"


# ─── Kosz: transakcja, komentarze, osierocone klipy ────────────────────────


async def seed_video_case(env):
    now = datetime.now(timezone.utc)
    await env.ins("mentor_clips", id="c1", pair_id=PAIR, match_id="m1", video_id="v1", start_s=10, end_s=20, author_id=JUDGES[0])
    await env.ins("mentor_threads", id="t2", pair_id=PAIR, target_kind="match", target_id="m1", match_id="m1", created_by=MENTOR)
    await env.ins("mentor_comments", id="k2", thread_id="t2", author_id=MENTOR, body="Kotwica", video_id="v1", video_s=50, created_at=now)
    await env.ins("mentor_comments", id="k9", thread_id="t2", author_id=MENTOR, body="Skasowany wczesniej", video_id="v1", video_s=60,
                  created_at=now, deleted_at=now)


def test_kosz_transakcja_podwojne_usuniecie_i_trwale_kasuje_komentarze(env):
    async def go():
        await seed_video_case(env)
        pair = await env.actor(JUDGES[0])
        impact = await env.media.video_delete_impact(PAIR, "m1", "v1", pair)
        first = await env.media.delete_video(PAIR, "m1", "v1", pair)
        again = await code_of(env.media.delete_video(PAIR, "m1", "v1", pair))
        trashed = await env.db.fetch_all(select(env.T["mentor_match_videos"].c.deleted_at).where(env.T["mentor_match_videos"].c.id == "v1"))
        purged = await env.media.purge_video(PAIR, "m1", "v1", pair)
        comments = {r["id"] for r in await env.db.fetch_all(select(env.T["mentor_comments"].c.id))}
        row = await env.db.fetch_one(select(env.T["mentor_match_videos"].c.trash_json).where(env.T["mentor_match_videos"].c.id == "v1"))
        again_purge = await code_of(env.media.purge_video(PAIR, "m1", "v1", pair))
        return impact, first, again, trashed, purged, comments, row, again_purge

    impact, first, again, trashed, purged, comments, row, again_purge = env.run(go)
    assert impact["orphan_clips"] == 1 and impact["orphans_permanent"] is False  # link wraca z kosza
    assert first["trashed"] and first["orphan_clips"] == 1
    assert again[0] == 404 and trashed[0]["deleted_at"] is not None
    assert purged["purged"] and purged["tombstone"] is True  # klip c1 trzyma nagrobek
    assert "k2" not in comments and "k9" not in comments  # miękko usunięte komentarze znikają przy "usuń na zawsze"
    assert "purged" in (row["trash_json"] or "")
    assert again_purge[0] == 409


def test_usuniecie_wgranego_nagrania_ostrzega_o_osieroconych_klipach(env):
    async def go():
        await seed_video_case(env)
        await env.ins("mentor_uploads", id="u1", pair_id=PAIR, match_id="m1", filename="mecz.mp4", size=10, status="ready", uploader_id=JUDGES[0])
        await env.db.execute(env.T["mentor_match_videos"].update().where(env.T["mentor_match_videos"].c.id == "v1")
                             .values(kind="upload", upload_id="u1", provider="upload"))
        pair = await env.actor(JUDGES[0])
        impact = await env.media.video_delete_impact(PAIR, "m1", "v1", pair)
        out = await env.media.delete_video(PAIR, "m1", "v1", pair)
        return impact, out

    impact, out = env.run(go)
    assert impact["orphan_clips"] == 1 and impact["orphans_permanent"] is True and impact["restorable"] is False
    assert out["trashed"] is False and out["orphan_clips"] == 1


# ─── Szukanie: pamięć, limit, strona druga, 429 ─────────────────────────────


class FakeClient:
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    async def request(self, method, path, params=None, json=None, timeout=None):
        from app import mentor_bastion_client as CL

        self.calls.append(dict(params or {}))
        status, body = self.pages[min(len(self.calls) - 1, len(self.pages) - 1)]
        return CL.Reply(status, body) if hasattr(CL, "Reply") else (status, body)


def meczoteka(env, pages, **kw):
    S = importlib.import_module("app.mentor_bastion_search")
    S.forget_search_cache()
    client = FakeClient(pages)

    class Real:
        judge_id = JUDGES[0]

    return S, client, S.Meczoteka(client, ["default"], Real(), **kw)


def test_pamiec_wynikow_i_limit_na_uzytkownika(env):
    async def go():
        S, client, mz = meczoteka(env, [(200, {"games": [{"bunny_item_id": 1}], "has_more": False})])
        a = await mz.search("ISM/1")
        b = await mz.search("ISM/1")  # z pamięci - bez zapytania
        calls = len(client.calls)
        S.RATE_MAX = 2
        S.forget_search_cache()
        await mz.search("a")
        await mz.search("b")
        try:
            await mz.search("c")
            blocked = False
        except S._Stop as stop:
            blocked = stop.verdicts[0][1].kind == "rate_limited"
        return a, b, calls, blocked

    a, b, calls, blocked = env.run(go)
    assert a == b and calls == 1 and blocked


def test_druga_strona_gdy_pierwsza_pusta(env):
    async def go():
        S, client, mz = meczoteka(env, [(200, {"games": [], "has_more": True}), (200, {"games": [{"bunny_item_id": 7}], "has_more": False})])
        games = await mz.search("kod")
        return games, client.calls

    games, calls = env.run(go)
    assert [g["bunny_item_id"] for g in games] == [7] and calls[1]["offset"] == 20


def test_jedno_ponowienie_po_429(env):
    async def go():
        S, client, mz = meczoteka(env, [(429, {"error": "x"}), (200, {"games": [{"bunny_item_id": 3}], "has_more": False})], retry_429=True)
        S.RETRY_429_DELAY_S = 0
        ok = await mz.search("a")
        S2, client2, mz2 = meczoteka(env, [(429, {"error": "x"}), (429, {"error": "x"}), (200, {"games": [], "has_more": False})], retry_429=True)
        S2.RETRY_429_DELAY_S = 0
        try:
            await mz2.search("a")
            second = None
        except S2._Stop as stop:
            second = stop.verdicts[0][1].kind
        return ok, len(client.calls), second, len(client2.calls)

    ok, calls, second, calls2 = env.run(go)
    assert [g["bunny_item_id"] for g in ok] == [3] and calls == 2
    assert second == "rate_limited" and calls2 == 2  # tylko jedno ponowienie


# ─── Obserwowani, kanał, kolejka, półki, dzienny push ──────────────────────


def test_obserwowani_kalendarz_i_kolejka(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        made = await env.trybuna_feed.follow(env.trybuna_feed.FollowBody(kind="referee", name="Piotr Lis"), actor)
        dup = await env.trybuna_feed.follow(env.trybuna_feed.FollowBody(kind="referee", name="lis piotr"), actor)
        pair_follow = await env.trybuna_feed.follow(env.trybuna_feed.FollowBody(kind="pair", names=["Anna Nowak", "Piotr Lis"]), actor)
        bad = await code_of(env.trybuna_feed.follow(env.trybuna_feed.FollowBody(kind="pair", names=["Anna Nowak"]), actor))
        cal = await env.trybuna_feed.calendar(30, actor)
        out = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="A", away="B"), _Resp(), actor, actor,
                                            idempotency_header=None)
        mid = out["match"]["match_id"]
        q = await env.trybuna_feed.queue_add(env.trybuna_feed.QueueAdd(pair_id=PAIR, match_id=mid), actor)
        qq = await env.trybuna_feed.queue_add(env.trybuna_feed.QueueAdd(pair_id=PAIR, match_id=mid), actor)
        patched = await env.trybuna_feed.queue_patch(PAIR, mid, env.trybuna_feed.QueuePatch(progress_s=95), actor)
        done = await env.trybuna_feed.queue_patch(PAIR, mid, env.trybuna_feed.QueuePatch(done=True), actor)
        removed = await env.trybuna_feed.queue_remove(PAIR, mid, actor)
        foreign = await code_of(env.trybuna_feed.queue_add(env.trybuna_feed.QueueAdd(pair_id=PAIR, match_id="m1"), actor))
        gone = await env.trybuna_feed.unfollow(made["follow"]["id"], actor)
        return made, dup, pair_follow, bad, cal, q, qq, patched, done, removed, foreign, gone

    made, dup, pair_follow, bad, cal, q, qq, patched, done, removed, foreign, gone = env.run(go)
    assert made["created"] and made["follow"]["judge_ids"] == [JUDGES[1]] and dup["created"] is False
    assert pair_follow["follow"]["judge_ids"] == list(JUDGES) and bad[1] == "FOLLOW_NAMES"
    assert [i["zprp_match_id"] for i in cal["items"]] == ["m2"]  # jedyny nadchodzący z Piotrem Lisem w obsadzie
    # 02.12.2026: widok dni Trybuny - pola addytywne (miasto, hala, przerwa, kolejka, wynik).
    assert {"venue_city", "venue_name", "halftime", "round", "score"} <= set(cal["items"][0])
    assert q["pending"] == 1 and qq["pending"] == 1 and patched["items"][0]["progress_s"] == 95
    assert done["done"] == 1 and removed["items"] == [] and foreign[1] == "MATCH_NOT_FOUND"
    assert len(gone["follows"]) == 1


def test_polki_klip_na_wielu_polkach(env):
    async def go():
        actor = await env.actor(JUDGES[0])
        out = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="A", away="B"), _Resp(), actor, actor,
                                            idempotency_header=None)
        mid, vid = out["match"]["match_id"], out["videos"][0]["id"]
        clip = await env.library.create_clip(PAIR, env.library.ClipBody(match_id=mid, video_id=vid, start_s=1, end_s=9), actor)
        s1 = next(s for s in (await env.trybuna.create_shelf(PAIR, env.trybuna.ShelfBody(name="Linia 6 m"), actor))["shelves"] if not s["system"])
        dup = await code_of(env.trybuna.create_shelf(PAIR, env.trybuna.ShelfBody(name="linia 6 M"), actor))
        await env.trybuna.create_shelf(PAIR, env.trybuna.ShelfBody(name="Kontakt"), actor)
        shelves = [s for s in (await env.trybuna.list_shelves(PAIR, actor))["shelves"] if not s["system"]]
        for s in shelves:
            await env.trybuna.add_shelf_clip(PAIR, s["id"], env.trybuna.ShelfClipOne(clip_id=clip["id"]), actor)
        both = await env.trybuna.add_shelf_clip(PAIR, s1["id"], env.trybuna.ShelfClipOne(clip_id=clip["id"]), actor)  # powtórka nic nie robi
        foreign = await code_of(env.trybuna.add_shelf_clip(PAIR, s1["id"], env.trybuna.ShelfClipOne(clip_id="nie-moj"), actor))
        mentor = await env.actor(MENTOR)
        shared = await env.trybuna.list_shelves(PAIR, mentor)
        return clip, dup, both, foreign, shared

    clip, dup, both, foreign, shared = env.run(go)
    assert dup[1] == "SHELF_EXISTS" and foreign[0] == 404
    assert sorted(len(v) for v in both["by_clip"].values()) == [2] and len(both["by_clip"][clip["id"]]) == 2
    assert all(s["clips_count"] == 1 for s in shared["shelves"] if not s["system"])


def test_dzienny_push_bez_powtorek_i_okno_dat(env):
    S = importlib.import_module("app.mentor_bastion_search")
    F = env.trybuna_feed
    from datetime import date

    today = date(2026, 10, 28)
    row = {"id": "f", "judge_id": "5", "kind": "referee", "name": "Jan Kowalski", "judge_ids": "[]", "names": '["Jan Kowalski"]'}
    games = [
        {"bunny_item_id": 1, "date": "2026-10-27 18:00:00", "video_state": "READY", "referees": []},
        {"bunny_item_id": 2, "date": "2026-10-27 18:00:00", "video_state": "PROCESSING", "referees": []},  # czeka na nagranie
        {"bunny_item_id": 3, "date": "2026-09-01 18:00:00", "video_state": "READY", "referees": []},  # za stary
        {"bunny_item_id": 4, "date": "2026-10-28 12:00:00", "video_state": "READY", "referees": [{"name": "Adam Nowak"}]},  # inny sędzia
        {"bunny_item_id": 5, "date": "2026-10-28 12:00:00", "video_state": "READY", "referees": [{"name": "kowalski jan"}]},
    ]
    first = [g["bunny_item_id"] for g in F.new_games_for(row, games, set(), today)]
    second = [g["bunny_item_id"] for g in F.new_games_for(row, games, {1, 5}, today)]
    assert first == [1, 5] and second == []


# ─── nominees: filtr po obsadzie, role, kalendarz przyszłych meczów ────────


def test_q_po_sedzi_zostawia_tylko_mecze_z_nim_w_obsadzie_i_rozroznia_role(env):
    async def go():
        ref = [{"name": "Jakub Rawicki", "role": "referee", "position": "B"}, {"name": "Michał Fabryczny", "role": "referee", "position": "A"},
               {"name": "Jakub Tarczykowski", "role": "delegate", "position": "D1"}]
        pages = [(200, {"games": [
            {"bunny_item_id": 1, "referees": ref},
            {"bunny_item_id": 2, "referees": [{"name": "Ktoś Inny", "role": "referee"}]},   # q trafiło drużynę
            {"bunny_item_id": 3, "referees": []},                                          # brak obsady = brak dowodu
            {"bunny_item_id": None, "game_id": 8, "referees": ref, "video_state": "NONE"},
        ], "has_more": False})]
        S, client, mz = meczoteka(env, pages)
        as_ref = await mz.search_referee("RAWICKI Jakub")
        S.forget_search_cache()
        as_delegate = await mz.search_referee("jakub tarczykowski", role="delegate")
        S.forget_search_cache()
        wrong_role = await mz.search_referee("Jakub Tarczykowski")
        return as_ref, as_delegate, wrong_role

    as_ref, as_delegate, wrong_role = env.run(go)
    assert [g.get("bunny_item_id") for g in as_ref] == [1, None]
    assert [g.get("bunny_item_id") for g in as_delegate] == [1, None] and wrong_role == []


def test_obsada_zprp_i_obserwowanie_delegata(env):
    T = env.trybuna_rules
    refs = T.referees_of_zprp_row({"referee_1_name": "Anna Nowak", "referee_1_id": "101", "referee_2_name": "Piotr Lis", "delegate_1_name": "Delegat Dobry"})
    assert [(r["position"], r["role"]) for r in refs] == [("A", "referee"), ("B", "referee"), ("D1", "delegate")]
    assert T.follow_matches({"kind": "delegate", "name": "dobry delegat", "judge_ids": [], "names": ["dobry delegat"]}, refs)
    assert not T.follow_matches({"kind": "referee", "name": "Delegat Dobry", "judge_ids": [], "names": []}, refs)  # delegat to nie sędzia
    assert T.same_referee({"name": "RAWICKI Jakub"}, {"name": "Jakub Rawicki"})


def test_kalendarz_ma_przyszle_i_bez_terminu_a_kanal_ich_nie(env, monkeypatch):
    async def go():
        from datetime import date, timedelta

        actor = await env.actor(JUDGES[0])
        await env.trybuna_feed.follow(env.trybuna_feed.FollowBody(kind="referee", name="Piotr Lis"), actor)
        ref = [{"name": "Piotr Lis", "role": "referee", "position": "A"}]
        day = lambda n: (date.today() + timedelta(days=n)).isoformat()
        pages = [(200, {"games": [
            {"bunny_item_id": None, "game_id": 5, "date": f"{day(10)} 00:00:00", "unscheduled": True, "home": "X", "away": "Y", "video_state": "NONE", "referees": ref},
            {"bunny_item_id": None, "game_id": 6, "date": f"{day(12)} 18:00:00", "home": "Z", "away": "W", "video_state": "NONE", "referees": ref},
            {"bunny_item_id": 77, "game_id": 7, "date": f"{day(-2)} 18:00:00", "home": "Stary", "away": "Mecz", "video_state": "READY", "referees": ref},
        ], "has_more": False})]
        S, client, mz = meczoteka(env, pages)
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz, None))
        cal = await env.trybuna_feed.calendar(30, actor)
        S.forget_search_cache()
        feed = await env.trybuna_feed.feed(_Resp(), 15, "", 0, actor)
        return cal, feed

    cal, feed = env.run(go)
    bastion_items = [i for i in cal["items"] if i["source"] == "bastion"]
    assert sorted(i["home"] for i in bastion_items) == ["X", "Z"]
    by_home = {i["home"]: i for i in bastion_items}
    assert by_home["X"]["unscheduled"] is True and by_home["X"]["time_known"] is False and by_home["Z"]["time_known"] is True
    assert "m2" in [i["zprp_match_id"] for i in cal["items"]]
    homes = [i["home"] for i in feed["items"]]
    assert "Stary" in homes and "X" not in homes and "Z" not in homes
    assert all({"venue_city", "venue_name", "halftime", "round"} <= set(i) for i in feed["items"])


# ─── Filtr czasu i mapa dni ─────────────────────────────────────────────────


def test_filtr_dat_i_godzin_reguly(env):
    from datetime import date

    S = importlib.import_module("app.mentor_bastion_search")
    assert S.parse_hm("18:30") == 1110 and S.parse_hm("7:05") == 425 and S.parse_hm("25:00") is None and S.parse_hm("x") is None
    g = {"date": "2026-10-12 18:30:00"}
    unknown = {"date": "2026-10-12 00:00:00", "unscheduled": True}
    d = date(2026, 10, 12)
    assert S.in_range(g, d, d, S.parse_hm("18:00"), S.parse_hm("19:00"))
    assert not S.in_range(g, d, d, S.parse_hm("19:00"), None)
    assert S.in_range(unknown, d, d, S.parse_hm("19:00"), S.parse_hm("20:00"))  # godzina nieznana przechodzi filtr godzin
    assert not S.in_range(g, date(2026, 10, 13), None, None, None) and not S.in_range({"date": None}, d, d, None, None)
    night = {"date": "2026-10-12 23:30:00"}
    assert S.in_range(night, d, d, S.parse_hm("22:00"), S.parse_hm("02:00")) and not S.in_range(g, d, d, S.parse_hm("22:00"), S.parse_hm("02:00"))


def test_szukanie_z_zakresem_dat_filtruje_lokalnie_i_konczy_wczesnie(env, monkeypatch):
    async def go():
        actor = await env.actor(JUDGES[0])
        ref = [{"name": "Jakub Rawicki", "role": "referee"}]
        page1 = [
            {"bunny_item_id": 1, "date": "2026-10-12 18:00:00", "referees": ref, "home": "A", "away": "B"},
            {"bunny_item_id": 2, "date": "2026-10-11 12:00:00", "referees": ref},
            {"bunny_item_id": 3, "date": "2026-10-11 12:00:00", "referees": [{"name": "Ktoś Inny", "role": "referee"}]},
            {"bunny_item_id": None, "game_id": 9, "date": "2026-10-10 00:00:00", "unscheduled": True, "referees": ref},
            {"bunny_item_id": 4, "date": "2026-10-05 12:00:00", "referees": ref},  # przed zakresem
        ]
        S, client, mz = meczoteka(env, [(200, {"games": page1, "has_more": True}), (200, {"games": [{"bunny_item_id": 5, "date": "2026-09-01 12:00:00", "referees": ref}], "has_more": False})])
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz, None))
        SB = env.trybuna_feed.SearchBody
        out = await env.trybuna_feed.trybuna_search(PAIR, SB(referee="Rawicki Jakub", date_from="2026-10-10", date_to="2026-10-12", time_from="17:00", time_to="19:00"),
                                                    _Resp(), actor, actor)
        bad = await code_of(env.trybuna_feed.trybuna_search(PAIR, SB(date_from="2026-10-12", date_to="2026-10-10"), _Resp(), actor, actor))
        bad_time = await code_of(env.trybuna_feed.trybuna_search(PAIR, SB(date_from="2026-10-12", time_from="99:99"), _Resp(), actor, actor))
        return out, len(client.calls), bad, bad_time, client.calls[0]

    out, calls, bad, bad_time, first = env.run(go)
    assert [g["bunny_item_id"] for g in out["games"]] == [1, None]  # 2: poza godzinami; 3: inny sędzia; 4: poza zakresem; bez nagrania zostaje
    assert calls == 1 and first["limit"] == 50 and out["range"]["pages"] == 1 and out["range"]["truncated"] is False  # wczesne wyjście
    assert out["next_offset"] is None and out["range"]["local_filter"] is True
    assert bad == (422, "BAD_DATE") and bad_time == (422, "BAD_TIME")


def test_mapa_dni_liczy_nagrania_obserwowanych_i_pamieta_10_minut(env, monkeypatch):
    async def go():
        actor = await env.actor(JUDGES[0])
        await env.trybuna_feed.follow(env.trybuna_feed.FollowBody(kind="referee", name="Piotr Lis"), actor)
        ref = [{"name": "Piotr Lis", "role": "referee"}]
        games = [
            {"bunny_item_id": 1, "date": "2026-10-12 18:00:00", "video_state": "READY", "referees": ref, "home": "A", "away": "B"},
            {"bunny_item_id": 2, "date": "2026-10-12 20:00:00", "video_state": "READY", "referees": []},
            {"bunny_item_id": None, "game_id": 3, "date": "2026-10-13 17:00:00", "video_state": "NONE", "referees": ref},
            {"bunny_item_id": 4, "date": "2026-10-20 17:00:00", "video_state": "READY", "referees": []},  # poza zakresem
        ]
        S, client, mz = meczoteka(env, [(200, {"games": games, "has_more": False})])
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz, None))
        env.trybuna_feed.forget_days_cache()
        first = await env.trybuna_feed.trybuna_days(PAIR, _Resp(), "2026-10-12", "2026-10-14", actor, actor)
        again = await env.trybuna_feed.trybuna_days(PAIR, _Resp(), "2026-10-12", "2026-10-14", actor, actor)
        long = await code_of(env.trybuna_feed.trybuna_days(PAIR, _Resp(), "2026-01-01", "2026-12-31", actor, actor))
        return first, again, len(client.calls), long

    first, again, calls, long = env.run(go)
    by = {d["date"]: d for d in first["days"]}
    assert list(by) == ["2026-10-12", "2026-10-13", "2026-10-14"]
    assert (by["2026-10-12"]["total"], by["2026-10-12"]["with_video"], by["2026-10-12"]["followed"]) == (2, 2, 1)
    assert (by["2026-10-13"]["total"], by["2026-10-13"]["with_video"], by["2026-10-13"]["followed"]) == (1, 0, 1)
    assert (by["2026-10-14"]["total"], by["2026-10-14"]["followed"]) == (0, 0)
    assert first["bastion"]["state"] == "ok" and again is first and calls == 1 and long == (422, "RANGE_TOO_LONG")


def test_youtube_wyniki_maja_miniature_czas_i_oficjalnosc_oraz_filtr_dat(env):
    from datetime import timedelta

    async def go():
        actor = await env.actor(JUDGES[0])
        start = datetime.now(timezone.utc) - timedelta(days=3)
        await env.ins("match_streams", match_id="m1", url="https://www.youtube.com/watch?v=abcdefghijk", platform="youtube", video_id="abcdefghijk",
                      title="SPR Gliwice - KS Opole", state="vod", starts_at=start, duration_s=5400, confidence="official", source="portal",
                      channel_title="ZPRP TV", hidden=False)
        from app.streams.rules import WARSAW

        day = start.astimezone(WARSAW).date().isoformat()
        F = env.trybuna_feed
        hit = await F.trybuna_youtube(PAIR, "Gliwice", day, day, "", "", actor)
        miss = await F.trybuna_youtube(PAIR, "Gliwice", "2020-01-01", "2020-01-02", "", "", actor)
        return hit, miss

    hit, miss = env.run(go)
    s = hit["streams"][0]
    assert s["thumbnail_url"] == "https://i.ytimg.com/vi/abcdefghijk/hqdefault.jpg" and s["thumbnail_maxres_url"].endswith("maxresdefault.jpg")
    assert s["duration_s"] == 5400 and s["official"] is True and s["channel"] == "ZPRP TV" and s["published_at"]
    assert miss["streams"] == []


# ─── Zakres dat: wyszukiwanie binarne po offsecie ───────────────────────────


class SortedPortal:
    """Portal: lista malejąco po dacie, total, limit/offset, video=with odfiltrowuje mecze bez nagrania."""

    def __init__(self, rows):
        self.rows, self.calls = rows, []

    async def request(self, method, path, params=None, json=None, timeout=None):
        from app import mentor_bastion_client as CL

        p = dict(params or {})
        self.calls.append(p)
        rows = [r for r in self.rows if p.get("video") != "with" or r.get("bunny_item_id")]
        off, lim = int(p.get("offset", 0)), int(p.get("limit", 20))
        return CL.Reply(200, {"games": rows[off:off + lim], "total": len(rows), "has_more": off + lim < len(rows)})


def portal_rows(days=400, per_day=3):
    from datetime import date, timedelta

    top = date(2027, 4, 29)
    out, n = [], 0
    for d in range(days):
        day = top - timedelta(days=d)
        for h in range(per_day):
            n += 1
            out.append({"bunny_item_id": n if h < 2 else None, "game_id": n, "date": f"{day.isoformat()} {18 - h * 3:02d}:00:00",
                        "video_state": "READY" if h < 2 else "NONE", "referees": []})
    return out


def scanner(env, rows):
    S = importlib.import_module("app.mentor_bastion_search")
    S.forget_search_cache()
    portal = SortedPortal(rows)

    class Real:
        judge_id = JUDGES[0]

    return S, portal, S.Meczoteka(portal, ["default"], Real())


def test_zakres_dat_szuka_binarnie_i_pamieta_granice(env):
    from datetime import date

    async def go():
        S, portal, mz = scanner(env, portal_rows())
        rows, meta = await mz.scan(d_from=date(2026, 10, 10), d_to=date(2026, 10, 12))
        first_calls = len(portal.calls)
        S.forget_search_cache.__call__  # noqa: B018 - cache stron zostaje, granice liczone od nowa
        rows2, meta2 = await mz.scan(d_from=date(2026, 10, 10), d_to=date(2026, 10, 12))
        return rows, meta, first_calls, len(portal.calls), rows2

    rows, meta, first_calls, total_calls, rows2 = env.run(go)
    days = {r["date"][:10] for r in rows}
    assert days == {"2026-10-10", "2026-10-11", "2026-10-12"} and len(rows) == 9
    assert meta["mode"] == "binary" and meta["truncated"] is False and first_calls <= 12 and total_calls == first_calls  # drugi raz z pamięci
    assert len(rows2) == 9


def test_zakres_dat_z_nagraniem_i_niemonotoniczne_sortowanie(env):
    from datetime import date

    async def go():
        S, portal, mz = scanner(env, portal_rows())
        with_video, meta = await mz.scan(video="with", d_from=date(2026, 10, 10), d_to=date(2026, 10, 10))
        shuffled = portal_rows()
        shuffled[600], shuffled[1100] = shuffled[1100], shuffled[600]  # psuje porządek
        S2, portal2, mz2 = scanner(env, shuffled)
        rows, meta2 = await mz2.scan(d_from=date(2026, 10, 10), d_to=date(2026, 10, 12))
        return with_video, meta, rows, meta2, portal.calls[0]

    with_video, meta, rows, meta2, first = env.run(go)
    assert len(with_video) == 2 and all(r["bunny_item_id"] for r in with_video) and first["video"] == "with" and meta["mode"] == "binary"
    assert meta2["mode"] == "linear" and meta2["truncated"] is True  # nie ufamy sortowaniu: skan z truncated


def test_stolikowi_w_obsadzie_i_tryb_q_z_data_oraz_rozegrane(env, monkeypatch):
    from datetime import date

    T = env.trybuna_rules
    refs = T.referees_of_zprp_row({"referee_1_name": "A B", "secretary_name": "Julia Padula", "timekeeper_name": "Mateusz Kubicki"})
    assert [(r["position"], r["role"]) for r in refs] == [("A", "referee"), ("S1", "table"), ("S2", "table")]
    assert not T.follow_matches({"kind": "referee", "name": "Julia Padula", "judge_ids": [], "names": []}, refs)  # stolikowy to nie sędzia

    async def go():
        S, portal, mz = scanner(env, portal_rows(days=40))
        monkeypatch.setattr(S, "QUERY_DATE_FORMAT", "%Y-%m-%d")
        monkeypatch.setattr(S, "PORTAL_PLAYED_PARAM", ("status", "played"))
        rows, meta = await mz.scan(d_from=date(2027, 4, 28), d_to=date(2027, 4, 29))
        return rows, meta, portal.calls[0]

    rows, meta, first = env.run(go)
    assert first["q"] == "2027-04-28 OR 2027-04-29" and meta["mode"] == "linear"
    assert "status=played" not in first.get("portal", "")  # zakres sięga przyszłości: bez filtra "rozegrane"
    assert len(rows) == 6


# ─── Runda 2: ankieta, sporne, komplet, polecenia, kanał w bazie, sugestie, miniatury ─────


async def clip_with_thread(env):
    actor = await env.actor(JUDGES[0])
    out = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="A", away="B"), _Resp(), actor, actor,
                                        idempotency_header=None)
    mid, vid = out["match"]["match_id"], out["videos"][0]["id"]
    clip = await env.library.create_clip(PAIR, env.library.ClipBody(match_id=mid, video_id=vid, start_s=10, end_s=30, title="Faul"), actor)
    thread = await env.library.create_thread(PAIR, env.library.ThreadBody(target_kind="clip", target_id=clip["id"], body="Co sadzicie?", kind="question", video_s=15), actor)
    return mid, clip, thread


def test_ankieta_wyniki_po_glosie_mentor_po_obu_glosach_sporne(env):
    async def go():
        mid, clip, thread = await clip_with_thread(env)
        O, tid = env.trybuna, thread["id"]
        a, b, m = await env.actor(JUDGES[0]), await env.actor(JUDGES[1]), await env.actor(MENTOR)
        before = await O.get_opinion(tid, a)
        mentor_first = await O.put_opinion(tid, O.OpinionBody(vote="differ", reason="Faul ataku", rule_ref="8:5b"), m)
        await O.put_opinion(tid, O.OpinionBody(vote="agree"), a)
        hidden = await O.get_opinion(tid, a)
        bad_reason = await code_of(O.put_opinion(tid, O.OpinionBody(vote="agree", reason="x"), b))
        bad_ref = await code_of(O.put_opinion(tid, O.OpinionBody(vote="differ", rule_ref="zle"), b))
        await O.put_opinion(tid, O.OpinionBody(vote="differ", reason="Kontakt", rule_ref="8:5"), b)
        revealed = await O.get_opinion(tid, a)
        room = await env.panel.match_room(PAIR, mid, a)
        shelves = await O.list_shelves(PAIR, a)
        await env.ins("mentor_threads", id="tx", pair_id=PAIR, target_kind="clip", target_id="m1c", match_id="m1", created_by=JUDGES[0])
        only = await code_of(O.get_opinion("tx", a))
        exported = await O.export_shelf(PAIR, "disputed", O.ExportBody(target="seans"), a)
        return before, mentor_first, hidden, bad_reason, bad_ref, revealed, room, shelves, only, exported, clip

    before, mentor_first, hidden, bad_reason, bad_ref, revealed, room, shelves, only, exported, clip = env.run(go)
    assert before["total"] == 0 and before["mine"] is None and before["counts"] is None and before["voters"] is None and before["reveal"] is False
    assert mentor_first["mine"] == "differ" and mentor_first["counts"]["differ"] == 1 and mentor_first["voters"][0]["is_mentor"] is True
    assert mentor_first["my_reason"] == "Faul ataku" and mentor_first["my_rule_ref"] == "8:5b" and before["my_reason"] is None
    assert before["mentor_voted"] is False and hidden["mentor_voted"] is True  # sam fakt, bez treści głosu
    assert hidden["mentor_vote"] is None and hidden["reveal"] is False and hidden["total"] == 1 and hidden["counts"] == {"agree": 1, "differ": 0, "unsure": 0}
    assert bad_reason[1] == "REASON_ONLY_DIFFER" and bad_ref[1] == "BAD_RULE_REF"
    assert revealed["reveal"] is True and revealed["mentor_vote"]["vote"] == "differ" and revealed["mentor_vote"]["rule_ref"] == "8:5b"
    assert revealed["total"] == 3 and revealed["counts"] == {"agree": 1, "differ": 2, "unsure": 0}
    assert {v["name"] for v in revealed["voters"] if v["is_mentor"]} == {"Jan Mentor"}
    assert [c["disputed"] for c in room["clips"]] == [True]
    system = shelves["shelves"][0]
    assert system["id"] == "disputed" and system["system"] is True and system["name"] == "Sporne" and system["clip_ids"] == [clip["id"]]
    assert only == (409, "OPINION_TRYBUNA_ONLY")
    assert exported["kind"] == "seans" and exported["clips"] == 1 and exported["url_path"].endswith(exported["id"])


def test_komplet_polecenie_mentora_i_kolejka_obu_sedziow(env):
    async def go():
        a, m = await env.actor(JUDGES[0]), await env.actor(MENTOR)
        when = await m1_when(env)
        out = await env.trybuna.add_watched(
            PAIR, body(env, url="https://youtu.be/abcdefghijk", home="SPR Gliwice", away="KS Opole", date=when, code="ISM/1"), _Resp(), a, a, idempotency_header=None)
        mid = out["match"]["match_id"]
        incomplete = out["links"]["complete"]
        await env.ins("saved_matches", match_number="ISM/1", zprp_match_id="m1", data_json={}, status="finished", updated_at=datetime.now(timezone.utc))
        await env.trybuna.relink(PAIR, mid, _Resp(), env.trybuna.RelinkBody(kinds=["proel"]), a, a)
        done = (await env.trybuna.get_links(PAIR, mid, a))["links"]
        F = env.trybuna_feed
        denied = await code_of(F.recommend(PAIR, F.RecommendBody(match_id=mid), _Resp(), a, a))
        none = await code_of(F.recommend(PAIR, F.RecommendBody(), _Resp(), m, m))
        rec = await F.recommend(PAIR, F.RecommendBody(match_id=mid, note="Zobaczcie ten faul"), _Resp(), m, m)
        queues = {j: (await F._queue_payload(await env.actor(j)))["items"] for j in JUDGES}
        return incomplete, done, denied, none, rec, queues

    incomplete, done, denied, none, rec, queues = env.run(go)
    assert incomplete is False and done["complete"] is True and done["completed_at"] and done["proel"]["state"] == "auto"
    assert denied == (403, "NOT_MENTOR") and none == (422, "RECOMMEND_TARGET")
    assert sorted(rec["queued"]) == sorted(JUDGES) and rec["created_match"] is False
    for j in JUDGES:
        item = queues[j][0]
        assert item["recommended_by"]["name"] == "Jan Mentor" and item["note"] == "Zobaczcie ten faul" and item["recommended_at"]
    pushes = [s for s in env.sent if s["title"] == "Mentor poleca"]
    assert len(pushes) == 1 and sorted(pushes[0]["recipients"]) == sorted(JUDGES)


def test_kanal_w_bazie_sugestie_i_poranny_push(env, monkeypatch):
    import sys
    import types

    async def go():
        a = await env.actor(JUDGES[0])
        F = env.trybuna_feed
        await F.follow(F.FollowBody(kind="referee", name="Piotr Lis"), a)
        first = await F.feed(_Resp(), 14, "", 0, a)
        await F.refresh_feed(a)
        second = await F.feed(_Resp(), 14, "", 0, a)
        sugg = await F.follow_suggestions(_Resp(), a)
        from app.streams.rules import WARSAW

        today = datetime.now(WARSAW).date()
        await env.ins("zprp_public_matches", match_id="today1", season_id="S1", competition_id="K1", competition_name="I liga mężczyzn", match_code="ISM/77",
                      home_team_name="Dziś A", away_team_name="Dziś B", scheduled_at=datetime(today.year, today.month, today.day, 18, 0),
                      referee_1_id=JUDGES[1], referee_2_id=STRANGER, source_hash="h", source_json={})
        pushed = []
        fake = types.ModuleType("app.push.push")

        async def send(ids, title, body_, data, **kw):
            pushed.append((ids, title, body_, data))

        fake.send_push_to_judges_report = send
        monkeypatch.setitem(sys.modules, "app.push.push", fake)
        c1 = await F.morning_once()
        c2 = await F.morning_once()
        return first, second, sugg, pushed, c1, c2

    first, second, sugg, pushed, c1, c2 = env.run(go)
    assert first["items"] == [] and first["refreshing"] is True and first["computed_at"] is None
    assert second["computed_at"] and [i["zprp_match_id"] for i in second["items"]] == ["m1"]
    assert all(s["kind"] in ("referee", "pair") for s in sugg) and "Piotr Lis" not in [s["name"] for s in sugg]
    assert len(pushed) == 1 and pushed[0][1] == "Dziś sędziuje" and "Dziś A - Dziś B" in pushed[0][2] and pushed[0][3]["target"] == "trybuna_calendar"
    assert c1["pushed"] == 1 and c2["pushed"] == 0


def test_miniatury_w_magazynie_stale_url_i_herby(env, monkeypatch):
    import base64

    async def go():
        for k, v in {"BASTION_ENABLED": "true", "BASTION_DEFAULT_ENABLED": "true", "BASTION_PERSONAL_ENABLED": "true",
                     "BASTION_CONNECTOR_URL": "http://connector", "BASTION_CONNECTOR_TOKEN": "t" * 40}.items():
            monkeypatch.setenv(k, v)
        TH = importlib.import_module("app.mentor_trybuna_thumbs")
        S = importlib.import_module("app.mentor_bastion_search")
        S.forget_crests()
        monkeypatch.setattr(TH, "storage_ok", lambda: True)
        a = await env.actor(JUDGES[0])
        games = [{"bunny_item_id": 7, "home": "SPR Gliwice", "away": "Nieznani"}]
        await TH.attach(a, games)
        pending = dict(games[0])
        from app import mentor_bastion_client as CL

        class Fake:
            async def request(self, method, path, params=None, json=None, timeout=None):
                return CL.Reply(200, {"jpeg_b64": base64.b64encode(b"x" * 2000).decode(), "duration_s": 3600, "at_s": 300.0})

        monkeypatch.setattr(env.bastion, "_client", lambda: Fake())
        stored = {}
        monkeypatch.setattr(env.media, "storage_ready", lambda: True)
        monkeypatch.setattr(env.media, "object_key", lambda *parts: "mentor/" + "/".join(parts))

        def fake_put(path, key, ctype):
            stored["key"] = key
            return 1

        monkeypatch.setattr(env.media, "put_file", fake_put)
        busy = await TH.run_once()
        games2 = [{"bunny_item_id": 7, "home": "SPR Gliwice", "away": "Nieznani"}]
        await TH.attach(a, games2)
        await S.attach_crests(games2)
        return pending, busy, stored, games2[0], TH.sign(7)

    pending, busy, stored, ready, sig = env.run(go)
    assert pending.get("thumbnail_url") is None and pending["thumb_pending"] is True and busy is True and stored["key"].endswith("trybuna/thumbs/7.jpg")
    assert ready["thumb_pending"] is False and ready["thumbnail_url"] == f"/mentor-panel/trybuna/thumb/7.jpg?s={sig}" and ready["duration_s"] == 3600
    assert ready["home_crest"] == "https://l/c1.png" and ready["away_crest"] is None


# ─── Przebudowa wyszukiwania: trafność wobec zapytania, jedna lista, cel dodania ─────


def test_regresja_lcm_32_tylko_wlasciwy_film_jest_pewny_i_pierwszy(env):
    from datetime import timedelta

    async def go():
        a = await env.actor(JUDGES[0])
        h = {"source_hash": "h", "source_json": {}}
        start = datetime.now(timezone.utc) - timedelta(days=18)
        teams = [("LCM/32", "AZS AGH Kraków", "ENERGA Gwardia Koszalin"), ("LCM/31", "Orlen Wisła Płock", "PGE Wybrzeże Gdańsk"),
                 ("LCM/30", "Industria Kielce", "KGHM Chrobry Głogów"), ("LCM/29", "Azoty Puławy", "MMTS Kwidzyn")]
        for i, (code, home, away) in enumerate(teams):
            when = start - timedelta(days=i)
            await env.ins("zprp_public_matches", match_id=f"lcm{i}", season_id="S1", competition_id="K9", competition_name="Liga Centralna Mężczyzn",
                          match_code=code, home_team_name=home, away_team_name=away, scheduled_at=datetime(when.year, when.month, when.day, 19, 0), **h)
            # Wszystkie filmy mają "oficjalny" kanał; właściwy jest NAJSTARSZY, więc lista po dacie miałaby go na końcu.
            await env.ins("match_streams", match_id=f"lcm{i}", url=f"https://www.youtube.com/watch?v=vid{i}aaaaaaaa", platform="youtube",
                          video_id=f"vid{i}aaaaaaaa", title=f"LCM: {home} - {away}", state="vod", starts_at=when if i else start - timedelta(days=30),
                          confidence="official", source="portal", channel_title="ZPRP TV", hidden=False)
        F = env.trybuna_feed
        return await F.trybuna_youtube(PAIR, "LCM/32", "", "", "", "", a)

    out = env.run(go)
    streams = out["streams"]
    assert [s["video_id"] for s in streams if s["sure"]] == ["vid0aaaaaaaa"]       # tylko AGH - Gwardia jest pewny
    assert streams[0]["video_id"] == "vid0aaaaaaaa" and streams[0]["official"] is True and streams[0]["code"] == "LCM/32"
    assert all(s["confidence"] == 0 or s["video_id"] == "vid0aaaaaaaa" for s in streams) or len(streams) == 1  # inne kody odpadają
    assert out["best"] == "yt:vid0aaaaaaaa"


def test_query_score_kod_druzyny_data_oficjalnosc_nie_daje_pewnosci(env):
    RK = importlib.import_module("app.mentor_trybuna_rank")
    card = {"match_code": "LCM/32", "home": {"name": "AZS AGH Kraków"}, "away": {"name": "ENERGA Gwardia Koszalin"},
            "scheduled_at": datetime(2026, 10, 10, 17, 0, tzinfo=timezone.utc)}
    code = RK.query_score(RK.parse_query("LCM/32"), card)
    wrong = RK.query_score(RK.parse_query("LCM/31"), card)
    teams = RK.query_score(RK.parse_query("AGH Gwardia 2026-10-10"), card)
    one = RK.query_score(RK.parse_query("Gwardia"), card)
    case = RK.query_score(RK.parse_query("lcm/32"), card)
    assert code["sure"] and code["confidence"] == 100
    assert wrong["confidence"] == 0 and not wrong["sure"]            # inny kod = nie ten mecz
    assert teams["sure"] and teams["signals"] == {"code": None, "teams": "both", "date": "same"}
    assert not one["sure"] and 25 <= one["confidence"] < 100
    assert not case["sure"] and case["signals"]["code"] == "case"
    ranked = [{"key": "a", "sure": False, "confidence": 80, "date": "2026-10-01"}, {"key": "b", "sure": True, "confidence": 100, "date": "2026-09-01", "code": "X/1"},
              {"key": "c", "sure": False, "confidence": 80, "date": "2026-10-05"}]
    ranked.sort(key=RK.rank_key)
    assert [r["key"] for r in ranked] == ["b", "c", "a"]                # pewne > pewność > nowsza data
    assert RK.best_key(ranked) == "b"
    assert RK.best_key([{"key": "x", "sure": False, "confidence": 80}, {"key": "y", "sure": False, "confidence": 70}]) is None
    assert RK.best_key([{"key": "x", "sure": False, "confidence": 80}, {"key": "y", "sure": False, "confidence": 40}]) == "x"
    two = [{"key": "p", "sure": True, "confidence": 100, "code": "A/1"}, {"key": "q", "sure": True, "confidence": 100, "code": "B/2"}]
    assert RK.best_key(two) is None                                      # dwa różne pewne mecze: wybiera człowiek


def test_jedna_lista_cel_dodania_mecz_pary_lub_trybuna(env, monkeypatch):
    async def go():
        a = await env.actor(JUDGES[0])
        when = await m1_when(env)
        ref = [{"name": "Jakub Rawicki", "role": "referee"}]
        games = [
            {"bunny_item_id": 1, "code": "ISM/1", "home": "SPR Gliwice", "away": "KS Opole", "date": when + ":00", "video_state": "READY", "referees": ref},
            {"bunny_item_id": 2, "code": "LCM/32", "home": "AZS AGH Kraków", "away": "ENERGA Gwardia Koszalin", "date": "2026-10-10 19:00:00", "video_state": "READY", "referees": ref},
        ]
        S, client, mz = meczoteka(env, [(200, {"games": games, "has_more": False})])
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz, None))
        SB = env.trybuna_feed.SearchBody
        by_code = await env.trybuna_feed.trybuna_search(PAIR, SB(q="ISM/1"), _Resp(), a, a)
        S.forget_search_cache()
        by_other = await env.trybuna_feed.trybuna_search(PAIR, SB(q="LCM/32"), _Resp(), a, a)
        return by_code, by_other

    by_code, by_other = env.run(go)
    top = by_code["ranked"][0]
    assert top["source"] == "bastion" and top["key"] == "bastion:1" and top["sure"] and by_code["best"] == "bastion:1"
    assert top["target"]["kind"] == "pair_match" and top["target"]["match_id"] == "m1" and "SPR Gliwice" in top["target"]["label"]
    assert [r["key"] for r in by_code["ranked"] if r["source"] == "bastion"] == ["bastion:1"]      # LCM/32 odpada przy zapytaniu ISM/1
    assert not any(r["source"] == "baza" for r in by_code["ranked"])           # wpis "baza" tego meczu nie dubluje best
    assert by_code["best_in_baza"] is True and by_code["best_match_id"] == "m1"
    other = by_other["ranked"][0]
    assert other["key"] == "bastion:2" and other["sure"] and other["target"] == {"kind": "trybuna", "match_id": None, "label": "Trybuna (cudzy mecz)"}
    assert by_other["best"] == "bastion:2" and "youtube" in by_other


# ─── Podpowiedzi, ludzie, kosz meczu, pola do grupowania, best bez dubla ─────


def test_podpowiedzi_bez_polskich_znakow_prefiksy_kody_i_ludzie(env):
    async def go():
        a = await env.actor(JUDGES[0])
        h = {"source_hash": "h", "source_json": {}}
        for i, (code, home, away) in enumerate([("SM/38", "ORLEN Wisła Płock", "PGE Wybrzeże Gdańsk"), ("SM/3", "Łomża Industria Kielce", "Azoty Puławy")]):
            await env.ins("zprp_public_matches", match_id=f"sm{i}", season_id="S1", competition_id="K7", competition_name="Superliga Mężczyzn",
                          match_code=code, home_team_name=home, away_team_name=away, scheduled_at=datetime.now() - timedelta(days=5 + i),
                          referee_1_id="777", referee_1_name="Jakub Rawicki", referee_2_name="Michał Fabryczny", delegate_1_name="Jakub Tarczykowski", **h)
        env.trybuna_suggest.forget_index()
        env.trybuna_suggest.S.forget_crests()
        G = env.trybuna_suggest
        wisla = await G.suggest(PAIR, "wisla plo", 8, a)
        code = await G.suggest(PAIR, "sm/3", 8, a)
        ref = await G.suggest(PAIR, "RAWI", 8, a)
        short = await G.suggest(PAIR, "a", 8, a)
        mine = await G.suggest(PAIR, "ism", 8, a)
        people = await G.people("jakub", 20, a)
        deleg = await G.people("tarcz", 20, a)
        return wisla, code, ref, short, mine, people, deleg

    from datetime import timedelta

    wisla, code, ref, short, mine, people, deleg = env.run(go)
    assert [i["label"] for i in wisla["items"] if i["kind"] == "team"] == ["ORLEN Wisła Płock"]
    assert {i["label"] for i in code["items"] if i["kind"] == "code"} == {"SM/3", "SM/38"} and code["items"][0]["kind"] == "code"
    assert ref["items"][0]["kind"] == "referee" and ref["items"][0]["value"] == "Jakub Rawicki" and "2 meczów" in ref["items"][0]["sub"]
    assert short["items"] == []
    assert any(i["kind"] == "match" and i["match_id"] == "m1" and "SPR Gliwice - KS Opole" == i["label"] for i in mine["items"])
    assert {(p["kind"], p["name"]) for p in people} >= {("referee", "Jakub Rawicki"), ("delegate", "Jakub Tarczykowski")}
    assert people[0]["matches_count"] == 2 and deleg[0]["kind"] == "delegate" and deleg[0]["judge_id"] is None


def test_kosz_meczu_z_trybuny_impact_przywracanie_i_pola_listy(env):
    async def go():
        a = await env.actor(JUDGES[0])
        out = await env.trybuna.add_watched(PAIR, body(env, url="https://youtu.be/abcdefghijk", home="SPR Gliwice", away="KS Opole", code="ISM/1"),
                                            _Resp(), a, a, idempotency_header=None)
        mid, vid = out["match"]["match_id"], out["videos"][0]["id"]
        await env.library.create_clip(PAIR, env.library.ClipBody(match_id=mid, video_id=vid, start_s=1, end_s=9), a)
        await env.trybuna_feed.queue_add(env.trybuna_feed.QueueAdd(pair_id=PAIR, match_id=mid), a)
        L = lambda **k: env.trybuna.list_watched(PAIR, q="", referee="", origin="", season="", trashed=k.get("trashed", 0), actor=a)
        listed = await L()
        gone = await env.trybuna.remove_watched(PAIR, mid, a)
        after = await L()
        trash = await L(trashed=1)
        clips = await env.library.list_clips(PAIR, category="", match_id=mid, author="", q="", markers=False, actor=a)
        again = await code_of(env.trybuna.remove_watched(PAIR, mid, a))
        back = await env.trybuna.restore_watched(PAIR, mid, a)
        twice = await code_of(env.trybuna.restore_watched(PAIR, mid, a))
        return listed, gone, after, trash, clips, again, back, twice

    listed, gone, after, trash, clips, again, back, twice = env.run(go)
    m = listed["matches"][0]
    assert m["competition"] == m["competition_name"] and m["match_code"] == "ISM/1" and m["videos_count"] == 1 and m["clips_count"] == 1 and m["added_by_name"] == "Anna Nowak"
    assert {"home_crest", "away_crest", "played_at", "referees", "added_at", "added_by"} <= set(m)
    assert gone["impact"] == {"clips": 1, "threads": 0, "queue": 1} and gone["expires_at"]
    assert after["matches"] == [] and [t["match_id"] for t in trash["matches"]] == [m["match_id"]] and trash["matches"][0]["impact"]["clips"] == 1
    assert len(clips["clips"]) == 1                      # klipy zostają w Bibliotece
    assert again[0] == 404 and back["match"]["match_id"] == m["match_id"] and twice == (409, "NOT_IN_TRASH")


def test_best_nie_dubluje_wpisu_baza(env):
    RK = importlib.import_module("app.mentor_trybuna_rank")
    ranked = [{"key": "bastion:1", "source": "bastion", "sure": True, "confidence": 100, "target": {"kind": "pair_match", "match_id": "m1"}, "ref": {}},
              {"key": "pair:m1", "source": "baza", "sure": True, "confidence": 100, "target": {"kind": "pair_match", "match_id": "m1"}, "ref": {"match_id": "m1"}},
              {"key": "pair:m2", "source": "baza", "sure": False, "confidence": 60, "target": {"kind": "pair_match", "match_id": "m2"}, "ref": {"match_id": "m2"}}]
    kept, info = RK.fold_baza(ranked, "bastion:1")
    assert [r["key"] for r in kept] == ["bastion:1", "pair:m2"] and info == {"best_in_baza": True, "best_match_id": "m1"}
    kept2, info2 = RK.fold_baza(ranked, None)
    assert len(kept2) == 3 and info2["best_in_baza"] is False


def test_podpowiedzi_i_ludzie_zachowuja_polskie_znaki_do_wyswietlenia(env):
    G = env.trybuna_suggest
    assert G.province_display("SLASKIE") == "śląskie" and G.province_display("ŚLĄSKIE") == "śląskie" and G.province_display("Warmińsko-Mazurskie") == "warmińsko-mazurskie"
    assert G.province_display("") is None

    async def go():
        a = await env.actor(JUDGES[0])
        await env.ins("zprp_public_matches", match_id="pl1", season_id="S1", competition_id="K8", competition_name="I liga mężczyzn", match_code="IM/1",
                      home_team_name="Łódzki Klub Świętokrzyski", away_team_name="Żółć Gdańsk", scheduled_at=datetime.now() - timedelta(days=2),
                      referee_1_id=JUDGES[0], referee_1_name="Łukasz Żółć", source_hash="h", source_json={})
        G.forget_index()
        env.db_province = await env.db.execute(env.T["province_judges"].update().where(env.T["province_judges"].c.judge_id == JUDGES[0]).values(province="SLASKIE"))
        comp = await G.suggest(PAIR, "mezczyzn", 8, a)
        team = await G.suggest(PAIR, "lodzki swiet", 8, a)
        ref = await G.suggest(PAIR, "zolc", 8, a)
        people = await G.people("lukasz zolc", 5, a)
        return comp, team, ref, people

    from datetime import timedelta

    comp, team, ref, people = env.run(go)
    assert [i["label"] for i in comp["items"] if i["kind"] == "competition"] == ["I liga mężczyzn"] and "rozgrywki" in comp["items"][0]["sub"]
    assert team["items"][0]["label"] == "Łódzki Klub Świętokrzyski" and "drużyna" in team["items"][0]["sub"]
    r0 = next(i for i in ref["items"] if i["kind"] == "referee")
    assert r0["label"] == "Łukasz Żółć" and r0["sub"].startswith("sędzia")
    assert people[0]["name"] == "Łukasz Żółć" and people[0]["province"] == "śląskie"


# ─── Scalanie wyników po tożsamości meczu, czas ze strefą, prawdziwe liczniki karty ─────


def test_ten_sam_mecz_z_trzech_zrodel_to_jeden_wpis_z_sources(env):
    RK = importlib.import_module("app.mentor_trybuna_rank")
    day = "2026-10-18"
    entries = [
        {"source": "bastion", "key": "game:9", "confidence": 100, "sure": True, "code": "SM/38", "home": "ORLEN Wisła Płock", "away": "PGE Wybrzeże Gdańsk",
         "date": f"{day}T13:00:00+02:00", "state": "waiting", "video_state": "NONE", "ref": {"bunny_item_id": None, "game_id": 9}, "target": {"kind": "trybuna", "match_id": None, "label": "T"}},
        {"source": "baza", "key": "pair:z1", "confidence": 100, "sure": True, "code": "SM/38", "home": "ORLEN Wisła Płock", "away": "PGE Wybrzeże Gdańsk",
         "date": f"{day}T15:00:00+02:00", "ref": {"match_id": "z1"}, "target": {"kind": "pair_match", "match_id": "z1", "label": "Mecz pary"}},
        {"source": "bastion", "key": "bastion:5", "confidence": 100, "sure": True, "code": "SM/38", "home": "ORLEN Wisła Płock", "away": "PGE Wybrzeże Gdańsk",
         "date": f"{day}T15:00:00+02:00", "state": "video", "video_state": "READY", "url": "https://portal/game?bunny_item_id=5", "ref": {"bunny_item_id": 5, "game_id": 5},
         "target": {"kind": "pair_match", "match_id": "z1", "label": "Mecz pary"}},
        {"source": "bastion", "key": "bastion:6", "confidence": 60, "sure": False, "code": "SM/39", "home": "Inny", "away": "Mecz", "date": f"{day}T18:00:00+02:00",
         "state": "video", "video_state": "READY", "ref": {"bunny_item_id": 6}, "target": {"kind": "trybuna", "match_id": None, "label": "T"}},
    ]
    entries.sort(key=RK.rank_key)
    merged = RK.merge_ranked(entries)
    top = merged[0]
    assert [m["key"] for m in merged] == ["bastion:5", "bastion:6"]                  # wersja Z NAGRANIEM, bez dubli
    assert {s["source"] for s in top["sources"]} == {"bastion", "baza"} and len(top["sources"]) == 3
    assert any(s.get("bunny_item_id") == 5 and s["video_state"] == "READY" and s["url"] for s in top["sources"])
    assert top["in_baza"] is True and top["baza_match_id"] == "z1" and top["target"]["kind"] == "pair_match"
    best = RK.best_key(merged)
    assert best == "bastion:5" and RK.best_info(merged, best) == {"best_in_baza": True, "best_match_id": "z1"}
    assert RK.counts(merged) == {"ranked": 2, "bastion": 2, "youtube": 0, "baza": 1}  # liczniki spójne z ranked


def test_czas_w_odpowiedziach_to_iso_ze_strefa_polska(env):
    F = env.trybuna_feed
    assert F.iso_pl("2026-10-18 15:00:00") == "2026-10-18T15:00:00+02:00"        # czas polski bez strefy z Meczoteki
    assert F.iso_pl("2026-12-18 15:00") == "2026-12-18T15:00:00+01:00"
    assert F.iso_pl(datetime(2026, 10, 18, 13, 0, tzinfo=timezone.utc)) == "2026-10-18T15:00:00+02:00"   # UTC -> czas polski
    assert F.iso_pl(datetime(2026, 10, 18, 13, 0)) == "2026-10-18T15:00:00+02:00"                         # naiwny z bazy = UTC
    assert F.iso_pl("2026-10-18T15:00:00+02:00") == "2026-10-18T15:00:00+02:00" and F.iso_pl(None) is None
    row = F.game_row({"bunny_item_id": 3, "date": "2026-10-18 00:00:00", "unscheduled": True, "home": "A", "away": "B"}, {})
    assert row["date"] == "2026-10-18T00:00:00+02:00" and row["date_local"] == "2026-10-18 00:00:00" and row["time_known"] is False
    assert F.game_time_known({"date": "2026-10-18T15:00:00+02:00"}) is True and F.game_time_known({"date": "2026-10-18T00:00:00+02:00"}) is False


def test_karta_sedziego_liczy_prawdziwie_nazwiska_okreg_i_role(env):
    from datetime import timedelta

    async def go():
        a = await env.actor(JUDGES[0])
        h = {"source_hash": "h", "source_json": {}}
        await env.db.execute(env.T["province_judges"].update().where(env.T["province_judges"].c.judge_id == JUDGES[0]).values(province="SLASKIE"))
        for i in range(320):
            await env.ins("zprp_public_matches", match_id=f"bulk{i}", season_id="S1", competition_id="K1", competition_name="I liga mężczyzn", match_code=f"B/{i}",
                          home_team_name=f"Dom {i}", away_team_name=f"Gosc {i}", scheduled_at=datetime.now() - timedelta(days=1, minutes=i),
                          referee_1_id=JUDGES[0], referee_2_name="RAWICKI Jakub", score_home=30, score_away=28, **h)
        await env.ins("zprp_public_matches", match_id="del1", season_id="S1", competition_id="K1", competition_name="I liga mężczyzn", match_code="D/1",
                      home_team_name="Delegowany", away_team_name="Mecz", scheduled_at=datetime.now() - timedelta(hours=1), delegate_1_id=JUDGES[0], **h)
        return await env.trybuna_feed.referee_card(_Resp(), "", JUDGES[0], a)

    card = env.run(go)
    assert card["zprp"]["matches"] >= 321 and card["matches_count"] == card["zprp"]["matches"] and card["zprp"]["season_matches"] >= 321  # bez limitu 300
    assert card["top_partner"]["name"] == "Jakub Rawicki" and card["top_partner"]["count"] == 320
    assert card["province"]["name"] == "śląskie"
    roles = {f["role"] for f in card["season_form"]}
    assert "referee" in roles and "delegate" in roles
    delegate = next(f for f in card["season_form"] if f["role"] == "delegate")
    assert delegate["role_label"] == "delegat" and delegate["position"] == "D1"
    referee = next(f for f in card["season_form"] if f["role"] == "referee" and f["score"])
    assert referee["score"] == "30:28" and referee["role_label"] == "sędzia"


# ─── Pamięć szukania po sędzi (SWR), paczka dzienna, YouTube bez kodu, brak sesji Bastionu ─────────────


def test_swr_swieze_nieswieze_i_wygasle(env):
    S = importlib.import_module("app.mentor_bastion_search")
    S.forget_search_cache()

    async def go():
        import asyncio

        calls = []

        async def loader():
            calls.append(1)
            return f"v{len(calls)}"

        v1, m1 = await S.swr_get(("k",), loader)
        v2, m2 = await S.swr_get(("k",), loader)
        stamp, val = S._swr[("k",)]
        S._swr[("k",)] = (stamp - 700, val)                       # 11 min: nieświeży
        v3, m3 = await S.swr_get(("k",), loader)
        v4, m4 = await S.swr_get(("k",), loader)                   # drugie odświeżenie naraz nie startuje
        await asyncio.sleep(0.05)
        v5, m5 = await S.swr_get(("k",), loader)
        S._swr[("k",)] = (S._swr[("k",)][0] - 4000, S._swr[("k",)][1])   # > 1 h: wyrzucony, czekamy na loader
        v6, m6 = await S.swr_get(("k",), loader)
        return (v1, m1), (v2, m2), (v3, m3), (v4, m4), (v5, m5), (v6, m6), len(calls)

    r1, r2, r3, r4, r5, r6, n = env.run(go)
    assert r1 == ("v1", {"hit": False, "age_s": 0, "refreshing": False})
    assert r2[0] == "v1" and r2[1]["hit"] is True and r2[1]["refreshing"] is False
    assert r3[0] == "v1" and r3[1]["hit"] is True and r3[1]["age_s"] >= 700 and r3[1]["refreshing"] is True   # stary od razu, odświeżanie w tle
    assert r4[0] in ("v1", "v2") and r5[0] == "v2" and r5[1]["age_s"] < 5 and r5[1]["refreshing"] is False
    assert r6[0] == "v3" and r6[1]["hit"] is False and n == 3


def test_szukanie_po_sedzi_z_pamieci_nie_liczy_sie_do_limitu(env, monkeypatch):
    async def go():
        actor = await env.actor(JUDGES[0])
        ref = [{"name": "Jakub Rawicki", "role": "referee"}]
        page = [{"bunny_item_id": 1, "date": "2026-10-12 18:00:00", "referees": ref, "home": "A", "away": "B", "video_state": "READY"}]
        S, client, mz = meczoteka(env, [(200, {"games": page, "has_more": False})])
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz, None))
        SB = env.trybuna_feed.SearchBody
        first = await env.trybuna_feed.trybuna_search(PAIR, SB(referee="Rawicki Jakub"), _Resp(), actor, actor)
        S._search_cache.clear()                          # krótka pamięć (10 min) pusta: tylko 1 h pamięć sędziego odpowiada
        second = await env.trybuna_feed.trybuna_search(PAIR, SB(referee="Rawicki Jakub"), _Resp(), actor, actor)
        other = await env.trybuna_feed.trybuna_search(PAIR, SB(referee="Rawicki Jakub", video="with"), _Resp(), actor, actor)
        return first, second, other, len(client.calls)

    first, second, other, calls = env.run(go)
    assert first["cache"] == {"hit": False, "age_s": 0, "refreshing": False}
    assert second["cache"]["hit"] is True and second["cache"]["refreshing"] is False and second["games"] == first["games"]
    assert other["cache"]["hit"] is False and calls == 2     # inny filtr = inny klucz


def test_brak_sesji_bastionu_to_409_z_kodem_a_youtube_przechodzi(env, monkeypatch):
    async def go():
        actor = await env.actor(JUDGES[0])
        S, client, mz = meczoteka(env, [(409, {"code": "BASTION_AUTH_REQUIRED"})])
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz, None))
        SB = env.trybuna_feed.SearchBody
        try:
            await env.trybuna_feed.trybuna_search(PAIR, SB(q="ISM/1"), _Resp(), actor, actor)
            exc = None
        except HTTPException as e:
            exc = e
        yt = {"video_id": "v1", "url": "u", "title": "A - B", "thumbnail_url": None, "official": False, "confidence": 80, "sure": True,
              "signals": {}, "code": "ISM/1", "home": "A", "away": "B", "date": "2026-10-12T18:00:00+02:00",
              "target": {"kind": "trybuna", "match_id": None, "label": "T"}}

        async def fake_yt(*a, **k):
            return [yt]

        monkeypatch.setattr(env.trybuna_feed, "youtube_results", fake_yt)
        S2, client2, mz2 = meczoteka(env, [(409, {"code": "BASTION_AUTH_REQUIRED"})])
        monkeypatch.setattr(env.trybuna_feed.S, "_setup", lambda real: (mz2, None))
        out = await env.trybuna_feed.trybuna_search(PAIR, SB(q="ISM/1"), _Resp(), actor, actor)
        return exc, out

    exc, out = env.run(go)
    assert exc.status_code == 409 and exc.error_code == "BASTION_AUTH_REQUIRED" and exc.detail["code"] == "BASTION_AUTH_REQUIRED"
    assert out["bastion_error"] == "BASTION_AUTH_REQUIRED" and out["games"] == [] and "youtube" in {x["source"] for r in out["ranked"] for x in r["sources"]}


def test_paczka_dzienna_formaty(env):
    F = env.trybuna_feed
    one = F.digest_message([("Jan Kowalski", {"bunny_item_id": 5, "home": "A", "away": "B"})])
    assert one[0] == "Trybuna: nowe nagrania" and one[1] == "Jan Kowalski: A - B" and one[2] == {"bunnyItemId": "5"} and one[3] == "mentor-trybuna"
    found = [("Jan Kowalski", {"bunny_item_id": i}) for i in (1, 2)] + [("Adam Nowak", {"bunny_item_id": 3}), ("Ewa Zet", {"bunny_item_id": 4})]
    title, text, extra, tag = F.digest_message(found)
    assert title == "4 nowe nagrania" and text == "Jan Kowalski, Adam Nowak i inni" and tag == "mentor-trybuna-digest"
    assert extra == {"count": "4", "bunnyItemIds": "1,2,3,4"}
    many = F.digest_message([("X Y", {"bunny_item_id": i}) for i in range(1, 26)])
    assert many[0] == "25 nowych nagrań" and many[2]["count"] == "25" and len(many[2]["bunnyItemIds"].split(",")) == 20
    assert [F.plural_recordings(n) for n in (2, 5, 12, 22)] == ["2 nowe nagrania", "5 nowych nagrań", "12 nowych nagrań", "22 nowe nagrania"]
    from datetime import datetime as D
    from app.streams.rules import WARSAW

    assert F.seconds_to_digest(D(2026, 10, 29, 18, 0, tzinfo=WARSAW)) == 3600 and F.seconds_to_digest(D(2026, 10, 29, 19, 0, tzinfo=WARSAW)) == 24 * 3600


def test_youtube_bez_kodu_dolacza_do_jedynego_meczu(env):
    RK = importlib.import_module("app.mentor_trybuna_rank")

    def bastion(key, code, home, away, day, item):
        return {"source": "bastion", "key": key, "confidence": 100, "sure": True, "code": code, "home": home, "away": away, "date": f"{day}T18:00:00+02:00",
                "state": "video", "video_state": "READY", "ref": {"bunny_item_id": item}, "target": {"kind": "trybuna", "match_id": None, "label": "T"}}

    def yt(key, home, away, day):
        return {"source": "youtube", "key": key, "confidence": 70, "sure": False, "code": None, "home": home, "away": away, "date": f"{day}T17:00:00+02:00",
                "match_day": day, "ref": {"video_id": key[3:], "url": "u"}, "official": False, "target": {"kind": "trybuna", "match_id": None, "label": "T"}}

    one = RK.merge_ranked([bastion("bastion:1", "SM/1", "ORLEN Wisła Płock", "PGE Wybrzeże Gdańsk", "2026-10-18", 1), yt("yt:aaa", "Wisła Płock", "Wybrzeże Gdańsk", "2026-10-19")])
    assert len(one) == 1 and {s["source"] for s in one[0]["sources"]} == {"bastion", "youtube"}
    two = RK.merge_ranked([bastion("bastion:1", "SM/1", "ORLEN Wisła Płock", "PGE Wybrzeże Gdańsk", "2026-10-18", 1),
                           bastion("bastion:2", "SM/2", "Wisła Płock", "Wybrzeże Gdańsk", "2026-10-19", 2), yt("yt:aaa", "Wisła Płock", "Wybrzeże Gdańsk", "2026-10-19")])
    assert len(two) == 3                                         # dwóch kandydatów = zostaje osobnym wpisem
    far = RK.merge_ranked([bastion("bastion:1", "SM/1", "ORLEN Wisła Płock", "PGE Wybrzeże Gdańsk", "2026-10-18", 1), yt("yt:aaa", "Wisła Płock", "Wybrzeże Gdańsk", "2026-10-25")])
    assert len(far) == 2
