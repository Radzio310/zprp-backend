"""Reakcje, „kto odczytał”, zbiorcze powiadomienia i przestrzeń powiadomień panelu Mentor (18.12.2026)."""

from datetime import datetime, timezone

from fastapi import Response

from app import mentor_inbox_rules as IR
from tests.mentor_panel_support import ADMIN, JUDGES, MENTOR, PAIR, STRANGER
from tests.test_mentor_vl import actor, denied, env  # noqa: F401 - wspólna atrapa connectora

A, B = JUDGES


def test_reguly():
    assert IR.REACTION_KEYS == ("like", "ok", "dislike", "haha", "heart", "clap", "fire")
    assert IR.clean_reaction(" FIRE ") == "fire" and IR.clean_reaction("smile") is None and IR.clean_reaction(None) is None
    assert [IR.plural(n, "a", "b", "c") for n in (1, 2, 4, 5, 12, 14, 22, 25, 112)] == ["a", "b", "b", "c", "c", "c", "b", "c", "c"]
    assert IR.counts_text(1, 1) == "1 nieprzeczytana wiadomość w 1 rozmowie"
    assert IR.counts_text(3, 2) == "3 nieprzeczytane wiadomości w 2 rozmowach"
    assert IR.counts_text(5, 12) == "5 nieprzeczytanych wiadomości w 12 rozmowach"
    assert IR.digest_body("panel", 2, 1, "Jan Mentor", "Zobacz  akcję") == "2 nieprzeczytane wiadomości w 1 rozmowie. Jan: Zobacz akcję"
    vl = IR.digest_body("wideoteka", 2, 1, "Jan Mentor", "SEKRET", "R3E7M")
    assert "SEKRET" not in vl and vl.endswith("Jan pisze o klipie R3E7M.")
    assert IR.inbox_tag("panel", "p" * 60) == ("mentor-inbox-panel-" + "p" * 60)[:64]
    assert IR.source_of_kind("vl") == "wideoteka" and IR.source_of_kind("clip") == "panel"


async def match_thread(env, author, body="Pytanie"):
    return await env.library.create_thread(
        PAIR, env.library.ThreadBody(target_kind="match", target_id="m1", kind="question", title="Akcja", body=body),
        await env.actor(author))


def test_reakcje_panel_podmiana_zdjecie_i_ludzie(env):
    async def go():
        thread = await match_thread(env, MENTOR)
        cid = thread["comments"][0]["id"]
        a, b = await actor(env, A, which="mentor"), await actor(env, B, which="mentor")
        r1 = await env.inbox.put_reaction(cid, env.inbox.ReactionBody(key="like"), a)
        r2 = await env.inbox.put_reaction(cid, env.inbox.ReactionBody(key="fire"), b)
        r3 = await env.inbox.put_reaction(cid, env.inbox.ReactionBody(key="heart"), a)  # podmiana, nie dodanie
        listed = await env.library.list_threads(PAIR, target_kind="match", target_id="", status="", actor=a)
        same = await env.inbox.put_reaction(cid, env.inbox.ReactionBody(key="heart"), a)  # ta sama = zdjęcie
        gone = await env.inbox.delete_reaction(cid, b)
        bad = await denied(env.inbox.put_reaction(cid, env.inbox.ReactionBody(key="smile"), a))
        stranger = await denied(env.inbox.put_reaction(cid, env.inbox.ReactionBody(key="like"), await actor(env, STRANGER, which="mentor")))
        missing = await denied(env.inbox.put_reaction("nie-ma", env.inbox.ReactionBody(key="like"), a))
        return r1, r2, r3, listed, same, gone, bad, stranger, missing

    r1, r2, r3, listed, same, gone, bad, stranger, missing = env.run(go)
    assert r1["my_reaction"] == "like" and r1["reactions"][0]["count"] == 1 and r1["reactions"][0]["mine"] is True
    assert [x["key"] for x in r2["reactions"]] == ["like", "fire"] and r2["my_reaction"] == "fire"
    assert [x["key"] for x in r3["reactions"]] == ["heart", "fire"] and r3["reactions"][0]["people"][0]["judge_id"] == A
    shaped = listed["threads"][0]["comments"][0]["reactions"]
    assert [(x["key"], x["count"], x["mine"]) for x in shaped] == [("heart", 1, True), ("fire", 1, False)]
    assert set(shaped[0]["people"][0]) == {"judge_id", "name", "photo"} and shaped[0]["people"][0]["name"] == "Anna Nowak"
    assert same["my_reaction"] is None and [x["key"] for x in same["reactions"]] == ["fire"]
    assert gone["reactions"] == []
    assert bad[:2] == (422, "REACTION_INVALID") and stranger[0] == 403 and missing[:2] == (404, "NOT_FOUND")


def test_reakcje_dyskusja_vl_i_usunieta_wiadomosc(env):
    async def go():
        a, b = await actor(env, A), await actor(env, B)
        first = await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="Moim zdaniem 2 min"), a)
        cid = first["message"]["id"]
        set_ = await env.inbox.put_vl_reaction(cid, env.inbox.ReactionBody(key="ok"), b)
        shown = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), mark_read=False, real=a)
        stranger = await denied(env.inbox.put_vl_reaction(cid, env.inbox.ReactionBody(key="ok"), await actor(env, STRANGER)))
        await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(body="druga"), a)
        await env.vl_discuss.remove_comment(cid, a)
        deleted = await denied(env.inbox.put_vl_reaction(cid, env.inbox.ReactionBody(key="like"), b))
        after = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), mark_read=False, real=a)
        return set_, shown, stranger, deleted, after

    set_, shown, stranger, deleted, after = env.run(go)
    assert set_["my_reaction"] == "ok"
    assert shown["thread"]["comments"][0]["reactions"][0]["people"][0]["name"] == "Piotr Lis"
    assert stranger[0] == 403
    assert deleted[:2] == (409, "COMMENT_DELETED")
    assert after["thread"]["comments"][0]["deleted"] is True and after["thread"]["comments"][0]["reactions"] == []


def test_kto_odczytal_zwykly_watek_i_okiem_mentora(env):
    async def go():
        thread = await match_thread(env, MENTOR)
        tid, first_id = thread["id"], thread["comments"][0]["id"]
        mentor = await actor(env, MENTOR, which="mentor")
        before = await env.library.list_threads(PAIR, target_kind="match", target_id="", status="", actor=mentor)
        await env.library.thread_seen(tid, await actor(env, A, which="mentor"))
        mid = await env.library.list_threads(PAIR, target_kind="match", target_id="", status="", actor=mentor)
        reply = await env.library.add_comment(tid, env.library.CommentBody(body="Odpowiedź"), await actor(env, B, which="mentor"))
        after = await env.library.list_threads(PAIR, target_kind="match", target_id="", status="", actor=mentor)
        skipped = await env.library.thread_seen(tid, await actor(env, ADMIN, act_as=MENTOR, which="mentor"))
        return first_id, reply, before["threads"][0], mid["threads"][0], after["threads"][0], skipped

    first_id, reply, before, mid, after, skipped = env.run(go)
    assert before["reads"] == [] and [p["judge_id"] for p in before["unread_by"]] == [A, B]
    assert [(r["judge_id"], r["last_read_id"]) for r in mid["reads"]] == [(A, first_id)]
    assert [p["judge_id"] for p in mid["unread_by"]] == [B] and set(mid["unread_by"][0]) == {"judge_id", "name", "photo"}
    # B odpowiedział: jego wiadomość jest przeczytana przez autora, A i mentor jej nie widzieli.
    assert {r["judge_id"]: r["last_read_id"] for r in after["reads"]} == {A: first_id, B: reply["id"]}
    assert [p["judge_id"] for p in after["unread_by"]] == [A]
    assert skipped == {"ok": True, "recorded": False}


def test_nieodczytali_w_dyskusji_vl(env):
    async def go():
        a, b = await actor(env, A), await actor(env, B)
        first = await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="x"), a)
        seen_by_b = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=b)
        mine = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), mark_read=False, real=a)
        return first, seen_by_b, mine

    first, seen_by_b, mine = env.run(go)
    assert [p["judge_id"] for p in first["unread_by"]] == [B, MENTOR]
    assert [p["judge_id"] for p in mine["unread_by"]] == [MENTOR] and [r["judge_id"] for r in mine["reads"]] == [B]
    assert [p["judge_id"] for p in seen_by_b["unread_by"]] == [MENTOR]
    assert [p["judge_id"] for p in mine["thread"]["unread_by"]] == [MENTOR]


def test_jedno_powiadomienie_na_zrodlo_i_pare(env):
    async def go():
        t1 = await match_thread(env, MENTOR, "Pierwsza akcja")
        await env.library.create_thread(
            PAIR, env.library.ThreadBody(target_kind="pair", target_id=PAIR, kind="note", title="Druga", body="Druga rozmowa"),
            await env.actor(MENTOR))
        await env.library.add_comment(t1["id"], env.library.CommentBody(body="Jeszcze coś"), await env.actor(MENTOR))
        panel = [s for s in env.sent if s["recipients"] == [A]]
        env.sent.clear()
        await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="TAJNE rozwiazanie"),
                                             await actor(env, MENTOR))
        await env.vl_discuss.post_discussion(PAIR, 77, env.vl_discuss.DiscussBody(clip_code="Q1W2E", body="inne TAJNE"),
                                             await actor(env, MENTOR))
        vl = [s for s in env.sent if s["recipients"] == [A]]
        return t1, panel, vl

    t1, panel, vl = env.run(go)
    # Panel: ten sam tag przy każdym wątku, liczby rosną (2 wiadomości w 2 rozmowach; odpowiedź w wątku dotyczy tylko zaangażowanych), `inbox` w danych.
    assert {s["tag"] for s in panel} == {f"mentor-inbox-panel-{PAIR}"} and len(panel) == 2
    assert panel[-1]["body"] == "2 nieprzeczytane wiadomości w 2 rozmowach. Jan: Druga rozmowa"
    assert panel[-1]["extra"]["inbox"] == "panel" and panel[-1]["extra"]["unreadMessages"] == "2"
    assert panel[0]["body"].startswith("1 nieprzeczytana wiadomość w 1 rozmowie") and panel[-1]["title"] == "Panel mentora"
    # Wideoteka: osobne źródło i tag, bez treści wiadomości.
    assert {s["tag"] for s in vl} == {f"mentor-inbox-wideoteka-{PAIR}"} and len(vl) == 2
    assert vl[-1]["body"] == "2 nieprzeczytane wiadomości w 2 rozmowach. Jan pisze o klipie Q1W2E."
    assert all("TAJNE" not in s["body"] for s in vl) and vl[-1]["extra"]["inbox"] == "wideoteka"
    assert vl[-1]["extra"]["vlClipId"] == "77" and vl[-1]["title"] == "Wideoteka"


def test_wyciszony_watek_nie_liczy_sie_i_odczyt_zeruje(env):
    async def go():
        t1 = await match_thread(env, MENTOR, "Jeden")
        await env.library.set_follow(t1["id"], env.library.FollowBody(mode="mute"), await actor(env, A, which="mentor"))
        t2 = await env.library.create_thread(
            PAIR, env.library.ThreadBody(target_kind="pair", target_id=PAIR, kind="note", title="Drugi", body="Dwa"), await env.actor(MENTOR))
        counted = await env.inbox.unread_digest(PAIR, A, "panel")
        await env.library.thread_seen(t2["id"], await actor(env, A, which="mentor"))
        counted2 = await env.inbox.unread_digest(PAIR, A, "panel")
        return counted, counted2

    counted, counted2 = env.run(go)
    assert (counted["messages"], counted["threads"]) == (1, 1) and (counted2["messages"], counted2["threads"]) == (0, 0)


def thumb_keys(inbox):
    return set().union(*(i.keys() for i in inbox["items"]))


def test_przestrzen_powiadomien(env):
    async def go():
        await env.ins("mentor_nudges", id="n1", pair_id=PAIR, from_id=B, to_id=A, area="klip", text="Zobacz klip!",
                      created_at=datetime.now(timezone.utc))
        await env.ins("mentor_klip_status", judge_id=A, clip_id=55, clip_code="K55", game_code="SM/58", date="2026-12-01",
                      home_team="Alfa", away_team="Beta", my_status="todo", updated_at=datetime.now(timezone.utc))
        await env.ins("mentor_klip_thumbs", clip_id=55, status="ready", thumb_key="klip-thumbs/55.jpg", updated_at=datetime.now(timezone.utc))
        await env.ins("mentor_vl_clip_cache", clip_id=2310, thumb_status="ready", thumb_key="vl-thumbs/2310.jpg")
        t1 = await match_thread(env, MENTOR, "Pierwsza akcja")
        await env.library.add_comment(t1["id"], env.library.CommentBody(body="Ciąg dalszy"), await env.actor(B))
        await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="TAJNE"), await actor(env, B))
        a = await actor(env, A)
        everything = await env.inbox.inbox(Response(), pair_id="", source="", real=a)
        panel_only = await env.inbox.inbox(Response(), pair_id=PAIR, source="panel", real=a)
        await env.library.thread_seen(t1["id"], await actor(env, A, which="mentor"))
        await env.inbox.nudge_seen("n1", a)
        other = await denied(env.inbox.nudge_seen("n1", await actor(env, B)))
        bad = await denied(env.inbox.inbox(Response(), pair_id="", source="x", real=a))
        later = await env.inbox.inbox(Response(), pair_id="", source="", real=a)
        stranger = await env.inbox.inbox(Response(), pair_id="", source="", real=await actor(env, STRANGER))
        return t1, everything, panel_only, other, bad, later, stranger

    t1, everything, panel_only, other, bad, later, stranger = env.run(go)
    kinds = sorted((i["source"], i["kind"]) for i in everything["items"])
    assert kinds == [("klipoteka", "klip_todo"), ("klipoteka", "nudge"), ("panel", "thread"), ("wideoteka", "thread")]
    assert everything["counts"]["panel"] == {"items": 1, "messages": 2} and everything["counts"]["klipoteka"]["items"] == 2
    thread = next(i for i in everything["items"] if i["source"] == "panel")
    assert thread["thread_id"] == t1["id"] and thread["unread_count"] == 2 and thread["match"]["code"] == "ISM/1"
    assert thread["match"]["home"] == {"name": "SPR Gliwice", "logo_url": "https://l/c1.png"}
    assert [p["judge_id"] for p in thread["authors"]] == [B, MENTOR] and thread["last"]["snippet"] == "Ciąg dalszy"
    assert thread["app"]["matchId"] == "m1" and "/mecz/m1" in thread["link"]
    vl = next(i for i in everything["items"] if i["source"] == "wideoteka")
    assert vl["vl"] == {"clip_id": 2310, "clip_code": "R3E7M"} and vl["last"]["snippet"] == "" and vl["app"]["vlClipId"] == "2310"
    todo = next(i for i in everything["items"] if i["kind"] == "klip_todo")
    assert "thumb_url" in thumb_keys(everything) and all("match_kind" in i["match"] for i in everything["items"] if i["source"] == "panel")
    assert todo["thumb_url"].startswith("/mentor-panel/bastion/clip-thumb/55.jpg?s=")
    assert vl["thumb_url"].startswith("/mentor-panel/bastion/video-library/thumb/2310.jpg?s=") and thread["thumb_url"] is None
    assert todo["match"]["code"] == "SM/58" and todo["app"]["clipId"] == "55" and todo["can_mark_seen"] is False
    assert [i["source"] for i in panel_only["items"]] == ["panel"]
    assert other[0] == 404 and bad[:2] == (422, "INBOX_SOURCE")
    assert sorted((i["source"], i["kind"]) for i in later["items"]) == [("klipoteka", "klip_todo"), ("wideoteka", "thread")]
    assert stranger["items"] == []


def test_bilet_pary_liczy_to_co_skrzynka(env):
    """02.01.2027: „nowe” na bilecie pary = wątki ze skrzynki (bez wyciszonych) + nowe oceny, które skrzynka też pokazuje."""
    async def go():
        t1 = await match_thread(env, MENTOR, "Wyciszony")
        await env.library.set_follow(t1["id"], env.library.FollowBody(mode="mute"), await actor(env, A, which="mentor"))
        await env.ins("mentor_evaluations", id="ev1", match_id="m1", province="ŚLĄSKIE", pair_key="|".join(sorted(JUDGES)),
                      author_id=MENTOR, co_author_ids="[]", source="mentoring", status="published", sheet_json="{}",
                      published_json="{}", points=4.5, letter="B", published_at=datetime.now(timezone.utc))
        card = next(c for c in (await env.panel.list_pairs(await env.actor(A)))["pairs"] if c["id"] == PAIR)
        box = await env.inbox.inbox(Response(), pair_id=PAIR, source="panel", real=await actor(env, A))
        author = await env.inbox.inbox(Response(), pair_id=PAIR, source="panel", real=await actor(env, MENTOR))
        await env.panel.sheet_seen(PAIR, "m1", await env.actor(A))
        after = await env.inbox.inbox(Response(), pair_id=PAIR, source="panel", real=await actor(env, A))
        return card, box, author, after

    card, box, author, after = env.run(go)
    assert (card["unread_threads"], card["new_sheets"]) == (0, 1)
    assert [(i["kind"], i["target_id"]) for i in box["items"]] == [("sheet", "ev1")]
    sheet = box["items"][0]
    assert sheet["app"] == {"pairId": PAIR, "matchId": "m1", "sheetId": "ev1", "target": "sheet"} and sheet["can_mark_seen"] is True
    assert sheet["last"]["snippet"] == "forma B · 4,50 pkt" and sheet["authors"][0]["judge_id"] == MENTOR and sheet["match"]["code"] == "ISM/1"
    assert author["items"] == [] and after["items"] == []
