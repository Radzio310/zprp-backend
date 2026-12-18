"""Dyskusje Wideoteki (16.12.2026): jedna rozmowa na klip w parze, tematy, „Do weryfikacji”, przeniesienie poleceń."""

from datetime import datetime, timedelta, timezone

from fastapi import Response

from app import mentor_vl_discuss_rules as D
from tests.mentor_panel_support import JUDGES, MENTOR, PAIR, STRANGER
from tests.test_mentor_vl import actor, denied, env  # noqa: F401 - wspólna atrapa connectora

A, B = JUDGES


def test_reguly():
    assert D.clean_code(" R3E7M; ") == "R3E7M" and D.clean_code("E3691_4a") == "E3691_4a"
    assert D.ref_codes(["Jak w #R3E7M i #E3691_4a, znów #R3E7M", "mail@x#nie", "##AB"]) == ["R3E7M", "E3691_4a"]
    assert D.share_text("R3E7M", None) == "Klip #R3E7M do wspólnego omówienia." and D.share_text("X", " Zobacz ") == "Zobacz"
    assert "R3E7M" in D.push_body("Jan", "R3E7M") and D.space_label([{"full_name": "Anna Nowak"}, {"full_name": "Piotr Lis"}]) == "Nowak · Lis"


def test_dyskusja_klipu_w_parze(env):
    async def go():
        a, b = await actor(env, A), await actor(env, B)
        mentor = await actor(env, MENTOR)
        first = await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="Moim zdaniem 2 min"), a)
        await env.ins("mentor_vl_clip_cache", clip_id=77, clip_code="Q1W2E", question="Co dalej?", info_status="ready",
                      thumb_status="pending", attempts=0)
        reply = await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(body="Nie, jak w #Q1W2E"), mentor)
        seen_b = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), mark_read=False, real=b)
        marks_b = await env.vl_discuss.vl_marks(Response(), pair_id="", real=b)
        opened = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=b)
        marks_b2 = await env.vl_discuss.vl_marks(Response(), pair_id=PAIR, real=b)
        stranger = await denied(env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=await actor(env, STRANGER)))
        stranger_marks = await env.vl_discuss.vl_marks(Response(), pair_id="", real=await actor(env, STRANGER))
        threads = await env.library.list_threads(PAIR, target_kind="vl", target_id="", status="", actor=await actor(env, A, which="mentor"))
        return first, reply, seen_b, marks_b, opened, marks_b2, stranger, stranger_marks, threads

    first, reply, seen_b, marks_b, opened, marks_b2, stranger, stranger_marks, threads = env.run(go)
    assert first["created"] is True and reply["created"] is False
    assert first["thread"]["title"] == "Wideoteka · R3E7M" and first["clip_code"] == "R3E7M"
    assert [c["body"] for c in reply["thread"]["comments"]] == ["Moim zdaniem 2 min", "Nie, jak w #Q1W2E"]
    assert reply["refs"] == [{"code": "Q1W2E", "clip_id": 77, "question": "Co dalej?"}]
    assert seen_b["solved_by_me"] is False and seen_b["thread"]["unread"] is True and seen_b["can_discuss"] is True
    space = marks_b["spaces"][0]
    assert space["pair_id"] == PAIR and space["label"] == "Nowak · Lis" and space["can_discuss"] is True
    assert {p["role"] for p in space["people"]} == {"judge", "mentor"}
    clip = next(c for c in marks_b["clips"] if c["clip_id"] == 2310)
    assert clip["clip_code"] == "R3E7M" and clip["discussions"][0]["count"] == 2 and clip["discussions"][0]["unread"] is True
    assert opened["thread"]["unread"] is False
    assert next(c for c in marks_b2["clips"] if c["clip_id"] == 2310)["discussions"][0]["unread"] is False
    assert stranger[0] == 403 and stranger_marks["spaces"] == [] and stranger_marks["clips"] == []
    assert [t["target_id"] for t in threads["threads"]] == ["2310"]
    # Push: bez treści wiadomości (może zdradzić rozwiązanie), z klipem dla aplikacji i linkiem do Wideoteki w webie.
    pushes = [s for s in env.sent if s.get("extra", {}).get("vlDiscussion") == "1"]
    assert pushes and all("2 min" not in s["body"] and "Q1W2E" not in s["body"] for s in pushes)
    assert pushes[0]["extra"]["vlClipId"] == "2310" and "wideoteka?klip=2310" in pushes[0]["link"]
    assert pushes[0]["target"] == "video_library" and A not in pushes[0]["recipients"]


def test_rozwiazany_klip_i_zwykly_sedzia(env):
    async def go():
        await env.ins("mentor_vl_activity", judge_id=A, clip_id=2310, day=None, source="baseline", created_at=datetime.now(timezone.utc))
        a = await actor(env, A)
        await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="x"), a)
        mine = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=a)
        nope = await denied(env.vl_discuss.post_discussion(PAIR, 1, env.vl_discuss.DiscussBody(body="x"), await actor(env, STRANGER)))
        return mine, nope

    mine, nope = env.run(go)
    assert mine["solved_by_me"] is True and nope[0] == 403


def test_tematy_klipu(env):
    async def go():
        a = await actor(env, A)
        marks = await env.vl_discuss.vl_marks(Response(), pair_id=PAIR, real=a)
        cats = [c["id"] for c in marks["spaces"][0]["categories"]][:2]
        put = await env.vl_discuss.set_categories(PAIR, 2310, env.vl_discuss.CategoriesBody(clip_code="R3E7M", category_ids=[*cats, "obca"]), a)
        after = await env.vl_discuss.vl_marks(Response(), pair_id=PAIR, real=a)
        detail = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=a)
        cleared = await env.vl_discuss.set_categories(PAIR, 2310, env.vl_discuss.CategoriesBody(category_ids=[]), a)
        return cats, put, after, detail, cleared

    cats, put, after, detail, cleared = env.run(go)
    assert len(cats) == 2 and put["category_ids"] == cats
    clip = next(c for c in after["clips"] if c["clip_id"] == 2310)
    assert clip["categories"] == [{"pair_id": PAIR, "category_ids": cats}] and clip["discussions"] == []
    assert detail["category_ids"] == cats and detail["thread"] is None and detail["clip_code"] == "R3E7M"
    assert cleared["category_ids"] == []


def test_do_weryfikacji_widac_w_parze(env):
    async def go():
        a, b = await actor(env, A), await actor(env, B)
        stranger = await actor(env, STRANGER)
        on = await env.vl_discuss.set_flag(2310, env.vl_discuss.FlagBody(flagged=True, clip_code="R3E7M", note="Nie zgadzam się"), Response(), a)
        again = await env.vl_discuss.set_flag(2310, env.vl_discuss.FlagBody(flagged=True), Response(), a)
        own = await env.vl_discuss.set_flag(99, env.vl_discuss.FlagBody(flagged=True, clip_code="ZZZ99"), Response(), stranger)
        seen_by_b = await env.vl_discuss.vl_marks(Response(), pair_id="", real=b)
        seen_by_stranger = await env.vl_discuss.vl_marks(Response(), pair_id="", real=stranger)
        detail = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=await actor(env, MENTOR))
        off = await env.vl_discuss.set_flag(2310, env.vl_discuss.FlagBody(flagged=False), Response(), a)
        gone = await env.vl_discuss.vl_marks(Response(), pair_id="", real=b)
        return on, again, own, seen_by_b, seen_by_stranger, detail, off, gone

    on, again, own, seen_by_b, seen_by_stranger, detail, off, gone = env.run(go)
    assert on == {"clip_id": 2310, "flagged": True, "note": "Nie zgadzam się"} and again["note"] == "Nie zgadzam się"
    clip = next(c for c in seen_by_b["clips"] if c["clip_id"] == 2310)
    assert clip["flags"][0]["name"] == "Anna Nowak" and clip["flags"][0]["mine"] is False and clip["flagged_by_me"] is False
    assert clip["flags"][0]["pair_ids"] == [PAIR]
    # Zwykły sędzia: tylko własny znacznik, bez przestrzeni i bez cudzych.
    assert seen_by_stranger["spaces"] == [] and [c["clip_id"] for c in seen_by_stranger["clips"]] == [99]
    assert seen_by_stranger["clips"][0]["flagged_by_me"] is True and own["flagged"] is True
    assert [f["judge_id"] for f in detail["flags"]] == [A]
    assert off["flagged"] is False and not any(c["clip_id"] == 2310 for c in gone["clips"])


def test_przeniesienie_polecen_i_zgodnosc(env):
    async def go():
        old = datetime.now(timezone.utc) - timedelta(days=3)
        await env.ins("mentor_vl_shares", id="s1", pair_id=PAIR, clip_id=2310, clip_code="R3E7M", note="Zobaczcie",
                      shared_by=MENTOR, created_at=old)
        await env.ins("mentor_vl_shares", id="s2", pair_id=PAIR, clip_id=55, clip_code="AB12C", note=None, shared_by=A, created_at=old)
        judge = await actor(env, A, which="mentor")
        listed = await env.vl.list_shares(PAIR, judge)
        detail = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=await actor(env, B))
        left = await env.db.fetch_all("SELECT id FROM mentor_vl_shares")
        mentor = await actor(env, MENTOR, which="mentor")
        made = await env.vl.create_share(PAIR, env.vl.ShareBody(clip_id=777, clip_code="NEW77"), mentor)
        again = await env.vl.create_share(PAIR, env.vl.ShareBody(clip_id=777, clip_code="NEW77", note="Jeszcze to"), mentor)
        nope = await denied(env.vl.delete_share(PAIR, made["share"]["id"], judge))
        gone = await env.vl.delete_share(PAIR, made["share"]["id"], mentor)
        return listed, detail, left, made, again, nope, gone, await env.vl.list_shares(PAIR, judge)

    listed, detail, left, made, again, nope, gone, after = env.run(go)
    assert {s["clip_code"]: s["note"] for s in listed["shares"]} == {"R3E7M": "Zobaczcie", "AB12C": "Klip #AB12C do wspólnego omówienia."}
    assert detail["thread"]["comments"][0]["author"]["judge_id"] == MENTOR and list(left) == []
    assert made["created"] is True and made["share"]["clip_code"] == "NEW77" and again["created"] is False
    assert nope[:2] == (403, "FORBIDDEN") and gone == {"ok": True}
    assert sorted(s["clip_code"] for s in after["shares"]) == ["AB12C", "R3E7M"]


def test_edycja_i_usuniecie_wiadomosci(env):
    async def go():
        a = await actor(env, A)
        made = await env.vl_discuss.post_discussion(PAIR, 2310, env.vl_discuss.DiscussBody(clip_code="R3E7M", body="pierwsza"), a)
        cid = made["thread"]["comments"][0]["id"]
        edited = await env.vl_discuss.edit_comment(cid, env.vl_discuss.EditBody(body="poprawiona"), a)
        nope = await denied(env.vl_discuss.remove_comment(cid, await actor(env, B)))
        removed = await env.vl_discuss.remove_comment(cid, a)
        after = await env.vl_discuss.get_discussion(PAIR, 2310, Response(), real=a)
        return edited, nope, removed, after

    edited, nope, removed, after = env.run(go)
    assert edited["body"] == "poprawiona" and nope[0] == 403
    assert removed == {"ok": True, "thread_removed": True} and after["thread"] is None


def test_trasy_w_zasiegu_bastionu(env):
    """Sesja komputera otwiera tylko `/mentor-panel/bastion/*` - dyskusje muszą tam siedzieć."""
    from app import bastion_device_rules as BD

    routes = {r.path for r in env.vl_discuss.router.routes}
    assert routes == {"/mentor-panel/bastion/video-library/marks",
                      "/mentor-panel/bastion/video-library/discussions/{pair_id}/{clip_id}",
                      "/mentor-panel/bastion/video-library/discussions/{pair_id}/{clip_id}/comments",
                      "/mentor-panel/bastion/video-library/discussions/{pair_id}/{clip_id}/categories",
                      "/mentor-panel/bastion/video-library/discussions/{pair_id}/{clip_id}/read",
                      "/mentor-panel/bastion/video-library/clips/{clip_id}/flag",
                      "/mentor-panel/bastion/video-library/comments/{comment_id}"}
    assert all(BD.path_in_scope(p.replace("{", "").replace("}", "")) for p in routes)


def test_czat_dyskusji_klipu(env):
    async def go():
        a, b = await actor(env, A), await actor(env, B)
        V = env.vl_discuss
        first = await V.post_discussion(PAIR, 3000, V.DiscussBody(clip_code="CZAT1", body="Pierwsza", client_id="c-1"), a)
        again = await V.post_discussion(PAIR, 3000, V.DiscussBody(body="Pierwsza", client_id="c-1"), a)
        mid = first["message"]["id"]
        reply = await V.post_discussion(PAIR, 3000, V.DiscussBody(body="Odp", reply_to=mid, client_id="c-2"), b)
        bad = await denied(V.post_discussion(PAIR, 3000, V.DiscussBody(body="x", reply_to="nie-ma"), b))
        other = await V.post_discussion(PAIR, 3100, V.DiscussBody(clip_code="INNY", body="Inny wątek"), b)
        cross = await denied(V.post_discussion(PAIR, 3000, V.DiscussBody(body="x", reply_to=other["message"]["id"]), b))
        foreign_edit = await denied(V.edit_comment(mid, V.EditBody(body="hak"), b))
        foreign_del = await denied(V.remove_comment(mid, b))
        edited = await V.edit_comment(mid, V.EditBody(body="Pierwsza (popr.)"), a)
        rid = reply["message"]["id"]
        read_b = await V.mark_read(PAIR, 3000, V.ReadBody(last_id=rid), Response(), b)
        back = await V.mark_read(PAIR, 3000, V.ReadBody(last_id=mid), Response(), b)
        bad_read = await denied(V.mark_read(PAIR, 3000, V.ReadBody(last_id=other["message"]["id"]), Response(), b))
        seen_a = await V.get_discussion(PAIR, 3000, Response(), real=a)
        seen_b = await V.get_discussion(PAIR, 3000, Response(), real=b)
        deleted = await V.remove_comment(mid, a)
        after = await V.get_discussion(PAIR, 3000, Response(), real=b)
        again_del = await denied(V.remove_comment(mid, a))
        return first, again, reply, bad, cross, foreign_edit, foreign_del, edited, read_b, back, bad_read, seen_a, seen_b, deleted, after, again_del

    (first, again, reply, bad, cross, foreign_edit, foreign_del, edited, read_b, back, bad_read, seen_a, seen_b,
     deleted, after, again_del) = env.run(go)
    m = first["message"]
    assert m["author_id"] == A and m["author_name"] and "author_photo" in m and m["client_id"] == "c-1" and m["reply_preview"] is None
    assert m["deleted"] is False and m["edited_at"] is None and first["duplicate"] is False
    assert again["duplicate"] is True and again["message"]["id"] == m["id"] and len(again["thread"]["comments"]) == 1
    rp = reply["message"]["reply_preview"]
    assert reply["message"]["reply_to"] == m["id"] and rp["id"] == m["id"] and rp["author_id"] == A and rp["text"] == "Pierwsza" and rp["deleted"] is False
    assert bad[0] == 400 and cross[0] == 400 and bad_read[0] == 400
    assert foreign_edit[0] == 403 and foreign_del[0] == 403
    assert edited["body"] == "Pierwsza (popr.)" and edited["edited_at"] is not None
    assert read_b["last_read_id"] == reply["message"]["id"] and back["last_read_id"] == reply["message"]["id"]
    assert [r["judge_id"] for r in seen_a["reads"]] == [B] and seen_a["reads"][0]["last_read_id"] == reply["message"]["id"]
    assert [r["judge_id"] for r in seen_b["reads"]] == [A] and seen_b["my_last_read_id"] == reply["message"]["id"]
    assert deleted["thread_removed"] is False and deleted["message"]["deleted"] is True and deleted["message"]["body"] == ""
    gone = next(c for c in after["thread"]["comments"] if c["id"] == m["id"])
    assert gone["deleted"] is True and gone["body"] == ""
    assert next(c for c in after["thread"]["comments"] if c["id"] != m["id"])["reply_preview"]["deleted"] is True
    assert again_del[0] == 404
