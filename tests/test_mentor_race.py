"""Wyścig po wiedzę - trasy BAZY na atrapie connectora i małej bazie (bez sieci)."""

import datetime as dt

from fastapi import Response
from sqlalchemy import select

from app import mentor_race_rules as RR
from tests.mentor_panel_support import ADMIN, JUDGES, MENTOR, PROVINCE
from tests.test_mentor_vl import CLIP_SOLVED, CLIP_TODO, SOLVED, actor, denied, env  # noqa: F401 - fixture

A, B = JUDGES
FULL = {**CLIP_SOLVED, "score": {"right": 2, "total": 2},
        "results": [{"id": 1019, "text": "Grać dalej", "correct": False, "chosen": False},
                    {"id": 1020, "text": "Rzut karny", "correct": True, "chosen": True}]}
WRONG = {**CLIP_SOLVED, "score": {"right": 0, "total": 1},
         "results": [{"id": 1019, "text": "Grać dalej", "correct": False, "chosen": True},
                     {"id": 1020, "text": "Rzut karny", "correct": True, "chosen": False}]}


async def join(env, who, reminders=False, opted=True):
    return await env.race.race_consent(env.race.ConsentBody(opted_in=opted, reminders=reminders), Response(), real=await actor(env, who))


async def stats(env, judge, solved, todo, hits=0, marks=0):
    await env.race.C.database.execute(env.race.VS.delete().where(env.race.VS.c.judge_id == judge))
    await env.ins("mentor_vl_user_stats", judge_id=judge, solved=solved, todo=todo, full=0, hits=hits, marks=marks,
                  accuracy=(hits / marks if marks else None), updated_at=dt.datetime.now(dt.timezone.utc))


async def answer(env, who, body, clip_id=1691, selected=(1020,)):
    env.fake.answer[f"personal-{who}"] = (200, body)
    return await env.vl.vl_answer(clip_id, env.vl.AnswerBody(selected=list(selected)), Response(), real=await actor(env, who))


def test_domyslnie_bez_zgody_i_odmowa_widoku(env):
    async def go():
        real = await actor(env, A)
        me = await env.race.race_me(Response(), real=real)
        refusals = [await denied(env.race.race_track(Response(), scope="all", real=real)),
                    await denied(env.race.race_rank(Response(), board="solved", scope="all", offset=0, limit=50, real=real)),
                    await denied(env.race.race_stage(Response(), at=0, scope="all", offset=0, limit=30, real=real)),
                    await denied(env.race.race_crowd(Response(), clip_id=1691, real=real))]
        return me, refusals

    me, refusals = env.run(go)
    assert (me["asked"], me["opted_in"], me["reminders"], me["ranks"]) == (False, False, False, None)
    assert [r[:2] for r in refusals] == [(403, "RACE_NOT_OPTED_IN")] * 4


def test_zgoda_pyta_raz_i_przypomnienia_tylko_z_udzialem(env):
    async def go():
        no = await join(env, A, reminders=True, opted=False)
        yes = await join(env, A, reminders=True)
        off = await join(env, A, reminders=False)
        left = await join(env, A, opted=False)
        return no, yes, off, left

    no, yes, off, left = env.run(go)
    assert no["asked"] is True and no["opted_in"] is False and no["reminders"] is False
    assert yes["opted_in"] and yes["reminders"] and yes["ranks"]["solved"]["all"]["of"] == 1
    assert off["reminders"] is False and left["opted_in"] is False and left["ranks"] is None


def test_odpowiedz_z_bazy_zasila_rekordy_migawke_i_rejestr(env):
    async def go():
        await join(env, A)
        await stats(env, A, 5, 3, hits=8, marks=10)
        out = await answer(env, A, FULL)
        me = await env.race.race_me(Response(), real=await actor(env, A))
        rows = await env.db.fetch_all(select(env.T["mentor_race_answers"]))
        kinds = [r["kind"] for r in await env.db.fetch_all(select(env.T["mentor_race_events"]))]
        return out, me, [dict(r) for r in rows], kinds

    out, me, rows, kinds = env.run(go)
    assert out["already_answered"] is False
    assert me["solved"] == 6 and me["todo"] == 2 and me["hits"] == 10 and me["marks"] == 12 and me["answered_in_app"] == 1
    assert me["week_solved"] == 1 and me["today_solved"] == 1 and me["streak"] == 1
    assert me["records"]["flawless"] == {"best": 1, "current": 1} and me["records"]["day_record"]["value"] == 1
    assert rows[0]["source"] == "answer" and rows[0]["full"] and rows[0]["selected"] == "[1020]"
    assert "clip_answer" in kinds and "race_open" in kinds


def test_odczyt_rozwiazanego_klipu_nie_zasila_rekordow_i_nie_psuje_odpowiedzi(env):
    async def go():
        await join(env, A)
        real = await actor(env, A)
        env.fake.clips[f"personal-{A}"] = (200, FULL)
        await env.vl.vl_clip(1691, Response(), real=real)  # rozwiązany wcześniej poza BAZĄ
        me1 = await env.race.race_me(Response(), real=real)
        env.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        await env.vl.vl_clip(1692, Response(), real=real)  # nierozwiązany: nic do zapisu
        rows = [dict(r) for r in await env.db.fetch_all(select(env.T["mentor_race_answers"]))]
        return me1, rows

    me1, rows = env.run(go)
    assert me1["answered_in_app"] == 0 and me1["week_solved"] == 0
    assert [(r["clip_id"], r["source"], r["day"]) for r in rows] == [(1691, "read", None)]


def test_rankingi_trasa_i_etapy(env):
    async def go():
        for who, solved, todo, hits, marks in ((A, 30, 90, 27, 30), (B, 30, 90, 20, 30), (MENTOR, 12, 108, 10, 12)):
            await join(env, who)
            await stats(env, who, solved, todo, hits, marks)
        await join(env, ADMIN, opted=False)
        await stats(env, ADMIN, 99, 21)
        await answer(env, A, FULL)
        await answer(env, B, WRONG)
        ra, rb = await actor(env, A), await actor(env, B)
        solved = await env.race.race_rank(Response(), board="solved", scope="all", offset=0, limit=50, real=ra)
        week = await env.race.race_rank(Response(), board="week", scope="all", offset=0, limit=50, real=rb)
        flawless = await env.race.race_rank(Response(), board="flawless", scope="all", offset=0, limit=50, real=ra)
        prov = await env.race.race_rank(Response(), board="province", scope="all", offset=0, limit=50, real=ra)
        track = await env.race.race_track(Response(), scope="province", real=ra)
        stage = await env.race.race_stage(Response(), at=25, scope="all", offset=0, limit=1, real=ra)
        bad = await denied(env.race.race_stage(Response(), at=26, scope="all", offset=0, limit=30, real=ra))
        bad_board = await denied(env.race.race_rank(Response(), board="x", scope="all", offset=0, limit=50, real=ra))
        bad_scope = await denied(env.race.race_track(Response(), scope="galaxy", real=ra))
        me = await env.race.race_me(Response(), real=ra)
        return solved, week, flawless, prov, track, stage, bad, bad_board, bad_scope, me

    solved, week, flawless, prov, track, stage, bad, bad_board, bad_scope, me = env.run(go)
    # ADMIN nie dołączył: nie ma go w rankingu; migawki A i B po odpowiedzi to 31 i 31
    assert [(r["judge_id"], r["place"], r["value"]) for r in solved["rows"]] == [(A, 1, 31), (B, 1, 31), (MENTOR, 3, 12)]
    assert solved["rows"][0]["accuracy"] > solved["rows"][1]["accuracy"] and solved["me"]["place"] == 1
    assert [(r["judge_id"], r["value"]) for r in week["rows"]] == [(A, 1), (B, 1)] and week["me"]["judge_id"] == B
    assert [r["judge_id"] for r in flawless["rows"]] == [A] and flawless["participants"] == 1
    assert prov["rows"][0]["province"] == "ŚLĄSKIE" and prov["rows"][0]["participants"] == 3 and prov["rows"][0]["me"] is True
    # trasa: rozmiar Wideoteki 120 -> etapy 0,10,25,50,100,120; dwie osoby na etapie 25, jedna na 10
    by = {s["at"]: s for s in track["stages"]}
    assert by[25]["count"] == 2 and by[10]["count"] == 1 and by[25]["me"] is True and len(by[25]["people"]) == 2
    assert track["participants"] == 3 and track["total"] == 120 and track["neighbors"]["below"]["judge_id"] == B
    assert stage["count"] == 2 and len(stage["items"]) == 1 and stage["next_offset"] == 1
    assert bad[:2] == (422, "BAD_STAGE") and bad_board[:2] == (422, "BAD_BOARD") and bad_scope[:2] == (422, "BAD_SCOPE")
    assert me["ranks"]["solved"]["all"] == {"place": 1, "value": 31, "of": 3} and me["participants"] == 3
    assert me["ranks"]["week"]["province"]["place"] == 1 and me["next_stage"]["at"] == 50


def test_glos_sali_dopiero_po_wlasnej_odpowiedzi_i_zbiorczo(env):
    async def go():
        for who in (A, B, MENTOR):
            await join(env, who)
            await stats(env, who, 1, 5)
        before = await denied(env.race.race_crowd(Response(), clip_id=1691, real=await actor(env, A)))
        await answer(env, A, FULL)
        small = await env.race.race_crowd(Response(), clip_id=1691, real=await actor(env, A))
        await answer(env, B, WRONG)
        await answer(env, MENTOR, FULL)
        big = await env.race.race_crowd(Response(), clip_id=1691, real=await actor(env, A))
        stranger = await denied(env.race.race_crowd(Response(), clip_id=1691, real=await actor(env, ADMIN)))
        return before, small, big, stranger

    before, small, big, stranger = env.run(go)
    assert before[:2] == (403, "CROWD_ANSWER_REQUIRED")
    assert small["enough"] is False and small["n"] == 1 and small["options"][1]["percent"] is None
    assert big["n"] == 3 and big["enough"] and big["hit"] == {"count": 2, "percent": 0.6667}
    karny = next(o for o in big["options"] if o["id"] == 1020)
    assert karny["count"] == 2 and karny["percent"] == 0.6667 and karny["chosen"] is True and karny["correct"] is True
    assert big["mine"] == {"selected": [1020], "hits": 2, "marks": 2, "full": True}
    assert "judge" not in str(big) and stranger[:2] == (403, "RACE_NOT_OPTED_IN")


def test_paczka_zdarzen_bez_zgody_i_limity(env):
    async def go():
        real = await actor(env, A)
        body = env.race.EventsBody(events=[{"kind": "tap", "clip_id": 7, "data": {"el": "play"}}, {"kind": "clip_answer"}, {"kind": "screen_view"}])
        out = await env.race.race_events(body, real=real)
        too_big = await denied(env.race.race_events(env.race.EventsBody(events=[{"kind": "tap"}] * 51), real=real))
        rows = [dict(r) for r in await env.db.fetch_all(select(env.T["mentor_race_events"]))]
        return out, too_big, rows

    out, too_big, rows = env.run(go)
    assert out == {"accepted": 2, "dropped": 1} and too_big[:2] == (422, "BAD_EVENTS")
    assert [(r["kind"], r["source"], r["clip_id"]) for r in rows] == [("tap", "app", 7), ("screen_view", "app", None)]


def test_wejscia_do_wideoteki_ida_do_rejestru(env):
    async def go():
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        real = await actor(env, A)
        await env.vl.vl_list(Response(), tab="solved", season_id=None, q="", favourite=False, quiz=[], video_tags=[], educational_level=[], real=real)
        await env.vl.vl_summary(Response(), real=real)
        return [(r["kind"], r["payload"]) for r in await env.db.fetch_all(select(env.T["mentor_race_events"]).order_by(env.T["mentor_race_events"].c.id))]

    got = env.run(go)
    assert [k for k, _ in got] == ["vl_open", "summary_open"] and '"tab":"solved"' in got[0][1]


def test_admin_widzi_wszystkich_z_polaczonym_kontem_niezaleznie_od_zgody(env):
    async def go():
        now = dt.datetime.now(dt.timezone.utc)
        await env.ins("mentor_bastion_connections", id="c1", connection_key=f"personal-{A}", scope="personal", owner_judge_id=A,
                      status="ready", created_at=now, updated_at=now)
        await env.ins("mentor_bastion_connections", id="c2", connection_key=f"personal-{B}", scope="personal", owner_judge_id=B,
                      status="auth_required", created_at=now, updated_at=now)
        await stats(env, A, 12, 8, 9, 12)
        env.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        await env.vl.vl_clip(1691, Response(), real=await actor(env, A))
        await env.race.race_events(env.race.EventsBody(events=[{"kind": "tap"}]), real=await actor(env, A))
        admin = await actor(env, ADMIN)
        listing = await env.race.race_admin_stats(Response(), q="", sort="solved", offset=0, limit=50, province="", real=admin)
        person = await env.race.race_admin_person(A, Response(), real=admin)
        refused = await denied(env.race.race_admin_stats(Response(), q="", sort="solved", offset=0, limit=50, province="", real=await actor(env, A)))
        refused2 = await denied(env.race.race_admin_person(B, Response(), real=await actor(env, B)))
        return listing, person, refused, refused2

    listing, person, refused, refused2 = env.run(go)
    assert refused[:2] == (403, "ADMIN_ONLY") and refused2[:2] == (403, "ADMIN_ONLY")
    assert listing["summary"]["connected"] == 2 and listing["summary"]["opted_in"] == 0
    first = listing["items"][0]
    assert (first["judge_id"], first["solved"], first["opted_in"], first["clip_opens"], first["events_30d"]) == (A, 12, False, 1, 2)
    assert first["stage"]["at"] == 10 and first["active_days_30"] == 1 and first["last_activity"]
    assert next(i for i in listing["items"] if i["judge_id"] == B)["connection"] == "auth_required"
    assert person["event_kinds"] == {"clip_open": 1, "tap": 1} and len(person["events"]) == 2 and person["stage"]["at"] == 10
    assert any(b["key"] == "all" for b in person["badges"])


def test_admin_summary_calej_populacji_nie_zalezy_od_q_strony_i_okregu(env):
    async def go():
        now = dt.datetime.now(dt.timezone.utc)
        for who in (A, B):
            await env.ins("mentor_bastion_connections", id=f"c{who}", connection_key=f"personal-{who}", scope="personal",
                          owner_judge_id=who, status="ready", created_at=now, updated_at=now)
            await stats(env, who, 5, 3, 4, 6)
        await join(env, A)
        await join(env, B)
        await join(env, B, opted=False)
        await answer(env, A, FULL)
        admin = await actor(env, ADMIN)

        async def get(**kw):
            args = {"q": "", "sort": "name", "offset": 0, "limit": 50, "province": ""}
            return await env.race.race_admin_stats(Response(), real=admin, **{**args, **kw})

        return await get(), await get(q=A), await get(offset=1, limit=1), await get(province=PROVINCE),             await denied(get(province="Narnia"))

    full, by_q, page2, by_prov, bad = env.run(go)
    s = full["summary"]
    for key in ("connected", "asked", "opted_in", "left", "active_today", "active_7d", "active_30d", "answers", "correct",
                "accuracy", "events_30d", "days_30", "provinces", "tracked", "solved_sum"):
        assert key in s
    assert (s["connected"], s["asked"], s["opted_in"], s["left"]) == (2, 2, 1, 1)
    assert s["answers"] == 1 and s["correct"] == 1 and s["active_today"] >= 1 and len(s["days_30"]) == 30
    assert by_q["summary"] == s and page2["summary"] == s and by_prov["summary"] == s
    assert len(by_q["items"]) == 1 and len(page2["items"]) == 1
    assert {"streak", "streak_best"} <= set(full["items"][0])
    assert next(i for i in full["items"] if i["judge_id"] == A)["streak"] == 1
    assert len(by_prov["items"]) == 2
    assert bad[:2] == (422, "BAD_PROVINCE")


def test_przypomnienia_mądrze_i_dziennik(env):
    sent = []

    async def fake_send(judge, reminder):
        sent.append((judge, reminder["kind"]))
        return True

    # czwartek 10.12.2026, 19:30 czasu polskiego: po godzinie każdej osoby (16-19)
    now = dt.datetime(2026, 12, 10, 19, 30, tzinfo=RR.WARSAW)

    async def go():
        await join(env, A, reminders=True)
        await join(env, B, reminders=True)
        await join(env, MENTOR, reminders=False)
        for who in (A, B, MENTOR):
            await stats(env, who, 30, 12, 20, 30)
        await env.ins("mentor_race_events", judge_id=B, ts=now.astimezone(dt.timezone.utc) - dt.timedelta(hours=1), kind="vl_open", source="server")  # B był dziś aktywny
        first = await env.race_watch.remind_once(now, send=fake_send)
        again = await env.race_watch.remind_once(now, send=fake_send)  # ten sam dzień: nic
        next_day = await env.race_watch.remind_once(now + dt.timedelta(days=1), send=fake_send)  # przerwa 1 dzień
        later = await env.race_watch.remind_once(now + dt.timedelta(days=2), send=fake_send)
        early = await env.race_watch.remind_once(dt.datetime(2026, 12, 13, 10, 0, tzinfo=RR.WARSAW), send=fake_send)
        log = [dict(r) for r in await env.db.fetch_all(select(env.T["mentor_race_reminders"]))]
        return first, again, next_day, later, early, log

    first, again, next_day, later, early, log = env.run(go)
    assert [s["judge_id"] for s in first] == [A] and first[0]["kind"] == "nudge"
    assert again == [] and early == []
    assert [s["judge_id"] for s in next_day] == [B]  # A ma przerwę, B nie był aktywny w piątek
    assert [s["judge_id"] for s in later] == [A]  # B ma przerwę (wysłano dzień wcześniej)
    assert [(r["day"].isoformat(), r["accepted"]) for r in log if r["judge_id"] == A] == [("2026-12-10", True), ("2026-12-12", True)]
    assert sent[0] == (A, "nudge")


def _monday_setup(env):
    async def seed():
        await join(env, A, reminders=True)
        await join(env, B, reminders=True)
        for who in (A, B):
            await stats(env, who, 30, 12, 20, 30)
        for day, clip in ((8, 1), (9, 2), (9, 3)):  # tydzień 7-13.12
            await env.ins("mentor_race_answers", judge_id=A, clip_id=clip, selected="[1]", options="[]", hits=1, marks=2, full=False,
                          source="answer", answered_at=dt.datetime(2026, 12, day, 12, tzinfo=dt.timezone.utc), day=dt.date(2026, 12, day))
    return seed


def test_poniedzialek_podsumowanie_zamiast_przypomnienia_i_oznaczenie_obejrzanego(env):
    sent = []

    async def fake_send(judge, reminder):
        sent.append((judge, reminder["kind"]))
        return True

    monday = dt.datetime(2026, 12, 14, 19, 30, tzinfo=RR.WARSAW)
    seed = _monday_setup(env)

    async def go():
        await seed()
        out = await env.race_watch.remind_once(monday, send=fake_send)
        member = (await env.db.fetch_one(select(env.T["mentor_race_members"]).where(env.T["mentor_race_members"].c.judge_id == A)))
        await env.db.execute(env.T["mentor_race_members"].update().where(env.T["mentor_race_members"].c.judge_id == A).values(summary_seen=dt.date(2026, 12, 7)))
        again = await env.race_watch.remind_once(monday + dt.timedelta(days=3), send=fake_send)
        return out, again

    out, again = env.run(go)
    kinds = {s["judge_id"]: s["kind"] for s in out}
    assert kinds == {A: "week", B: "nudge"} and "3 klipy" in next(s["body"] for s in out if s["judge_id"] == A)
    assert again == [] or all(s["kind"] != "week" for s in again)


def test_duch_pary_tylko_gdy_partner_tez_bierze_udzial(env):
    async def go():
        await join(env, A)
        await stats(env, A, 30, 90)
        await stats(env, B, 25, 95)
        alone = await env.race.race_me(Response(), real=await actor(env, A))
        track_alone = await env.race.race_track(Response(), scope="all", real=await actor(env, A))
        await join(env, B)
        me = await env.race.race_me(Response(), real=await actor(env, A))
        track = await env.race.race_track(Response(), scope="all", real=await actor(env, A))
        stranger = await join(env, MENTOR)
        return alone, track_alone, me, track, stranger

    alone, track_alone, me, track, stranger = env.run(go)
    assert alone["ghost"] is None and track_alone["ghost"] is None and stranger["ghost"] is None
    for g in (me["ghost"], track["ghost"]):
        assert g["judge_id"] == B and g["name"] == "Piotr Lis" and g["solved"] == 25 and g["diff"] == -5 and g["stage"]["at"] == 25
        assert set(g) == {"judge_id", "name", "photo_url", "solved", "accuracy", "stage", "diff"}


def test_tydzien_obejrzenie_i_zamrozenie_w_me(env):
    seed = _monday_setup(env)

    async def go():
        await seed()
        env.mp.setattr(env.race, "_today", lambda: dt.date(2026, 12, 14))
        real = await actor(env, A)
        me = await env.race.race_me(Response(), real=real)
        week = await env.race.race_week(Response(), offset=-1, real=real)
        current = await env.race.race_week(Response(), offset=0, real=real)
        marked = await env.race.race_week_seen(Response(), env.race.SeenBody(offset=-1), real=real)
        after = await env.race.race_me(Response(), real=real)
        silent = await env.race.race_me(Response(), real=await actor(env, B))
        refused = await env.race.race_week(Response(), offset=-1, real=await actor(env, ADMIN))
        return me, week, current, marked, after, silent, refused

    me, week, current, marked, after, silent, refused = env.run(go)
    assert me["week_summary"] == {"pending": True, "week_start": "2026-12-07"} and after["week_summary"]["pending"] is False
    assert silent["week_summary"]["pending"] is False  # B nic nie rozwiązał
    assert week["start"] == "2026-12-07" and week["end"] == "2026-12-13" and week["solved"] == 3 and week["active_days"] == 2
    assert week["accuracy"] == 0.5 and week["sprint"] == {"place": 1, "participants": 1, "value": 3} and week["weakest_topic"] is None
    assert week["seen"] is False and current["solved"] == 0 and current["current"] is True and marked["week_start"] == "2026-12-07"
    assert me["freeze_available"] is True and me["freeze_used_on"] is None and len(me["streak_history"]) == 14
    assert [h["state"] for h in me["streak_history"][-7:]] == ["active", "active", "frozen", "empty", "empty", "empty", "empty"]
    assert refused["opted_in"] is False and refused["compare"] is None  # bez zgody: własne dane, bez porównania


def test_tydzien_bez_zgody_dziala_a_porownanie_tylko_ze_zgoda_i_od_trzech_osob(env):
    seed = _monday_setup(env)

    async def go():
        await seed()
        env.mp.setattr(env.race, "_today", lambda: dt.date(2026, 12, 14))
        await join(env, B)
        await join(env, B, opted=False)
        await join(env, MENTOR)
        guest = await actor(env, B)
        solo = await env.race.race_week(Response(), offset=-1, real=guest)
        seen = await env.race.race_week_seen(Response(), env.race.SeenBody(offset=-1), real=guest)
        two = await env.race.race_week(Response(), offset=-1, real=await actor(env, A))  # A + MENTOR = 2 uczestników
        await join(env, B)
        three = await env.race.race_week(Response(), offset=-1, real=await actor(env, A))
        return solo, seen, two, three

    solo, seen, two, three = env.run(go)
    assert solo["opted_in"] is False and solo["compare"] is None and solo["solved"] == 0 and seen["week_start"] == "2026-12-07"
    assert two["opted_in"] is True and two["compare"] is None
    assert three["compare"] == {"place": 1, "of": 3, "better_than_pct": 100, "solved_avg": 1.0}


def test_start_dolaczenie_z_zerem_i_z_rozwiazanymi_a_ponowne_dolaczenie_go_nie_rusza(env):
    async def go():
        no = await env.race.race_me(Response(), real=await actor(env, A))
        zero = await join(env, A)  # brak migawki = 0 rozwiązanych
        await stats(env, B, 27, 3, 20, 27)
        n = await join(env, B)
        await stats(env, B, 40, 3, 30, 40)  # po starcie: +13
        again = await join(env, B)
        await join(env, B)
        await join(env, B, opted=False)
        left = await env.race.race_me(Response(), real=await actor(env, B))
        back = await join(env, B)
        row = await env.race.C.one(select(env.race.M).where(env.race.M.c.judge_id == B))
        return no, zero, n, again, left, back, row

    no, zero, n, again, left, back, row = env.run(go)
    assert no["start"] is None
    assert zero["start"]["solved_at_join"] == 0 and zero["start"]["stage_at_join"]["at"] == 0 and zero["start"]["joined_at"]
    assert (n["start"]["solved_at_join"], n["start"]["stage_at_join"]["at"], n["start"]["solved_since"]) == (27, 25, 0)
    assert again["start"]["solved_at_join"] == 27 and again["start"]["solved_since"] == 13
    assert again["start"]["joined_at"] == n["start"]["joined_at"] == back["start"]["joined_at"]
    assert left["start"] is None and back["start"]["solved_at_join"] == 27 and row["stage_at_join"] == 25


def test_start_w_podgladzie_osoby_i_statystykach_admina_a_wiersz_bez_zgody_nic_nie_psuje(env):
    async def go():
        now = dt.datetime.now(dt.timezone.utc)
        await env.ins("mentor_bastion_connections", id="c1", connection_key=f"personal-{A}", scope="personal", owner_judge_id=A,
                      status="ready", created_at=now, updated_at=now)
        await env.ins("mentor_bastion_connections", id="c2", connection_key=f"personal-{B}", scope="personal", owner_judge_id=B,
                      status="ready", created_at=now, updated_at=now)
        await stats(env, A, 12, 8, 9, 12)
        await stats(env, B, 5, 15)
        await join(env, A)
        await stats(env, A, 15, 5, 10, 15)
        # B: tylko POST /week/seen (wiersz opted_in=False) + jedno zdarzenie
        guest = await actor(env, B)
        await env.race.race_week_seen(Response(), env.race.SeenBody(offset=-1), real=guest)
        await env.race.race_events(env.race.EventsBody(events=[{"kind": "tap"}]), real=guest)
        real = await actor(env, A)
        me = await env.race.race_me(Response(), real=real)
        track = await env.race.race_track(Response(), scope="all", real=real)
        rank = await env.race.race_rank(Response(), board="solved", scope="all", offset=0, limit=50, real=real)
        stage = await env.race.race_stage(Response(), at=10, scope="all", offset=0, limit=30, real=real)
        admin = await actor(env, ADMIN)
        listing = await env.race.race_admin_stats(Response(), q="", sort="solved", offset=0, limit=50, province="", real=admin)
        pa = await env.race.race_admin_person(A, Response(), real=admin)
        pb = await env.race.race_admin_person(B, Response(), real=admin)
        since = await env.race.race_admin_stats(Response(), q="", sort="solved_since", offset=0, limit=50, real=admin)
        listing["since_order"] = [i["judge_id"] for i in since["items"]]
        return me, track, rank, stage, listing, pa, pb

    me, track, rank, stage, listing, pa, pb = env.run(go)
    assert me["start"]["solved_at_join"] == 12 and me["start"]["solved_since"] == 3 and me["start"]["stage_at_join"]["at"] == 10
    assert me["participants"] == 1 and me["ranks"]["solved"]["all"]["of"] == 1
    assert track["participants"] == 1 and [r["judge_id"] for r in rank["rows"]] == [A] and rank["rows"][0]["start"]["solved_since"] == 3
    assert [r["judge_id"] for r in stage["items"]] == [] or stage["items"][0]["start"]["solved_at_join"] == 12
    mine = next(p for s in track["stages"] for p in s["people"] if p["judge_id"] == A)
    assert mine["start"]["solved_at_join"] == 12
    by = {i["judge_id"]: i for i in listing["items"]}
    assert by[A]["start"]["solved_since"] == 3 and by[A]["first_seen_at"] is None
    assert by[B]["start"] is None and by[B]["opted_in"] is False and by[B]["first_seen_at"]
    assert listing["summary"]["opted_in"] == 1 and listing["since_order"] == [A, B]  # bez startu na końcu
    assert pa["start"]["solved_at_join"] == 12 and pb["start"] is None and pb["first_seen_at"]


def test_szturchnij_wyscigu_tylko_admin_tekst_dla_kazdego_i_limit(env):
    calls = []

    async def fake_push(j, text):
        calls.append((j, text["title"]))
        return j == A

    env.mp.setattr(env.race, "_race_push", fake_push)

    async def go():
        await join(env, A)
        await join(env, B)
        await stats(env, A, 9, 3)
        await stats(env, B, 12, 0)
        judge = await denied(env.race.race_nudge_options(Response(), tone="auto", real=await actor(env, A)))
        admin = await actor(env, ADMIN)
        opts = await env.race.race_nudge_options(Response(), tone="stage", real=admin)
        bad = await denied(env.race.race_nudge_send(env.race.RaceNudgeBody(group="nope"), Response(), real=admin))
        sent = await env.race.race_nudge_send(env.race.RaceNudgeBody(group="not_full", tone="stage", key="k1"), Response(), real=admin)
        again = await env.race.race_nudge_send(env.race.RaceNudgeBody(group="not_full", tone="stage", key="k1"), Response(), real=admin)
        limit = await denied(env.race.race_nudge_send(env.race.RaceNudgeBody(group="all", key="k2"), Response(), real=admin))
        after = await env.race.race_nudge_options(Response(), tone="auto", real=admin)
        me = await env.race.race_me(Response(), real=admin)
        return judge, opts, bad, sent, again, limit, after, me

    judge, opts, bad, sent, again, limit, after, me = env.run(go)
    assert judge[:2] == (403, "ADMIN_ONLY")
    groups = {g["key"]: g["count"] for g in opts["groups"]}
    assert groups == {"all": 2, "not_full": 1, "inactive": 2, "manual": None}
    people = {p["judge_id"]: p for p in opts["people"]}
    assert people[A]["preview"]["title"] == "Brakuje Ci 1 klipu do etapu „10 klipów”"
    assert people[B]["full"] is True and people[B]["preview"]["kind"] == "full"
    assert bad[:2] == (422, "BAD_GROUP")
    assert (sent["sent"], sent["pushed"], sent["skipped"]) == (1, 1, [])
    assert again == sent and len(calls) == 1 and calls[0][0] == A
    assert limit[:2] == (429, "NUDGE_DAY_LIMIT")
    assert after["sent_today"] is True and {p["judge_id"]: p["nudged_today"] for p in after["people"]} == {A: True, B: False}
    assert me["can_nudge"] is True


def test_nazwisko_spoza_rejestru_okregu_z_logowania_albo_obsady(env):
    async def go():
        await env.ins("login_records", judge_id="1558", full_name="Jan Kowal", province="MAZOWIECKIE", photo_url="", last_login_at=None)
        await env.ins("zprp_judges_seen", judge_id="1559", full_name="Adam NOWAK")
        return await env.race._states(["1558", "1559", "1560"], dt.date.today())

    out = env.run(go)
    assert out["1558"]["name"] == "Jan Kowal" and out["1558"]["province"] == "MAZOWIECKIE" and out["1558"]["photo_url"] is None
    assert out["1559"]["name"] == "Adam NOWAK"
    assert out["1560"]["name"] == "Sędzia 1560"


async def connected(env, who):
    now = dt.datetime.now(dt.timezone.utc)
    await env.ins("mentor_bastion_connections", id=f"c-{who}", connection_key=f"personal-{who}", scope="personal", owner_judge_id=who,
                  status="ready", session_generation=0, created_at=now, updated_at=now)


def test_ekran_glowny_miejsce_sasiedzi_seria_i_bylbys_na_miejscu(env):
    async def go():
        for who, solved in ((B, 40), (MENTOR, 10)):
            await join(env, who)
            await stats(env, who, solved, 80)
        await connected(env, A)
        await stats(env, A, 20, 100)
        real = await actor(env, A)
        before = await env.race.race_home(Response(), real=real)
        await join(env, A)
        await answer(env, A, FULL)
        after = await env.race.race_home(Response(), real=real)
        kinds = [r["kind"] for r in await env.db.fetch_all(select(env.T["mentor_race_events"]))]
        lonely = await env.race.race_home(Response(), real=await actor(env, ADMIN))
        return before, after, kinds, lonely

    before, after, kinds, lonely = env.run(go)
    assert before["connected"] and not before["opted_in"] and before["would_place"] == 2 and before["participants"] == 2
    assert before["place"] is None and before["above"] is None and before["today_solved"] == 0
    assert after["opted_in"] and after["place"] == 2 and after["participants"] == 3 and after["would_place"] is None
    assert after["today_solved"] == 1 and after["streak"] == 1 and after["me"]["solved"] == 21
    today = [g for g in after["grid"] if g["state"] != "future"][-1]
    assert len(after["grid"]) == 28 and today["n"] == 1 and today["state"] == "active"
    assert after["above"]["solved"] == 40 and after["above"]["diff"] == 19 and after["above"]["place"] == 1
    assert after["below"]["solved"] == 10 and after["below"]["diff"] == -11
    assert kinds.count("race_open") == 0  # ekran główny nie liczy się jako wejście do wyścigu
    # konto bez połączenia: brak „byłbyś”, nic nie pada
    assert lonely["connected"] is False and lonely["would_place"] is None


# ─── Moja seria ze wszystkich źródeł i zamrożenie „wszystko rozwiązane” (27.12.2026) ───────────────


async def _solved_days(env, who, baza=(), portal=(), done=()):
    """`baza` = [(dzień, clip)] odpowiedzi w BAZIE (wyścig + dziennik), `portal` = [(dzień, clip)] tylko w dzienniku
    (rozwiązane w portalu Bastionu, zauważone przy odczycie), `done` = dni „wszystko rozwiązane”."""
    now = dt.datetime.now(dt.timezone.utc)
    for day, clip in baza:
        await env.ins("mentor_race_answers", judge_id=who, clip_id=clip, selected="[1]", options="[]", hits=1, marks=1, full=True,
                      source="answer", answered_at=dt.datetime(day.year, day.month, day.day, 12, tzinfo=dt.timezone.utc), day=day)
        await env.ins("mentor_vl_activity", judge_id=who, clip_id=clip, day=day, hits=1, marks=1, source="baza", created_at=now)
    for day, clip in portal:
        await env.ins("mentor_vl_activity", judge_id=who, clip_id=clip, day=day, hits=1, marks=2, source="sync", created_at=now)
    for day in done:
        await env.ins("mentor_vl_done_days", judge_id=who, day=day, created_at=now)


def test_ekran_glowny_seria_i_tydzien_jak_aktywnosc_wideoteki(env):
    """Zgłoszenie 27.12.2026: wt-czw w BAZIE, pt-nd w portalu. Kafel „Aktywność” mówi seria 6, ekran główny mówił 0."""
    sun = dt.date(2026, 12, 27)
    d = lambda n: sun - dt.timedelta(days=n)  # noqa: E731

    async def go():
        await join(env, A)
        await connected(env, A)
        await stats(env, A, 91, 30)
        clips = iter(range(100, 200))
        baza = [(d(5), next(clips)) for _ in range(31)] + [(d(4), next(clips)) for _ in range(7)] + [(d(3), next(clips)) for _ in range(2)]
        portal = [(d(2), next(clips)) for _ in range(4)] + [(d(1), next(clips))] + [(sun, next(clips)) for _ in range(10)]
        await _solved_days(env, A, baza=baza, portal=portal)
        await env.ins("mentor_vl_activity", judge_id=A, clip_id=5, day=None, hits=1, marks=1, source="baseline",
                      created_at=dt.datetime.now(dt.timezone.utc))
        env.mp.setattr(env.race, "_today", lambda: sun)
        real = await actor(env, A)
        return await env.race.race_home(Response(), real=real), await env.race.race_me(Response(), real=real)

    home, me = env.run(go)
    week = [(g["n"], g["state"]) for g in home["grid"][-7:]]
    assert week == [(0, "empty"), (31, "active"), (7, "active"), (2, "active"), (4, "active"), (1, "active"), (10, "active")]
    assert (home["today_solved"], home["streak"], home["best_streak"], home["today_frozen"]) == (10, 6, 6, False)
    assert home["place"] == 1 and home["me"]["solved"] == 91  # trasa bez zmian
    assert (me["streak"], me["best_streak"]) == (6, 6) and me["streak_history"][-1]["state"] == "active"
    # rankingi i rekordy dalej z samych odpowiedzi w BAZIE (wt-czw, pt wolny dzień, sob pęka)
    assert me["records"]["day_streak"]["best"] == 3 and me["records"]["day_streak"]["current"] == 0
    assert me["today_solved"] == 0 and me["week_solved"] == 40


def test_ekran_glowny_dni_wszystko_rozwiazane_pod_lodem(env):
    sun = dt.date(2026, 12, 27)
    d = lambda n: sun - dt.timedelta(days=n)  # noqa: E731

    async def go():
        await join(env, A)
        await stats(env, A, 120, 0)
        # pn, wt w BAZIE; śr, czw wszystko rozwiązane bez klipu; pt w portalu; sob pusta (wolny dzień); dziś wszystko rozwiązane
        await _solved_days(env, A, baza=[(d(6), 1), (d(5), 2)], portal=[(d(2), 3)], done=[d(4), d(3), sun])
        env.mp.setattr(env.race, "_today", lambda: sun)
        return await env.race.race_home(Response(), real=await actor(env, A))

    home = env.run(go)
    week = home["grid"][-7:]
    assert [g["state"] for g in week] == ["active", "active", "frozen", "frozen", "active", "frozen", "frozen"]
    assert [bool(g.get("all_done")) for g in week] == [False, False, True, True, False, False, True]
    assert all(g.get("frozen") is True for g in week if g["state"] == "frozen")
    assert (home["streak"], home["best_streak"], home["today_solved"], home["today_frozen"]) == (3, 3, 0, True)


def test_przypomnienia_pomijaja_dzien_zamrozony_i_rozwiazanie_w_portalu(env):
    sent = []

    async def fake_send(judge, reminder):
        sent.append((judge, reminder["kind"]))
        return True

    now = dt.datetime(2026, 12, 10, 19, 30, tzinfo=RR.WARSAW)
    today = dt.date(2026, 12, 10)

    async def go():
        for who in (A, B):
            await join(env, who, reminders=True)
            await stats(env, who, 30, 12, 20, 30)  # licznik todo jeszcze nieświeży (12)
        await env.ins("mentor_vl_done_days", judge_id=A, day=today, created_at=now)  # A: dziś wszystko rozwiązane
        await env.ins("mentor_vl_activity", judge_id=B, clip_id=77, day=today, hits=1, marks=1, source="sync",
                      created_at=now)  # B: klip rozwiązany dziś w portalu Bastionu
        return await env.race_watch.remind_once(now, send=fake_send)

    assert env.run(go) == [] and sent == []
