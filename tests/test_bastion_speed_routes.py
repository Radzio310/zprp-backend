"""Szybkość Wideoteki i Klipoteki na trasach (tryb `BASTION_FAST=1`, atrapa connectora, mała baza): pamięć odpowiedzi,
unieważnianie po zapisie, brak przecieku klucza/wykładni między osobami, wczytywanie z wyprzedzeniem i praca po odpowiedzi."""

import asyncio

import pytest
from fastapi import Response

from app import bastion_speed as S
from tests.mentor_panel_support import JUDGES
from tests.test_mentor_klip import CTX, LIST, YES
from tests.test_mentor_vl import CLIP_SOLVED, CLIP_TODO, SOLVED, TODO, actor, denied, env, lst  # noqa: F401 - fixture

A, B = JUDGES


@pytest.fixture
def fast(env):  # noqa: F811
    env.mp.setenv("BASTION_FAST", "1")
    S.reset()
    yield env
    S.reset()


def calls(env, path):
    return [c for c in env.fake.calls if c[1] == path]


async def events(env, kind):
    t = env.T["mentor_race_events"]
    return [dict(r) for r in await env.db.fetch_all(t.select().where(t.c.kind == kind))]


def test_lista_z_pamieci_i_pociagnij_by_odswiezyc(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (200, TODO)
        real = await actor(fast, A)
        first = await lst(fast, real)
        second = await lst(fast, real, q="E3691")  # fraza szuka w BAZIE: ta sama odpowiedź portalu
        forced = await lst(fast, real, fresh=True)
        await S.DEFER.drain()
        stats = await fast.db.fetch_all(fast.T["mentor_vl_user_stats"].select())
        return first, second, forced, len(calls(fast, "/video-library")), stats, await events(fast, "vl_open")

    first, second, forced, n, stats, opens = fast.run(go)
    assert first["cache"]["state"] == "miss" and second["cache"]["state"] == "hit" and forced["cache"]["state"] == "miss"
    assert n == 2  # druga lista z pamięci
    assert second["items"][0]["clip_code"] == "E3691_4a"
    assert stats[0]["todo"] == 2 and stats[0]["solved"] == 1  # liczby wyścigu zapisane po odpowiedzi
    assert len(opens) == 3  # każde wejście to ruch w wyścigu, także z pamięci


def test_nieswieza_lista_od_razu_i_odswiezenie_w_tle(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (200, TODO)
        real = await actor(fast, A)
        await lst(fast, real)
        key = S.list_key("vl", A, ["personal"], {"tab": "todo"})
        body, scope = S.VL_LISTS.get(key, 999)[0]
        S.VL_LISTS.put(key, (body, scope), at=S.VL_LISTS.clock() - 30)  # 30 s: nieświeża, ale w oknie
        fast.fake.lists[f"personal-{A}"] = (200, {**TODO, "counts": {"todo": 9, "solved": 1}})
        stale = await lst(fast, real)
        await asyncio.sleep(0.05)
        after = await lst(fast, real)
        await S.DEFER.drain()
        return stale, after, len(calls(fast, "/video-library"))

    stale, after, n = fast.run(go)
    assert stale["cache"]["state"] == "stale" and stale["counts"]["todo"] == 2
    assert after["cache"]["state"] == "hit" and after["counts"]["todo"] == 9 and n == 2


def test_rownolegle_wejscia_jedno_pytanie_portalu(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (200, TODO)
        real = await actor(fast, A)
        out = await asyncio.gather(lst(fast, real), lst(fast, real), lst(fast, real))
        await S.DEFER.drain()
        return out, len(calls(fast, "/video-library"))

    out, n = fast.run(go)
    assert n == 1 and all(o["counts"] == {"todo": 2, "solved": 1} for o in out)


def test_odpowiedz_poprawia_liczniki_i_czysci_rozwiazane(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (200, TODO)
        real = await actor(fast, A)
        await lst(fast, real)
        fast.fake.answer[f"personal-{A}"] = (200, CLIP_SOLVED)
        out = await fast.vl.vl_answer(1691, fast.vl.AnswerBody(selected=[1020]), Response(), real=real)
        before = await events(fast, "clip_answer")  # praca po odpowiedzi jeszcze nie ruszyła
        todo = await lst(fast, real)
        fast.fake.lists[f"personal-{A}"] = (200, SOLVED)
        summary = await fast.vl.vl_summary(Response(), real=real)
        clip = await fast.vl.vl_clip(1691, Response(), real=real)  # wynik tej osoby prosto z pamięci
        await S.DEFER.drain()
        return out, before, todo, summary, clip, calls(fast, "/video-library"), calls(fast, "/video-library/clip"), \
            await events(fast, "clip_answer")

    out, before, todo, summary, clip, list_calls, clip_calls, answers = fast.run(go)
    assert out["already_answered"] is False and out["counts"] == {"todo": 1, "solved": 2}
    assert before == [] and len(answers) == 1
    assert todo["cache"]["state"] == "hit" and todo["items"] == [] and todo["counts"] == {"todo": 1, "solved": 2}
    assert summary["cache"]["state"] == "miss" and [c[2]["tab"] for c in list_calls] == ["todo", "solved"]
    assert clip["solved"] is True and clip["reveal"]["correct_decision"] == "Rzut karny" and clip_calls == []


def test_klip_w_pamieci_osobno_dla_kazdej_osoby_bez_przecieku_wykladni(fast):
    async def go():
        fast.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        fast.fake.clips[f"personal-{B}"] = (200, CLIP_TODO)
        ra, rb = await actor(fast, A), await actor(fast, B)
        a1 = await fast.vl.vl_clip(1691, Response(), real=ra)
        b1 = await fast.vl.vl_clip(1691, Response(), real=rb)
        fast.fake.answer[f"personal-{A}"] = (200, CLIP_SOLVED)
        await fast.vl.vl_answer(1691, fast.vl.AnswerBody(selected=[1020]), Response(), real=ra)
        a2 = await fast.vl.vl_clip(1691, Response(), real=ra)
        b2 = await fast.vl.vl_clip(1691, Response(), real=rb)
        await S.DEFER.drain()
        return a1, b1, a2, b2, calls(fast, "/video-library/clip")

    a1, b1, a2, b2, clip_calls = fast.run(go)
    assert len(clip_calls) == 2 and {c[2]["judge_id"] for c in clip_calls} == {A, B}  # każda osoba swoim kontem
    assert a1["reveal"] is None and all("correct" not in s for s in a1["subanswers"])
    assert a2["solved"] and a2["reveal"] is not None
    assert b2["solved"] is False and b2["reveal"] is None and b2["results"] == []  # wykładnia A nie trafia do B
    assert all("correct" not in s for s in b2["subanswers"])


def test_juz_odpowiedziano_czyta_klip_z_portalu_nie_z_pamieci(fast):
    async def go():
        fast.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        real = await actor(fast, A)
        await fast.vl.vl_clip(1691, Response(), real=real)  # w pamięci: przed odpowiedzią
        fast.fake.answer[f"personal-{A}"] = (409, {"error": "VL_ALREADY_ANSWERED"})
        fast.fake.clips[f"personal-{A}"] = (200, CLIP_SOLVED)
        out = await fast.vl.vl_answer(1691, fast.vl.AnswerBody(selected=[1020]), Response(), real=real)
        await S.DEFER.drain()
        return out, len(calls(fast, "/video-library/clip"))

    out, n = fast.run(go)
    assert out["already_answered"] is True and out["solved"] is True and n == 2 and out["counts"] is None


def test_wczytanie_z_wyprzedzeniem_bez_zdarzenia_otwarcia(fast):
    async def go():
        fast.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        real = await actor(fast, A)
        pre = await fast.vl.vl_clip(1691, Response(), prefetch=True, real=real)
        await S.DEFER.drain()
        opens_pre = await events(fast, "clip_open")
        opened = await fast.vl.vl_clip(1691, Response(), real=real)
        await S.DEFER.drain()
        cache = await fast.db.fetch_all(fast.T["mentor_vl_clip_cache"].select())
        return pre, opens_pre, opened, await events(fast, "clip_open"), len(calls(fast, "/video-library/clip")), cache

    pre, opens_pre, opened, opens, n, cache = fast.run(go)
    assert pre["question"] == "Jaka decyzja?" and opens_pre == []
    assert opened["clip_id"] == 1691 and len(opens) == 1 and n == 1  # otwarcie z pamięci, zdarzenie zapisane
    assert cache[0]["question"] == "Jaka decyzja?"  # kafel zasilony już przy wczytaniu z wyprzedzeniem


def test_kilka_klipow_jednym_zadaniem(fast):
    async def go():
        fast.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        real = await actor(fast, A)
        out = await fast.vl.vl_clips(Response(), ids="1691,1692", real=real)
        bad = await denied(fast.vl.vl_clips(Response(), ids="1,2,3,4", real=real))
        await S.DEFER.drain()
        return out, bad, await events(fast, "clip_open")

    out, bad, opens = fast.run(go)
    assert [(c["clip_id"], c["ok"]) for c in out["clips"]] == [(1691, True), (1692, True)]
    assert out["clips"][0]["clip"]["question"] == "Jaka decyzja?" and opens == []
    assert bad[:2] == (422, "BAD_QUERY")


def test_po_limicie_portalu_wczytanie_z_wyprzedzeniem_czeka(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (429, {"error": "BASTION_RATE_LIMITED"})
        fast.fake.clips[f"personal-{A}"] = (200, CLIP_TODO)
        real = await actor(fast, A)
        limited = await denied(lst(fast, real))
        pre = await denied(fast.vl.vl_clip(1691, Response(), prefetch=True, real=real))
        batch = await fast.vl.vl_clips(Response(), ids="1691,1692", real=real)
        opened = await fast.vl.vl_clip(1691, Response(), real=real)  # otwarcie przez osobę idzie normalnie
        await S.DEFER.drain()
        return limited, pre, batch, opened, len(calls(fast, "/video-library/clip"))

    limited, pre, batch, opened, n = fast.run(go)
    assert limited[:2] == (429, "BASTION_RATE_LIMITED") and pre[:2] == (429, "BASTION_RATE_LIMITED")
    assert [c["code"] for c in batch["clips"]] == ["BASTION_RATE_LIMITED", "BASTION_RATE_LIMITED"]
    assert opened["clip_id"] == 1691 and n == 1


def test_gwiazdka_i_zmiana_polaczenia_czyszcza_pamiec(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (200, TODO)
        real = await actor(fast, A)
        await lst(fast, real)
        await fast.vl.vl_favourite(1691, fast.vl.FavouriteBody(favourite=True), Response(), real=real)
        again = await lst(fast, real)
        await S.DEFER.drain()
        from app import mentor_bastion_rules as BR

        row = await fast.bastion.get_connection(BR.connection_key("personal", A))
        await fast.bastion._set_connection(row, status="revoked")
        after = await lst(fast, real)
        await S.DEFER.drain()
        return again, after, len(calls(fast, "/video-library"))

    again, after, n = fast.run(go)
    assert again["cache"]["state"] == "miss" and after["cache"]["state"] == "miss" and n == 3


def test_podsumowanie_jak_dawniej_bez_czekania_na_zapis(fast):
    async def go():
        real = await actor(fast, A)
        fast.fake.lists[f"personal-{A}"] = (200, SOLVED)
        first = await fast.vl.vl_summary(Response(), real=real)
        await S.DEFER.drain()
        more = {**SOLVED, "items": SOLVED["items"] + [{"clip_id": 9, "clip_code": "N", "result": {"right": 2, "total": 2}}]}
        fast.fake.lists[f"personal-{A}"] = (200, more)
        second = await fast.vl.vl_summary(Response(), fresh=True, real=real)
        third = await fast.vl.vl_summary(Response(), real=real)  # z pamięci, dziennik już po zapisie
        await S.DEFER.drain()
        rows = await fast.db.fetch_all(fast.T["mentor_vl_activity"].select())
        return first, second, third, rows

    first, second, third, rows = fast.run(go)
    assert first["activity"]["total"] == 0 and first["activity"]["tracking_since"]
    assert second["activity"]["total"] == 1 and second["activity"]["days"][-1]["n"] == 1
    assert third["cache"]["state"] == "hit" and third["activity"]["total"] == 1
    assert len(rows) == 3  # linia bazowa (2) + nowy klip (1), bez podwójnych wpisów


def klist(env, real, **kw):
    args = dict(section="", season_id=None, q="", offset=0, limit=50, my_task=[], done_state=[], situation_type=[], video_tags=[])
    args.update(kw)
    return env.klip.klip_list(Response(), real=real, **args)


def test_klipoteka_lista_z_pamieci_a_zapis_czysci_i_czyta_klip_z_portalu(fast):
    async def go():
        fast.fake.klist[f"personal-{A}"] = (200, LIST)
        fast.fake.kctx[f"personal-{A}"] = (200, CTX)
        real = await actor(fast, A)
        one = await klist(fast, real)
        two = await klist(fast, real)
        pre = await fast.klip.klip_context(3821, Response(), prefetch=True, real=real)
        opened = await fast.klip.klip_context(3821, Response(), real=real)
        fast.fake.kwrite["review"] = (200, {"status": "FINAL"})
        fast.fake.kctx[f"personal-{A}"] = (200, {**CTX, "existing_review": {"status": "FINAL", "evaluability": "YES"}})
        sent = await fast.klip.klip_review(3821, fast.klip.ReviewBody(**YES), Response(), real=real)
        three = await klist(fast, real)
        await S.DEFER.drain()
        status = await fast.db.fetch_all(fast.T["mentor_klip_status"].select())
        return one, two, pre, opened, sent, three, fast.fake.calls, status

    one, two, pre, opened, sent, three, all_calls, status = fast.run(go)
    paths = [c[1] for c in all_calls]
    assert one["cache"]["state"] == "miss" and two["cache"]["state"] == "hit" and three["cache"]["state"] == "miss"
    assert paths.count("/clip-library") == 2
    # wczytanie z wyprzedzeniem + otwarcie + sprawdzenie przed zapisem = 1 odczyt; po zapisie świeży odczyt
    assert paths.count("/clip-library/context") == 2 and pre["clip_code"] == opened["clip_code"] == "E3821_1"
    assert sent["result"]["status"] == "FINAL" and sent["clip"]["existing_review"]["status"] == "FINAL"
    assert {r["clip_id"] for r in status} >= {3821, 3822}  # stan dla pary zapisany po odpowiedzi


def test_wczytanie_z_wyprzedzeniem_w_kodzie_nie_zapisuje_otwarcia():
    """Straż w kodzie (AST): `prefetch` wyłącza zdarzenie `clip_open`, a odpowiedź na quiz nigdy nie idzie z pamięci."""
    import ast
    from pathlib import Path

    vl = ast.parse(Path("app/mentor_vl.py").read_text(encoding="utf-8"))
    clip = ast.unparse(next(n for n in vl.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_clip"))
    assert "event=not prefetch" in clip
    route = ast.unparse(next(n for n in vl.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "vl_clip"))
    assert "prefetch: bool=False" in route and "prefetch=prefetch" in route
    answer = ast.unparse(next(n for n in vl.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "vl_answer"))
    assert "VL_CLIPS.get" not in answer and "_list_body" not in answer and "cl.vl_answer" in answer
    race = ast.parse(Path("app/mentor_race.py").read_text(encoding="utf-8"))
    on_clip = ast.unparse(next(n for n in race.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "on_clip"))
    assert "event: bool=True" in on_clip and "elif event:" in on_clip
    klip = ast.parse(Path("app/mentor_klip.py").read_text(encoding="utf-8"))
    ctx = ast.unparse(next(n for n in klip.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "klip_context"))
    assert "prefetch=prefetch" in ctx


# ─── Seria po odpowiedzi w trybie szybkim (27.12.2026) ─────────────────────────────────────────────


async def race_rows(env):
    t = env.T["mentor_race_answers"]
    return [dict(r) for r in await env.db.fetch_all(t.select())]


def test_odpowiedz_po_odpowiedzi_trafia_do_serii_i_ostatni_klip_zamraza_dzien(fast):
    async def go():
        fast.fake.lists[f"personal-{A}"] = (200, {**TODO, "counts": {"todo": 1, "solved": 2}})
        real = await actor(fast, A)
        await lst(fast, real)
        fast.fake.answer[f"personal-{A}"] = (200, CLIP_SOLVED)
        out = await fast.vl.vl_answer(1691, fast.vl.AnswerBody(selected=[1020]), Response(), real=real)
        await fast.vl.vl_clip(1691, Response(), real=real)  # otwarcie po odpowiedzi (z pamięci) w kolejce za odpowiedzią
        await S.DEFER.drain()
        done = fast.T["mentor_vl_done_days"]
        return out, await race_rows(fast), [r["day"] for r in await fast.db.fetch_all(done.select())], S.DEFER.failed

    out, rows, done, failed = fast.run(go)
    today = fast.vl._today()
    assert out["counts"] == {"todo": 0, "solved": 3}
    assert [(r["clip_id"], r["source"], r["day"]) for r in rows] == [(1691, "answer", today)]
    assert done == [today] and failed == 0


def test_odpowiedz_wygrywa_z_rownoleglym_odczytem_tego_klipu(fast):
    """Inna instancja zapisała `read` między sprawdzeniem a wstawieniem odpowiedzi: odpowiedź nie może zniknąć."""
    async def go():
        real_one = fast.race.C.one
        calls = {"n": 0}

        async def stale_first(query):
            calls["n"] += 1
            if calls["n"] == 1:  # pierwsze sprawdzenie odpowiedzi osoby widzi jeszcze pustkę
                await fast.ins("mentor_race_answers", judge_id=A, clip_id=1691, selected="[1020]", options="[]", hits=1, marks=2,
                               full=False, source="read", answered_at=fast.race.C.now(), day=None)
                return None
            return await real_one(query)

        fast.mp.setattr(fast.race.C, "one", stale_first)
        await fast.race.on_clip(A, {**fast.vl.VR.clip_view(CLIP_SOLVED, lambda p: None)}, answered_now=True)
        fast.mp.setattr(fast.race.C, "one", real_one)
        return await race_rows(fast)

    rows = fast.run(go)
    assert [(r["source"], r["day"]) for r in rows] == [("answer", fast.vl._today())]
