"""Pamięć meczów pary (02.01.2027): świeża kopia bez liczenia, starsza od razu + liczenie w tle, jedno liczenie naraz."""

import asyncio

from tests.test_mentor_vl import env  # noqa: F401 - atrapa bazy (moduły panelu bez prawdziwego app.db)


def test_stara_kopia_od_razu_i_jedno_liczenie(env, monkeypatch):
    C = env.core
    calls = []

    async def src(a, b):
        calls.append(1)
        await asyncio.sleep(0.01)
        return [{"match_id": f"m{len(calls)}", "home": {}, "away": {}}]

    async def empty(a, b):
        return []

    monkeypatch.setattr(C, "_public_cards", src)
    for name in ("_province_cards", "_archive_cards", "_shared_cards"):
        monkeypatch.setattr(C, name, empty)
    monkeypatch.setattr(C.R, "merge_matches", lambda *s: [c for x in s for c in x])

    def age(seconds):  # kopia „sprzed” tylu sekund (zegara pętli nie ruszamy)
        at, cards = C._match_cache["a|b"]
        C._match_cache["a|b"] = (at - seconds, cards)
    C.forget_matches()

    async def go():
        first = await asyncio.gather(*(C.pair_match_cards(["a", "b"]) for _ in range(3)))  # równolegle: jedno liczenie
        age(30)
        fresh = await C.pair_match_cards(["a", "b"])
        age(120)  # po minucie: stara kopia od razu, nowa w tle
        stale = await C.pair_match_cards(["a", "b"])
        await asyncio.sleep(0.05)
        renewed = await C.pair_match_cards(["a", "b"])
        C.forget_matches("a|b")
        forced = await C.pair_match_cards(["a", "b"])
        return first, fresh, stale, renewed, forced

    first, fresh, stale, renewed, forced = env.run(go)
    assert [f[0]["match_id"] for f in first] == ["m1", "m1", "m1"]
    assert fresh[0]["match_id"] == "m1" and stale[0]["match_id"] == "m1" and renewed[0]["match_id"] == "m2"
    assert forced[0]["match_id"] == "m3" and len(calls) == 3
    C.forget_matches()
