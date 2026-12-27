"""Szybkość Wideoteki i Klipoteki (`app/bastion_speed.py`) - czyste reguły: klucze, czasy życia, unieważnianie,
pobranie naraz, praca po odpowiedzi, limity i pomiar. Bez bazy i bez sieci."""

import asyncio
import logging

import pytest

from app import bastion_speed as S


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


# ─── Klucze i reguły ────────────────────────────────────────────────────────


def test_query_key_ignores_order_and_empty_values():
    a = S.query_key({"tab": "solved", "quiz": ["incorrect", "correct"], "season_id": 195, "q": "", "favourite": False})
    b = S.query_key({"season_id": "195", "quiz": ["correct", "incorrect"], "tab": "solved"})
    assert a == b
    assert S.query_key({"tab": "todo"}) != S.query_key({"tab": "solved"})


def test_keys_always_carry_the_person():
    ka = S.list_key("vl", "101", ["personal"], {"tab": "todo"})
    kb = S.list_key("vl", "102", ["personal"], {"tab": "todo"})
    assert ka != kb and ka[1] == "101" and ka[2] == "personal"
    assert S.item_key("vl_clip", 101, "personal", "7") == ("vl_clip", "101", "personal", 7)


def test_embed_ttl_respects_expiry_in_url():
    now = 1_700_000_000
    assert S.embed_ttl(None, 600, now=now) == 600
    assert S.embed_ttl("https://iframe.mediadelivery.net/embed/1/g?token=S", 600, now=now) == 600
    assert S.embed_ttl(f"https://x/embed?token=S&expires={now + 7200}", 600, now=now) == 600
    assert S.embed_ttl(f"https://x/embed?token=S&expires={now + 500}", 600, now=now, margin_s=300) == 200
    assert S.embed_ttl(f"https://x/embed?token=S&expires={now + 100}", 600, now=now, margin_s=300) == 0
    assert S.embed_ttl("https://x/embed?expires=zle", 600, now=now) == 600


def test_patch_answered_removes_clip_and_moves_counter():
    body = {"tab": "todo", "counts": {"todo": 3, "solved": 7}, "items": [{"clip_id": 1}, {"clip_id": "2"}, {"clip_id": 3}]}
    out = S.patch_answered(body, 2)
    assert [i["clip_id"] for i in out["items"]] == [1, 3] and out["counts"] == {"todo": 2, "solved": 8}
    assert body["counts"] == {"todo": 3, "solved": 7} and len(body["items"]) == 3  # oryginał nietknięty
    assert S.patch_answered(body, 99) is None  # klipu nie było: nie zgadujemy liczników
    assert S.patch_answered({"items": None}, 1) is None
    assert S.patch_answered({"counts": {"todo": 0}, "items": [{"clip_id": 5}]}, 5)["counts"] == {"todo": 0, "solved": 1}


def test_parse_ids():
    assert S.parse_ids("3, 1,3") == [3, 1]
    for bad in ("", "a", "0", "1,2,3,4", str(10**12), "-1"):
        with pytest.raises(ValueError):
            S.parse_ids(bad)


def test_config_bounds(monkeypatch):
    monkeypatch.setenv("BASTION_LIST_FRESH_S", "30")
    monkeypatch.setenv("BASTION_LIST_STALE_S", "999")
    monkeypatch.setenv("BASTION_VL_CLIP_TTL_S", "x")
    cfg = S.load_config()
    assert cfg.list_fresh_s == 30 and cfg.list_stale_s == 120 and cfg.vl_clip_ttl_s == S.Config.vl_clip_ttl_s
    monkeypatch.setenv("BASTION_LIST_STALE_S", "5")
    assert S.load_config().list_stale_s == 30  # nieświeża nigdy krócej niż świeża


def test_fast_switch(monkeypatch):
    monkeypatch.setenv("BASTION_FAST", "0")
    assert not S.fast_on()
    monkeypatch.setenv("BASTION_FAST", "1")
    assert S.fast_on()
    monkeypatch.delenv("BASTION_FAST")
    assert S.fast_on()


# ─── Pamięć ─────────────────────────────────────────────────────────────────


def test_cache_fresh_stale_miss():
    clock = Clock()
    c = S.TTLCache("t", clock=clock)
    k = S.list_key("vl", "101", "personal", {"tab": "todo"})
    c.put(k, "A")
    assert c.get(k, 20, 90)[:2] == ("A", "fresh")
    clock.t += 30
    value, state, age = c.get(k, 20, 90)
    assert (value, state, age) == ("A", "stale", 30)
    assert c.get(k, 20)[1] == "miss"  # bez okna nieświeżości
    clock.t += 70
    assert c.get(k, 20, 90)[1] == "miss"


def test_cache_entry_max_age_wins():
    clock = Clock()
    c = S.TTLCache("t", clock=clock)
    k = S.item_key("vl_clip", "101", "personal", 7)
    c.put(k, "clip", max_age_s=50)
    clock.t += 60
    assert c.get(k, 600)[1] == "miss" and len(c) == 0
    assert c.put(k, "x", max_age_s=0) is False and len(c) == 0


def test_cache_lru_limit():
    c = S.TTLCache("t", max_entries=2, clock=Clock())
    keys = [S.item_key("k", "1", "p", i) for i in range(3)]
    c.put(keys[0], 0)
    c.put(keys[1], 1)
    c.get(keys[0], 10)  # świeżo użyty zostaje
    c.put(keys[2], 2)
    assert c.get(keys[1], 10)[1] == "miss" and c.get(keys[0], 10)[0] == 0 and c.get(keys[2], 10)[0] == 2


def test_forget_judge_drops_only_that_person_and_blocks_inflight_put():
    c = S.TTLCache("t", clock=Clock())
    mine = S.list_key("vl", "101", "personal", {"tab": "todo"})
    other = S.list_key("vl", "102", "personal", {"tab": "todo"})
    c.put(mine, "A")
    c.put(other, "B")
    stamp = c.stamp(mine)  # pobranie rusza...
    assert c.forget_judge("101") == 1  # ...osoba zapisuje...
    assert c.put(mine, "sprzed zapisu", stamp=stamp) is False  # ...stary wynik nie wraca
    assert c.get(mine, 10)[1] == "miss" and c.get(other, 10)[0] == "B"
    assert c.put(mine, "po zapisie", stamp=c.stamp(mine)) is True


def test_forget_item_for_one_person_or_everyone():
    c = S.TTLCache("t", clock=Clock())
    a7, b7, a8 = (S.item_key("cl_ctx", j, "personal", i) for j, i in (("101", 7), ("102", 7), ("101", 8)))
    for k in (a7, b7, a8):
        c.put(k, k)
    stamp_b7 = c.stamp(b7)
    assert c.forget_item(7, "101") == 1 and c.get(b7, 10)[1] == "fresh"
    assert c.forget_item(7) == 1 and c.get(b7, 10)[1] == "miss" and c.get(a8, 10)[1] == "fresh"
    assert c.put(b7, "stary", stamp=stamp_b7) is False


def test_put_keeps_original_age_when_patching():
    clock = Clock()
    c = S.TTLCache("t", clock=clock)
    k = S.list_key("vl", "101", "personal", {"tab": "todo"})
    c.put(k, "A")
    clock.t += 15
    c.put(k, "A-poprawione", at=c.stored_at(k))
    clock.t += 10
    assert c.get(k, 20, 90)[1] == "stale"  # poprawka nie przedłuża świeżości


def test_forget_judge_clears_all_caches():
    S.reset()
    for cache in S.CACHES:
        cache.put(S.item_key("x", "101", "personal", 1), 1)
        cache.put(S.item_key("x", "102", "personal", 1), 1)
    S.forget_judge("101")
    assert all(len(cache) == 1 for cache in S.CACHES)
    S.reset()
    assert all(len(cache) == 0 for cache in S.CACHES)


# ─── Pobranie naraz, praca po odpowiedzi, limity ────────────────────────────


def test_single_flight_shares_one_fetch_and_errors():
    async def go():
        sf = S.SingleFlight()
        calls = []

        async def fetch():
            calls.append(1)
            await asyncio.sleep(0.01)
            return "wynik"

        a, b = await asyncio.gather(sf.run("k", fetch), sf.run("k", fetch))

        async def boom():
            await asyncio.sleep(0)
            raise RuntimeError("x")

        errors = await asyncio.gather(sf.run("e", boom), sf.run("e", boom), return_exceptions=True)
        started = sf.start("bg", boom, label="test")
        again = sf.start("bg", boom)
        await asyncio.sleep(0.01)
        return a, b, len(calls), errors, started, again, len(sf)

    a, b, n, errors, started, again, left = asyncio.run(go())
    assert (a, b, n) == ("wynik", "wynik", 1)
    assert all(isinstance(e, RuntimeError) for e in errors)
    assert started is True and again is False and left == 0


def test_deferred_runs_after_in_order_per_person_and_logs_errors(caplog):
    async def go():
        d = S.Deferred()
        seen = []

        def job(tag, delay=0.0, fail=False):
            async def run():
                await asyncio.sleep(delay)
                if fail:
                    raise ValueError(tag)
                seen.append(tag)
            return run

        await d.submit("101", "a", job("a", 0.02), inline=False)
        await d.submit("101", "b", job("b", 0.0, fail=True), inline=False)
        await d.submit("101", "c", job("c"), inline=False)
        await d.submit("102", "x", job("x"), inline=False)
        before = list(seen)
        left = await d.drain(timeout=2)
        await d.submit("101", "inline", job("inline"), inline=True)
        return before, seen, left, d.failed, d.done

    with caplog.at_level(logging.WARNING, logger="app.bastion_speed"):
        before, seen, left, failed, done = asyncio.run(go())
    assert before == []  # nic przed odpowiedzią
    assert seen.index("a") < seen.index("c") and "x" in seen and seen[-1] == "inline"
    assert left == 0 and failed == 1 and done == 4
    assert any("praca po odpowiedzi b nieudana" in r.getMessage() for r in caplog.records)


def test_keyed_limiter_caps_parallel_calls_per_person():
    async def go():
        lim = S.KeyedLimiter(2)
        live = {"101": 0, "102": 0}
        peak = {"101": 0, "102": 0}

        async def call(who):
            async with lim.hold(who):
                live[who] += 1
                peak[who] = max(peak[who], live[who])
                await asyncio.sleep(0.01)
                live[who] -= 1

        await asyncio.gather(*(call("101") for _ in range(5)), *(call("102") for _ in range(2)))
        return peak, len(lim)

    peak, left = asyncio.run(go())
    assert peak == {"101": 2, "102": 2} and left == 0


def test_cooldown():
    clock = Clock()
    cd = S.Cooldown(clock)
    cd.note("101", 30)
    assert cd.left("101") == 30 and cd.left("102") == 0
    clock.t += 31
    assert cd.left("101") == 0


def test_prefetch_blocked_only_in_fast_mode(monkeypatch):
    S.reset()
    monkeypatch.setenv("BASTION_FAST", "1")
    S.note_rate_limited("101")
    assert S.prefetch_blocked("101") and not S.prefetch_blocked("102")
    monkeypatch.setenv("BASTION_FAST", "0")
    assert not S.prefetch_blocked("101")
    S.reset()


def test_timing_line_and_context(caplog):
    clock = Clock()
    t = S.Timing("vl_list", "101", clock=clock)
    with t.span("portal"):
        clock.t += 0.8
    with t.span("db"):
        clock.t += 0.015
    t.note(cache="miss", skip=None)
    assert t.line() == "bastion-czas route=vl_list judge=101 total_ms=815 db_ms=15 portal_ms=800 cache=miss"

    with caplog.at_level(logging.INFO, logger="app.bastion_speed"):
        with S.timed("vl_clip", "101") as tt:
            with S.span("portal"):
                pass
            S.note(cache="hit")
        with pytest.raises(KeyError):
            with S.timed("vl_answer", "101"):
                raise KeyError("x")
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("bastion-czas")]
    assert "route=vl_clip" in lines[0] and "cache=hit" in lines[0] and "portal_ms=" in lines[0]
    assert "route=vl_answer" in lines[1] and "status=KeyError" in lines[1]
    assert tt.notes["cache"] == "hit"
    with S.span("poza-trasa"):  # bez trasy: nic się nie dzieje
        S.note(x=1)
