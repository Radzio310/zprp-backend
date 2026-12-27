"""Zbieracz liczb Wideoteki w tle i dane „przed apką / w apce” w statystykach admina (atrapa connectora, mała baza)."""

import datetime as dt

from fastapi import Response
from sqlalchemy import select

from app import mentor_vl_collect_rules as CR
from tests.mentor_panel_support import ADMIN, JUDGES, MENTOR, STRANGER
from tests.test_mentor_vl import SOLVED, actor, denied, env  # noqa: F401 - fixture

A, B = JUDGES
CFG = CR.Config(interval_s=600, batch=10, stale_s=6 * 3600, stagger_s=0)
SOLVED_MORE = {**SOLVED, "counts": {"todo": 1, "solved": 4},
               "items": SOLVED["items"] + [{"clip_id": 4, "clip_code": "D", "video_tags": [], "result": {"right": 1, "total": 1}}]}


async def nosleep(_s):
    return None


async def connect(env, who, status="ready"):
    now = dt.datetime.now(dt.timezone.utc)
    await env.ins("mentor_bastion_connections", id=f"c{who}", connection_key=f"personal-{who}", scope="personal",
                  owner_judge_id=who, status=status, created_at=now, updated_at=now)


def sweep(env, **kw):
    state = kw.pop("state", None) or env.collect._State()
    return env.collect.sweep(client=env.client, cfg=CFG, sleep=nosleep, state=state, **kw)


def admin_stats(env, admin, **kw):
    args = {"q": "", "sort": "name", "offset": 0, "limit": 50, "province": "", "data": "all"}
    return env.race.race_admin_stats(Response(), real=admin, **{**args, **kw})


def vl_calls(env):
    return [c for c in env.fake.calls if c[1] == "/video-library"]


def _env(env):
    import importlib

    env.collect = importlib.import_module("app.mentor_vl_collect")
    return env


def test_przebieg_zbiera_wszystkich_polaczonych_bez_ruchu_w_wyscigu(env):
    _env(env)

    async def go():
        await connect(env, A)
        await connect(env, B)
        await connect(env, MENTOR, status="reauth_required")
        await connect(env, ADMIN, status="revoked")
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)  # B: connector nie zna sesji (409 NOT_CONNECTED)
        state = env.collect._State()
        first = await sweep(env, state=state)
        again = await sweep(env, state=state)  # A świeży, B w przerwie
        VS, VA = env.T["mentor_vl_user_stats"], env.T["mentor_vl_activity"]
        vs = await env.db.fetch_one(select(VS).where(VS.c.judge_id == A))
        va = await env.db.fetch_all(select(VA).where(VA.c.judge_id == A))
        events = await env.db.fetch_all(select(env.T["mentor_race_events"]))
        conn = await env.db.fetch_one(select(env.T["mentor_bastion_connections"]).where(
            env.T["mentor_bastion_connections"].c.owner_judge_id == A))
        return first, again, dict(vs), [dict(r) for r in va], events, dict(conn), state, vl_calls(env)

    first, again, vs, va, events, conn, state, calls = env.run(go)
    assert first == {"due": 2, "done": 1, "outcomes": {"ok": 1, "not_connected": 1}, "stopped": None}
    assert again["due"] == 0 and len(calls) == 2
    assert {c[2]["judge_id"] for c in calls} == {A, B} and all(c[2]["tab"] == "solved" for c in calls)
    assert vs["solved"] == 3 and vs["todo"] == 2 and vs["activity_synced_at"] is not None
    assert sorted(r["clip_id"] for r in va) == [1, 2] and {r["source"] for r in va} == {"baseline"}
    assert events == [], "odczyt w tle nie jest aktywnością w wyścigu"
    assert conn["status"] == "ready" and conn["last_validated_at"] is not None
    assert B in state.cooldown and state.fails[B] == 1


def test_przed_apka_w_apce_stan_danych_filtr_i_kolejnosc(env):
    _env(env)

    async def go():
        await connect(env, A)
        await connect(env, B)
        await connect(env, MENTOR, status="reauth_required")
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        await sweep(env)
        # 7 h później: A rozwiązał w portalu nowy klip -> „w apce”, bez wejścia do BAZY.
        env.fake.lists[f"personal-{A}"] = (200, SOLVED_MORE)
        later = await sweep(env, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=7))
        # STRANGER: tylko zdarzenie wyścigu, bez połączenia -> not_connected, zawsze na końcu.
        await env.ins("mentor_race_events", judge_id=STRANGER, ts=dt.datetime.now(dt.timezone.utc), kind="vl_open", source="server")
        admin = await actor(env, ADMIN)
        out = {"all": await admin_stats(env, admin), "with": await admin_stats(env, admin, data="with_data"),
               "no": await admin_stats(env, admin, data="no_data"), "growth": await admin_stats(env, admin, sort="in_app"),
               "activity": await admin_stats(env, admin, sort="last_activity"),
               "bad": await denied(admin_stats(env, admin, data="wszyscy")),
               "legacy": await env.race.race_admin_stats(Response(), q="", sort="solved", offset=0, limit=50, real=admin),
               "person": await env.race.race_admin_person(A, Response(), real=admin),
               "expired": await env.race.race_admin_person(MENTOR, Response(), real=admin)}
        return later, out

    later, out = env.run(go)
    assert later["done"] == 1
    by = {i["judge_id"]: i for i in out["all"]["items"]}
    a = by[A]
    assert (a["data_status"], a["before_app"], a["in_app"], a["in_app_baza"], a["solved"]) == ("ok", 3, 1, 0, 4)  # przed + w apce = licznik
    assert a["data_since"] and a["synced_at"] and a["known"] is True
    assert by[B]["data_status"] == "pending" and by[B]["before_app"] == 0 and by[B]["data_since"] is None
    assert by[MENTOR]["data_status"] == "auth_required"
    assert by[STRANGER]["data_status"] == "not_connected"
    for listing in (out["all"], out["growth"], out["activity"], out["legacy"]):
        assert listing["items"][-1]["judge_id"] == STRANGER, "bez połączenia zawsze na końcu"
    assert out["growth"]["items"][0]["judge_id"] == A
    assert [i["judge_id"] for i in out["with"]["items"]] == [A]
    assert {i["judge_id"] for i in out["no"]["items"]} == {B, MENTOR, STRANGER}
    s = out["all"]["summary"]
    assert (s["before_app_sum"], s["in_app_sum"], s["with_data"], s["pending"], s["auth_required"], s["not_connected"]) == \
        (3, 1, 1, 1, 1, 1)  # przed + w apce = licznik
    assert out["with"]["summary"] == s and out["no"]["summary"] == s, "summary liczy całą populację"
    assert out["bad"][:2] == (422, "BAD_DATA_FILTER")
    p = out["person"]
    assert (p["connection"], p["data_status"], p["before_app"], p["in_app"]) == ("ready", "ok", 3, 1) and p["synced_at"]
    assert out["expired"]["data_status"] == "auth_required" and out["expired"]["connection"] == "reauth_required"


def test_odpowiedz_w_bazie_liczy_sie_w_apce(env):
    _env(env)
    from tests.test_mentor_race import FULL, answer

    async def go():
        await connect(env, A)
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        await sweep(env)
        await answer(env, A, FULL)  # klip 1691 rozwiązany w BAZIE
        return await env.race.race_admin_person(A, Response(), real=await actor(env, ADMIN))

    p = env.run(go)
    assert (p["before_app"], p["in_app"], p["in_app_baza"]) == (3, 1, 1)  # przed + w apce = licznik


def test_wygasla_sesja_werdykt_i_osoba_wypada_z_kolejki(env):
    _env(env)

    async def go():
        await connect(env, A)
        env.fake.lists[f"personal-{A}"] = (409, {"error": "BASTION_AUTH_REQUIRED"})
        state = env.collect._State()
        first = await sweep(env, state=state)
        again = await sweep(env, state=state, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2))
        conn = await env.db.fetch_one(select(env.T["mentor_bastion_connections"]))
        return first, again, dict(conn)

    first, again, conn = env.run(go)
    assert first["outcomes"] == {"auth_required": 1} and first["stopped"] is None
    assert conn["status"] == "reauth_required" and again["due"] == 0


def test_limit_portalu_przerywa_przebieg(env):
    _env(env)

    async def go():
        for who in (A, B):
            await connect(env, who)
            env.fake.lists[f"personal-{who}"] = (429, {"error": "BASTION_RATE_LIMITED"})
        state = env.collect._State()
        report = await sweep(env, state=state)
        return report, state, vl_calls(env)

    report, state, calls = env.run(go)
    assert report["stopped"] == "rate_limited" and len(calls) == 1 and report["done"] == 0
    assert not state.cooldown, "limit to nie wina osoby"


def test_connector_niedostepny_przerywa_bez_zmian(env):
    _env(env)

    class Down:
        async def vl_list(self, *a, **kw):
            raise env.bastion_client.ConnectorUnavailable("network")

    async def go():
        for who in (A, B):
            await connect(env, who)
        report = await env.collect.sweep(client=Down(), cfg=CFG, sleep=nosleep, state=env.collect._State())
        conn = await env.db.fetch_all(select(env.T["mentor_bastion_connections"]))
        return report, [r["status"] for r in conn]

    report, statuses = env.run(go)
    assert report["stopped"] == "connector" and report["outcomes"] == {} and statuses == ["ready", "ready"]


def test_collect_once_za_flagami(env):
    _env(env)

    async def go():
        await connect(env, A)
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        on = await env.collect.collect_once(cfg=CFG, sleep=nosleep, state=env.collect._State())
        env.mp.setenv("BASTION_PERSONAL_ENABLED", "false")
        off = await env.collect.collect_once(cfg=CFG, sleep=nosleep, state=env.collect._State())
        return on, off

    on, off = env.run(go)
    assert on["done"] == 1 and off["stopped"] == "disabled"


def test_podsumowanie_uzytkownika_tez_odswieza_pelny_odczyt(env):
    _env(env)

    async def go():
        await connect(env, A)
        env.fake.lists[f"personal-{A}"] = (200, SOLVED)
        await env.vl.vl_summary(Response(), real=await actor(env, A))
        due = await sweep(env)
        return due

    assert env.run(go)["due"] == 0, "świeży odczyt z podsumowania - zbieracz nie pyta portalu drugi raz"


def test_zbieracz_zapisuje_dzien_wszystko_rozwiazane(env):
    _env(env)

    async def go():
        await connect(env, A)
        await connect(env, B)
        env.fake.lists[f"personal-{A}"] = (200, {**SOLVED, "counts": {"todo": 0, "solved": 3}})
        await sweep(env)
        t = env.T["mentor_vl_done_days"]
        return [(r["judge_id"], r["day"]) for r in await env.db.fetch_all(select(t))]

    assert env.run(go) == [(A, env.vl._today())]
