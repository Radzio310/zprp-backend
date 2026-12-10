"""Handball Bastion na komputerze: parowanie (QR, kod, link), sesja urządzenia i jej zakres (tylko /mentor-panel/bastion/*)."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app import bastion_device_rules as BD
from tests.mentor_panel_support import ADMIN, JUDGES, PAIR, STRANGER
from tests.test_mentor_vl import CLIP_TODO, TODO, env  # noqa: F401 - fixture

A, B = JUDGES
UA = {"user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36"}
D = "/mentor-panel/bastion/device"
ORIGIN = "https://www.bazapodreka.app"


def jwt(judge):
    return {"authorization": f"Bearer {judge}"}


def build(env, monkeypatch):
    async def fake_bearer(request, token):
        return {"sub": "x", "judge_id": token}

    monkeypatch.setattr(env.auth, "_decode_bearer", fake_bearer)
    for name in ("_START_LIMITER", "_REDEEM_LIMITER", "_REDEEM_GLOBAL", "_LINK_LIMITER", "_GENERATE_LIMITER"):
        setattr(env.device, name, env.device.AttemptLimiter(limit=getattr(env.device, name).limit))
    app = FastAPI()
    for router in (env.panel.panel_router, env.device.router, env.vl.router, env.klip.router, env.race.router, env.vl_pair.router):
        app.include_router(router)

    @app.on_event("startup")
    async def start():
        await env.db.connect()
        await env.seed()

    @app.on_event("shutdown")
    async def stop():
        await env.db.disconnect()

    return TestClient(app, base_url="https://testserver")


def _portal(client):
    """Zapisy z testu idą pętlą TestClienta (ta sama baza i połączenie)."""
    import contextlib

    return contextlib.nullcontext(client.portal)


def pair_qr(client, judge=A, label=None):
    start = client.post(f"{D}/pair/start", headers=UA, json={"client_label": label} if label else None)
    assert start.status_code == 200
    body = start.json()
    assert client.post(f"{D}/pair/{body['code']}/approve", headers=jwt(judge)).json()["device_hint"] == "Chrome na Windows"
    done = client.get(f"{D}/pair/{body['code']}", params={"poll_token": body["poll_token"], "wait": 0})
    return body, done


def pair_code(client, judge=A):
    code = client.post(f"{D}/pair/app-code", headers=jwt(judge)).json()["code"]
    return client.post(f"{D}/pair/redeem-code", json={"code": code}, headers=UA)


def csrf_of(client):
    return client.get(f"{D}/me").json()["csrf"]


# ─── Reguły ─────────────────────────────────────────────────────────────────


def test_zakres_sciezek():
    assert BD.path_in_scope("/mentor-panel/bastion/race/me")
    for bad in ("/mentor-panel/pairs", "/mentor-panel/auth/me", "/mentor-panel/bastion", "/mentor-panel/bastion/../pairs",
                "/mentor-panel/bastion//x", "/mentor-panel/bastion/%2e%2e/pairs", "/mentor-panelx/bastion/a", ""):
        assert not BD.path_in_scope(bad), bad


def test_kody_hashe_i_stany():
    now = datetime(2026, 12, 10, tzinfo=timezone.utc)
    assert BD.short_code("7K2Q9XMA") == "7K2Q-9XMA" and BD.normalize_code("7k2q 9xma") == "7K2Q9XMA" and BD.normalize_code("7K2Q-9XM0") == ""
    assert BD.hash_secret("a", "code") != BD.hash_secret("a", "link") and len(BD.hash_secret("a")) == 64
    row = {"kind": "code", "expires_at": now + timedelta(minutes=1), "used_at": None, "fail_count": 0}
    assert BD.code_state(row, now, "code") == "ok" and BD.code_state(row, now, "link") == "missing"
    assert BD.code_state({**row, "used_at": now}, now, "code") == "used"
    assert BD.code_state({**row, "expires_at": now}, now, "code") == "expired"
    assert BD.code_state({**row, "fail_count": 10}, now, "code") == "locked" and BD.code_state(None, now, "code") == "missing"
    pair = {"expires_at": now + timedelta(minutes=1)}
    assert BD.pair_status(pair, now) == "waiting" and BD.pair_status({**pair, "denied_at": now}, now) == "denied"
    assert BD.pair_status({**pair, "approved_by": "1", "approved_at": now}, now) == "approved"
    assert BD.pair_status({**pair, "approved_by": "1", "approved_at": now, "consumed_at": now}, now) == "used"
    assert BD.pair_status(None, now) == "expired" and BD.pair_status({"expires_at": now}, now) == "expired"
    assert BD.device_active({"expires_at": now + timedelta(days=1)}, now) and not BD.device_active({"expires_at": now, }, now)
    assert not BD.device_active({"expires_at": now + timedelta(days=1), "revoked_at": now}, now)


def test_etykieta_ip_i_csrf():
    assert BD.clean_label("  Biuro <b>PC</b>\n", UA["user-agent"]) == "Biuro bPC/b" and BD.clean_label("", UA["user-agent"]) == "Chrome na Windows"
    assert BD.ip_hint("83.12.4.9") == "83.12.x.x" and BD.ip_hint("") == ""
    a, b = BD.csrf_token("k", "s", "c"), BD.csrf_token("k", "s", "c2")
    assert a != b and BD.csrf_ok(a, a) and not BD.csrf_ok("", a) and not BD.csrf_ok(None, a)
    assert BD.origin_ok(None) and BD.origin_ok(ORIGIN) and not BD.origin_ok("https://evil.example")


# ─── Parowanie QR ───────────────────────────────────────────────────────────


def test_qr_parowanie_ciasteczko_i_jednorazowosc(env, monkeypatch):
    with build(env, monkeypatch) as client:
        start = client.post(f"{D}/pair/start", headers=UA).json()
        code = start["code"]
        assert start["short_code"] == BD.short_code(code) and start["qr_url"] == f"{ORIGIN}/bastion/z/{code}"
        assert start["app_url"] == f"refhandballapp://bastion/pair/{code}"
        poll = {"poll_token": start["poll_token"], "wait": 0}
        assert client.get(f"{D}/pair/{code}", params=poll).json() == {"status": "waiting"}
        assert client.get(f"{D}/pair/{code}", params={"poll_token": "zly", "wait": 0}).status_code == 404
        assert client.get(f"{D}/pair/{code}/preview").status_code == 401
        prev = client.get(f"{D}/pair/{code}/preview", headers=jwt(A)).json()
        assert prev["device_label"] == "Chrome na Windows"
        assert client.post(f"{D}/pair/{code}/approve").status_code == 401
        assert client.post(f"{D}/pair/{code}/approve", headers=jwt(A)).json()["ok"] is True
        assert client.post(f"{D}/pair/{code}/approve", headers=jwt(B)).status_code == 409
        done = client.get(f"{D}/pair/{code}", params=poll)
        body = done.json()
        assert body["status"] == "approved" and body["me"]["judge_id"] == A and body["me"]["display_name"] == "Anna Nowak"
        assert body["me"]["bastion_connected"] is False and body["csrf"] and body["device_id"]
        cookie = done.headers["set-cookie"]
        assert cookie.startswith("baza_bastion_session=") and "HttpOnly" in cookie and "Secure" in cookie
        assert "Path=/" in cookie and "SameSite=none" in cookie.replace("None", "none") and "Domain" not in cookie
        assert "baza_mentor_session" not in client.cookies
        # Kod zużyty atomowo: drugi odczyt nie daje drugiej sesji.
        assert client.get(f"{D}/pair/{code}", params=poll).json() == {"status": "expired"}
        me = client.get(f"{D}/me").json()
        assert me["me"]["judge_id"] == A and me["csrf"] == body["csrf"] and me["expires_at"]


def test_qr_odmowa_i_wygasniecie(env, monkeypatch):
    with build(env, monkeypatch) as client:
        start = client.post(f"{D}/pair/start", headers=UA).json()
        code, poll = start["code"], {"poll_token": start["poll_token"], "wait": 0}
        assert client.post(f"{D}/pair/{code}/deny", headers=jwt(A)).json()["ok"] is True
        assert client.get(f"{D}/pair/{code}", params=poll).json() == {"status": "denied"}
        denied = client.post(f"{D}/pair/{code}/approve", headers=jwt(A))
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PAIR_DENIED"
        assert "baza_bastion_session" not in client.cookies
        again = client.post(f"{D}/pair/start", headers=UA).json()
        with _portal(client) as portal:
            portal.call(env.db.execute, update(env.T["bastion_pairings"]).where(env.T["bastion_pairings"].c.code == again["code"])
                        .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        assert client.get(f"{D}/pair/{again['code']}", params={"poll_token": again["poll_token"], "wait": 0}).json() == {"status": "expired"}
        gone = client.post(f"{D}/pair/{again['code']}/approve", headers=jwt(A))
        assert gone.status_code == 410 and gone.json()["detail"]["code"] == "PAIR_EXPIRED"
        assert client.post(f"{D}/pair/ZZZZZZZZ/approve", headers=jwt(A)).json()["detail"]["code"] == "PAIR_NOT_FOUND"


def test_start_ma_limit_na_adres(env, monkeypatch):
    with build(env, monkeypatch) as client:
        codes = [client.post(f"{D}/pair/start").status_code for _ in range(31)]
    assert codes[:30] == [200] * 30 and codes[30] == 429


# ─── Kod z aplikacji ────────────────────────────────────────────────────────


def test_kod_z_aplikacji_jednorazowy_i_tylko_z_jwt(env, monkeypatch):
    with build(env, monkeypatch) as client:
        assert client.post(f"{D}/pair/app-code").status_code == 401
        made = client.post(f"{D}/pair/app-code", headers=jwt(A)).json()
        assert len(made["code"]) == 9 and made["code"][4] == "-" and made["expires_at"]
        ok = client.post(f"{D}/pair/redeem-code", json={"code": made["code"].lower(), "client_label": "Biuro"}, headers=UA)
        assert ok.status_code == 200 and ok.json()["me"]["judge_id"] == A and "baza_bastion_session" in client.cookies
        devices = client.get(f"{D}/devices", headers=jwt(A)).json()["devices"]
        assert devices[0]["label"] == "Biuro" and devices[0]["paired_via"] == "code" and devices[0]["browser"] == "Chrome"
        client.cookies.clear()
        again = client.post(f"{D}/pair/redeem-code", json={"code": made["code"]}, headers=UA)
        assert again.status_code == 400 and again.json()["detail"]["code"] == "CODE_INVALID" and "baza_bastion_session" not in client.cookies


def test_kod_wygasa_i_nowy_uniewaznia_stary(env, monkeypatch):
    with build(env, monkeypatch) as client:
        first = client.post(f"{D}/pair/app-code", headers=jwt(A)).json()["code"]
        second = client.post(f"{D}/pair/app-code", headers=jwt(A)).json()["code"]
        assert client.post(f"{D}/pair/redeem-code", json={"code": first}).status_code == 400
        t = env.T["bastion_app_codes"]
        with _portal(client) as portal:
            portal.call(env.db.execute, update(t).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        assert client.post(f"{D}/pair/redeem-code", json={"code": second}).status_code == 400
        assert "baza_bastion_session" not in client.cookies


def test_kod_blokuje_sie_po_limicie_prob(env, monkeypatch):
    with build(env, monkeypatch) as client:
        good = client.post(f"{D}/pair/app-code", headers=jwt(A)).json()["code"]
        results = [client.post(f"{D}/pair/redeem-code", json={"code": "AAAA-BBBB"}).status_code for _ in range(5)]
        assert results == [400] * 5
        blocked = client.post(f"{D}/pair/redeem-code", json={"code": good})
        assert blocked.status_code == 429 and blocked.json()["detail"]["code"] == "RATE_LIMITED" and "baza_bastion_session" not in client.cookies
        assert client.post(f"{D}/pair/redeem-code", json={"code": "!"}).status_code == 429


# ─── Link z aplikacji ───────────────────────────────────────────────────────


def test_link_tylko_post_i_raz(env, monkeypatch):
    with build(env, monkeypatch) as client:
        made = client.post(f"{D}/pair/app-link", headers=jwt(A)).json()
        assert made["url"].startswith(f"{ORIGIN}/bastion/p/") and made["expires_at"]
        token = made["url"].rsplit("/", 1)[1]
        # GET (podgląd w komunikatorze, skaner linków) niczego nie wykupuje.
        assert client.get(f"{D}/pair/redeem-link", params={"token": token}).status_code == 404
        assert client.get(f"{D}/pair/{token}").status_code == 404 and "baza_bastion_session" not in client.cookies
        ok = client.post(f"{D}/pair/redeem-link", json={"token": token}, headers=UA)
        assert ok.status_code == 200 and ok.json()["me"]["judge_id"] == A and "baza_bastion_session" in client.cookies
        client.cookies.clear()
        used = client.post(f"{D}/pair/redeem-link", json={"token": token})
        assert used.status_code == 409 and used.json()["detail"]["code"] == "LINK_USED" and "baza_bastion_session" not in client.cookies
        fresh = client.post(f"{D}/pair/app-link", headers=jwt(B)).json()["url"].rsplit("/", 1)[1]
        with _portal(client) as portal:
            portal.call(env.db.execute, update(env.T["bastion_app_codes"]).where(env.T["bastion_app_codes"].c.judge_id == B)
                        .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        late = client.post(f"{D}/pair/redeem-link", json={"token": fresh})
        assert late.status_code == 410 and late.json()["detail"]["code"] == "LINK_EXPIRED"
        assert client.post(f"{D}/pair/redeem-link", json={"token": "x" * 40}).json()["detail"]["code"] == "LINK_EXPIRED"
        assert client.post(f"{D}/pair/app-link").status_code == 401


# ─── Zakres sesji komputera ─────────────────────────────────────────────────


def test_sesja_komputera_otwiera_tylko_bastion(env, monkeypatch):
    env.fake.lists[f"personal-{A}"] = (200, TODO)
    with build(env, monkeypatch) as client:
        assert pair_code(client).status_code == 200
        # Nic poza /mentor-panel/bastion/*: trasy Mentora (mentor_actor / base_actor) to 401, bez dostępu.
        for path in ("/mentor-panel/pairs", "/mentor-panel/auth/me", f"/mentor-panel/pairs/{PAIR}", f"/mentor-panel/pairs/{PAIR}/clips",
                     f"/mentor-panel/pairs/{PAIR}/bastion/connections", "/mentor-panel/auth/csrf"):
            assert client.get(path).status_code in (401, 403), path
        assert client.post(f"/mentor-panel/pairs/{PAIR}/clips", json={}, headers={"x-csrf-token": csrf_of(client)}).status_code in (401, 403)
        assert client.post("/mentor-panel/auth/logout").json() == {"ok": True}  # to nie wylogowuje komputera (inne ciasteczko)
        assert client.get(f"{D}/me").status_code == 200
        # Bastion: działa.
        assert client.get("/mentor-panel/bastion/status").status_code == 200
        assert client.get("/mentor-panel/bastion/race/me").json()["asked"] is False
        listing = client.get("/mentor-panel/bastion/video-library")
        assert listing.status_code == 200 and listing.json()["counts"]["todo"] == 2
        assert client.get("/mentor-panel/bastion/clips/index").status_code != 401
        # Administracja wyścigu zamknięta dla komputera (nawet gdy właściciel konta jest adminem).
        for path in ("/mentor-panel/bastion/race/admin/stats", f"/mentor-panel/bastion/race/admin/stats/{A}"):
            denied = client.get(path)
            assert denied.status_code == 403 and denied.json()["detail"]["code"] == "ADMIN_ONLY"


def test_komputer_admina_nie_dziedziczy_roli_admina(env, monkeypatch):
    with build(env, monkeypatch) as client:
        assert client.get("/mentor-panel/bastion/race/admin/stats", headers=jwt(ADMIN)).status_code == 200
        assert pair_code(client, ADMIN).status_code == 200
        client.headers.pop("authorization", None)
        assert client.get("/mentor-panel/bastion/race/admin/stats").status_code == 403
        assert client.get(f"/mentor-panel/bastion/race/me?act_as={A}").json()["asked"] is False


def test_sesja_komputera_poza_zakresem_tras_z_bastion_actor(env, monkeypatch):
    """Trasy z bastion_actor leżące poza /mentor-panel/bastion/ (stare ścieżki mediów) to 403 SCOPE_BASTION_ONLY."""
    from starlette.requests import Request

    with build(env, monkeypatch) as client:
        pair_code(client)
        raw = client.cookies.get("baza_bastion_session")

        async def call(path):
            req = Request({"type": "http", "method": "GET", "headers": [(b"cookie", f"baza_bastion_session={raw}".encode())],
                           "query_string": b"", "path": path})
            try:
                await env.auth.bastion_actor(req)
            except Exception as exc:  # noqa: BLE001
                return exc.status_code, exc.detail["code"]
            return 200, None

        with _portal(client) as portal:
            assert portal.call(call, "/mentor-panel/clips/1/playback") == (403, "SCOPE_BASTION_ONLY")
            assert portal.call(call, "/mentor-panel/bastion/clips/1/playback") == (200, None)
            assert portal.call(call, "/mentor-panel/bastion/../pairs") == (403, "SCOPE_BASTION_ONLY")


def test_zapis_wymaga_csrf_i_dozwolonego_origin(env, monkeypatch):
    body = {"events": [{"kind": "race_view"}]}
    with build(env, monkeypatch) as client:
        pair_code(client)
        url = "/mentor-panel/bastion/race/events"
        no = client.post(url, json=body)
        assert no.status_code == 403 and no.json()["detail"]["code"] == "CSRF"
        token = csrf_of(client)
        assert client.post(url, json=body, headers={"x-csrf-token": "zly"}).status_code == 403
        assert client.post(url, json=body, headers={"x-csrf-token": token, "origin": "https://evil.example"}).status_code == 403
        ok = client.post(url, json=body, headers={"x-csrf-token": token, "origin": ORIGIN})
        assert ok.status_code == 200 and "accepted" in ok.json()
        fresh = client.get(f"{D}/csrf").json()["csrf"]
        assert fresh != token and client.post(url, json=body, headers={"x-csrf-token": token}).status_code == 403
        assert client.post(url, json=body, headers={"x-csrf-token": fresh}).status_code == 200
        # Aplikacja (JWT) nie potrzebuje CSRF.
        assert client.post(url, json=body, headers=jwt(B)).status_code == 200


def test_zdarzenia_ida_na_konto_osoby(env, monkeypatch):
    with build(env, monkeypatch) as client:
        pair_code(client, B)
        client.post("/mentor-panel/bastion/race/events", json={"events": [{"kind": "race_view"}]}, headers={"x-csrf-token": csrf_of(client)})
        with _portal(client) as portal:
            rows = portal.call(env.db.fetch_all, select(env.race.EV.c.judge_id))
    assert {r["judge_id"] for r in rows} == {B}


# ─── Odwołanie, wylogowanie, wygaśnięcie, lista ─────────────────────────────


def test_odwolane_urzadzenie_dostaje_401(env, monkeypatch):
    with build(env, monkeypatch) as client:
        pair_code(client)
        device_id = client.get(f"{D}/me").json()["device_id"]
        assert client.get("/mentor-panel/bastion/race/me").status_code == 200
        assert client.delete(f"{D}/devices/{device_id}", headers=jwt(B)).json()["detail"]["code"] == "DEVICE_NOT_FOUND"
        assert client.delete(f"{D}/devices/{device_id}").status_code == 401
        assert client.get("/mentor-panel/bastion/race/me").status_code == 200
        assert client.delete(f"{D}/devices/{device_id}", headers=jwt(A)).json() == {"ok": True}
        for path in ("/mentor-panel/bastion/race/me", "/mentor-panel/bastion/video-library", f"{D}/me"):
            gone = client.get(path)
            assert gone.status_code == 401 and gone.json()["detail"]["code"] == "SESSION_EXPIRED", path
        assert client.post("/mentor-panel/bastion/race/events", json={"events": []}, headers={"x-csrf-token": "x"}).status_code == 401
        assert client.get(f"{D}/devices", headers=jwt(A)).json()["devices"] == []
        assert client.delete(f"{D}/devices/{device_id}", headers=jwt(A)).status_code == 404


def test_wylogowanie_i_lista_urzadzen(env, monkeypatch):
    with build(env, monkeypatch) as client:
        pair_qr(client)
        pair_code(client)
        assert [d["paired_via"] for d in client.get(f"{D}/devices", headers=jwt(A)).json()["devices"]] .count("qr") == 1
        assert client.get(f"{D}/devices", headers=jwt(B)).json()["devices"] == []
        assert client.get(f"{D}/devices").status_code == 401  # lista tylko z aplikacji (sesja komputera nie wystarcza)
        assert client.post(f"{D}/logout").json() == {"ok": True}
        assert client.get(f"{D}/me").status_code == 401
        assert len(client.get(f"{D}/devices", headers=jwt(A)).json()["devices"]) == 1


def test_wygasla_sesja_urzadzenia_i_sprzatanie(env, monkeypatch):
    with build(env, monkeypatch) as client:
        pair_code(client)
        t = env.T["bastion_devices"]
        past = datetime.now(timezone.utc) - timedelta(seconds=1)
        with _portal(client) as portal:
            portal.call(env.db.execute, update(t).values(expires_at=past))
        assert client.get("/mentor-panel/bastion/race/me").status_code == 401
        old = datetime.now(timezone.utc) - timedelta(days=30)
        with _portal(client) as portal:
            portal.call(env.db.execute, update(t).values(expires_at=old))
            portal.call(env.db.execute, env.T["bastion_pairings"].insert().values(code="OLDOLDOL", poll_hash="x", expires_at=old, created_at=old))
            portal.call(env.db.execute, env.T["bastion_app_codes"].insert().values(id="c1", judge_id=A, code_hash="h", kind="code", expires_at=old, created_at=old, fail_count=0))
            portal.call(env.auth.cleanup_auth)
            left = [portal.call(env.db.fetch_all, select(env.T[n])) for n in ("bastion_devices", "bastion_pairings", "bastion_app_codes")]
        assert left[:2] == [[], []] and [r["id"] for r in left[2]] != ["c1"] and all(r["id"] != "c1" for r in left[2])


# ─── Odtwarzanie klipów kontem osoby ────────────────────────────────────────


def test_lustrzane_trasy_klipu_wg_prawa_konta(env, monkeypatch):
    from tests.test_mentor_panel_routes import clip_body

    async def make():
        return await env.library.create_clip(PAIR, clip_body(env), await _actor(env, A))

    async def _actor(e, judge):
        from starlette.requests import Request

        async def decode(_r, _t):
            return {"judge_id": judge}

        monkeypatch.setattr(e.auth, "_decode_bearer", decode)
        return await e.auth.base_actor(Request({"type": "http", "method": "GET", "headers": [(b"authorization", b"Bearer x")],
                                                "query_string": b"", "path": "/"}))

    with build(env, monkeypatch) as client:
        with _portal(client) as portal:
            clip = portal.call(make)
        clip_id = clip["id"]
        monkeypatch.setattr(env.auth, "_decode_bearer", lambda r, t: _jwt_stub(t))
        assert pair_code(client, A).status_code == 200
        for suffix in ("playback", "media"):
            own = client.get(f"/mentor-panel/bastion/clips/{clip_id}/{suffix}")
            assert own.status_code == 200, own.text
        assert client.get(f"/mentor-panel/bastion/clips/{clip_id}/playback").json()["clip_id"] == clip_id
        # Stara ścieżka nie działa sesją komputera.
        assert client.get(f"/mentor-panel/clips/{clip_id}/playback").status_code in (401, 403)
        assert client.get("/mentor-panel/bastion/clips/nie-ma/playback").status_code == 404
        # Obca osoba (poza parą) nie dostaje klipu tą samą trasą.
        client.cookies.clear()
        assert pair_code(client, STRANGER).status_code == 200
        foreign = client.get(f"/mentor-panel/bastion/clips/{clip_id}/playback")
        assert foreign.status_code in (403, 404)
        assert client.get(f"/mentor-panel/bastion/clips/{clip_id}/media").status_code in (403, 404)


async def _jwt_stub(token):
    return {"sub": "x", "judge_id": token}


def test_reczny_kod_z_myslnikiem_i_aasa(env, monkeypatch):
    from app.event_links import apple_app_site_association

    with build(env, monkeypatch) as client:
        start = client.post(f"{D}/pair/start", headers=UA).json()
        code, short = start["code"], start["short_code"]
        assert short == f"{code[:4]}-{code[4:]}" and short.replace("-", "") == code
        for variant in (short, short.lower(), f"{code[:4]} {code[4:]}".lower(), code.lower()):
            assert client.get(f"{D}/pair/{variant}/preview", headers=jwt(A)).status_code == 200, variant
            poll = client.get(f"{D}/pair/{variant}", params={"poll_token": start["poll_token"], "wait": 0})
            assert poll.json() == {"status": "waiting"}
        assert client.post(f"{D}/pair/{short.lower()}/approve", headers=jwt(A)).json()["ok"] is True
        done = client.get(f"{D}/pair/{short}", params={"poll_token": start["poll_token"], "wait": 0}).json()
        assert done["status"] == "approved" and done["me"]["judge_id"] == A
    for detail in apple_app_site_association("TEAM")["applinks"]["details"]:
        assert "/bastion/z/*" in detail["paths"] and {"/": "/bastion/z/*"} .items() <= next(c for c in detail["components"] if c["/"] == "/bastion/z/*").items()
