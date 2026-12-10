"""Włączanie ProEla przy meczu (`/match/proel`) wobec wolnego ZPRP.

3-6.12.2026 ~370 włączeń padło na `ReadTimeout` listy meczów sędziego
(domyślne 5 s httpx). Testy pilnują: najpierw lekki klik, lista tylko po
odmowie, czkawka ZPRP jest ponawiana w tle, a kolejna próba telefonu
dołącza do tego samego zadania.
"""
import asyncio
import base64
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import HTTPException

from app import proel_token as pt

BASE = "https://zprp.test"
MATCH = "207481"
JUDGE = "465"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)


def _enc(text: str) -> str:
    return base64.b64encode(_KEY.public_key().encrypt(text.encode(), padding.PKCS1v15())).decode()


def _req(wait=None, enabled=True, user="jan"):
    return pt.ProelTokenRequest(
        username=_enc(user), password=_enc("haslo"), judge_id=_enc(JUDGE),
        match_id=MATCH, enabled=enabled, wait_seconds=wait,
    )


SETTINGS = SimpleNamespace(ZPRP_BASE_URL=BASE)
KEYS = (_KEY, None)


def _cell(enabled: bool, token: str = "AB12CD", match=MATCH) -> str:
    checked = " checked" if enabled else ""
    return (
        f'<tr><td><a href="#">{match}</a> <input type="checkbox" name="ProEl" value="1"{checked} '
        f"onclick=\"zapiszProtok3({match},'ProEl',this.value,this.checked)\"> "
        f'<span id="token_proel_{match}">ProEl: {token if enabled else ""}</span></td></tr>'
    )


class FakeZprp:
    """Scenariusz: kolejki odpowiedzi na klik i listę; wyjątek = czkawka."""

    def __init__(self, click=None, lists=None, seasons=None):
        self.click = list(click or ["OK|AB12CD"])
        self.lists = list(lists or [])
        self.seasons = dict(seasons or {})
        self.calls = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path + ("?" + request.url.query.decode() if request.url.query else ""))
        if path == "/login.php":
            return httpx.Response(302, headers={"location": f"{BASE}/index.php?"},
                                  request=request)
        if path == "/index.php" and b"statystyki" not in request.url.query:
            return httpx.Response(200, text="<html>start</html>",
                                  headers={"set-cookie": "PHPSESSID=x"})
        if path == "/zawody_zapisz3.php":
            nxt = self.click.pop(0) if len(self.click) > 1 else self.click[0]
            if isinstance(nxt, Exception):
                raise nxt
            return httpx.Response(200, text=nxt)
        if path == "/index.php":
            season = request.url.params.get("Filtr_sezon")
            if season:
                return httpx.Response(200, text=self.seasons.get(season, "<table></table>"))
            nxt = self.lists.pop(0) if len(self.lists) > 1 else self.lists[0]
            if isinstance(nxt, Exception):
                raise nxt
            return httpx.Response(200, text=nxt)
        return httpx.Response(404)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    pt._jobs.clear()
    pt._sessions.clear()

    real_sleep = asyncio.sleep

    async def no_sleep(_s):
        await real_sleep(0)

    monkeypatch.setattr(pt.asyncio, "sleep", no_sleep)
    yield
    pt._jobs.clear()


def _use(monkeypatch, fake: FakeZprp):
    monkeypatch.setattr(
        pt, "_client",
        lambda settings: httpx.AsyncClient(base_url=BASE, follow_redirects=True,
                                           transport=httpx.MockTransport(fake.handler)),
    )


async def _call(req):
    return await pt.set_match_proel(req, settings=SETTINGS, keys=KEYS)


async def test_click_ok_skips_heavy_list(monkeypatch):
    fake = FakeZprp(click=["OK|ZX9"])
    _use(monkeypatch, fake)
    out = await _call(_req())
    assert out == {"success": True, "enabled": True, "token": "ZX9", "changed": True}
    assert not any("statystyki" in c for c in fake.calls)


async def test_error_on_already_enabled_returns_token_from_list(monkeypatch):
    fake = FakeZprp(click=["ERROR"], lists=[_cell(True, "QW77")])
    _use(monkeypatch, fake)
    out = await _call(_req())
    assert out == {"success": True, "enabled": True, "token": "QW77", "changed": False}


async def test_list_timeout_is_retried_until_success(monkeypatch):
    fake = FakeZprp(
        click=["ERROR"],
        lists=[httpx.ReadTimeout("wolno"), httpx.ReadTimeout("wolno"), _cell(True, "OK11")],
    )
    _use(monkeypatch, fake)
    out = await _call(_req(wait=30))
    assert out["token"] == "OK11"


async def test_click_timeout_is_retried(monkeypatch):
    fake = FakeZprp(click=[httpx.ConnectTimeout("x"), "OK|T1"])
    _use(monkeypatch, fake)
    assert (await _call(_req(wait=30)))["token"] == "T1"


async def test_not_on_list_is_terminal_404_without_retries(monkeypatch):
    fake = FakeZprp(click=["ERROR"], lists=[_cell(True, match="1")])
    _use(monkeypatch, fake)
    with pytest.raises(HTTPException) as e:
        await _call(_req(wait=30))
    assert e.value.status_code == 404
    assert e.value.detail["code"] == "NOT_ON_LIST"
    assert sum(c == "/login.php" for c in fake.calls) == 1


async def test_older_season_is_scanned(monkeypatch):
    default = '<select name="Filtr_sezon"><option value="194">2025/26</option></select>'
    fake = FakeZprp(click=["ERROR"], lists=[default], seasons={"194": _cell(True, "OLD1")})
    _use(monkeypatch, fake)
    assert (await _call(_req()))["token"] == "OLD1"


async def test_repeated_refusal_ends_with_502(monkeypatch):
    fake = FakeZprp(click=["ERROR"], lists=[_cell(False)])
    _use(monkeypatch, fake)
    with pytest.raises(HTTPException) as e:
        await _call(_req(wait=30))
    assert e.value.status_code == 502
    assert e.value.detail["code"] == "ZPRP_REFUSED"


async def test_slow_job_answers_pending_and_next_request_joins_it(monkeypatch):
    gate = asyncio.Event()
    started = []
    real = pt._attempt

    async def slow_attempt(*a, **kw):
        started.append(1)
        await gate.wait()
        return await real(*a, **kw)

    monkeypatch.setattr(pt, "_attempt", slow_attempt)
    _use(monkeypatch, FakeZprp(click=["OK|LATE"]))

    with pytest.raises(HTTPException) as e:
        await _call(_req(wait=1))
    assert e.value.status_code == 503
    assert e.value.detail["code"] == "PROEL_ENABLE_PENDING"

    second = asyncio.create_task(_call(_req(wait=30)))
    for _ in range(3):
        await asyncio.sleep(0)
    gate.set()
    out = await second
    assert out["token"] == "LATE"
    assert len(started) == 1  # druga próba dołączyła, nie zaczęła od nowa


async def test_other_account_does_not_join_job(monkeypatch):
    fake = FakeZprp(click=["OK|A"])
    _use(monkeypatch, fake)
    await _call(_req(user="jan"))
    await _call(_req(user="ola"))
    assert sum(c == "/login.php" for c in fake.calls) == 2


async def test_zprp_down_ends_with_504_code(monkeypatch):
    fake = FakeZprp(click=[httpx.ConnectTimeout("x")])
    _use(monkeypatch, fake)
    monkeypatch.setattr(pt, "JOB_DEADLINE_S", 0.05)
    with pytest.raises(HTTPException) as e:
        await _call(_req(wait=30))
    assert e.value.status_code == 504
    assert e.value.detail["code"] == "ZPRP_UNREACHABLE"


async def test_bad_password_is_terminal_401(monkeypatch):
    class BadLogin(FakeZprp):
        def handler(self, request):
            if request.url.path == "/login.php":
                self.calls.append("/login.php")
                return httpx.Response(200, text="zle haslo")
            return super().handler(request)

    fake = BadLogin()
    _use(monkeypatch, fake)
    with pytest.raises(HTTPException) as e:
        await _call(_req(wait=30))
    assert e.value.status_code == 401
    assert e.value.detail["code"] == "ZPRP_LOGIN"
    assert fake.calls.count("/login.php") == 1


async def test_second_switch_reuses_session_without_login(monkeypatch):
    fake = FakeZprp(click=["OK|S1", "OK|"])
    _use(monkeypatch, fake)
    assert (await _call(_req()))["token"] == "S1"
    logins = sum(1 for c in fake.calls if c.startswith("/login.php"))
    out = await _call(_req(enabled=False))
    assert out["enabled"] is False
    assert sum(1 for c in fake.calls if c.startswith("/login.php")) == logins


async def test_stale_session_falls_back_to_fresh_login(monkeypatch):
    fake = FakeZprp(click=["ERROR", "OK|F2"])
    _use(monkeypatch, fake)
    pt._sessions[pt._session_key("jan", "haslo")] = ({"PHPSESSID": "stary"}, pt.time.monotonic())
    out = await _call(_req())
    assert out["token"] == "F2"
    assert any(c.startswith("/login.php") for c in fake.calls)
    # Wygasła sesja nie zajrzała do listy meczów.
    assert not any("statystyki" in c for c in fake.calls)


async def test_expired_session_is_not_used(monkeypatch):
    fake = FakeZprp(click=["OK|E3"])
    _use(monkeypatch, fake)
    key = pt._session_key("jan", "haslo")
    pt._sessions[key] = ({"PHPSESSID": "stary"}, pt.time.monotonic() - pt.SESSION_TTL_S - 1)
    assert (await _call(_req()))["token"] == "E3"
    assert fake.calls[0].startswith("/login.php")
