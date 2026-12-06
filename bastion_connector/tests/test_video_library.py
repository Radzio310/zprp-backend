"""Wideoteka portalu (video_library): walidacja parametrow, klatki, embed, mapowanie bledow, blokada zapisow."""
import asyncio
import base64
import json
import os

import pytest

from connector import video_library as vl
from connector.config import Settings
from connector.service import ConnectorError, Service

PORTAL = "portal.handball-bastion.pl"


def key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


def test_list_params_todo_ignores_solved_filters():
    p = vl.list_params("todo", 3, " LCM ", True, ["correct"], ["PENALTY"], ["PRO2028"])
    assert p == [("tab", "todo"), ("season_id", "3"), ("q", "LCM"), ("favourite", "true")]


def test_list_params_solved_multi_and_validation():
    p = vl.list_params("solved", None, "", False, ["correct", "own"], ["PENALTY", "VR"], ["BEGINNER"])
    assert ("quiz", "correct") in p and ("quiz", "own") in p and ("video_tags", "VR") in p
    assert ("educational_level", "BEGINNER") in p
    for bad in (dict(tab="all"), dict(q="x" * 81), dict(q="a\nb"), dict(quiz=["maybe"]), dict(video_tags=["x y"]),
                dict(season_id=0)):
        args = dict(tab="solved", season_id=None, q="", favourite=False, quiz=[], video_tags=[], educational_level=[])
        args.update(bad)
        with pytest.raises(vl.VlError):
            vl.list_params(**args)


def test_answer_body_validation():
    assert vl.answer_body(5, [1, 3]) == {"clip_id": 5, "selected": [1, 3]}
    for clip, sel in ((0, [1]), (5, []), (5, [1, 1]), (5, list(range(1, 30))), (5, [0])):
        with pytest.raises(vl.VlError):
            vl.answer_body(clip, sel)


def test_frame_path_rules():
    assert vl.frame_path("/media/frames/1.jpg", PORTAL) == "/media/frames/1.jpg"
    assert vl.frame_path(f"https://{PORTAL}/api/vl/frame?id=2", PORTAL) == "/api/vl/frame?id=2"
    for bad in ("//evil.com/x.jpg", "https://evil.com/x.jpg", f"http://{PORTAL}/x.jpg", "/auth/logout",
                "/api/impersonate/exit", "/a/../auth/logout", f"https://u:p@{PORTAL}/x", "", "/x y.jpg",
                "/api/video-library/answer"):
        assert vl.frame_path(bad, PORTAL) is None, bad


def test_sanitize_clip_embed_and_frames():
    body = {"clip_id": 1, "video": {"embed_url": "https://evil.example/embed/1"},
            "reveal": {"frames": [{"src": "/f/1.jpg", "ms": 1000}, {"src": "https://cdn.example/2.jpg", "ms": 2}]}}
    out = vl.sanitize_clip(body, ["mediadelivery.net"], PORTAL)
    assert out["video"]["embed_url"] is None and out["video"]["embed_host_rejected"] == "evil.example"
    assert [f["portal_path"] for f in out["reveal"]["frames"]] == ["/f/1.jpg", None]
    ok = vl.sanitize_clip({"video": {"embed_url": "https://iframe.mediadelivery.net/embed/1/2"}}, ["mediadelivery.net"], PORTAL)
    assert ok["video"]["embed_url"].startswith("https://iframe.mediadelivery.net/")
    assert body["video"]["embed_url"] == "https://evil.example/embed/1"  # oryginal nietkniety


def test_classify():
    assert vl.classify(200, {}) == "OK"
    assert vl.classify(200, []) == "BASTION_BAD_RESPONSE"
    assert [vl.classify(s, None) for s in (401, 403, 404, 409, 422, 429, 500)] == [
        "BASTION_AUTH_REQUIRED", "BASTION_RESOURCE_FORBIDDEN", "VL_NOT_FOUND", "VL_ALREADY_ANSWERED", "VL_INVALID",
        "BASTION_RATE_LIMITED", "BASTION_UNAVAILABLE"]


class _Resp:
    def __init__(self, status, body):
        self.status, self._body = status, body

    async def json(self):
        if self._body is None:
            raise ValueError
        return self._body


class _Req:
    def __init__(self, status, body):
        self.calls, self.status, self.body = [], status, body

    async def get(self, url, **kw):
        self.calls.append(("GET", url, kw))
        return _Resp(self.status, self.body)

    async def post(self, url, **kw):
        self.calls.append(("POST", url, kw))
        return _Resp(self.status, self.body)

    async def storage_state(self):
        return {"cookies": [], "origins": []}

    async def dispose(self):
        pass


def test_call_get_encodes_multi_params_and_post_sends_json():
    req = _Req(200, {"items": []})
    code, http, body = asyncio.run(vl.call(req, "GET", "https://p/api/video-library", [("tab", "solved"), ("quiz", "a"), ("quiz", "b")]))
    assert code == "OK" and req.calls[0][1] == "https://p/api/video-library?tab=solved&quiz=a&quiz=b"
    asyncio.run(vl.call(req, "POST", "https://p/api/video-library/answer", body={"clip_id": 1, "selected": [2]}))
    assert req.calls[1][2]["data"] == {"clip_id": 1, "selected": [2]}
    assert asyncio.run(vl.call(_Req(409, {"detail": "x"}), "POST", "u", body={}))[0] == "VL_ALREADY_ANSWERED"


def _svc(tmp_path, req) -> Service:
    s = Service(Settings(secrets_key=key(), data_dir=str(tmp_path)))
    s.store.save("default", {"cookies": [], "origins": []}, {"generation": 1})

    class _PW:
        class request:  # noqa: N801
            @staticmethod
            async def new_context(storage_state):
                return req

    s._pw = _PW()
    return s


def test_service_list_and_clip(tmp_path):
    req = _Req(200, {"counts": {"todo": 2}, "items": [{"clip_id": 7}],
                     "video": {"embed_url": "https://iframe.mediadelivery.net/embed/1/2"}})
    s = _svc(tmp_path, req)
    out = asyncio.run(s.vl_list("default", None, [("tab", "todo")]))
    assert out["items"] == [{"clip_id": 7}] and out["connection"] == "default"
    clip = asyncio.run(s.vl_clip("default", None, 7))
    assert clip["video"]["embed_url"].startswith("https://iframe.mediadelivery.net/")
    assert req.calls[-1][1].endswith("/api/video-library/clip?clip_id=7")


def test_service_errors_map_to_connector_errors(tmp_path):
    s = _svc(tmp_path, _Req(404, None))
    with pytest.raises(ConnectorError) as e:
        asyncio.run(s.vl_clip("default", None, 9))
    assert (e.value.code, e.value.status) == ("VL_NOT_FOUND", 404)
    s2 = _svc(tmp_path, _Req(401, None))
    with pytest.raises(ConnectorError) as e:
        asyncio.run(s2.vl_list("default", None, [("tab", "todo")]))
    assert (e.value.code, e.value.status) == ("BASTION_AUTH_REQUIRED", 409)


def test_service_not_connected(tmp_path):
    s = Service(Settings(secrets_key=key(), data_dir=str(tmp_path)))
    with pytest.raises(ConnectorError) as e:
        asyncio.run(s.vl_list("personal", "j1", [("tab", "todo")]))
    assert e.value.code == "BASTION_NOT_CONNECTED"


def test_writes_disabled_by_default(monkeypatch):
    monkeypatch.delenv("BASTION_VL_WRITES", raising=False)
    assert Settings.from_env().vl_writes is False
    monkeypatch.setenv("BASTION_VL_WRITES", "true")
    assert Settings.from_env().vl_writes is True


def test_app_routes_gate_writes(monkeypatch, tmp_path):
    tok = "t" * 40
    monkeypatch.setenv("BASTION_CONNECTOR_TOKEN", tok)
    monkeypatch.setenv("BASTION_TICKET_SECRET", "s" * 40)
    monkeypatch.delenv("BASTION_VL_WRITES", raising=False)
    import importlib

    from connector import app as appmod
    appmod = importlib.reload(appmod)
    from fastapi.testclient import TestClient
    c = TestClient(appmod.app)  # bez lifespan: svc nie startuje (brak Chromium w testach)
    h = {"Authorization": f"Bearer {tok}"}
    r = c.post("/video-library/answer", json={"scope": "default", "clip_id": 1, "selected": [1]}, headers=h)
    assert r.status_code == 403 and r.json()["error"] == "VL_WRITES_DISABLED"
    r = c.post("/video-library/favourite", json={"scope": "default", "clip_id": 1, "favourite": True}, headers=h)
    assert r.status_code == 403
    assert c.get("/video-library?scope=default", headers={}).status_code == 401
    r = c.get("/video-library?scope=default&tab=all", headers=h)
    assert r.status_code == 400 and r.json()["error"] == "BAD_QUERY"
    assert json.loads(r.text)  # koperta bledu jako JSON
