"""Certyfikaty kursu: reguły, wejście z linku, konflikt zapisu, limity malowania."""
import io
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import course_cert_rules as R
from app.client_key_rules import is_open_path
from tests.conftest import requires_db

SCENE = {"v": 1, "elements": [{"id": "a", "type": "text", "text": "Zażółć"}]}


def test_scene_only_own_images():
    ok = "/static/course-cert/0b0f7a52-1111-4222-8333-444455556666.jpg"
    assert R.clean_scene({"elements": [{"src": ok}, {"src": "/certyfikat/a/tla/luk.jpg"}, {"src": ""}, {"src": "herb"}]})
    for bad in ("https://zle.pl/a.png", "//zle.pl/a.png", "/static/../x.png", "/certyfikat/a/../../x", 5):
        with pytest.raises(R.Invalid):
            R.clean_scene({"elements": [{"src": bad}]})


def test_scene_shape_and_size():
    for bad in (None, [], {"elements": 1}, {}):
        with pytest.raises(R.Invalid):
            R.clean_scene(bad)
    with pytest.raises(R.Invalid):
        R.clean_scene({"elements": ["x" * R.MAX_SCENE_BYTES]})
    assert "Zażółć" in R.clean_scene(SCENE)


def test_thumb_only_small_jpeg():
    assert R.clean_thumb("data:image/jpeg;base64,AAAA")
    assert R.clean_thumb("data:image/svg+xml;base64,AAAA") is None
    assert R.clean_thumb("data:image/jpeg;base64," + "A" * R.MAX_THUMB_BYTES) is None


def test_link_life():
    now = datetime.now(timezone.utc)
    assert R.link_alive({"expires_at": now + timedelta(hours=1), "revoked": False})
    assert not R.link_alive({"expires_at": now + timedelta(hours=1), "revoked": True})
    assert not R.link_alive({"expires_at": now - timedelta(seconds=1), "revoked": False})
    assert R.token_hash("a") != R.token_hash("b") and len(R.new_token()) >= 32


@pytest.mark.parametrize("raw,expected", [
    ("KOWALSKI Jan", ("Jan", "Kowalski")),
    ("NOWAK-ŻAK Anna Maria", ("Anna Maria", "Nowak-Żak")),
    ("Jan KOWALSKI", ("Jan", "Kowalski")),
    ("Kowalski Jan", ("Jan", "Kowalski")),
    ("KOWALSKI JAN", ("Jan", "Kowalski")),
    ("Adam Gawor", ("Adam", "Gawor")),
    ("ADAM GAWOR", ("Adam", "Gawor")),
    ("Anna Maria Kowalska", ("Anna Maria", "Kowalska")),
    ("ADAM Gawor", ("Adam", "Gawor")),
    ("MAREK Adam", ("Adam", "Marek")),
    ("Marek Adam", ("Adam", "Marek")),
    ("", ("", "")),
])
def test_split_name(raw, expected):
    assert R.split_name(raw) == expected


def test_paint_request_is_cleaned():
    req = R.clean_paint({"prompt": "  góry   zimą ", "shape": "x", "style": "x", "space": "x", "colors": ["#eeb90a", "red", 1]})
    assert req["shape"] == "landscape" and req["colors"] == ["#EEB90A"] and req["prompt"] == "góry zimą"
    text = R.paint_prompt(req)
    assert "góry zimą" in text and R.NO_TEXT in text
    assert R.image_request("gpt-image-1", "p", "portrait", "high")["size"] == "1024x1536"


def test_open_paths():
    assert is_open_path("/certyfikat") and is_open_path("/certyfikat/a/app.js") and is_open_path("/course-cert/boot")
    assert not is_open_path("/certyfikaty") and not is_open_path("/young_referees/")


def _png(size=(400, 200), mode="RGB"):
    from PIL import Image

    out = io.BytesIO()
    Image.new(mode, size, (200, 180, 120, 90)[: len(mode)]).save(out, "PNG")
    return out.getvalue()


@pytest.fixture
async def base():
    """Własne połączenie na test: każdy test ma swoją pętlę, a pula jest do niej przypięta."""
    from app.db import database

    await database.connect()
    try:
        yield database
    finally:
        await database.disconnect()


@pytest.fixture
async def api(base, monkeypatch, tmp_path):
    from fastapi import FastAPI

    from app import course_cert as C
    from app.deps import get_optional_jwt_payload

    async def wipe():
        for table in (C.P, C.A, C.L, C.J):
            await base.execute(table.delete().where(table.c.province.in_(["SLASKIE", "OPOLSKIE"])))

    async def guard(payload, *, province, kind, action):
        from fastapi import HTTPException

        if payload.get("province") != province:
            raise HTTPException(403, "nie")

    monkeypatch.setattr(C, "ensure_province_write", guard)
    monkeypatch.setattr(C, "_assets_dir", lambda: tmp_path)
    who = {"payload": {"sub": "1", "province": "ŚLĄSKIE"}}
    app = FastAPI()
    app.include_router(C.router)
    app.dependency_overrides[get_optional_jwt_payload] = lambda: who["payload"]
    await wipe()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        client.who = who
        client.C = C
        yield client
    await wipe()


Q = {"province": "ŚLĄSKIE"}


@requires_db
async def test_projects_flow_and_conflict(api):
    made = (await api.post("/course-cert/projects", params=Q, json={"name": " Kurs  2027 ", "season": "2027", "scene": SCENE})).json()
    assert made["name"] == "Kurs 2027" and made["scene"] == SCENE and made["rev"] == 1
    pid = made["id"]
    ok = await api.put(f"/course-cert/projects/{pid}", params=Q, json={"rev": 1, "name": "A"})
    assert ok.json()["rev"] == 2
    assert (await api.put(f"/course-cert/projects/{pid}", params=Q, json={"rev": 1, "name": "B"})).status_code == 409
    tpl = (await api.post("/course-cert/projects", params=Q, json={"kind": "template", "copy_of": pid, "name": "Szablon"})).json()
    assert tpl["kind"] == "template" and tpl["scene"] == SCENE and tpl["season"] == "2027"
    assert len((await api.get("/course-cert/projects", params=Q)).json()["projects"]) == 2
    await api.delete(f"/course-cert/projects/{pid}", params=Q)
    assert (await api.get(f"/course-cert/projects/{pid}", params=Q)).status_code == 404
    await api.post(f"/course-cert/projects/{pid}/restore", params=Q)
    assert (await api.get(f"/course-cert/projects/{pid}", params=Q)).status_code == 200


@requires_db
async def test_rights(api):
    assert (await api.get("/course-cert/projects", params={"province": "OPOLSKIE"})).status_code == 403
    assert (await api.get("/course-cert/projects")).status_code == 400
    api.who["payload"] = None
    assert (await api.get("/course-cert/projects", params=Q)).status_code == 401
    assert (await api.get("/course-cert/boot", headers={"X-Cert-Link": "zly"})).status_code == 401


@requires_db
async def test_link_opens_only_its_province_and_can_be_revoked(api):
    pid = (await api.post("/course-cert/projects", params=Q, json={"scene": SCENE})).json()["id"]
    link = (await api.post("/course-cert/links", params=Q, json={"project_id": pid})).json()
    api.who["payload"] = None
    head = {"X-Cert-Link": link["path"].split("#")[1]}
    # Okręg z adresu nie ma znaczenia - liczy się ten z linku.
    boot = (await api.get("/course-cert/boot", params={"province": "OPOLSKIE"}, headers=head)).json()
    assert boot["province"]["key"] == "SLASKIE" and boot["project_id"] == pid and len(boot["projects"]) == 1
    # Link nie rodzi kolejnych linków.
    assert (await api.post("/course-cert/links", headers=head, json={})).status_code == 403
    assert (await api.get("/course-cert/links", headers=head)).status_code == 403
    api.who["payload"] = {"sub": "1", "province": "ŚLĄSKIE"}
    assert len((await api.get("/course-cert/links", params=Q)).json()["links"]) == 1
    await api.delete("/course-cert/links/all", params=Q)
    api.who["payload"] = None
    assert (await api.get("/course-cert/boot", headers=head)).status_code == 401


@requires_db
async def test_upload(api):
    good = await api.post("/course-cert/assets", params={**Q, "kind": "signature", "name": " Jan  Testowy "}, content=_png(mode="RGBA"))
    assert good.json()["prompt"] == "Jan Testowy"
    assert good.json()["url"].endswith(".png") and good.json()["width"] == 400
    assert R._OWN_IMAGE.match(good.json()["url"])
    assert (await api.post("/course-cert/assets", params=Q, content=b"nie obraz")).status_code == 400


@requires_db
async def test_paint_limits_and_result(api, monkeypatch):
    import asyncio

    from app import course_cert_ai as AI

    monkeypatch.setenv("OPENAI_API_KEY", "x")
    monkeypatch.setenv("COURSE_CERT_AI_DAILY", "2")
    results = [_png(), AI.PaintError("awaria"), _png(), _png()]

    async def fake(prompt, shape, base=None):
        out = results.pop(0)
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(AI, "paint_image", fake)

    async def go():
        resp = await api.post("/course-cert/paint", params=Q, json={"prompt": "x"})
        if resp.status_code != 200:
            return resp.status_code
        for task in list(api.C._tasks):
            await asyncio.wait_for(task, 10)
        return (await api.get(f"/course-cert/jobs/{resp.json()['id']}", params=Q)).json()

    first = await go()
    assert first["status"] == "done" and first["asset"]["source"] == "ai"
    failed = await go()  # awaria nie zjada limitu
    assert failed["status"] == "failed" and failed["error"] == "awaria"
    assert (await go())["status"] == "done"
    assert await go() == 429


async def test_page_served():
    from fastapi import FastAPI

    from app.course_cert import router

    app = FastAPI()
    app.include_router(router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        page = await client.get("/certyfikat")
        assert page.status_code == 200 and "__V__" not in page.text
        assert (await client.get("/certyfikat/herb/slaskie.png")).status_code == 200
        assert (await client.get("/certyfikat/a/..%2f..%2fdb.py")).status_code == 404
        assert (await client.get("/certyfikat/a/okregi/nie.png")).status_code == 404


def _layout_body():
    return {
        "page": {"w": 297, "h": 210}, "image": "", "wish": " większe\n nazwisko ",
        "elements": [{"id": "a1", "type": "text", "name": "Tytuł", "text": "Certyfikat", "x": 10, "y": 20, "w": 200, "h": 30, "size": 60, "align": "center"},
                     {"id": "b2", "type": "sign", "name": "Podpis", "x": 10, "y": 150, "w": 60, "h": 26, "size": 9, "locked": True}],
    }


def test_layout_request_and_answer_are_cleaned():
    from app import course_cert_layout as Y

    req = Y.clean_request(_layout_body())
    assert req["wish"] == "większe nazwisko" and [e["key"] for e in req["elements"]] == ["e1", "e2"]
    assert '"a1"' not in Y.user_text(req)
    out = Y.clean_answer({"name": "Oddech", "why": "Więcej miejsca", "moves": [
        {"id": "e1", "x": 1, "y": 9999, "w": 100, "h": 10, "size": 50, "align": "left", "turn": "none"},
        {"id": "e2", "x": 1, "y": 1, "w": 1, "h": 1, "size": 1, "align": "left", "turn": "up"},
        {"id": "nie ma", "x": 1, "y": 1, "w": 1, "h": 1, "size": 1, "align": "left", "turn": "none"}]}, req)
    assert list(out["moves"]) == ["a1"] and out["moves"]["a1"]["y"] == 210 and "rot" not in out["moves"]["a1"]
    assert Y.clean_answer({"name": "Pusty", "why": "", "moves": []}, req) == {} == Y.clean_answer(None, req)
    up = Y.clean_answer({"moves": [{"id": "e1", "x": -80, "y": 90, "w": 999, "size": 90, "align": "left", "turn": "up"}]}, req)["moves"]["a1"]
    assert up["rot"] == -90 and up["x"] == -80 and up["w"] == 210
    busy = Y.clean_request({**_layout_body(), "busy": ["012345", "zły wiersz", 7], "round": 1})
    assert busy["busy"] == ["012345"] and "012345" in Y.user_text(busy)
    assert not set(Y.directions(0)) & set(Y.directions(1)) and Y.directions(2) == Y.directions(0)
    with pytest.raises(R.Invalid):
        Y.clean_request({"page": {"w": 297, "h": 210}, "elements": []})


def test_layout_model_call(monkeypatch):
    import asyncio
    import json
    from types import SimpleNamespace as N

    from app import course_cert_layout as Y

    seen, asked = {}, []

    async def create(**kw):
        seen.update(kw)
        answer = {"name": "A", "why": "b", "moves": [{"id": "e1", "x": 5, "y": 5, "w": 90, "h": 9, "size": 40, "align": "center", "turn": "none"}]}
        asked.append(kw["messages"][0]["content"][-1]["text"])
        if len(asked) == 2:
            return N(stop_reason="refusal", content=[])
        return N(stop_reason="end_turn", content=[N(type="thinking", thinking=""), N(type="text", text=json.dumps(answer))])

    client = N(beta=N(messages=N(create=create)))
    out = asyncio.run(Y.suggest(Y.clean_request(_layout_body()), client=client))
    # Trzy kierunki naraz; odmowa jednego nie zabiera pozostałych.
    assert len(out) == 2 and len(set(asked)) == 3
    assert out[0]["moves"]["a1"]["size"] == 40 and seen["output_config"]["format"]["type"] == "json_schema"

    async def refuse(**kw):
        return N(stop_reason="refusal", content=[])

    with pytest.raises(Y.LayoutError):
        asyncio.run(Y.suggest(Y.clean_request(_layout_body()), client=N(beta=N(messages=N(create=refuse)))))


def test_layout_spare_model_over_http():
    """Prawdziwe SDK, podstawiona sieć: kształt zapytania i przejście na zapasowy model."""
    import asyncio
    import json

    import anthropic
    import httpx2 as httpx

    from app import course_cert_layout as Y

    asked = []

    def answer(request):
        body = json.loads(request.content)
        asked.append(body["model"])
        assert body["fallbacks"] == "default" and body["output_config"]["effort"] == "medium"
        if body["model"] == Y.MODEL:
            return httpx.Response(404, json={"type": "error", "error": {"type": "not_found_error", "message": "model"}})
        text = json.dumps({"name": "A", "why": "b", "moves": [{"id": "e1", "x": 5, "y": 5, "w": 90, "h": 9, "size": 40, "align": "center", "turn": "none"}]})
        return httpx.Response(200, json={
            "id": "m", "type": "message", "role": "assistant", "model": body["model"], "stop_reason": "end_turn", "stop_sequence": None,
            "content": [{"type": "text", "text": text}], "usage": {"input_tokens": 1, "output_tokens": 1}})

    async def go():
        async with anthropic.AsyncAnthropic(api_key="x", http_client=httpx.AsyncClient(transport=httpx.MockTransport(answer))) as client:
            return await Y.suggest(Y.clean_request(_layout_body()), client=client)

    assert asyncio.run(go())[0]["moves"]["a1"]["size"] == 40
    assert sorted(asked) == sorted([Y.MODEL, Y.SPARE] * 3)


def test_speech_hallucinations_are_dropped():
    assert R.clean_speech("Napisy stworzone przez społeczność Amara.org") == ""
    assert R.clean_speech(" Dziękuję za oglądanie. ") == ""
    assert R.clean_speech("zimowe góry  o świcie") == "zimowe góry o świcie"
