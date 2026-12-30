import asyncio
import time

import pytest

from app import loop_lag


@pytest.mark.asyncio
async def test_monitor_catches_blocking_task_with_stack():
    loop_lag._spikes.clear()
    loop_lag.start()
    await asyncio.sleep(0.3)

    async def blocker():
        time.sleep(0.6)  # celowa blokada pętli

    await asyncio.create_task(blocker(), name="test-blocker")
    await asyncio.sleep(0.3)
    rep = loop_lag.report()
    loop_lag.stop()
    assert rep["spikes"], rep
    spike = rep["spikes"][0]
    assert spike["lag_ms"] >= 400
    assert "blocker" in spike["task"]
    assert any("blocker" in f for f in spike["stack"])


def test_busy_after_request():
    loop_lag._state["recent_lag_ms"] = 0.0
    loop_lag._state["last_request"] = time.monotonic()
    assert loop_lag.busy()
    loop_lag._state["last_request"] = 0.0
    assert not loop_lag.busy()


def test_route_times_use_route_template_only():
    from fastapi import APIRouter, FastAPI
    from fastapi.testclient import TestClient
    from starlette.middleware.base import BaseHTTPMiddleware

    app = FastAPI()
    router = APIRouter(prefix="/p")

    @router.get("/items/{item_id}")
    async def item(item_id: str):
        assert loop_lag.route_report()["inflight"] == 1
        return {"id": item_id}

    async def passthrough(request, call_next):
        return await call_next(request)

    app.include_router(router)
    app.add_middleware(loop_lag.RequestNoteMiddleware)
    app.add_middleware(BaseHTTPMiddleware, dispatch=passthrough)
    loop_lag._routes.clear()
    client = TestClient(app)
    for i in range(3):
        assert client.get(f"/p/items/secret-{i}").status_code == 200
    client.get("/nope/123")
    rep = loop_lag.route_report()
    names = {r["route"]: r for r in rep["top_by_total"]}
    assert names["GET /p/items/{item_id}"]["count"] == 3
    assert "GET (bez trasy)" in names and rep["inflight"] == 0
    assert not any("secret" in r["route"] or "123" in r["route"] for r in rep["top_by_total"])


def test_top_survives_half_written_episode():
    """Strażnik zdążył zapisać stos, ale jeszcze nie zadanie: monitor nie może się wywrócić."""
    import collections

    assert loop_lag._top(collections.Counter(), "?") == "?"
    assert loop_lag._top(collections.Counter({"a": 2, "b": 1}), "?") == "a"
