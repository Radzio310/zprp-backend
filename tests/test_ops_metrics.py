"""Metryki ruchu: histogram, klient, zrzut minuty, agregacja i middleware."""

import importlib
import sys
import types
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import httpx
import pytest
import sqlalchemy
from databases import Database
from fastapi import FastAPI

from app import ops_metrics_rules as R
from app.ops_metrics_tables import define_tables


def test_quantiles_and_buckets():
    hist = R.empty_hist()
    for ms in (3, 8, 20, 40, 90, 90, 90, 90, 90, 9000):
        hist[R.bucket_index(ms)] += 1
    assert R.quantile_ms(hist, 0.5) == 100.0
    assert R.quantile_ms(hist, 0.95, max_ms=9000) == 9000.0
    assert R.quantile_ms(R.empty_hist(), 0.5) is None


def test_classify_client():
    assert R.classify_client("/beach/x", {}) == "beach"
    assert R.classify_client("/a", {"origin": "https://www.bazapodreka.app"}) == "web"
    assert R.classify_client("/a", {"user-agent": "okhttp/4.9"}) == "baza"
    assert R.classify_client("/a", {"x-baza-key": "k"}) == "baza"
    assert R.classify_client("/a", {"user-agent": "curl/8"}) == "other"


def test_collector_drain_resets_and_caps_routes():
    c = R.Collector()
    assert c.drain() is None
    for i in range(R.MAX_ROUTES_PER_MINUTE + 5):
        c.record(f"GET /r{i}", 200 if i % 2 else 503, 12.0, "baza")
    c.record("GET /r0", 404, 300.0, "web")
    row = c.drain()
    assert row["requests"] == R.MAX_ROUTES_PER_MINUTE + 6
    assert row["s5xx"] + row["s4xx"] + row["s2xx"] == row["requests"]
    assert len(row["routes"]) == R.MAX_ROUTES_PER_MINUTE + 1
    assert R.OVERFLOW_ROUTE in row["routes"]
    assert c.drain() is None


def test_aggregate_buckets_and_routes():
    now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
    hist = R.empty_hist()
    hist[R.bucket_index(40)] = 4
    rows = [{"ts": now - timedelta(minutes=3), "requests": 4, "s4xx": 1, "s5xx": 1, "sum_ms": 160, "max_ms": 50,
             "hist_json": hist, "clients_json": {"baza": 3, "web": 1},
             "routes_json": {"GET /x": [4, 2, 160, 50, hist]}}]
    out = R.aggregate(rows, "24h", now)
    assert out["totals"]["requests"] == 4 and out["totals"]["errors_5xx"] == 1
    assert out["totals"]["p50_ms"] == 50.0
    assert sum(b["requests"] for b in out["buckets"]) == 4
    assert out["top_routes"][0] == {"route": "GET /x", "count": 4, "p95_ms": 50.0, "errors": 2}
    assert len(out["buckets"]) in (96, 97)


@pytest.fixture
def env(monkeypatch, tmp_path):
    metadata = sqlalchemy.MetaData()
    table = define_tables(metadata)
    url = f"sqlite:///{tmp_path / 'ops.db'}"
    metadata.create_all(sqlalchemy.create_engine(url))
    fake = types.ModuleType("app.db")
    fake.database = Database(url.replace("sqlite://", "sqlite+aiosqlite://"))
    fake.ops_metrics_minute = table
    fake.__getattr__ = lambda name: MagicMock()
    monkeypatch.setitem(sys.modules, "app.db", fake)
    sys.modules.pop("app.ops_metrics", None)
    module = importlib.import_module("app.ops_metrics")
    yield module, fake.database
    sys.modules.pop("app.ops_metrics", None)


async def test_middleware_flush_merge_and_read(env, monkeypatch):
    module, database = env
    monkeypatch.delenv("ADMIN_WRITE_STRICT", raising=False)
    app = FastAPI()
    app.add_middleware(module.OpsMetricsMiddleware)

    @app.get("/items/{item_id}")
    async def item(item_id: int):
        return {"id": item_id}

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    app.include_router(module.router)
    await database.connect()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            await client.get("/items/1", headers={"user-agent": "okhttp/4"})
            await client.get("/items/2")
            await client.get("/items/x")  # 422
            await client.get("/health")  # pomijany
            assert await module.flush_once() is True
            assert await module.flush_once() is False
            module.collector.record("GET /items/{item_id}", 200, 10.0, "web")
            assert await module.flush_once() is True  # ta sama minuta: scalenie, nie błąd
            resp = await client.get("/admin/ops/metrics?range=24h")
            assert (await client.get("/admin/ops/metrics?range=1y")).status_code == 422
        assert resp.status_code == 200
        body = resp.json()
        assert body["totals"]["requests"] == 4
        assert body["totals"]["errors_4xx"] == 1
        assert body["top_routes"][0]["route"] == "GET /items/{item_id}"
        assert set(body["domain"]) >= {"matches_saved", "push_sent", "logins"}
        assert body["domain"]["push_sent"] is None
        assert set(body["process"]) == {"uptime_s", "commit", "mem_mb"}
    finally:
        await database.disconnect()
