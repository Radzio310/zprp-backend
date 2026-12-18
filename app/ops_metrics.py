"""Metryki ruchu serwera dla strony /status i panelu admina.

* ``OpsMetricsMiddleware`` (czysty ASGI) podbija liczniki w pamięci: zero zapisów do bazy na żądanie.
* ``run_flush_loop`` raz na minutę zrzuca liczniki do ``ops_metrics_minute`` i kasuje wiersze starsze niż 35 dni.
  Serwer działa w jednej instancji, więc pętla jest jedna (przy restarcie ginie najwyżej bieżąca minuta;
  przy zamknięciu robimy ostatni zrzut).
* ``GET /admin/ops/metrics?range=24h|7d|30d`` - odczyt dla admina (ta sama bramka co lista błędów portalu).

Liczniki domenowe liczymy z istniejących tabel; czego nie da się wyliczyć uczciwie, zwracamy jako ``null``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import delete, func, insert, select, update

from app.ops_metrics_rules import (
    RANGES, RETENTION_DAYS, SKIP_PATHS, Collector, aggregate, classify_client, merge_hist, minute_floor,
)

log = logging.getLogger(__name__)

collector = Collector()
_started = time.time()
_flush_task: Optional[asyncio.Task] = None


def _route_template(scope: dict) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None) or getattr(route, "path_format", None)
    return f"{scope.get('method', '?')} {path}" if path else f"{scope.get('method', '?')} (bez trasy)"


class OpsMetricsMiddleware:
    """Czysty ASGI: status, czas, klient i szablon trasy. Pomiar nigdy nie psuje żądania."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path") in SKIP_PATHS or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return
        t0 = time.perf_counter()
        status = {"code": 500}

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status["code"] = int(message.get("status") or 500)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            try:
                headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
                           if k in (b"origin", b"referer", b"user-agent", b"x-baza-key", b"x-app-version")}
                collector.record(_route_template(scope), status["code"], (time.perf_counter() - t0) * 1000.0,
                                 classify_client(scope.get("path", ""), headers))
            except Exception:  # noqa: BLE001
                pass


# ─── Zrzut co minutę ────────────────────────────────────────────────────────

async def flush_once(now: Optional[datetime] = None) -> bool:
    """Zapisuje bieżące liczniki jako wiersz minuty (scala z istniejącym po restarcie w tej samej minucie)."""
    from app.db import database, ops_metrics_minute as T

    row = collector.drain()
    if row is None:
        return False
    ts = minute_floor(now or datetime.now(timezone.utc))
    values = {"requests": row["requests"], "s2xx": row["s2xx"], "s3xx": row["s3xx"], "s4xx": row["s4xx"],
              "s5xx": row["s5xx"], "sum_ms": row["sum_ms"], "max_ms": row["max_ms"], "hist_json": row["hist"],
              "clients_json": row["clients"], "routes_json": row["routes"]}
    existing = await database.fetch_one(select(T).where(T.c.ts == ts))
    if existing is None:
        await database.execute(insert(T).values(ts=ts, **values))
        return True
    old = dict(existing)
    values = {k: (values[k] + (old.get(k) or 0)) for k in ("requests", "s2xx", "s3xx", "s4xx", "s5xx", "sum_ms")} | {
        "max_ms": max(values["max_ms"], old.get("max_ms") or 0),
        "hist_json": merge_hist(list(values["hist_json"]), old.get("hist_json") or []),
        "clients_json": {c: values["clients_json"].get(c, 0) + (old.get("clients_json") or {}).get(c, 0)
                         for c in values["clients_json"]},
        "routes_json": _merge_routes(values["routes_json"], old.get("routes_json") or {}),
    }
    await database.execute(update(T).where(T.c.ts == ts).values(**values))
    return True


def _merge_routes(a: Dict[str, list], b: Dict[str, list]) -> Dict[str, list]:
    out = {k: list(v) for k, v in b.items()}
    for k, v in a.items():
        cur = out.get(k)
        if cur is None:
            out[k] = list(v)
            continue
        cur[0] += v[0]
        cur[1] += v[1]
        cur[2] += v[2]
        cur[3] = max(cur[3], v[3])
        cur[4] = merge_hist(list(cur[4]), v[4])
    return out


async def prune_old(now: Optional[datetime] = None) -> None:
    from app.db import database, ops_metrics_minute as T

    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=RETENTION_DAYS)
    await database.execute(delete(T).where(T.c.ts < cutoff))


async def run_flush_loop() -> None:
    """Jedna pętla na proces (jedna instancja serwera). Błąd zrzutu nie zatrzymuje pętli."""
    last_prune = 0.0
    while True:
        await asyncio.sleep(60 - (time.time() % 60) + 1)  # tuż po pełnej minucie
        try:
            await flush_once(datetime.now(timezone.utc) - timedelta(seconds=30))
            if time.time() - last_prune > 6 * 3600:
                last_prune = time.time()
                await prune_old()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            log.warning("[ops_metrics] zrzut minuty nieudany", exc_info=True)


def start() -> None:
    global _flush_task
    if _flush_task is None or _flush_task.done():
        _flush_task = asyncio.create_task(run_flush_loop(), name="ops-metrics-flush")


async def stop() -> None:
    if _flush_task is not None:
        _flush_task.cancel()
    try:
        await flush_once()
    except Exception:  # noqa: BLE001
        log.debug("[ops_metrics] ostatni zrzut nieudany", exc_info=True)


# ─── Odczyt ─────────────────────────────────────────────────────────────────

async def ops_read_guard(authorization: Optional[str] = Header(default=None)) -> None:
    """Jak odczyt listy błędów portalu: do `ADMIN_WRITE_STRICT` tylko ślad w logu, potem token admina."""
    from app import admin_guard as guard

    payload, reason = guard.decode_token(guard.bearer_token(authorization))
    allowed = False
    if payload is not None:
        allowed, reason = await guard._authorize(guard.TIER_ADMIN, "", None, payload)
    if allowed:
        return
    if guard.strict_mode():
        raise guard._refusal(guard.TIER_ADMIN, reason, None)
    log.warning("[ops_metrics] odczyt bez tokenu admina (okres przejściowy): %s", reason)


router = APIRouter(tags=["ops_metrics"])

#: zdarzenia dziennika meczu = udana wysyłka do ZPRP / nieudana
_SEND_OK = ("zprp.attachment_sent", "zprp.comment_sent", "zprp.extra_report_comment_sent", "zprp.full_data_sent",
            "zprp.officials_sent", "zprp.players_sent", "zprp.summary_sent")
_SEND_FAIL = ("zprp.send_failed",)


async def _count(build) -> Optional[int]:
    from app.db import database

    try:
        value = await database.fetch_val(build())
        return int(value or 0)
    except Exception:  # noqa: BLE001 - brak tabeli/kolumny = null, nie 500
        log.debug("[ops_metrics] licznik domenowy niedostępny", exc_info=True)
        return None


async def domain_counters(since: datetime) -> Dict[str, Optional[int]]:
    from app import db

    def q(table_name, col_name, *event_filter):
        def build():
            t = getattr(db, table_name)
            extra = []
            if event_filter:
                extra.append(t.c.event.in_(event_filter))
            if table_name == "protocol_audit":
                extra.append(t.c.training.is_(False))
            return select(func.count()).select_from(t).where(t.c[col_name] >= since, *extra)
        return build

    return {
        "matches_saved": await _count(q("saved_matches", "updated_at")),
        "zprp_sends_ok": await _count(q("proel_activity_log", "created_at", *_SEND_OK)),
        "zprp_sends_fail": await _count(q("proel_activity_log", "created_at", *_SEND_FAIL)),
        # Wysłanych powiadomień push nie zapisujemy nigdzie trwale: nie zgadujemy.
        "push_sent": None,
        "pdf_generated": await _count(q("protocol_audit", "created_at")),
        "logins": await _count(q("login_records", "last_login_at")),
        "exam_live_sessions": await _count(q("exam_live_sessions", "created_at")),
    }


def process_info() -> Dict[str, Any]:
    mem = None
    try:
        import psutil  # type: ignore

        mem = round(psutil.Process().memory_info().rss / 1048576, 1)
    except Exception:  # noqa: BLE001
        try:
            with open("/proc/self/status", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        mem = round(int(line.split()[1]) / 1024, 1)
                        break
        except Exception:  # noqa: BLE001
            mem = None
    commit = (os.getenv("RAILWAY_GIT_COMMIT_SHA") or os.getenv("APP_VERSION") or "dev")[:7]
    return {"uptime_s": int(time.time() - _started), "commit": commit, "mem_mb": mem}


@router.get("/admin/ops/metrics", dependencies=[Depends(ops_read_guard)])
async def ops_metrics(range: str = Query(default="24h", pattern="^(24h|7d|30d)$")) -> Dict[str, Any]:
    from app.db import database, ops_metrics_minute as T

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=RANGES[range]["hours"])
    # Bieżąca minuta jeszcze nie jest w bazie - nie dokładamy jej (różnica poniżej minuty).
    rows = [dict(r) for r in await database.fetch_all(select(T).where(T.c.ts >= since))]
    out = aggregate(rows, range, now)
    out["domain"] = await domain_counters(since)
    out["process"] = process_info()
    return out
