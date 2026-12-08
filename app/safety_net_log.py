"""Dziennik bezpieczników aplikacji (`utils/safetyNetTrace.ts`).

Aplikacja wysyła wpis, gdy ekran musiał się ratować licznikiem JS, bo natywny
sygnał (onShow modala, koniec animacji) nie doszedł. Zapis cichy i anonimowy,
z limitem na adres. Tabela `safety_net_log` zakładana przy pierwszym użyciu
(własny `MetaData`, bez zmian w `app/db.py`), więc migracja nie jest potrzebna.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import timedelta
from typing import Any, Dict, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from sqlalchemy import JSON, BigInteger, Column, DateTime, Index, MetaData, String, Table, func, insert

from app.pod_reka_login_rules import AttemptLimiter, client_key

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/proel/safety-net", tags=["Bezpieczniki aplikacji"])

MAX_BODY_BYTES = 8 * 1024
KINDS = {
    "exam-stage",
    "signature-canvas",
    "signature-curtain",
    "signature-present",
    "exit-animation",
    "login-present",
    "splash",
    "document-paper",
    "system-window",
}
_limiter = AttemptLimiter(limit=30, window=timedelta(minutes=1), max_keys=20_000)

_metadata = MetaData()
safety_net_log = Table(
    "safety_net_log",
    _metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("kind", String(32), nullable=False),
    Column("platform", String(16), nullable=True),
    Column("os_version", String(32), nullable=True),
    Column("app_version", String(32), nullable=True),
    Column("model", String(80), nullable=True),
    Column("client_at", String(40), nullable=True),
    Column("details", JSON, nullable=True),
    Column("client_ip", String(64), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Index("ix_safety_net_log_created_at", "created_at"),
    Index("ix_safety_net_log_kind", "kind"),
)

_ready = False
_lock: "asyncio.Lock | None" = None


def _create_sync() -> None:
    from app.db import engine

    _metadata.create_all(engine, checkfirst=True)


async def ensure_table() -> None:
    global _ready, _lock
    if _ready:
        return
    if _lock is None:
        _lock = asyncio.Lock()
    async with _lock:
        if _ready:
            return
        await asyncio.to_thread(_create_sync)
        _ready = True


def _s(v: Any, n: int) -> Optional[str]:
    if v is None:
        return None
    return str(v)[:n]


def clean_details(raw: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not isinstance(raw, dict):
        return out
    for k, v in list(raw.items())[:20]:
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[str(k)[:40]] = v[:200] if isinstance(v, str) else v
    return out


@router.post("", summary="Wpis bezpiecznika z aplikacji (cichy, anonimowy)")
async def post_safety_net(request: Request, x_forwarded_for: Optional[str] = Header(None)):
    """Odpowiedź: `{ "ok": bool }`. Awaria zapisu nie zwraca błędu serwera."""
    from app.proel_journal import client_ip

    ip = client_key(x_forwarded_for or "", client_ip(request))
    if _limiter.blocked(ip):
        raise HTTPException(429, detail={"code": "RATE_LIMIT", "message": "Zbyt wiele zgłoszeń."})
    _limiter.fail(ip)
    raw = await request.body()
    if len(raw) > MAX_BODY_BYTES:
        raise HTTPException(413, detail={"code": "TOO_LARGE", "message": "Zbyt duże zgłoszenie."})
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(400, detail={"code": "BAD_JSON", "message": "Niepoprawny JSON."})
    kind = body.get("kind") if isinstance(body, dict) else None
    if kind not in KINDS:
        raise HTTPException(400, detail={"code": "BAD_KIND", "message": "Nieznany rodzaj wpisu."})
    try:
        await ensure_table()
        from app.db import database

        await database.execute(
            insert(safety_net_log).values(
                kind=kind,
                platform=_s(body.get("platform"), 16),
                os_version=_s(body.get("osVersion"), 32),
                app_version=_s(body.get("appVersion"), 32),
                model=_s(body.get("model"), 80),
                client_at=_s(body.get("at"), 40),
                details=clean_details(body.get("details")),
                client_ip=_s(ip, 64),
            )
        )
        return {"ok": True}
    except Exception:
        logger.warning("safety net: zapis nieudany", exc_info=True)
        return {"ok": False}
