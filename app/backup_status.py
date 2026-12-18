"""GET /public/ops/backup-status - wynik ostatniej kopii zewnętrznej (R2), bez sekretów.

Strona statusu na domenie właściciela czyta to z przeglądarki, więc trasa jest otwarta
(`OPEN_PATHS` w `client_key_rules`). Odpowiedź: last_ok_at, last_attempt_at, ok, verified,
db_bytes, files_bytes, error (skrócony, bez adresów i haseł).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter
from sqlalchemy import select

from app.db import backup_status, database

router = APIRouter(prefix="/public/ops", tags=["ops"])


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def public_payload(row: Optional[Any]) -> Dict[str, Any]:
    r = dict(row) if row is not None else {}
    return {
        "last_ok_at": _iso(r.get("last_ok_at")),
        "last_attempt_at": _iso(r.get("last_attempt_at")),
        "ok": r.get("ok"),
        "verified": r.get("verified"),
        "db_bytes": r.get("db_bytes"),
        "files_bytes": r.get("files_bytes"),
        "error": r.get("error"),
    }


@router.get("/backup-status")
async def get_backup_status():
    row = await database.fetch_one(select(backup_status).where(backup_status.c.id == 1))
    return public_payload(row)
