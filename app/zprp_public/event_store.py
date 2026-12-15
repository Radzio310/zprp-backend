"""Wydarzenia portalu - tabele i zapis (09.12.2026).

Tabele tworzone tu (`create_all` tylko dla nich), jak `app/obsada_view_tables.py`:
  - `portal_event_cache` - ostatnia udana synchronizacja źródła (JSON jako Text,
    bo sterownik `databases` oddaje JSONB napisem) + stan ostatniej próby,
  - `portal_event_ticker` - relacja EHF (oś zdarzeń) zakończonego meczu, żeby nie pytać EHF ponownie,
  - `portal_event_duty_imports` / `portal_event_duty_decisions` - prywatna obsada stolikowa,
  - `portal_event_overrides` - korekty admina nakładane przy odczycie; źródło
    nie jest nadpisywane, usunięcie korekty przywraca dane EHF.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Table, Text, delete, select

from app.db import database, engine, metadata

portal_event_cache = Table(
    "portal_event_cache",
    metadata,
    Column("slug", String, primary_key=True),
    Column("payload", Text, nullable=True),
    Column("synced_at", DateTime(timezone=True), nullable=True),
    Column("attempted_at", DateTime(timezone=True), nullable=True),
    Column("ok", Boolean, nullable=False, server_default="1"),
    Column("error", Text, nullable=True),
)

portal_event_overrides = Table(
    "portal_event_overrides",
    metadata,
    Column("slug", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("fields", Text, nullable=False),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=True),
)

portal_event_ticker = Table(
    "portal_event_ticker",
    metadata,
    Column("match_id", String, primary_key=True),
    Column("slug", String, nullable=False),
    Column("payload", Text, nullable=False),
    Column("state", String, nullable=True),
    Column("fetched_at", DateTime(timezone=True), nullable=True),
)

# Obsada stolikowa - PRYWATNE (admin i osoba z arkusza). Każdy inny plik to nowa wersja; ten sam plik
# (ten sam skrót) nie tworzy duplikatu. Decyzje koordynatora osobno, po numerze z arkusza.
portal_event_duty_imports = Table(
    "portal_event_duty_imports",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("slug", String, nullable=False, index=True),
    Column("version", Integer, nullable=False),
    Column("filename", String, nullable=True),
    Column("sha256", String, nullable=False),
    Column("rows", Text, nullable=False),
    Column("uploaded_by", String, nullable=True),
    Column("uploaded_at", DateTime(timezone=True), nullable=True),
)

portal_event_duty_decisions = Table(
    "portal_event_duty_decisions",
    metadata,
    Column("slug", String, primary_key=True),
    Column("sheet_no", Integer, primary_key=True),
    Column("match_id", String, nullable=True),
    Column("decided_by", String, nullable=True),
    Column("decided_at", DateTime(timezone=True), nullable=True),
)

# Kafel wydarzenia na ekranie głównym aplikacji BAZA: włącznik i okno widoczności
# (brak wiersza = włączone, okno domyślne z `event_app.default_window`).
portal_event_app = Table(
    "portal_event_app",
    metadata,
    Column("slug", String, primary_key=True),
    Column("enabled", Boolean, nullable=False, default=True),
    Column("show_from", DateTime(timezone=True), nullable=True),
    Column("show_until", DateTime(timezone=True), nullable=True),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=True),
)

# ProEl (Scorekeeper mode) w wydarzeniu: czy przy starcie meczu domyslnie oznaczac wejscia.
# Osobna tabela, bo `create_all` nie dopisze kolumny do istniejacej (brak wiersza = nie oznaczamy).
portal_event_proel = Table(
    "portal_event_proel",
    metadata,
    Column("slug", String, primary_key=True),
    Column("track_entries", Boolean, nullable=False, default=False),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=True),
)

metadata.create_all(engine, tables=[portal_event_cache, portal_event_overrides, portal_event_ticker,
                                    portal_event_duty_imports, portal_event_duty_decisions, portal_event_app,
                                    portal_event_proel])


def _loads(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _iso(dt: Any) -> Optional[str]:
    if not isinstance(dt, datetime):
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


async def load(slug: str) -> Dict[str, Any]:
    """{payload, state} - payload {} gdy jeszcze nic nie zsynchronizowano."""
    row = await database.fetch_one(select(portal_event_cache).where(portal_event_cache.c.slug == slug))
    if not row:
        return {"payload": {}, "state": {"synced_at": None, "ok": False, "error": "Dane jeszcze się synchronizują."}}
    r = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
    return {
        "payload": _loads(r.get("payload")) or {},
        "state": {"synced_at": _iso(r.get("synced_at")), "ok": bool(r.get("ok")), "error": r.get("error")},
    }


async def save(slug: str, payload: Optional[Dict[str, Any]], ok: bool, error: Optional[str]) -> None:
    """Udana synchronizacja zapisuje payload; nieudana tylko stan (stare dane zostają)."""
    now = datetime.now(timezone.utc)
    exists = await database.fetch_val(select(portal_event_cache.c.slug).where(portal_event_cache.c.slug == slug))
    values: Dict[str, Any] = {"attempted_at": now, "ok": ok, "error": (error or None) and str(error)[:500]}
    if payload is not None:
        values.update({"payload": json.dumps(payload, ensure_ascii=False, separators=(",", ":")), "synced_at": now})
    if exists:
        await database.execute(portal_event_cache.update().where(portal_event_cache.c.slug == slug).values(**values))
    else:
        await database.execute(portal_event_cache.insert().values(slug=slug, **values))


async def overrides(slug: str) -> Dict[str, Dict[str, Any]]:
    rows = await database.fetch_all(select(portal_event_overrides).where(portal_event_overrides.c.slug == slug))
    out: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        r = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
        fields = _loads(r.get("fields"))
        if isinstance(fields, dict):
            out[r["match_id"]] = fields
    return out


async def override_row(slug: str, match_id: str) -> Optional[Dict[str, Any]]:
    row = await database.fetch_one(select(portal_event_overrides).where(
        (portal_event_overrides.c.slug == slug) & (portal_event_overrides.c.match_id == match_id)))
    if not row:
        return None
    r = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
    return {"match_id": match_id, "fields": _loads(r.get("fields")) or {}, "updated_by": r.get("updated_by"),
            "updated_at": _iso(r.get("updated_at"))}


async def put_override(slug: str, match_id: str, fields: Dict[str, Any], actor: str) -> Dict[str, Any]:
    """Pusta korekta usuwa wiersz (wracają dane źródła)."""
    T = portal_event_overrides
    where = (T.c.slug == slug) & (T.c.match_id == match_id)
    await database.execute(delete(T).where(where))
    if fields:
        await database.execute(T.insert().values(
            slug=slug, match_id=match_id, fields=json.dumps(fields, ensure_ascii=False),
            updated_by=actor[:120], updated_at=datetime.now(timezone.utc)))
    return {"match_id": match_id, "fields": fields, "updated_by": actor if fields else None}


async def ticker(match_id: str) -> Optional[Dict[str, Any]]:
    row = await database.fetch_one(select(portal_event_ticker.c.payload).where(portal_event_ticker.c.match_id == match_id))
    if not row:
        return None
    r = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
    return _loads(r.get("payload"))


async def put_ticker(slug: str, match_id: str, payload: Dict[str, Any]) -> None:
    T = portal_event_ticker
    await database.execute(delete(T).where(T.c.match_id == match_id))
    await database.execute(T.insert().values(
        match_id=match_id, slug=slug, payload=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        state=payload.get("state"), fetched_at=datetime.now(timezone.utc)))


def _row(row: Any) -> Dict[str, Any]:
    return dict(row._mapping) if hasattr(row, "_mapping") else dict(row)


def _import_meta(r: Dict[str, Any]) -> Dict[str, Any]:
    rows = _loads(r.get("rows")) or []
    return {"id": r["id"], "version": r["version"], "filename": r.get("filename"), "uploaded_at": _iso(r.get("uploaded_at")),
            "uploaded_by": r.get("uploaded_by"), "rows": len(rows)}


async def duty_imports(slug: str) -> List[Dict[str, Any]]:
    T = portal_event_duty_imports
    rows = await database.fetch_all(select(T).where(T.c.slug == slug).order_by(T.c.version.desc()))
    return [_row(r) for r in rows]


async def duty_latest(slug: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(meta ostatniego importu, jego wiersze, meta wszystkich importów)."""
    all_rows = await duty_imports(slug)
    if not all_rows:
        return None, [], []
    return _import_meta(all_rows[0]), _loads(all_rows[0].get("rows")) or [], [_import_meta(r) for r in all_rows]


async def put_duty_import(slug: str, filename: str, sha: str, rows: List[Dict[str, Any]], actor: str) -> bool:
    """Zapis nowej wersji arkusza. False, gdy to ten sam plik co ostatni (bez duplikatu)."""
    existing = await duty_imports(slug)
    if existing and existing[0].get("sha256") == sha:
        return False
    await database.execute(portal_event_duty_imports.insert().values(
        slug=slug, version=(existing[0]["version"] + 1) if existing else 1, filename=(filename or "")[:200], sha256=sha,
        rows=json.dumps(rows, ensure_ascii=False), uploaded_by=(actor or "")[:120] or None,
        uploaded_at=datetime.now(timezone.utc)))
    return True


async def duty_decisions(slug: str) -> Dict[int, Dict[str, Any]]:
    T = portal_event_duty_decisions
    rows = await database.fetch_all(select(T).where(T.c.slug == slug))
    out = {}
    for row in rows:
        r = _row(row)
        out[int(r["sheet_no"])] = {"match_id": r.get("match_id"), "by": r.get("decided_by"), "at": _iso(r.get("decided_at"))}
    return out


async def put_duty_decision(slug: str, sheet_no: int, match_id: Optional[str], clear: bool, actor: str) -> None:
    """Decyzja koordynatora; `clear` usuwa ją (wraca dopasowanie automatyczne)."""
    T = portal_event_duty_decisions
    await database.execute(delete(T).where((T.c.slug == slug) & (T.c.sheet_no == sheet_no)))
    if not clear:
        await database.execute(T.insert().values(slug=slug, sheet_no=sheet_no, match_id=match_id,
                                                 decided_by=(actor or "")[:120] or None, decided_at=datetime.now(timezone.utc)))


def _aware(dt: Any) -> Optional[datetime]:
    if not isinstance(dt, datetime):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def app_settings() -> Dict[str, Dict[str, Any]]:
    """Ustawienia kafli aplikacji BAZA: slug -> {enabled, show_from, show_until, updated_by, updated_at}."""
    T = portal_event_app
    rows = await database.fetch_all(select(T))
    out: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        r = _row(row)
        out[r["slug"]] = {
            "enabled": bool(r.get("enabled", True)),
            "show_from": _aware(r.get("show_from")),
            "show_until": _aware(r.get("show_until")),
            "updated_by": r.get("updated_by"),
            "updated_at": _aware(r.get("updated_at")),
        }
    return out


async def put_app_setting(slug: str, enabled: bool, show_from: Optional[datetime], show_until: Optional[datetime], actor: str) -> None:
    T = portal_event_app
    await database.execute(delete(T).where(T.c.slug == slug))
    await database.execute(T.insert().values(slug=slug, enabled=bool(enabled), show_from=show_from, show_until=show_until,
                                             updated_by=(actor or "")[:120] or None, updated_at=datetime.now(timezone.utc)))


async def proel_settings() -> Dict[str, Dict[str, Any]]:
    """Ustawienia ProEla w wydarzeniach: slug -> {track_entries}."""
    T = portal_event_proel
    rows = await database.fetch_all(select(T))
    return {r["slug"]: {"track_entries": bool(r.get("track_entries"))} for r in (_row(x) for x in rows)}


async def put_proel_setting(slug: str, track_entries: bool, actor: str) -> None:
    T = portal_event_proel
    await database.execute(delete(T).where(T.c.slug == slug))
    await database.execute(T.insert().values(slug=slug, track_entries=bool(track_entries),
                                             updated_by=(actor or "")[:120] or None, updated_at=datetime.now(timezone.utc)))
