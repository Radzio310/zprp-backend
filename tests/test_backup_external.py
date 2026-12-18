"""Kopia zewnętrzna: zakres plików, GFS, retencja z Bucket Lock, weryfikacja, status."""

import tarfile
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy

from app.backup_status_tables import define_tables
from scripts import backup_external as be


def _tree(tmp_path):
    vol = tmp_path / "data"
    (vol / "static").mkdir(parents=True)
    (vol / "private" / "forms").mkdir(parents=True)
    (vol / "tmp").mkdir()
    (vol / "static" / "cache").mkdir()
    (vol / "static" / "a.jpg").write_bytes(b"a" * 10)
    (vol / "private" / "forms" / "z.pdf").write_bytes(b"z" * 20)
    (vol / "tmp" / "x.bin").write_bytes(b"x" * 99)
    (vol / "static" / "cache" / "c.bin").write_bytes(b"c" * 99)
    return vol


def test_archive_covers_whole_volume_and_skips_temp(tmp_path):
    vol = _tree(tmp_path)
    roots = be.collect_roots(str(vol), "", str(vol / "static"))
    assert roots == [(str(vol), "volume")]  # static leży w volume, nie dublujemy
    out = tmp_path / "t"
    out.mkdir()
    path, files, size = be._backup_files(str(out), roots)
    assert (files, size) == (2, 30)
    with tarfile.open(path) as tar:
        names = {m.name for m in tar if m.isfile()}
    assert names == {"volume/static/a.jpg", "volume/private/forms/z.pdf"}


def test_legacy_uploads_dir_without_volume(tmp_path):
    vol = _tree(tmp_path)
    assert be.collect_roots("", "", str(vol / "static")) == [(str(vol / "static"), "uploads")]
    other = tmp_path / "elsewhere"
    other.mkdir()
    roots = be.collect_roots(str(vol), "", str(other))
    assert roots == [(str(vol), "volume"), (str(other), "uploads")]
    assert be.collect_roots("", "", "") == []


def test_verify_tar_rejects_corrupted(tmp_path):
    vol = _tree(tmp_path)
    path, _, _ = be._backup_files(str(tmp_path), [(str(vol), "volume")])
    data = open(path, "rb").read()
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(data[: len(data) // 2])
    with pytest.raises(Exception):
        be.verify_tar(str(bad))


def test_gfs_targets():
    assert be.gfs_targets(datetime(2026, 12, 20, tzinfo=timezone.utc)) == ["weekly"]  # niedziela
    assert be.gfs_targets(datetime(2026, 11, 1, tzinfo=timezone.utc)) == ["weekly", "monthly"]  # niedziela 1.
    assert be.gfs_targets(datetime(2026, 12, 1, tzinfo=timezone.utc)) == ["monthly"]
    assert be.gfs_targets(datetime(2026, 12, 15, tzinfo=timezone.utc)) == []


class _Client:
    def __init__(self, objs, locked):
        self.objs, self.locked, self.deleted = objs, locked, []

    def get_paginator(self, _):
        outer = self

        class P:
            def paginate(self, **_kw):
                return [{"Contents": outer.objs}]
        return P()

    def delete_object(self, Bucket, Key):
        if Key in self.locked:
            raise Exception("An error occurred (AccessDenied) when calling DeleteObject: object locked")
        self.deleted.append(Key)


def test_retention_survives_locked_objects():
    old = datetime.now(timezone.utc) - timedelta(days=30)
    new = datetime.now(timezone.utc)
    c = _Client([{"Key": "p/a", "LastModified": old}, {"Key": "p/b", "LastModified": old},
                 {"Key": "p/c", "LastModified": new}], locked={"p/a"})
    assert be._apply_retention(c, "b", "p/", 14) == (1, 1)
    assert c.deleted == ["p/b"]


def test_version_warning_and_scrub():
    assert be._version_warning("pg_dump (PostgreSQL) 16.4 (Debian 1)", "17.2") is not None
    assert be._version_warning("pg_dump (PostgreSQL) 17.2", "17.1") is None
    assert be._version_warning("pg_dump (PostgreSQL) 17.12 (Debian 17.12-0+deb13u1)", "16.16 (Debian)") is None
    out = be._scrub("fail postgresql://u:pw@host/db key SEKRET123", ["SEKRET123"])
    assert "pw" not in out and "SEKRET" not in out and "host" not in out


def test_record_status_upsert_and_payload(tmp_path):
    url = f"sqlite:///{tmp_path / 's.db'}"
    be.record_status(url, last_attempt_at=datetime(2026, 12, 1, tzinfo=timezone.utc))
    be.record_status(url, ok=False, verified=False, error="boom")
    be.record_status(url, last_ok_at=datetime(2026, 12, 2, tzinfo=timezone.utc), ok=True, verified=True,
                     db_bytes=5, files_bytes=7, error=None)
    eng = sqlalchemy.create_engine(url)
    t = define_tables(sqlalchemy.MetaData())
    with eng.connect() as conn:
        rows = conn.execute(sqlalchemy.select(t)).mappings().all()
    assert len(rows) == 1 and rows[0]["ok"] and rows[0]["db_bytes"] == 5 and rows[0]["error"] is None


def test_public_endpoint_shape(monkeypatch, tmp_path):
    import asyncio, importlib, sys, types
    from unittest.mock import MagicMock
    import httpx
    from databases import Database
    from fastapi import FastAPI

    md = sqlalchemy.MetaData()
    table = define_tables(md)
    url = f"sqlite:///{tmp_path / 'e.db'}"
    eng = sqlalchemy.create_engine(url)
    md.create_all(eng)
    with eng.begin() as conn:
        conn.execute(table.insert().values(id=1, ok=True, verified=True, db_bytes=3,
                                           last_ok_at=datetime(2026, 12, 2, 1, tzinfo=timezone.utc),
                                           pg_dump_version="secretish"))
    fake = types.ModuleType("app.db")
    fake.database = Database(url.replace("sqlite://", "sqlite+aiosqlite://"))
    fake.backup_status = table
    fake.__getattr__ = lambda name: MagicMock()
    monkeypatch.setitem(sys.modules, "app.db", fake)
    sys.modules.pop("app.backup_status", None)
    mod = importlib.import_module("app.backup_status")
    app = FastAPI()
    app.include_router(mod.router)

    async def go():
        await fake.database.connect()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            r = await c.get("/public/ops/backup-status")
        await fake.database.disconnect()
        return r.json()

    body = asyncio.run(go())
    sys.modules.pop("app.backup_status", None)
    assert set(body) == {"last_ok_at", "last_attempt_at", "ok", "verified", "db_bytes", "files_bytes", "error"}
    assert body["ok"] is True and body["last_ok_at"].endswith("Z") and body["db_bytes"] == 3
