#!/usr/bin/env python3
"""Liczniki produkcji do próbnego odtworzenia: TYLKO ODCZYT, wynik JSON na stdout.

Uruchamia właściciel na produkcji:
    railway ssh "python tools/restore_drill/prod_counts.py" > prod_counts.json

Liczy wiersze w każdej tabeli schematu public (sesja tylko do odczytu, bez importu app.db)
oraz pliki i bajty w katalogach volume ($RAILWAY_VOLUME_MOUNT_PATH albo argument 1).
Katalogi tymczasowe pomijane jak w scripts/backup_external.py (EXCLUDED_DIR_NAMES).
Komunikaty idą na stderr, na stdout wyłącznie JSON.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

EXCLUDED_DIR_NAMES = {"lost+found", "tmp", "temp", ".tmp", "cache", ".cache", "__pycache__"}


def count_tables(database_url: str) -> dict:
    import psycopg2
    from psycopg2 import sql

    url = database_url.replace("postgresql+asyncpg://", "postgresql://").replace("postgres://", "postgresql://")
    conn = psycopg2.connect(url, connect_timeout=15)
    try:
        conn.set_session(readonly=True, autocommit=False)
        tables: dict[str, int] = {}
        with conn.cursor() as cur:
            cur.execute("SHOW server_version")
            version = cur.fetchone()[0]
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name"
            )
            names = [r[0] for r in cur.fetchall()]
            for name in names:
                cur.execute(sql.SQL("SELECT count(*) FROM {}.{}").format(sql.Identifier("public"), sql.Identifier(name)))
                tables[name] = int(cur.fetchone()[0])
        conn.rollback()
        return {"server_version": version, "tables": tables}
    finally:
        conn.close()


def count_volume(root: str) -> dict:
    out: dict[str, dict] = {}
    if not root or not os.path.isdir(root):
        return {"root": root, "present": False, "dirs": {}, "total": {"files": 0, "bytes": 0}}
    total_f = total_b = 0
    entries = sorted(os.listdir(root))
    for name in entries:
        full = os.path.join(root, name)
        if os.path.isfile(full):
            key, base, files = ".", root, [name]
            d = out.setdefault(key, {"files": 0, "bytes": 0})
            try:
                d["bytes"] += os.path.getsize(full)
                d["files"] += 1
            except OSError:
                pass
            continue
        if not os.path.isdir(full) or name in EXCLUDED_DIR_NAMES:
            continue
        d = out.setdefault(name, {"files": 0, "bytes": 0})
        for dirpath, dirnames, filenames in os.walk(full):
            dirnames[:] = [x for x in dirnames if x not in EXCLUDED_DIR_NAMES]
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(p):
                        continue
                    d["bytes"] += os.path.getsize(p)
                    d["files"] += 1
                except OSError:
                    pass
    for d in out.values():
        total_f += d["files"]
        total_b += d["bytes"]
    return {"root": root, "present": True, "dirs": out, "total": {"files": total_f, "bytes": total_b}}


def main() -> int:
    url = os.environ.get("DATABASE_URL")
    if not url:
        print("Brak DATABASE_URL", file=sys.stderr)
        return 2
    root = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RAILWAY_VOLUME_MOUNT_PATH", "")
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "database": count_tables(url),
        "volume": count_volume(root),
    }
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
