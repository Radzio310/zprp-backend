"""Wynik ostatniej kopii zewnętrznej (`scripts/backup_external.py`).

`backup_status`: jeden wiersz (id = 1), nadpisywany po każdej próbie. Bez sekretów:
tylko czasy, rozmiary, flagi i skrócony komunikat błędu. Nową tabelę dokłada `create_all`;
skrypt kopii tworzy ją sam (`checkfirst`), gdy chodzi poza aplikacją.
"""

from __future__ import annotations

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, MetaData, String, Table, Text


def define_tables(metadata: MetaData) -> Table:
    return Table(
        "backup_status",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("last_attempt_at", DateTime(timezone=True), nullable=True),
        Column("last_ok_at", DateTime(timezone=True), nullable=True),
        Column("ok", Boolean, nullable=True),
        Column("verified", Boolean, nullable=True),
        Column("db_bytes", BigInteger, nullable=True),
        Column("files_bytes", BigInteger, nullable=True),
        Column("error", Text, nullable=True),
        Column("pg_dump_version", String(40), nullable=True),
        Column("server_version", String(40), nullable=True),
    )
