"""
Zakresy pytań egzaminu z przepisów (13.12.2026) - sam schemat, bez połączenia z bazą.

  - `exam_scopes`  nazwany zestaw WYŁĄCZEŃ (całe przepisy, tematy, pojedyncze pytania) przypisany do okręgu.
                   Jeden zakres okręgu może być domyślny: włącza się sam w nowym egzaminie i quizie na żywo.

Egzamin zapisuje MIGAWKĘ wyłączeń w `config_json.scope.exclude`, więc późniejsza edycja zakresu
nie zmienia istniejących egzaminów. Nowa tabela powstaje przez `create_all`; indeks domyślnego
zakresu i seed idą po `create_all` (`MIGRATIONS`, `SEED_STATEMENTS`), każde zdanie osobno.
"""
from sqlalchemy import Boolean, Column, DateTime, Index, Integer, String, Table, Text, func

#: „Okręg śląski": stały `seed_key`; wiersz zostaje po miękkim usunięciu, więc seed nie wraca,
#: a ON CONFLICT DO NOTHING nigdy nie nadpisuje edycji ludzi.
SEED_SLASK_KEY = "okreg-slaski-2026-12-13"
SEED_SLASK_EXCLUDE = ["q2-50", "q2-51", "q2-52", "q2-55", "q2-56"]

MIGRATIONS: list = [
    # Najwyżej jeden domyślny zakres na okręg (zdjęcie poprzedniego dzieje się w tej samej transakcji).
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_exam_scopes_default ON exam_scopes (province) "
    "WHERE is_default AND deleted_at IS NULL",
]

SEED_STATEMENTS: list = [
    "INSERT INTO exam_scopes (name, province, is_default, exclude_json, seed_key, created_by_name, created_at, updated_at) "
    "VALUES ('Okręg śląski', 'ŚLĄSKIE', TRUE, '{\"rules\": [], \"topics\": [], \"ids\": "
    + '[' + ', '.join('\"%s\"' % q for q in SEED_SLASK_EXCLUDE) + ']' + "}', '" + SEED_SLASK_KEY + "', 'seed', NOW(), NOW()) "
    "ON CONFLICT DO NOTHING",
]


def define_tables(metadata):
    scopes = Table(
        "exam_scopes",
        metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("name", String, nullable=False),
        #: Nazwa wyświetlana okręgu, np. „ŚLĄSKIE".
        Column("province", String, nullable=True, index=True),
        Column("is_default", Boolean, nullable=False, default=False),
        #: {"rules": [int], "topics": [str], "ids": [str]}
        Column("exclude_json", Text, nullable=False, default="{}"),
        #: Stały klucz zakresu z seedu; NULL dla zakresów założonych przez ludzi.
        Column("seed_key", String, nullable=True, unique=True),
        Column("created_by", String, nullable=True),
        Column("created_by_name", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("deleted_at", DateTime(timezone=True), nullable=True),
    )
    Index("ix_exam_scopes_province_live", scopes.c.province, scopes.c.deleted_at)
    return (scopes,)
