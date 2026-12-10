"""
Wyniki egzaminu napisanego POZA BAZA (09.12.2026) - sam schemat, bez połączenia z bazą.

  - `exam_external_results`  wynik jednej osoby z zewnętrznego źródła (dziś: bot egzaminacyjny
                             na Discordzie), dołączony przez komisję do istniejącego egzaminu BAZA.

Osobna tabela, nie `exam_attempts`: wynik z Discorda nie ma arkusza, odpowiedzi ani śladów
rzetelności, a osoba spoza listy okręgu (gość) nie ma numeru sędziego. Raport, ranking,
strona publiczna i kartoteka dokładają te wiersze jako podejścia ze źródłem `discord`
(`app/exam_discord_rules.as_attempt`) - najlepszy wynik osoby liczy się z obu źródeł.

Ponowny import tego samego egzaminu ZASTĘPUJE poprzedni (plik z bota jest narastający).
Nowa tabela powstaje przez `create_all` - bez migracji kolumn.
"""
from sqlalchemy import Boolean, Column, DateTime, Float, Index, Integer, String, Table, Text, UniqueConstraint, func


def define_tables(metadata):
    results = Table(
        "exam_external_results",
        metadata,
        Column("id", String, primary_key=True),
        Column("exam_id", String, nullable=False, index=True),
        #: discord (kolejne źródła - kolejne wartości, identyfikator po angielsku).
        Column("source", String, nullable=False, default="discord"),
        #: `person_name_key` nazwiska z pliku - tożsamość wiersza przy ponownym imporcie.
        Column("name_key", String, nullable=False),
        #: Nazwisko dokładnie jak w pliku („NOWAK Jan") i do wyświetlenia („Jan Nowak").
        Column("source_name", String, nullable=False),
        Column("display_name", String, nullable=False),
        #: Sędzia z listy okręgu wskazany przy imporcie; NULL = gość (bez kartoteki).
        Column("judge_id", String, nullable=True, index=True),
        #: Okręg sędziego z listy (wycinek egzaminu krajowego); gość - okręg egzaminu.
        Column("province", String, nullable=True),
        #: Rola z pliku: SĘDZIA | DELEGAT | STOLIK (napis źródła, tylko do pokazania).
        Column("role", String, nullable=True),
        Column("correct", Integer, nullable=False),
        Column("pool", Integer, nullable=False),
        Column("percent", Float, nullable=False),
        #: Wg progu egzaminu BAZA w chwili importu (nie wg PASS/FAIL bota).
        Column("passed", Boolean, nullable=False),
        Column("started_at", DateTime(timezone=True), nullable=True),
        Column("duration_s", Integer, nullable=True),
        #: {source_result, presence, mic, camera, slot, row} - dodatki ze źródła.
        Column("meta_json", Text, nullable=False, default="{}"),
        Column("import_id", String, nullable=False),
        Column("imported_by", String, nullable=True),
        Column("imported_by_name", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        UniqueConstraint("exam_id", "source", "name_key", name="ux_exam_external_person"),
    )
    Index("ix_exam_external_exam_source", results.c.exam_id, results.c.source)
    return (results,)
