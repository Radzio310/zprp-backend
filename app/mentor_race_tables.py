"""Wyścig po wiedzę (10.12.2026): tabele Wideoteki Bastionu - same schematy, bez połączenia z bazą.

Nowe tabele dokłada `metadata.create_all` (nie ma kolumn dopisywanych do istniejących tabel).
- `mentor_race_members` - zgoda na udział (domyślnie wyłączona) i przypomnienia,
- `mentor_race_events` - pełny rejestr ruchu (zdarzenia serwera i paczki zdarzeń interfejsu),
- `mentor_race_answers` - odpowiedzi osoby w klipie (wybór, trafność) do rekordów, serii i „głosu sali",
- `mentor_race_reminders` - dziennik wysłanych przypomnień (limity tygodniowe i przerwy).
"""

from sqlalchemy import Boolean, Column, Date, DateTime, Index, Integer, PrimaryKeyConstraint, String, Table, Text, func, text


def define_tables(metadata):
    members = Table(
        "mentor_race_members",
        metadata,
        Column("judge_id", String, primary_key=True),
        #: kiedy aplikacja zapytała (NULL = jeszcze nie pytano)
        Column("asked_at", DateTime(timezone=True), nullable=True),
        Column("opted_in", Boolean, nullable=False, server_default=text("false")),
        Column("reminders", Boolean, nullable=False, server_default=text("false")),
        #: ostatnia zmiana zgody na udział
        Column("opted_at", DateTime(timezone=True), nullable=True),
        #: PIERWSZE dołączenie (nie zmienia go wyjście i ponowny powrót) i stan startowy: liczba rozwiązanych klipów
        #: w tej chwili oraz próg etapu (`at`) z niej wynikający; NULL = nigdy nie dołączył
        Column("joined_at", DateTime(timezone=True), nullable=True),
        Column("solved_at_join", Integer, nullable=True),
        Column("stage_at_join", Integer, nullable=True),
        #: poniedziałek ostatniego obejrzanego podsumowania tygodnia
        Column("summary_seen", Date, nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    Index("ix_mentor_race_members_opted", members.c.opted_in)

    events = Table(
        "mentor_race_events",
        metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("judge_id", String, nullable=False),
        Column("ts", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("kind", String, nullable=False),
        Column("clip_id", Integer, nullable=True),
        #: JSON (do ~600 znaków)
        Column("payload", Text, nullable=True),
        #: server / app
        Column("source", String, nullable=False, server_default=text("'server'")),
    )
    Index("ix_mentor_race_events_judge_ts", events.c.judge_id, events.c.ts)
    Index("ix_mentor_race_events_kind_ts", events.c.kind, events.c.ts)

    answers = Table(
        "mentor_race_answers",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        #: JSON: id zaznaczonych odpowiedzi
        Column("selected", Text, nullable=False),
        #: JSON: [{id, text, correct}] - odpowiedzi do wyboru w tym klipie (z odczytu po rozwiązaniu)
        Column("options", Text, nullable=True),
        Column("hits", Integer, nullable=True),
        Column("marks", Integer, nullable=True),
        #: pełny wynik (hits == marks)
        Column("full", Boolean, nullable=False, server_default=text("false")),
        #: answer = odpowiedź złożona w BAZIE (zasila rekordy), read = zauważone przy odczycie (tylko głos sali)
        Column("source", String, nullable=False),
        Column("answered_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        #: dzień (czas polski) odpowiedzi z BAZY; NULL dla `read`
        Column("day", Date, nullable=True),
        PrimaryKeyConstraint("judge_id", "clip_id", name="pk_mentor_race_answers"),
    )
    Index("ix_mentor_race_answers_clip", answers.c.clip_id)
    Index("ix_mentor_race_answers_judge_at", answers.c.judge_id, answers.c.answered_at)

    reminders = Table(
        "mentor_race_reminders",
        metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("judge_id", String, nullable=False),
        Column("sent_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        #: dzień wysyłki (czas polski)
        Column("day", Date, nullable=False),
        Column("kind", String, nullable=False),
        Column("text", Text, nullable=True),
        #: liczba „do rozwiązania" w chwili wysyłki (do wykrycia nowych klipów)
        Column("todo", Integer, nullable=True),
        Column("accepted", Boolean, nullable=False, server_default=text("false")),
    )
    Index("ix_mentor_race_reminders_judge_day", reminders.c.judge_id, reminders.c.day)
    return (members, events, answers, reminders)
