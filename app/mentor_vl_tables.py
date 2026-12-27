"""Wideoteka Bastionu w Mentorze (06.12.2026): polecenia klipów parze. Same schematy, bez połączenia z bazą.

Klip Wideoteki żyje w Bastionie i każdy rozwiązuje go swoim kontem; tu trzymamy tylko to, że ktoś polecił
parze klip o danym id i kodzie (bez treści quizu, odpowiedzi ani wykładni).
"""

from sqlalchemy import Boolean, Column, Date, DateTime, Float, Index, Integer, PrimaryKeyConstraint, String, Table, Text, UniqueConstraint, func

#: Kolumny dołożone po pierwszym wdrożeniu (create_all nie zmienia istniejących tabel) - każda osobno, idempotentnie.
MIGRATIONS = (
    "ALTER TABLE mentor_vl_user_stats ADD COLUMN IF NOT EXISTS activity_synced_at TIMESTAMPTZ",
    # Nowa tabela powstaje w `create_all`; to samo idempotentnie na wypadek, gdyby create_all ją ominął (27.12.2026).
    "CREATE TABLE IF NOT EXISTS mentor_vl_done_days (judge_id VARCHAR NOT NULL, day DATE NOT NULL, "
    "created_at TIMESTAMPTZ NOT NULL DEFAULT now(), CONSTRAINT pk_mentor_vl_done_days PRIMARY KEY (judge_id, day))",
)


def define_tables(metadata):
    shares = Table(
        "mentor_vl_shares",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False),
        #: id klipu w Wideotece portalu i jego kod (np. R3E7M) - kod jest jawny na liście „Do rozwiązania”.
        Column("clip_id", Integer, nullable=False),
        Column("clip_code", String, nullable=False),
        Column("note", Text, nullable=True),
        Column("shared_by", String, nullable=False),
        Column("acted_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        UniqueConstraint("pair_id", "clip_id", name="uq_mentor_vl_shares_pair_clip"),
    )
    Index("ix_mentor_vl_shares_pair_created", shares.c.pair_id, shares.c.created_at)

    # Handball Bastion 2.0 (06.12.2026). Pamięć podręczna klipu Wideoteki - wspólna dla wszystkich (treść portalu jest
    # ta sama dla każdego): pytanie, odpowiedzi do wyboru (bez klucza), miniatura z połowy klipu. Wykładnia
    # (opis, interpretacja, prawidłowa decyzja) trafia tu tylko z odczytu osoby, która klip rozwiązała, i jest
    # pokazywana/przeszukiwana wyłącznie u tych, którzy też go rozwiązali.
    cache = Table(
        "mentor_vl_clip_cache",
        metadata,
        Column("clip_id", Integer, primary_key=True, autoincrement=False),
        Column("clip_code", String, nullable=True),
        Column("question", Text, nullable=True),
        #: JSON: lista tekstów odpowiedzi do wyboru (bez informacji, które są prawidłowe).
        Column("options", Text, nullable=True),
        Column("game_code", String, nullable=True),
        Column("date", String, nullable=True),
        Column("home_team", String, nullable=True),
        Column("away_team", String, nullable=True),
        Column("video_tags", Text, nullable=True),
        Column("educational_level", String, nullable=True),
        Column("description", Text, nullable=True),
        Column("interpretation", Text, nullable=True),
        Column("correct_decision", Text, nullable=True),
        Column("has_reveal", Boolean, nullable=False, server_default="0"),
        #: pending / ready / failed - pobranie pytania; zlecający = czyje osobiste połączenie użyć.
        Column("info_status", String, nullable=False, server_default="pending"),
        Column("thumb_status", String, nullable=False, server_default="pending"),
        Column("thumb_key", String, nullable=True),
        Column("duration_s", Float, nullable=True),
        Column("attempts", Integer, nullable=False, server_default="0"),
        Column("error", String, nullable=True),
        Column("requested_by", String, nullable=True),
        Column("next_attempt_at", DateTime(timezone=True), nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    Index("ix_mentor_vl_clip_cache_status", cache.c.info_status, cache.c.thumb_status)

    # Dziennik rozwiązań (mapa aktywności): dzień, w którym BAZA zobaczyła klip po raz pierwszy jako rozwiązany.
    # `source`: baza = odpowiedź z BAZY, sync = zauważone przy odczycie, baseline = rozwiązane przed startem dziennika
    # (bez dnia - nie zasilają mapy). Portal nie podaje dnia rozwiązania, więc liczymy od 06.12.2026.
    activity = Table(
        "mentor_vl_activity",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        Column("day", Date, nullable=True),
        Column("hits", Integer, nullable=True),
        Column("marks", Integer, nullable=True),
        Column("source", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("judge_id", "clip_id", name="pk_mentor_vl_activity"),
    )
    Index("ix_mentor_vl_activity_judge_day", activity.c.judge_id, activity.c.day)

    # Ostatnie znane liczby Wideoteki osoby (wyścig, statystyki admina): zapisywane, gdy osoba otwiera Wideotekę w BAZIE,
    # i przez zbieracz w tle dla każdego żywego połączenia osobistego (26.12.2026).
    user_stats = Table(
        "mentor_vl_user_stats",
        metadata,
        Column("judge_id", String, primary_key=True),
        Column("solved", Integer, nullable=False, server_default="0"),
        Column("todo", Integer, nullable=False, server_default="0"),
        Column("full", Integer, nullable=False, server_default="0"),
        Column("hits", Integer, nullable=False, server_default="0"),
        Column("marks", Integer, nullable=False, server_default="0"),
        Column("accuracy", Float, nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        #: Ostatni PEŁNY odczyt zakładki „Rozwiązane” (dziennik `mentor_vl_activity` + skuteczność): podsumowanie
        #: Wideoteki osoby albo zbieracz w tle (`app/mentor_vl_collect.py`). `updated_at` bije też sam odczyt listy.
        Column("activity_synced_at", DateTime(timezone=True), nullable=True),
    )

    # Klipoteka: ostatni znany stan klipu u osoby (para widzi, czy druga strona już wysłała ocenę).
    klip = Table(
        "mentor_klip_status",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        Column("clip_code", String, nullable=True),
        Column("game_code", String, nullable=True),
        Column("date", String, nullable=True),
        Column("home_team", String, nullable=True),
        Column("away_team", String, nullable=True),
        Column("review_state", String, nullable=True),
        Column("my_task", String, nullable=True),
        #: todo / with_pair / sent / done / None (klip udostępniony, nie do oceny)
        Column("my_status", String, nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("judge_id", "clip_id", name="pk_mentor_klip_status"),
    )
    Index("ix_mentor_klip_status_clip", klip.c.clip_id)

    # Runda 2 (06.12.2026). Odpowiedzi osoby w rozwiązanym klipie (teksty zaznaczonych odpowiedzi i wynik), zapisywane,
    # gdy osoba sama otwiera rozwiązany klip albo odpowiada w BAZIE. Partner z pary widzi je dopiero, gdy sam
    # rozwiązał ten klip (decyzja właściciela 06.12.2026).
    answers = Table(
        "mentor_vl_answers",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        #: JSON: lista tekstów zaznaczonych odpowiedzi.
        Column("chosen", Text, nullable=False),
        Column("hits", Integer, nullable=True),
        Column("marks", Integer, nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("judge_id", "clip_id", name="pk_mentor_vl_answers"),
    )

    # Lekcja na dziś: wybrane klipy Wideoteki do przerobienia po kolei (tylko właściciel; web i aplikacja).
    lessons = Table(
        "mentor_vl_lessons",
        metadata,
        Column("id", String, primary_key=True),
        Column("judge_id", String, nullable=False),
        Column("title", String, nullable=False),
        #: manual = lasso, daily = lekcja dnia (tematy o najniższej skuteczności)
        Column("kind", String, nullable=False),
        #: JSON: lista {clip_id, clip_code} w kolejności przerabiania.
        Column("clips", Text, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("finished_at", DateTime(timezone=True), nullable=True),
    )
    Index("ix_mentor_vl_lessons_judge_created", lessons.c.judge_id, lessons.c.created_at)

    # Runda 3 (06.12.2026). Podgląd kafla Klipoteki: skrót kontekstu klipu (arkusz delegata, inne oceny) z ostatniego
    # odczytu TEJ osoby (to, co portal pokazuje jej kontu) - stąd klucz (osoba, klip). Pobierany w tle po odczycie listy.
    klip_preview = Table(
        "mentor_klip_preview",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        #: JSON: {sheet, verdict_text, requester, reviews:[{role, name, decision, text}], has_video}
        Column("preview", Text, nullable=True),
        #: pending / ready / failed
        Column("status", String, nullable=False, server_default="pending"),
        Column("attempts", Integer, nullable=False, server_default="0"),
        Column("error", String, nullable=True),
        Column("next_attempt_at", DateTime(timezone=True), nullable=True),
        Column("fetched_at", DateTime(timezone=True), nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("judge_id", "clip_id", name="pk_mentor_klip_preview"),
    )
    Index("ix_mentor_klip_preview_status", klip_preview.c.status)

    # Kadr klipu Klipoteki (film ten sam dla każdego): plik w magazynie BAZY, zlecający = czyje połączenie użyć.
    klip_thumbs = Table(
        "mentor_klip_thumbs",
        metadata,
        Column("clip_id", Integer, primary_key=True, autoincrement=False),
        Column("status", String, nullable=False, server_default="pending"),
        Column("thumb_key", String, nullable=True),
        Column("requested_by", String, nullable=True),
        Column("attempts", Integer, nullable=False, server_default="0"),
        Column("error", String, nullable=True),
        Column("next_attempt_at", DateTime(timezone=True), nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    Index("ix_mentor_klip_thumbs_status", klip_thumbs.c.status)

    # Szturchnij partnera (07.12.2026): krótka zaczepka z Wideoteki albo Klipoteki do osoby z pary (push). Wiersz służy
    # limitom (raz na 10 min tej osobie w dziale, 12 na dobę), idempotencji (`key` od klienta) i ostatnim szturchnięciom.
    nudges = Table(
        "mentor_nudges",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False),
        Column("from_id", String, nullable=False),
        Column("to_id", String, nullable=False),
        #: vl (Wideoteka) / klip (Klipoteka)
        Column("area", String, nullable=False),
        Column("text", Text, nullable=False),
        Column("key", String, nullable=True),
        Column("acted_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        #: Odczytanie szturchnięcia przez adresata (przestrzeń powiadomień, 18.12.2026).
        Column("seen_at", DateTime(timezone=True), nullable=True),
        UniqueConstraint("from_id", "key", name="uq_mentor_nudges_from_key"),
    )
    Index("ix_mentor_nudges_pair_created", nudges.c.pair_id, nudges.c.created_at)
    Index("ix_mentor_nudges_from_created", nudges.c.from_id, nudges.c.created_at)

    # Dyskusje Wideoteki (16.12.2026). Rozmowa o klipie to wątek pary (`mentor_threads.target_kind = "vl"`,
    # `target_id` = id klipu); tu trzymamy tylko tematy (kategorie pary) nadane klipowi w tej parze.
    pair_clips = Table(
        "mentor_vl_pair_clips",
        metadata,
        Column("pair_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        Column("clip_code", String, nullable=True),
        #: JSON: lista id kategorii pary (jak przy klipach z nagrań meczów).
        Column("category_ids", Text, nullable=False, server_default="[]"),
        Column("updated_by", String, nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("pair_id", "clip_id", name="pk_mentor_vl_pair_clips"),
    )

    # Osobisty znacznik „Do weryfikacji” (nie zgadzam się z wykładnią / do sprawdzenia). Właściciel ustawia go
    # w każdej Wideotece; para i jej mentorzy widzą, kto oznaczył klip.
    flags = Table(
        "mentor_vl_flags",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("clip_id", Integer, nullable=False),
        Column("clip_code", String, nullable=True),
        Column("note", Text, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("judge_id", "clip_id", name="pk_mentor_vl_flags"),
    )
    Index("ix_mentor_vl_flags_clip", flags.c.clip_id)

    # Dni „wszystko rozwiązane” (27.12.2026): dzień (czas polski), w którym BAZA widziała u osoby licznik „Do rozwiązania”
    # = 0 (lista, podsumowanie, odpowiedź, zbieracz w tle). Taki dzień bez rozwiązania zamraża serię (mapa aktywności
    # Wideoteki i seria na ekranie głównym): nie przerywa jej i nie wydłuża.
    done_days = Table(
        "mentor_vl_done_days",
        metadata,
        Column("judge_id", String, nullable=False),
        Column("day", Date, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        PrimaryKeyConstraint("judge_id", "day", name="pk_mentor_vl_done_days"),
    )
    return (shares, cache, activity, user_stats, klip, answers, lessons, klip_preview, klip_thumbs, nudges, pair_clips, flags,
            done_days)
