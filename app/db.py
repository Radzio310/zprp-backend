# app/db.py
from datetime import datetime
import os
from sqlalchemy import (
    ARRAY,
    JSON,
    BigInteger,
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    Numeric,
    String,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    func,
    text,
    inspect,
    Index,
)
from databases import Database
from sqlalchemy.dialects.postgresql import JSONB, UUID

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./local.db")

# Połączenie do bazy
database = Database(DATABASE_URL)
metadata = MetaData()

# -------------------------
# Tabele
# -------------------------

# 1) Tabela tokenów kalendarza
calendar_tokens = Table(
    "calendar_tokens",
    metadata,
    Column("user_login", String, primary_key=True),
    Column("access_token", String, nullable=False),
    Column("refresh_token", String, nullable=False),
    Column("expires_at", String, nullable=False),
    # Zakresy faktycznie przyznane przez Google (spacja jako separator).
    # NULL = token sprzed kalendarzy drugorzędnych ("legacy").
    Column("scope", String, nullable=True),
)

# 2) Tabela CSRF state dla OAuth2
oauth_states = Table(
    "oauth_states",
    metadata,
    Column("user_login", String, primary_key=True),
    Column("state", String, nullable=False),
)

# 3) Mappings between your match_id and calendar event_id
event_mappings = Table(
    "event_mappings",
    metadata,
    Column("user_login", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("event_id", String, nullable=False),
    # Kalendarz, w którym leży wydarzenie. NULL = kalendarz główny (primary).
    Column("calendar_id", String, nullable=True),
)

# 3a) Kalendarz Google w tle (BAZA 2.1.8, app/calendar_auto_sync.py): ustawienia sędziego
# z aplikacji (kolory ról, przypomnienia, numer sędziego) - serwer sam dodaje, poprawia
# i usuwa mecze z monitora okręgu, także bez otwierania aplikacji.
calendar_auto_sync = Table(
    "calendar_auto_sync",
    metadata,
    Column("user_login", String, primary_key=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("enabled", Boolean, nullable=False, server_default=text("true")),
    Column("match_color", String, nullable=True),
    Column("table_color", String, nullable=True),
    Column("reminder_rules", JSON().with_variant(JSONB, "postgresql"), nullable=True),
    Column("last_run_at", DateTime(timezone=True), nullable=True),
    Column("last_error", Text, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# Odcisk ostatnio zapisanego wpisu meczu (tytuł, godzina, miejsce, przypomnienia) - po nim
# zadanie w tle poznaje, że mecz zmienił się od ostatniego zapisu (z telefonu albo z serwera).
calendar_event_prints = Table(
    "calendar_event_prints",
    metadata,
    Column("user_login", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("fingerprint", String, nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# 3b) Kalendarze drugorzędne BAZY w Google (BAZA - Boiskowy / Stolikowy / Mecze):
# ustawienia, zapamiętane identyfikatory, stary token na czas przenoszenia
# i stan zadania w tle. Jeden wiersz na konto (klucz user_login).
calendar_secondary = Table(
    "calendar_secondary",
    metadata,
    Column("user_login", String, primary_key=True),
    Column("mode", String, nullable=False, server_default="two"),
    Column("busy", Boolean, nullable=False, server_default="true"),
    Column("email", String, nullable=True),
    Column("whistle_id", String, nullable=True),
    Column("stopwatch_id", String, nullable=True),
    Column("shared_id", String, nullable=True),
    Column("whistle_color", String, nullable=True),
    Column("stopwatch_color", String, nullable=True),
    Column("shared_color", String, nullable=True),
    # Kalendarz założony od nowa (np. po ręcznym usunięciu): aplikacja ma
    # uzupełnić wpisy. Zdejmuje to PUT /calendar/setup z `refilled`.
    Column("whistle_refill", Boolean, nullable=False, server_default="false"),
    Column("stopwatch_refill", Boolean, nullable=False, server_default="false"),
    Column("shared_refill", Boolean, nullable=False, server_default="false"),
    Column("migrated", Boolean, nullable=False, server_default="false"),
    # Stary token (kalendarz główny) leży tu tylko na czas przenoszenia.
    Column("park_access", String, nullable=True),
    Column("park_refresh", String, nullable=True),
    Column("park_expires", String, nullable=True),
    Column("park_scope", String, nullable=True),
    Column("job_kind", String, nullable=True),
    Column("job_state", String, nullable=True),
    Column("job_total", Integer, nullable=False, server_default="0"),
    Column("job_done", Integer, nullable=False, server_default="0"),
    Column("job_skipped", Integer, nullable=False, server_default="0"),
    Column("job_failed", Integer, nullable=False, server_default="0"),
    Column("job_error", Text, nullable=True),
    # Kalendarze zostawione po zmianie układu (ręczne wpisy): [{kind, name}].
    Column("job_kept", JSON, nullable=True),
    # Prosta uwaga do zadania (np. dawne wpisy mogły zostać w kalendarzu głównym).
    Column("job_note", Text, nullable=True),
    # Po rozłączeniu zostały w kalendarzu głównym dawne wpisy meczów.
    Column("legacy_left", Boolean, nullable=False, server_default="false"),
    # Rodzaje kalendarzy, którym Google nie zapisał koloru (po przecinku).
    Column("color_pending", String, nullable=True),
    Column("job_heartbeat", DateTime(timezone=True), nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# 4) Tabela ogłoszeń (Silesia)
announcements = Table(
    "announcements",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("judge_name", String, nullable=True),
    Column("title", String, nullable=False),
    Column("content", Text, nullable=False),
    Column("image_url", String, nullable=True),
    # miniatura 480 px obok oryginalu (null = brak, klient bierze image_url)
    Column("thumb_url", String, nullable=True),
    Column("priority", Integer, nullable=False, default=0),
    Column("link", String, nullable=True),
    Column("province", String, nullable=False, index=True),
    # lista reakcji: [{judge_id, full_name?, reaction, created_at}, ...]
    Column("likes", JSON, nullable=False, server_default="[]"),
    # lista komentarzy: [{id, judge_id, full_name?, text, created_at}, ...]
    Column("comments", JSON, nullable=False, server_default="[]"),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
    # reakcje i komentarze: NIE zmieniaja updated_at (kolejnosc = dodanie/edycja),
    # ale licza sie do sygnalu "cos nowego" w /last_update
    Column("activity_at", DateTime(timezone=True), nullable=True),
)


# 5) Tabela “kalendarz niedyspozycji” okręgowej
silesia_offtimes = Table(
  "silesia_offtimes",
  metadata,
  Column("judge_id", String, primary_key=True),
  Column("province", String, primary_key=True),     # ⬅⬅⬅ NOWE (PK cz. 2)
  Column("full_name", String, nullable=False),
  Column("city", String, nullable=True),
  Column("data_json", JSON, nullable=False),
  Column("updated_at", DateTime(timezone=True),
         server_default=func.now(), onupdate=func.now())
)

# Centralne niedyspozycje pobierane z baza.zprp.pl przez konto komisji.
#
# Są osobnym snapshotem, a nie częścią ``silesia_offtimes.data_json``. Dzięki
# temu zapis kalendarza okręgowego z telefonu nie może przypadkiem cofnąć
# świeższej kopii danych centralnych. Endpointy /silesia/offtimes/* składają oba
# źródła dopiero przy odczycie.
province_central_offtimes = Table(
    "province_central_offtimes",
    metadata,
    Column("province", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("full_name", String, nullable=False),
    Column("city", String, nullable=True),
    Column(
        "data_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column("source_total", Integer, nullable=False, server_default=text("0")),
    Column("source_deleted", Integer, nullable=False, server_default=text("0")),
    Column("active", Boolean, nullable=False, server_default=text("true")),
    Column("missing_roster_runs", Integer, nullable=False, server_default=text("0")),
    Column("last_error", Text, nullable=True),
    Column("last_attempt_at", DateTime(timezone=True), nullable=True),
    Column("synced_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
)
Index(
    "ix_province_central_offtimes_active",
    province_central_offtimes.c.province,
    province_central_offtimes.c.active,
)

# Kalendarze sędziego w formacie iCal: plan zajęć z uczelni, grafik w pracy,
# dowolny inny kalendarz z linkiem. Serwer czyta je cyklicznie
# (``app/calendar_feed_sync.py``), a wpisy trafiają do OSOBNEJ tabeli niżej -
# tak samo jak niedyspozycje centralne, żeby zapis z telefonu nie mógł ich
# skasować, a one nie mogły skasować wpisów ręcznych.
#
# ⚠ ``url`` jest sekretem: link do planu zajęć zawiera klucz dostępu. Nie wraca
# do aplikacji w całości (patrz ``app/calendar_feeds.py``) i nie trafia do logów.
judge_calendar_feeds = Table(
    "judge_calendar_feeds",
    metadata,
    Column("id", String, primary_key=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("name", String, nullable=False),
    Column("url", Text, nullable=False),
    Column("color", String, nullable=True),
    Column("enabled", Boolean, nullable=False, server_default=text("true")),
    # Czy zajęcia z tego kalendarza blokują automat obsady i giełdę meczów.
    Column("blocks_assignment", Boolean, nullable=False, server_default=text("true")),
    # Czy widzi je okręg (Match Master), czy tylko właściciel.
    Column(
        "shared_with_province", Boolean, nullable=False, server_default=text("true")
    ),
    Column("last_status", String, nullable=True),
    Column("last_error", Text, nullable=True),
    Column("last_sync_at", DateTime(timezone=True), nullable=True),
    Column("entry_count", Integer, nullable=False, server_default=text("0")),
    Column(
        "created_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

# Wpisy pobrane z kalendarza - jeden wiersz na kalendarz, cała lista w JSON.
# Nieudane pobranie NIE czyści tej tabeli: lepiej pokazać wczorajszy plan niż
# ogłosić, że sędzia jest wolny zawsze.
judge_feed_offtimes = Table(
    "judge_feed_offtimes",
    metadata,
    Column("feed_id", String, primary_key=True),
    Column("judge_id", String, nullable=False, index=True),
    Column(
        "data_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column(
        "synced_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
)

# Dziennik cykli synchronizacji. ``cycle_key`` zapewnia, że przy kilku
# replikach Railway tylko jedna z nich wykona dany dwugodzinny przebieg.
province_offtime_sync_runs = Table(
    "province_offtime_sync_runs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("cycle_key", String, nullable=False, unique=True),
    Column("status", String, nullable=False, server_default=text("'running'")),
    Column("officials_seen", Integer, nullable=False, server_default=text("0")),
    Column("officials_with_link", Integer, nullable=False, server_default=text("0")),
    Column("judges_synced", Integer, nullable=False, server_default=text("0")),
    Column("entries_active", Integer, nullable=False, server_default=text("0")),
    Column("errors_count", Integer, nullable=False, server_default=text("0")),
    Column("error", Text, nullable=True),
    Column("started_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("finished_at", DateTime(timezone=True), nullable=True),
)

# (6) Mecze do oddania
matches_to_offer = Table(
    "matches_to_offer",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("judge_name", String, nullable=False),
    Column("match_data", Text, nullable=False),           # JSON jako tekst
    Column("created_at", DateTime(timezone=True),
           server_default=func.now(), nullable=False),
)

# (7) Mecze oczekujące na akceptację
matches_to_approve = Table(
    "matches_to_approve",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("original_offer_id", Integer, nullable=False, index=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("judge_name", String, nullable=False),
    Column("match_data", Text, nullable=False),
    Column("assign_judges", ARRAY(String), nullable=False),  # lista ID
    Column("assign_names", ARRAY(String), nullable=False),   # lista imion
    Column("requested_at", DateTime(timezone=True),
           server_default=func.now(), nullable=False),
)

# (8) Historia zdarzeń przy meczu
matches_events = Table(
    "matches_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_type", String, nullable=False),           # np. "offer","assign","approve","reject","delete"
    Column("event_time", DateTime(timezone=True),
           server_default=func.now(), nullable=False),
    Column("match_id", Integer, nullable=False, index=True), # odniesienie do offer_id
    Column("owner_judge_id", String, nullable=False),        # kto dodał ofertę
    Column("acting_judge_id", String, nullable=True),        # kto wykonał akcję
)

#9) Tabela admin PIN per‑judge
admin_pins = Table(
  "admin_pins",
  metadata,
  Column("judge_id", String, primary_key=True),      # teraz klucz główny
  Column("pin_hash", String, nullable=False),
)

# (10) Tabela listy adminów
admin_settings = Table(
    "admin_settings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("allowed_admins", ARRAY(String), nullable=False, default=[]),
    # Build deweloperski stoi obok sklepowego i ma osobny token FCM. Domyślnie
    # nie dublujemy na nim zewnętrznych powiadomień produkcyjnych.
    Column("allow_dev_pushes", Boolean, nullable=False, server_default=text("false")),
    # Decyzja 03.11.2026: panel Mentor pary włącza tylko admin. Komisja okręgu
    # dostaje to prawo wyłącznie, gdy admin włączy ten globalny przełącznik.
    Column("mentor_committee_toggle", Boolean, nullable=False, server_default=text("false")),
)

# 10b) Wydarzenie szkoleniowe (kursokonferencja)
#
# Od 29.09.2026 JEDEN WIERSZ NA OKRES szkoleniowy (wcześniej jeden na całą
# tabelę, nadpisywany w miejscu). JSONB, a nie kolumny, bo kształt okresu
# będzie się jeszcze zmieniał. `event_key` to `payload.id` - ten sam
# identyfikator, którym przebiegi w `training_run` są przypięte do okresu,
# więc nie zmienia się po pierwszym zapisie. `archived` chowa okres przed
# sędziami, ale zostawia go w analizie. Reguły: `app/training_events_rules.py`.
training_event = Table(
    "training_event",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_key", String, nullable=True),
    Column("archived", Boolean, nullable=False, server_default=text("false")),
    Column("payload", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# 10b) Przebiegi ćwiczeń na kursokonferencji.
#
# Dwie tabele, bo to dwa różne rodzaje danych i mieszanie ich kosztowałoby
# albo miejsce, albo możliwości:
#
#   `training_run`  - JEDEN wiersz na podejście sędziego. `data_json` trzyma
#                     najnowszy pełny stan meczu i jest NADPISYWANY. Dzięki
#                     temu po zakończeniu (albo po porzuceniu w połowie)
#                     zostaje komplet danych do obejrzenia, a baza nie zbiera
#                     stu kopii tego samego protokołu.
#
#   `training_tick` - lekka oś czasu, DOPISYWANA. Kilkanaście liczb na takt,
#                     więc całe wydarzenie mieści się w megabajtach, a panel
#                     ma z czego narysować przebieg: kto nadążał za meczem,
#                     kto stał w miejscu, kto odpadł i w której minucie.
#
# Kluczem sesji jest `run_id` nadawany w telefonie. Numer meczu kluczem NIE
# jest - ten sam SPM/1 wróci za rok, a jeden sędzia podchodzi do ćwiczenia
# więcej niż raz (stąd `attempt`).
training_run = Table(
    "training_run",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String, nullable=False, unique=True, index=True),
    Column("event_id", String, nullable=False, index=True),
    Column("zprp_match_id", String, nullable=True),
    Column("match_number", String, nullable=False, index=True),
    Column("judge_id", String, nullable=True, index=True),
    Column("judge_name", String, nullable=True),
    Column("install_id", String, nullable=True),
    Column("attempt", Integer, nullable=False, server_default=text("1")),
    Column("stage", String, nullable=False, server_default=text("'first_half'")),
    Column("score_host", Integer, nullable=False, server_default=text("0")),
    Column("score_guest", Integer, nullable=False, server_default=text("0")),
    Column("events_count", Integer, nullable=False, server_default=text("0")),
    Column("match_ms", BigInteger, nullable=False, server_default=text("0")),
    # Czas RZECZYWISTY spędzony przy ćwiczeniu, liczony w telefonie. Nie da się
    # go policzyć z `started_at`/`ended_at`, bo sędzia odkłada telefon.
    Column("active_ms", BigInteger, nullable=False, server_default=text("0")),
    Column("data_json", JSONB, nullable=True),
    Column("app_version", String, nullable=True),
    Column(
        "started_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
    Column("ended_at", DateTime(timezone=True), nullable=True),
    Index("ix_training_run_event_match", "event_id", "match_number"),
)

training_tick = Table(
    "training_tick",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String, nullable=False, index=True),
    Column("at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("match_ms", BigInteger, nullable=False, server_default=text("0")),
    Column("half", Integer, nullable=False, server_default=text("1")),
    Column("stage", String, nullable=False, server_default=text("'first_half'")),
    Column("score_host", Integer, nullable=False, server_default=text("0")),
    Column("score_guest", Integer, nullable=False, server_default=text("0")),
    Column("events_count", Integer, nullable=False, server_default=text("0")),
    Index("ix_training_tick_run_at", "run_id", "at"),
)

# ProEl | Scorekeeper mode: przebiegi meczów EHF prowadzone w ProElu dla porównania z relacją
# EHF. Osobny tor jak `training_run`: nic nie trafia do `proel_matches`, ZPRP ani statystyk portalu.
# Jeden przebieg na osobę (sędzia albo instalacja) i mecz; wielu prowadzących równolegle.
scorekeeper_run = Table(
    "scorekeeper_run",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String, nullable=False, unique=True, index=True),
    Column("match_id", String, nullable=False, index=True),  # ev-<slug>-<ehf id>
    Column("event_slug", String, nullable=False),
    Column("owner_key", String, nullable=False),  # j:<judge_id> albo i:<install_id>
    Column("judge_id", String, nullable=True),
    Column("judge_name", String, nullable=True),
    Column("install_id", String, nullable=True),
    Column("device", String, nullable=True),
    Column("app_version", String, nullable=True),
    Column("status", String, nullable=False, server_default=text("'active'")),
    Column("rev", BigInteger, nullable=False, server_default=text("0")),
    Column("score_home", Integer, nullable=False, server_default=text("0")),
    Column("score_away", Integer, nullable=False, server_default=text("0")),
    Column("match_ms", BigInteger, nullable=False, server_default=text("0")),
    Column("half", Integer, nullable=False, server_default=text("1")),
    Column("events_count", Integer, nullable=False, server_default=text("0")),
    Column("data_json", JSONB, nullable=True),
    Column("compare_json", JSONB, nullable=True),
    Column("pct", Integer, nullable=True),
    Column("settled", Integer, nullable=False, server_default=text("0")),
    Column("level", String, nullable=True),
    Column("pinned", Boolean, nullable=False, server_default=text("false")),
    # Trening: mecz prowadzony po jego zakończeniu (z nagrania). Porównany z EHF,
    # ale nigdy główny przebieg i nie w podglądzie na żywo.
    Column("practice", Boolean, nullable=False, server_default=text("false")),
    Column("started_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("finished_at", DateTime(timezone=True), nullable=True),
    UniqueConstraint("match_id", "owner_key", name="uq_scorekeeper_run_owner"),
)

# 10c) Szkolenie STAŁE na jednym meczu (Superpuchar SPK/1).
#
# Osobno od `training_run`, choć obie tabele trzymają „przebieg ćwiczenia".
# Tamta należy do kursokonferencji: ma `event_id`, okno czasowe i wiele meczów,
# a punktem odniesienia jest konsensus grupy. Ta jest stała, dotyczy JEDNEGO
# meczu i ma wzorzec - oficjalny protokół, z którym każde podejście da się
# porównać zdarzenie po zdarzeniu. To inne pytanie i inne progi, więc wspólna
# tabela znaczyłaby mieszanie dwóch zestawień w jednym.
#
# `spk_reference` - wzorzec. Jeden obowiązujący wiersz (bierzemy najnowszy),
# ale bez `unique`, żeby dało się podejrzeć poprzednią wersję po korekcie.
spk_reference = Table(
    "spk_reference",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("match_number", String, nullable=False, index=True),
    Column("zprp_match_id", String, nullable=True),
    # Oś czasu w kształcie `ProtocolEvent` - dokładnie tym, który zapisuje
    # aplikacja. Bez tłumaczenia na własny format: każde tłumaczenie to miejsce,
    # w którym wzorzec i przebieg mogą zacząć znaczyć co innego.
    Column("timeline", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    # Składy, nazwy drużyn, wynik, data - wszystko, czego potrzebuje ekran
    # startowy i PDF z akcjami.
    Column("meta", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    # CAŁY dokument meczu, z którego wzorzec powstał.
    #
    # Po co, skoro `timeline` i `meta` już z niego wyszły: tryb skróconego
    # nagrania wczytuje sędziemu PIERWSZĄ POŁOWĘ jako gotowy stan meczu, a do
    # tego trzeba rzeczy, których w osi czasu nie ma - kafelków kar, upomnień,
    # czasów dla drużyny i składów. Trzymamy je razem z wzorcem, a nie sięgamy
    # po nie do `saved_matches`, bo wzorzec ma być zamrożony: poprawka
    # protokołu w ProElu nie może po cichu zmienić stanu, od którego zaczynają
    # sędziowie w trakcie ćwiczenia.
    Column("blob", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    #: "proel" (import z protokołu) albo "manual" (poprawiony ręcznie).
    Column("source", String, nullable=False, server_default=text("'proel'")),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# `spk_run` - jedno podejście jednego sędziego. Bez limitu podejść, więc
# `run_id` z telefonu jest kluczem, a `attempt` tylko numerem porządkowym.
#
# Województwo zapisujemy W CHWILI PODEJŚCIA, a nie doczytujemy przy
# zestawieniu: sędzia zmienia okręg, a wynik należy do tego, w którym wtedy
# był. Zestawienie sprzed roku nie ma prawa zmienić się samo.
spk_run = Table(
    "spk_run",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String, nullable=False, unique=True, index=True),
    Column("judge_id", String, nullable=True, index=True),
    Column("judge_name", String, nullable=True),
    Column("province", String, nullable=True, index=True),
    #: "baza" (numer sędziego), "proel" (konto ProEl), "device" (profil lokalny).
    Column("account_kind", String, nullable=False, server_default=text("'device'")),
    Column("install_id", String, nullable=True),
    Column("attempt", Integer, nullable=False, server_default=text("1")),
    #: "video" (nagranie, czas oceniany) albo "slides" (prezentacja).
    Column("mode", String, nullable=False, server_default=text("'video'")),
    Column("score", Numeric(5, 1), nullable=True),
    Column("score_json", JSONB, nullable=True),
    Column("data_json", JSONB, nullable=True),
    #: Ocena słowna od modelu językowego: {"summary", "model", "generatedAt"}.
    #: NULL = jeszcze się pisze albo się nie udała - klient dopyta.
    Column("ai_json", JSONB, nullable=True),
    Column("app_version", String, nullable=True),
    Column(
        "started_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column("ended_at", DateTime(timezone=True), nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
    Index("ix_spk_run_province_score", "province", "score"),
)

# `spk_settings` - ustawienia sprawdzianu, które NIE wynikają z wzorca:
# adresy nagrań (pełnego i skrótu). Jeden wiersz JSONB, jak `training_event`,
# bo to ustawienie, którego kształt jeszcze urośnie.
spk_settings = Table(
    "spk_settings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("payload", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# 11) Zgłoszenia od userów
user_reports = Table(
  "user_reports", metadata,
  Column("id", Integer, primary_key=True, autoincrement=True),
  Column("judge_id", String, nullable=False, index=True),
  Column("full_name", String, nullable=False),
  Column("phone", String, nullable=False),
  Column("email", String, nullable=True),
  Column("type", String, nullable=False),       # "pomysl", "awaria", "pytanie"
  Column("content", Text, nullable=False),
    Column(
    "created_at",
    DateTime(timezone=True),
    server_default=func.now(),
    nullable=False
  ),
  Column(
    "is_read",
    Boolean,
    nullable=False,
    server_default=text("false")    # ← to dodaj
  ),
  # ── Komunikator (dołożone bez ruszania kolumn wyżej) ────────────────────
  # Stare zgłoszenia stają się wątkami: treść pierwszej wiadomości zostaje
  # w `content`, odpowiedzi lądują w user_report_messages.
  Column("status", String, nullable=False, server_default=text("'open'")),  # open | in_progress | closed
  Column("title", Text, nullable=True),          # tytuł generowany przez AI
  # `is_read` zostaje dla starych klientów; nowy panel patrzy na unread_by_admin
  # i zapisuje OBIE kolumny naraz, żeby stary APK dalej widział to samo.
  Column("unread_by_admin", Boolean, nullable=False, server_default=text("true")),
  Column("unread_by_user", Boolean, nullable=False, server_default=text("false")),
  Column(
    "updated_at",
    DateTime(timezone=True),
    server_default=func.now(),
    onupdate=func.now(),
    nullable=False,
  ),
)

# 11b) Wiadomości w wątku zgłoszenia
user_report_messages = Table(
  "user_report_messages", metadata,
  Column("id", Integer, primary_key=True, autoincrement=True),
  Column(
    "report_id",
    Integer,
    ForeignKey("user_reports.id", ondelete="CASCADE"),
    nullable=False,
    index=True,
  ),
  Column("sender_type", String, nullable=False),   # "user" | "admin"
  Column("sender_id", String, nullable=False),     # judge_id nadawcy
  Column("sender_name", String, nullable=True),
  Column("content", Text, nullable=False),
  Column("attachment_url", Text, nullable=True),   # "__archived__" po sprzątaniu
  # Kilka zdjęć w jednej wiadomości (od 11.09.2026). `attachment_url` dalej
  # niesie PIERWSZE z nich - starsze wersje aplikacji czytają tylko tamto pole.
  Column("attachment_urls", JSONB, nullable=True),
  Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# 12) Wpisy admina
admin_posts = Table(
  "admin_posts", metadata,
  Column("id", Integer, primary_key=True, autoincrement=True),
  Column("title", String, nullable=False),
  Column("content", Text, nullable=False),
  Column("link", String, nullable=True),
  # ⬇⬇⬇ NOWE ⬇⬇⬇
  Column("button_text", String, nullable=True),  # tekst przycisku w appce
  Column("target_filters", JSON, nullable=True), # jak w forced_logout_rules.filters
  Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# (13) Tabela do zapisu ostatniego logowania
login_records = Table(
  "login_records",
  metadata,
  Column("judge_id", String, primary_key=True),
  Column("full_name", String, nullable=False),
  Column("photo_url", String, nullable=False, server_default=""),
  Column("last_login_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),

  Column("app_version", String, nullable=True),            # np. "1.4.0"
  Column("app_opens", Integer, nullable=True),             # licznik wejść
  Column("last_open_at", DateTime(timezone=True), nullable=True),  # data ostatniego wejścia
  Column("province", String, nullable=True),
    # ✅ NOWE: JSON z konfiguracją użytkownika (np. dane urządzenia / ustawienia)
  Column(
      "config_json",
      JSONB,
      nullable=False,
      server_default=text("'{}'::jsonb"),
  ),
)

# (13.1) Tabela sędziów per-województwo (z badge'ami)
province_judges = Table(
  "province_judges",
  metadata,
  Column("judge_id", String, primary_key=True),            # ID sędziego
  Column("full_name", String, nullable=False),             # Imię i nazwisko
  Column("province", String, nullable=False, index=True),  # Województwo
  Column("badges", JSON, nullable=False, server_default="{}"),  # NOWE: JSON z badge'ami
  Column("photo_url", String, nullable=False, server_default=""),
  Column(
      "updated_at",
      DateTime(timezone=True),
      server_default=func.now(),
      onupdate=func.now(),
      nullable=False,
  ),
)

# (13.1b) Sędzia NIEAKTYWNY w okręgu (baza.zprp.pl) - trwały do odwołania.
# Wiersz istnieje = nieaktywny; przywrócenie kasuje wiersz, a ślad zostaje w logu.
province_judge_inactive = Table(
  "province_judge_inactive",
  metadata,
  Column("judge_id", String, primary_key=True),
  Column("province_key", String, nullable=False, index=True),  # klucz bez ogonków ("SLASKIE")
  Column("name", String, nullable=False, server_default=""),
  Column("since", DateTime(timezone=True), nullable=False, server_default=func.now()),
  Column("by_id", String, nullable=True),
  Column("by_name", String, nullable=True),
  Column("note", String, nullable=True),
)

# Historia zmian statusu (kto, kiedy, notatka); wpis source='seed' to znacznik stanu początkowego.
province_judge_status_log = Table(
  "province_judge_status_log",
  metadata,
  Column("id", Integer, primary_key=True, autoincrement=True),
  Column("province_key", String, nullable=False, index=True),
  Column("judge_id", String, nullable=False, index=True),
  Column("name", String, nullable=False, server_default=""),
  Column("inactive", Boolean, nullable=False),
  Column("at", DateTime(timezone=True), nullable=False, server_default=func.now()),
  Column("by_id", String, nullable=True),
  Column("by_name", String, nullable=True),
  Column("note", String, nullable=True),
  Column("source", String, nullable=False, server_default="manual"),
)

# 13.2) Badge sędziów okręgowych
badges = Table(
    "badges",
    metadata,
    Column("id", Integer, primary_key=True, index=True),
    Column("name", String, nullable=False, unique=True, index=True),
    Column("meta_json", JSONB, nullable=False, server_default="{}"),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# (14) Jednopolowa tabela z terminu wymuszonego wylogowania
forced_logout = Table(
    "forced_logout",
    metadata,
    # pojedynczy wiersz o id=1
    Column("id", Integer, primary_key=True, default=1),
    Column(
        "logout_at",
        DateTime(timezone=True),
        nullable=False,
        comment="Globalny termin wymuszonego wylogowania"
    ),
)

# 14.1) Wiele reguł wymuszonego wylogowania (targetowane)
forced_logout_rules = Table(
    "forced_logout_rules",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("logout_at", DateTime(timezone=True), nullable=False),
    # JSON z opcjonalnymi filtrami:
    # {"judge_ids": ["123","456"], "provinces": ["ŚLĄSKIE","MAZOWIECKIE"], "versions": ["1.23.14","1.24.0"]}
    Column("filters", JSON, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# 15) News Masters – listy per województwo
news_masters = Table(
    "news_masters", metadata,
    Column("province", String, primary_key=True),   # Np. "ŚLĄSKIE"
    Column("judges", JSONB, nullable=False, server_default="[]")  # lista ID-ów sędziów
)

# 16) Calendar Masters – listy per województwo
calendar_masters = Table(
    "calendar_masters", metadata,
    Column("province", String, primary_key=True),
    Column("judges", JSONB, nullable=False, server_default="[]")
)

# 17) Match Masters – listy per województwo
match_masters = Table(
    "match_masters", metadata,
    Column("province", String, primary_key=True),
    Column("judges", JSONB, nullable=False, server_default="[]")
)

# 17.4) Teach Masters – listy per województwo
teach_masters = Table(
    "teach_masters",
    metadata,
    Column("province", String, primary_key=True),                 # np. "ŚLĄSKIE"
    Column("judges", JSONB, nullable=False, server_default="[]"), # lista ID sędziów
)

# 17.1) ZPRP Master – uprawnieni do funkcji ZPRP
zprp_masters = Table(
    "zprp_masters",
    metadata,
    Column("judge_id", String, primary_key=True),
)

# 17.2) Aktywne okręgi (proste włącz/wyłącz per województwo)
active_provinces = Table(
    "active_provinces",
    metadata,
    Column("province", String, primary_key=True),                 # np. "ŚLĄSKIE"
    Column("enabled", Boolean, nullable=False, server_default=text("false")),
    Column("updated_at", DateTime(timezone=True),
           server_default=func.now(), onupdate=func.now()),
)

# 17.3) Kluby rozliczane (lista/JSON klubów per województwo)
settlement_clubs = Table(
    "settlement_clubs",
    metadata,
    Column("province", String, primary_key=True),                 # np. "ŚLĄSKIE"
    Column("clubs", JSONB, nullable=False, server_default="[]"),  # dowolny JSON; domyślnie []
    Column("updated_at", DateTime(timezone=True),
           server_default=func.now(), onupdate=func.now()),
)


# 18) Pliki źródłowe
json_files = Table(
  "json_files", metadata,
  Column("key", String, primary_key=True),
  Column("content", JSON, nullable=False),            
  Column("enabled", Boolean, nullable=False, default=False),
  Column("updated_at", DateTime(timezone=True),
         server_default=func.now(), onupdate=func.now()),
)

# 18.1) Stawki okręgowe per województwo (WERSJONOWANE)
okreg_rates = Table(
    "okreg_rates",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),  # NOWE PK
    Column("province", String, nullable=False, index=True),       # już nie PK
    Column("content", JSON, nullable=False),
    # zachowujemy "enabled" jako aktywność (zgodność wsteczna)
    Column("enabled", Boolean, nullable=False, server_default=text("false")),
    # NOWE: okres obowiązywania
    Column("valid_from", Date, nullable=True),
    Column("valid_to", Date, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

# 18.1b) Stawki CENTRALNE (jedna tabela krajowa, WERSJONOWANE)
#
# Odpowiednik `okreg_rates`, tylko bez wojewodztwa: Tabela Ryczaltow
# Sedziowskich ZPRP obowiazuje w calym kraju. Wersja jest wybierana DATA MECZU,
# nie dzisiejsza - inaczej kazda nowa uchwala przeliczylaby archiwum i
# statystyki rozliczonych sezonow rozjechalyby sie z przelewami.
#
# `content` to PELNA, juz scalona tabela (kszalt `calcRates.json` bez bloku
# roznicowego). Klient niczego nie scala - wybiera wiersz i czyta.
central_rates = Table(
    "central_rates",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("content", JSON, nullable=False),
    # krotki opis dla czlowieka, np. numer uchwaly
    Column("label", String, nullable=True),
    Column("enabled", Boolean, nullable=False, server_default=text("true")),
    Column("valid_from", Date, nullable=True),
    Column("valid_to", Date, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)


# 18.1c) Moduły okręgowe włączane per województwo
#
# `active_provinces` mówi tylko „okręg działa albo nie". Statystyki sędziego
# i Rozliczenia to dwie osobne rzeczy, włączane niezależnie - okręg może chcieć
# pokazać sędziom ich mecze, a nie chcieć jeszcze pokazywać kwot. Tabela jest
# ogólna (moduł jako tekst), żeby kolejny moduł nie wymagał migracji.
province_modules = Table(
    "province_modules",
    metadata,
    Column("province", String, primary_key=True),
    Column("module", String, primary_key=True),  # "stats" | "settlements"
    Column("enabled", Boolean, nullable=False, server_default=text("false")),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)


# Konfigurowalne okresy wypłat sędziowskich. Jeden dokument JSON na okręg
# pozwala przechowywać wiele sezonów i dwa okresy kończące się w tym samym
# miesiącu (na Śląsku grudzień 2026), czego nie da się opisać samym YYYY-MM.
province_settlement_period_settings = Table(
    "province_settlement_period_settings",
    metadata,
    Column("province", String, primary_key=True),
    Column("periods_json", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)


# 18.1d) Mecze sędziego do statystyk i rozliczeń
#
# Jeden wiersz = JEDNA OBSADA (sędzia + mecz + rola). Trzymamy FAKTY, nie kwoty:
# stawka potrafi się zmienić uchwałą wstecz, a przeliczenie kilkuset wierszy
# jest darmowe. Dzięki temu przełącznik „uwzględniaj przyszłe mecze" jest
# zwykłym filtrem zapytania, a nie drugim zestawem danych.
#
# `origin`:
#   "district" - mecz z terminarza okręgu (`province_matches`)
#   "outside"  - mecz spoza okręgu z listy meczów sędziego; wchodzą TYLKO
#                role stolikowe, bo boiskowych spoza okręgu okręg nie rozlicza
province_settlement_matches = Table(
    "province_settlement_matches",
    metadata,
    Column("province", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("match_key", String, primary_key=True),
    Column("season", String, nullable=True, index=True),
    Column("match_at", DateTime(timezone=True), nullable=True, index=True),
    Column("match_code", String, nullable=True),
    Column("role", String, nullable=True),
    Column("level", String, nullable=True),      # cup | district | central
    Column("origin", String, nullable=False, server_default=text("'district'")),
    Column("city", String, nullable=True),
    Column("hall", String, nullable=True),
    Column("home_city", String, nullable=True),
    Column("teams", String, nullable=True),
    Column("round_text", String, nullable=True),
    Column("series_text", String, nullable=True),
    Column("distance_km", Float, nullable=True),
    Column("distance_source", String, nullable=True),
    Column("approved", Boolean, nullable=True),
    Column("active", Boolean, nullable=False, server_default=text("true")),
    # Home city frozen by an official settlement document (06.11.2026): once a
    # match is on an issued document, refreshes keep home_city and distance.
    Column("home_locked_doc", String, nullable=True),
    Column("home_locked_at", DateTime(timezone=True), nullable=True),
    Column("first_seen_at", DateTime(timezone=True), server_default=func.now()),
    Column("last_seen_at", DateTime(timezone=True), server_default=func.now()),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)


# Historia miejsca zamieszkania sędziego (06.11.2026, `settlement_home_rules`):
# „do dnia X włącznie mieszkał w Y". Wpisuje okręg w panelu albo z wgranej listy
# przejazdów. Mecze do X liczą dojazd z Y, późniejsze z miasta z ZPRP.
province_settlement_home_history = Table(
    "province_settlement_home_history",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("judge_id", String, nullable=False),
    Column("city", String, nullable=False),
    Column("valid_until", Date, nullable=False),
    Column("source", String, nullable=False, server_default=text("'manual'")),
    Column("source_ref", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    UniqueConstraint("province", "judge_id", "valid_until", name="uq_settlement_home_history_day"),
)


# 18.1e) Przebiegi odświeżania - żeby było widać, kiedy dane ostatnio zeszły
province_settlement_runs = Table(
    "province_settlement_runs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("kind", String, nullable=False),  # "cron" | "manual"
    Column("started_at", DateTime(timezone=True), server_default=func.now()),
    Column("finished_at", DateTime(timezone=True), nullable=True),
    Column("ok", Boolean, nullable=True),
    Column("judges", Integer, nullable=True),
    Column("matches", Integer, nullable=True),
    Column("outside_matches", Integer, nullable=True),
    Column("error", String, nullable=True),
    # Znak zycia przebiegu - pobranie sezonow wstecz trwa dluzej niz regula
    # „trup po 25 min" liczona od startu. Patrz `settlement_runs.run_is_active`.
    Column("heartbeat_at", DateTime(timezone=True), nullable=True),
    # Jakie sezony objal przebieg, np. „2026/2027" albo „2026/2027,2025/2026".
    Column("seasons", String, nullable=True),
    # Prawdziwy postep: klucz etapu (np. "km") i licznik w jego obrebie.
    Column("stage", String, nullable=True),
    Column("stage_done", Integer, nullable=True),
    Column("stage_total", Integer, nullable=True),
)


# 18.1e2) Sezony pobrane w CALOSCI co najmniej raz
#
# Pierwsze odswiezenie okregu wczytuje wszystkie sezony, kolejne tylko biezacy,
# a reczne nadrabia te, ktorych tu nie ma. Wiersz powstaje dopiero wtedy, gdy
# przebieg przeszedl liste meczow KAZDEGO sedziego dla tego sezonu bez bledu.
province_settlement_seasons = Table(
    "province_settlement_seasons",
    metadata,
    Column("province", String, primary_key=True),
    Column("season", String, primary_key=True),
    Column("completed_at", DateTime(timezone=True), nullable=False),
    Column("run_id", Integer, nullable=True),
    Column("matches", Integer, nullable=True),
)


# ---------------------------------------------------------------------------
# Archiwum meczów okręgu (16.09.2026)
#
# Wspólne źródło sezonów dla Statystyk okręgowych i analizy obsad. Serwer
# składa sezon tak, jak dotąd robiła to przeglądarka (`app/archive_rules.py`),
# a ekran dostaje go jednym zapytaniem. Zamknięty sezon buduje się raz,
# bieżący nocą. Rozliczenia zostają na `province_settlement_matches`.
# ---------------------------------------------------------------------------

zprp_archive_seasons = Table(
    "zprp_archive_seasons",
    metadata,
    Column("province", String, primary_key=True),
    Column("season_id", String, primary_key=True),          # ID_sezon ZPRP
    Column("season_label", String, nullable=False),          # „2025/2026"
    Column("season_start", Integer, nullable=False),         # 2025
    Column("wzpr_code", String, nullable=True),
    Column("schema", Integer, nullable=False, server_default=text("0")),
    Column("closed", Boolean, nullable=False, server_default=text("false")),
    Column("matches", Integer, nullable=False, server_default=text("0")),
    Column("outside_stage", String, nullable=False, server_default=text("'none'")),
    Column("outside_scanned", Integer, nullable=False, server_default=text("0")),
    Column("outside_total", Integer, nullable=False, server_default=text("0")),
    Column("counters_json", JSON().with_variant(JSONB, "postgresql"), nullable=True),
    # Gotowy `ProvinceDataset` bez sędziów, gzip - wysyłany bez składania na nowo.
    Column("payload_gz", LargeBinary, nullable=True),
    Column("etag", String, nullable=True),
    Column("built_at", DateTime(timezone=True), nullable=True),
    Column("started_at", DateTime(timezone=True), nullable=True),
    Column("heartbeat_at", DateTime(timezone=True), nullable=True),
    Column("error", String, nullable=True),
)

zprp_archive_matches = Table(
    "zprp_archive_matches",
    metadata,
    Column("province", String, primary_key=True),
    Column("season_id", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("ord", Integer, nullable=False, server_default=text("0")),
    Column("origin", String, nullable=False),                # district | outside
    Column("code", String, nullable=True),
    Column("match_at", DateTime(timezone=True), nullable=True),
    Column("slim_json", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    # Wyciąg ze szczegółów meczu (i sam mecz dla spoza okręgu) - pozwala
    # przebudować sezon bez pytania API o mecze, które się nie zmieniły.
    Column("details_json", JSON().with_variant(JSONB, "postgresql"), nullable=True),
    Column("details_at", DateTime(timezone=True), nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now()),
)
Index("ix_zprp_archive_matches_season", zprp_archive_matches.c.province, zprp_archive_matches.c.season_id)

# Lista „Sędziowie i Delegaci" okręgu w kształcie `OfficialInfo` z BAZA_web.
zprp_archive_officials = Table(
    "zprp_archive_officials",
    metadata,
    Column("province", String, primary_key=True),
    Column("officials_json", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    Column("etag", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now()),
)

# Historia automatycznej publikacji śląskich stolików ligowych w Joomla.
joomla_table_publications = Table(
    "joomla_table_publications",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("checked_at", DateTime(timezone=True), nullable=False, server_default=func.now(), index=True),
    Column("season_id", String, nullable=True),
    Column("season_label", String, nullable=True),
    Column("filename", String, nullable=False),
    Column("fingerprint", String, nullable=True),
    Column("previous_fingerprint", String, nullable=True),
    Column("status", String, nullable=False),  # published | unchanged | error | skipped
    Column("trigger", String, nullable=False, server_default=text("'scheduled'")),
    Column("changed", Boolean, nullable=False, server_default=text("false")),
    Column("matches", Integer, nullable=False, server_default=text("0")),
    Column("message", Text, nullable=True),
    Column("public_url", Text, nullable=True),
)


# Ślad po jednorazowych poprawkach danych.
#
# Bez niego każdy restart serwera powtarzałby poprawkę, a ta, która kasuje
# rejestr sezonów, kończyłaby się pobieraniem całej historii z ZPRP od nowa.
app_migrations = Table(
    "app_migrations",
    metadata,
    Column("name", String, primary_key=True),
    Column("ran_at", DateTime(timezone=True), nullable=False),
)


# ---------------------------------------------------------------------------
# Moduł obsadowego
#
# To, czego ZPRP o sędzim nie wie, a automat obsady wiedzieć musi: preferowane
# dni, wymóg doświadczonego partnera, pary, przerwy i pary „nigdy razem".
# ---------------------------------------------------------------------------

province_judge_settings = Table(
    "province_judge_settings",
    metadata,
    Column("province", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("full_name", String, nullable=True),
    # Automat dostawia mu wyłącznie sędziego centralnego boiskowego (I, LC, SL).
    Column("needs_experienced", Boolean, nullable=False, server_default=text("false")),
    # Nie prowadzi meczu SAM: mecze z jednym boiskowym (Dzieci, Młodzik młodszy)
    # są dla niego zamknięte, w parze sędziuje normalnie (01.10.2026).
    Column("no_solo", Boolean, nullable=False, server_default=text("false")),
    # Dni tygodnia, w które sędzia woli sędziować: 0 = poniedziałek, 6 = niedziela.
    Column(
        "preferred_days",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column("note", String, nullable=True),
    # Rola w obsadzie ustawiona przez okręg (25.09.2026): "both" / "table" /
    # "field"; pusto = według ról z listy ZPRP (`assignment_people.role_refusal`).
    Column("assign_role", String, nullable=True),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

# Pary, których automat nie postawi razem. Jeden sędzia może mieć ich kilka.
province_judge_blocks = Table(
    "province_judge_blocks",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("other_judge_id", String, nullable=False, index=True),
    Column("reason", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Przerwy sędziego: chwilowo poza automatem. Zakresów może być kilka, a te
# starsze niż tydzień sprzątamy przy odczycie - po co komu zeszłoroczny urlop.
province_judge_pauses = Table(
    "province_judge_pauses",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("date_from", Date, nullable=False),
    Column("date_to", Date, nullable=False),
    Column("reason", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Pary sędziowskie: „own" układa obsadowy, „zprp" przychodzi z listy związku
# („Para z: NAZWISKO Imię"). Własna wygrywa, ZPRP uzupełnia braki.
province_judge_pairs = Table(
    "province_judge_pairs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("partner_id", String, nullable=False),
    Column("source", String, nullable=False, server_default=text("'own'")),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Uprawnienia do szczebli z formularza obsady ZPRP: (SL)(LC)(PP)(MP)(I)(II)(III)(Mł).
#
# ⚠ Kluczem jest NAZWISKO, nie numer: `value` opcji w formularzu ZPRP nie jest
# stałym numerem sędziego (przenumerowuje je filtr), a nazwisko jest jedynym
# stałym podpisem opcji. Zbieramy je przy każdym otwarciu formularza.
zprp_judge_grades = Table(
    "zprp_judge_grades",
    metadata,
    Column("name_key", String, primary_key=True),
    Column("full_name", String, nullable=False),
    Column(
        "letters",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

# Prawa do formularza obsady per (konto ZPRP, mecz) - ostatni odczyt, po którym
# panel od razu zna gniazda. Klucz konta to skrót loginu; zapis w ZPRP dalej
# czyta formularz na żywo. Patrz `app/assignment_rights.py`.
assignment_form_rights = Table(
    "assignment_form_rights",
    metadata,
    Column("account_key", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("rights", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    Column("read_at", DateTime(timezone=True), nullable=False, index=True),
)

# Mecze, które obsadowy układa RĘCZNIE - automat ich nie rusza.
province_match_manual = Table(
    "province_match_manual",
    metadata,
    Column("province", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Przebiegi automatu: plan, raport i ślad publikacji do ZPRP.
province_assignment_runs = Table(
    "province_assignment_runs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Column("date_from", Date, nullable=True),
    Column("date_to", Date, nullable=True),
    Column(
        "params_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column(
        "plan_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column(
        "report_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column("applied_at", DateTime(timezone=True), nullable=True),
    Column("applied_count", Integer, nullable=True),
)

# Ustawienia klubu DLA OBSADY - osobno od rozliczeniowych (`province_clubs`).
#
# To dwie różne rozmowy z klubem: tamta jest o pieniądzach, ta o tym, kogo klub
# stawia przy stoliku, gdy gra u siebie. Trzymanie ich w jednej tabeli kusiłoby,
# żeby „rozlicza przez okręg" zaczęło coś znaczyć dla automatu - a nie znaczy.
province_club_assignment = Table(
    "province_club_assignment",
    metadata,
    Column("province", String, primary_key=True),
    Column("club_id", String, primary_key=True),
    # Czy klub daje JEDNEGO stolikowego z własnych ludzi, grając u siebie.
    # ⚠ Okręg zawsze posyła co najmniej jednego, więc to pole jest 0 albo 1:
    # całego stolika klubowi nie zostawiamy.
    Column("table_by_club", Integer, nullable=False, server_default=text("0")),
    # Od kiedy deklaracja działa na OBCIĄŻENIA klubu (panel klubów liczy wtedy
    # tylko jednego stolikowego z okręgu). Automatu data nie obchodzi - on
    # planuje mecze przyszłe. Bez daty zmiana w połowie sezonu przeliczyłaby
    # wstecz mecze już rozliczone z klubem; ta sama zasada co `settles_since`.
    # Pusta przy `table_by_club = 1` znaczy „od zawsze".
    Column("table_by_club_since", Date, nullable=True),
    # Klub prosi, żeby nie wysyłać tu sędziów z tego samego miasta.
    Column("avoid_local", Boolean, nullable=False, server_default=text("false")),
    Column("note", String, nullable=True),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)


# Co przebieg automatu FAKTYCZNIE zmienił w bazie związku.
#
# Bez tego „cofnij" nie ma czego cofać: `province_assignment_runs` trzyma PLAN,
# a plan to jeszcze nie obsada - człowiek część propozycji odznacza, część
# zapisów potrafi nie przejść. Tutaj ląduje wyłącznie to, co przeszło, razem
# z tym, KTO STAŁ W GNIEŹDZIE PRZEDTEM - i to `before_id` jest całą wartością
# tej tabeli, bo bez niego cofnięcie umiałoby tylko zwolnić gniazdo.
province_assignment_changes = Table(
    "province_assignment_changes",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("run_id", Integer, nullable=True, index=True),
    Column("match_id", String, nullable=False, index=True),
    Column("match_code", String, nullable=True),
    Column("slot", String, nullable=False),
    # Kto stanął w gnieździe.
    Column("judge_id", String, nullable=True),
    Column("judge_name", String, nullable=True),
    # Kto stał tam przedtem. Puste = gniazdo było wolne.
    Column("before_id", String, nullable=True),
    Column("before_name", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    # Wypełnione, gdy zmianę cofnięto. Wiersz zostaje - historia ma pokazywać
    # także to, co zostało odwołane, razem z powodem.
    Column("undone_at", DateTime(timezone=True), nullable=True),
    Column("undo_note", String, nullable=True),
)
Index(
    "ix_province_assignment_changes_run",
    province_assignment_changes.c.province,
    province_assignment_changes.c.run_id,
)


# ---------------------------------------------------------------------------
# Analiza obsad (16.09.2026) - patrz `app/assignment_insights.py`
# ---------------------------------------------------------------------------

# Ręczne oznaczenie trudności meczu przez obsadowego („hard" | „easy").
province_match_difficulty = Table(
    "province_match_difficulty",
    metadata,
    Column("province", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("mark", String, nullable=False),
    Column("note", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Wagi składników trudności ustawione suwakami w karcie Analiza.
province_insight_settings = Table(
    "province_insight_settings",
    metadata,
    Column("province", String, primary_key=True),
    Column("weights_json", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now()),
)

# Wnioski wybrane dla Automatu: punkty albo twarda zasada, z siłą.
province_insight_rules = Table(
    "province_insight_rules",
    metadata,
    Column("province", String, primary_key=True),
    Column("rule_key", String, primary_key=True),
    Column("enabled", Boolean, nullable=False, server_default=text("false")),
    Column("mode", String, nullable=False, server_default=text("'points'")),
    Column("strength", Integer, nullable=False, server_default=text("50")),
    Column("params_json", JSON().with_variant(JSONB, "postgresql"), nullable=True),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now()),
)

# Policzone fakty o meczach (składniki trudności) - drogie liczenie idzie nocą,
# a podgląd z innymi wagami składa się z nich od ręki.
province_insight_facts = Table(
    "province_insight_facts",
    metadata,
    Column("province", String, primary_key=True),
    Column("facts_gz", LargeBinary, nullable=False),
    Column("matches", Integer, nullable=False, server_default=text("0")),
    Column("seasons", String, nullable=True),
    Column("computed_at", DateTime(timezone=True), nullable=False),
)


# Odległości miasto-miasto policzone przez Google - pamięć, żeby nie pytać (i nie
# płacić) drugi raz. Tabela okręgu (`okreg_distances`) jest zawsze pierwsza.
city_distances = Table(
    "city_distances",
    metadata,
    Column("from_key", String, primary_key=True),
    Column("to_key", String, primary_key=True),
    Column("km", Float, nullable=False),
    Column("source", String, nullable=False, server_default=text("'google'")),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)


# Geometria najkrótszej trasy Google (zakodowana polilinia) do mapy przejazdu w
# panelu Rozliczeń. Klucze jak w `city_distances` (dom|województwo, hala). Tabela
# okręgu i ZPRP nie mają geometrii - dla nich panel rysuje łuk.
city_route_shapes = Table(
    "city_route_shapes",
    metadata,
    Column("from_key", String, primary_key=True),
    Column("to_key", String, primary_key=True),
    Column("encoded", Text, nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)


# Pamięć porażek pomiaru Google (rozliczenia okręgu). Para, dla której Google nie
# dał wyniku ("nokm") albo dał km bez geometrii ("noshape"), nie jest mierzona od
# nowa przy każdym odświeżeniu - ważność liczy kod (7 i 30 dni). Klucze jak w
# `city_distances` (dom|województwo, hala z adresem).
settlement_pair_failures = Table(
    "settlement_pair_failures",
    metadata,
    Column("from_key", String, primary_key=True),
    Column("to_key", String, primary_key=True),
    Column("kind", String, nullable=False),          # "nokm" | "noshape"
    Column("checked_at", DateTime(timezone=True), server_default=func.now()),
)


# 18.1f) Wygenerowane dokumenty - numeracja SL/01/2026/1
#
# Numer musi być niepowtarzalny w obrębie okręgu, miesiąca i rodzaju dokumentu,
# bo trafia do księgowości. Licznik prowadzi baza, a nie człowiek.
province_settlement_documents = Table(
    "province_settlement_documents",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("kind", String, nullable=False),        # "zestawienie" | "przejazdy"
    Column("period_year", Integer, nullable=False),
    Column("period_month", Integer, nullable=False),
    Column("seq", Integer, nullable=False),
    Column("number", String, nullable=False),
    Column("date_from", Date, nullable=True),
    Column("date_to", Date, nullable=True),
    Column("include_future", Boolean, nullable=False, server_default=text("false")),
    Column("judge_ids", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("totals_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    # „anulowana" = numer unieważniony (odblokowany podział na listy). Numer
    # zostaje w księdze i nigdy nie wraca do puli. Pusto = dokument ważny.
    Column("status", String, nullable=True),
)


# 18.1g) Hala meczu z publicznego API rozgrywek
#
# Terminarz podaje halę jednym napisem i scraper zgaduje, gdzie kończy się jej
# nazwa, a zaczyna miasto. API (`pokaz_mecze_szczegoly.php`) podaje `Hala_miasto`
# wprost - a to od miasta zależy dopasowanie do tabeli odległości. Pamiętamy
# odpowiedzi, żeby każde odświeżenie okręgu nie kosztowało tysięcy zapytań.
zprp_match_venues = Table(
    "zprp_match_venues",
    metadata,
    Column("match_id", String, primary_key=True),   # IdZawody
    Column("city", String, nullable=True),
    Column("hall", String, nullable=True),
    Column("street", String, nullable=True),
    Column("number", String, nullable=True),
    Column("fetched_at", DateTime(timezone=True), server_default=func.now()),
)

# Nazwiska sędziów z publicznego API meczu (`NrSedzia_*` + `_nazwisko`).
# Zapas dla kogoś, kogo lista okręgu nie nazywa - w zestawieniu stał wtedy goły
# numer („465"). Numer sędziego jest w ZPRP globalny, stąd brak kolumny okręgu.
zprp_judges_seen = Table(
    "zprp_judges_seen",
    metadata,
    Column("judge_id", String, primary_key=True),
    Column("full_name", String, nullable=False),     # „Wojciech BLOCH"
    Column("home_city", String, nullable=True),
    Column("match_id", String, nullable=True),       # mecz, z którego wzięliśmy dane
    Column("seen_at", DateTime(timezone=True), server_default=func.now()),
)

# Załączniki meczu ukryte na rozgrywki.zprp.pl (`hide_attachment.php`).
# Ukryty plik znika z publicznego API meczu, więc bez tej księgi nie byłoby
# skąd wziąć listy „do przywrócenia". Jeden wiersz na parę (mecz, załącznik):
# ponowne ukrycie po przywróceniu odświeża `hidden_at` i zeruje `restored_at`.
# Reguły i zapis: `app/zprp_hidden_attachments.py`.
zprp_hidden_attachments = Table(
    "zprp_hidden_attachments",
    metadata,
    Column("zprp_match_id", String, primary_key=True),   # IdZawody
    Column("attachment_id", String, primary_key=True),   # protokol_id z API
    Column("filename", String, nullable=True),
    Column("label", String, nullable=True),
    Column("file_url", String, nullable=True),
    Column("is_pdf", Boolean, nullable=False, server_default=text("false")),
    Column("hidden_at", DateTime(timezone=True), server_default=func.now()),
    Column("hidden_by_name", String, nullable=True),
    Column("hidden_by_judge_id", String, nullable=True),
    Column("restored_at", DateTime(timezone=True), nullable=True),
    Column("restored_by_name", String, nullable=True),
)


# 18.1h) Panel klubów: rozgrywki i drużyny z sezonu
#
# Drzewo SEZON -> ROZGRYWKI -> DRUŻYNA -> KLUB, zczytywane kontem komisyjnym
# (patrz `province_clubs_scrape`). Jedna drużyna gra czasem w dwóch
# rozgrywkach, stąd `competition_id` w kluczu.
province_competitions = Table(
    "province_competitions",
    metadata,
    Column("province", String, primary_key=True),
    Column("season", String, primary_key=True),          # "2026/2027"
    Column("competition_id", String, primary_key=True),  # IdRozgr
    Column("season_id", String, nullable=True),          # numer sezonu w ZPRP (195)
    Column("name", String, nullable=False, server_default=""),
    Column("code", String, nullable=True),               # IIK4, S/JmM
    Column("gender", String, nullable=True),
    Column("category", String, nullable=True),
    Column("kind", String, nullable=True),
    Column("state", String, nullable=True),
    Column("teams_required", Integer, nullable=True),
    Column("teams_registered", Integer, nullable=True),
    Column("fetched_at", DateTime(timezone=True), server_default=func.now()),
)

province_club_teams = Table(
    "province_club_teams",
    metadata,
    Column("province", String, primary_key=True),
    Column("season", String, primary_key=True),
    Column("team_id", String, primary_key=True),
    Column("competition_id", String, primary_key=True),
    Column("team_name", String, nullable=False, server_default=""),
    # Klucz porównania z nazwą gospodarza w meczu - mecze nie niosą numeru drużyny.
    Column("name_key", String, nullable=False, server_default="", index=True),
    Column("team_province", String, nullable=True),
    Column("club_id", String, nullable=True, index=True),
    Column("category", String, nullable=True),
    Column("gender", String, nullable=True),
    Column("competition_name", String, nullable=True),
    Column("competition_code", String, nullable=True),
    Column("fetched_at", DateTime(timezone=True), server_default=func.now()),
)

# Ustawienia klubu: nazwa do pokazania i to, czy okręg w ogóle go obciąża.
province_clubs = Table(
    "province_clubs",
    metadata,
    Column("province", String, primary_key=True),
    Column("club_id", String, primary_key=True),
    Column("display_name", String, nullable=True),
    Column("settles_via_district", Boolean, nullable=False, server_default=text("true")),
    Column("settles_since", Date, nullable=True),
    Column("note", String, nullable=True),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# Wspólny budżet klubów: kilka numerów ZPRP rozliczanych jako jeden klub
# (reguła w `app/province_club_budgets_rules.py`). Członkowie jako JSON w kolumnie
# tekstowej - asyncpg pod `databases` i tak oddaje JSONB napisem. Pusta nazwa =
# nazwa klubu głównego z panelu.
province_club_budgets = Table(
    "province_club_budgets",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("name", String, nullable=True),
    Column("primary_club_id", String, nullable=False),
    Column("member_ids", Text, nullable=False, server_default=text("'[]'")),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# Wpłaty i wypłaty. Saldo liczy się z nich i z obciążeń meczowych - nie trzymamy
# go w kolumnie, bo poprawiona wstecz stawka ma je zmieniać sama.
province_club_entries = Table(
    "province_club_entries",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("club_id", String, nullable=False, index=True),
    Column("team_id", String, nullable=True),
    Column("team_name", String, nullable=True),
    Column("season", String, nullable=True, index=True),
    Column("kind", String, nullable=False),              # "in" | "out"
    Column("amount", Float, nullable=False),
    Column("description", String, nullable=True),
    Column("day", Date, nullable=True),
    Column("source", String, nullable=True),             # "manual" | "excel" | "bulk" | "season-close"
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Ręczne mecze z rachunkiem (np. SPARING) dopisane z karty klubu - reguła
# w `app/manual_charge_rules.py`, trasy w `app/province_manual_charges.py`.
# Wchodzą do obciążeń klubu ORAZ do rozliczeń sędziów jak zwykły mecz. Osobna
# tabela, bo przebieg serwera przepisuje `province_settlement_matches` i ręczny
# wpis by zniknął. Obsada jako JSON w kolumnie tekstowej (JSONB wraca napisem).
# ⚠ Nie mylić z `province_manual_matches` (dopiski do statystyk, np. EHF).
province_manual_charges = Table(
    "province_manual_charges",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("club_id", String, nullable=False, index=True),
    Column("season", String, nullable=True, index=True),
    Column("day", Date, nullable=False),
    Column("match_time", String, nullable=True),          # „HH:MM" czasu polskiego
    Column("code", String, nullable=True),                # numer meczu albo „SPARING"
    Column("city", String, nullable=True),
    Column("distance_source", String, nullable=True),
    Column("travel_enabled", Boolean, nullable=False, server_default=text("true")),
    Column("rate_mode", String, nullable=False, server_default=text("'gross'")),  # gross | net
    Column("field_fee", Float, nullable=True),
    Column("table_fee", Float, nullable=True),
    Column("officials", Text, nullable=False, server_default=text("'[]'")),
    Column("totals", Text, nullable=True),
    Column("note", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
    # 02.12.2026: TURNIEJ jako jedna pozycja zbiorcza. `kind` = "match" (domyślnie,
    # stare rekordy) | "tournament"; `name`, `day_to` (dzień od-do, `day` to
    # pierwszy dzień) i `hall` dotyczą tylko turnieju. Płatnik "okręg" to
    # `club_id = "OKREG"` (`district_payer`) - bez nowej kolumny.
    Column("kind", String, nullable=False, server_default=text("'match'")),
    Column("name", String, nullable=True),
    Column("day_to", Date, nullable=True),
    Column("hall", String, nullable=True),
)

# Kartoteka osób dodanych ręcznie, bez numeru ZPRP (02.12.2026) - reguła w
# `app/manual_people_rules.py`, trasy w `app/province_manual_people.py`. Osoba
# wchodzi do rozliczeń pod kluczem `mp:<id>`. Tryb podatku (`tax_mode`):
# judge | gross | net. Osoba z pozycjami jest archiwizowana, nie kasowana.
province_manual_people = Table(
    "province_manual_people",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("name", String, nullable=False),
    Column("home_city", String, nullable=True),
    Column("note", String, nullable=True),
    Column("tax_mode", String, nullable=False, server_default=text("'judge'")),
    Column("archived", Boolean, nullable=False, server_default=text("false")),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# Ręczne wyjątki na meczu: nie licz go klubowi, przenieś na inną drużynę
# (zmiana gospodarza) albo policz stolikowemu potrójny ryczałt.
province_match_overrides = Table(
    "province_match_overrides",
    metadata,
    Column("province", String, primary_key=True),
    Column("match_key", String, primary_key=True),
    Column("excluded", Boolean, nullable=False, server_default=text("false")),
    Column("team_id", String, nullable=True),
    Column("team_name", String, nullable=True),
    Column("triple_table", Boolean, nullable=False, server_default=text("false")),
    Column("note", String, nullable=True),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
    # „Zostaw" przy podpowiedzi zdjęcia meczu (06.10.2026): człowiek zdecydował,
    # że mecz zostaje w rozliczeniu - podpowiedź już przy nim nie wraca.
    Column("kept", Boolean, nullable=False, server_default=text("false")),
)

# Gospodarz TURNIEJU (06.10.2026). Turniej dzieci i młodzików regionalnych to
# jeden dzień w jednej hali i jeden płatnik obsady - gospodarz turnieju, a nie
# gospodarz każdego meczu z osobna. Domyślnie rozpoznajemy go sami (drużyna
# z miasta hali, `club_charges.tournament_host`); wiersz tutaj to wskazanie
# człowieka z panelu klubów i wygrywa z automatem. Klucz turnieju:
# `club_charges.tournament_key` (dzień w czasie polskim + hala).
province_tournament_hosts = Table(
    "province_tournament_hosts",
    metadata,
    Column("province", String, primary_key=True),
    Column("tournament_key", String, primary_key=True),
    Column("team_id", String, nullable=True),
    Column("team_name", String, nullable=True),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# Ręczna decyzja o dojeździe jednej obsady (25.11.2026): „licz razem" (bez
# własnego dojazdu) albo „licz osobno" (własny dojazd). Brak wiersza = automat
# (`settlement_engine._mark_day_trips`). Nowa tabela - `create_all` ją dołoży.
province_trip_decisions = Table(
    "province_trip_decisions",
    metadata,
    Column("province", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("match_key", String, primary_key=True),
    Column("mode", String, nullable=False),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# Cofnięte AUTOMATYCZNE scalenia klubów (06.10.2026). Drużyna bez numeru
# klubu w ZPRP (klub zastępczy `eligible-team:`) dołącza sama do klubu
# o tej samej nazwie bez liczebnika („SPR Pogoń 1945 II Zabrze" ->
# „SPR Pogoń 1945 Zabrze", `province_club_budgets_rules.auto_merge_groups`).
# Wiersz tutaj to „rozdziel i nie łącz więcej" - klucz to klub zastępczy.
province_club_merge_rejections = Table(
    "province_club_merge_rejections",
    metadata,
    Column("province", String, primary_key=True),
    Column("club_id", String, primary_key=True),
    Column("target_club_id", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Rozbicie klubu na kilka klubów (26.10.2026, reguła w `province_club_splits_rules`).
# To NAKŁADKA na dane z ZPRP - `province_club_teams` zostaje bez zmian, więc
# synchronizacja niczego nie cofa. Wiersz grupy: część 1 = klub macierzysty
# (club_id == parent_club_id), części 2+ mają numer `split:<macierzysty>:<n>`.
province_club_splits = Table(
    "province_club_splits",
    metadata,
    Column("province", String, primary_key=True),
    Column("club_id", String, primary_key=True),
    Column("parent_club_id", String, nullable=False, index=True),
    Column("part_no", Integer, nullable=False, server_default=text("1")),
    Column("name", String, nullable=False, server_default=""),
    Column("expected_in", Float, nullable=False, server_default=text("0")),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# Przypisanie drużyny do części OD sezonu (kolejne sezony dziedziczą).
province_club_split_teams = Table(
    "province_club_split_teams",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("parent_club_id", String, nullable=False, index=True),
    Column("season", String, nullable=False),
    Column("team_id", String, nullable=False),
    Column("name_key", String, nullable=False, server_default=""),
    Column("club_id", String, nullable=False),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# Historia zmian rozbicia: kto, kiedy, co.
province_club_split_log = Table(
    "province_club_split_log",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("parent_club_id", String, nullable=False, index=True),
    Column("season", String, nullable=True),
    Column("action", String, nullable=False),     # split | move-team | merge | move-entries
    Column("detail", Text, nullable=True),        # JSON jako napis
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
)

# 18.1i) Nazwiska sędziów z listy okręgu, zapamiętane przy pobieraniu rozliczeń
#
# `province_judges` prowadzi człowiek w panelu i potrafi nie mieć kogoś, kto ma
# obsady. Bez tej kopii zestawienie pokazywało goły NUMER sędziego - i taki
# numer trafiał na PDF dla księgowości.
province_settlement_judges = Table(
    "province_settlement_judges",
    metadata,
    Column("province", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("full_name", String, nullable=True),
    Column("home_city", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)


# Rejestr sezonów pobranych w całości - jak przy rozliczeniach.
province_club_seasons = Table(
    "province_club_seasons",
    metadata,
    Column("province", String, primary_key=True),
    Column("season", String, primary_key=True),
    Column("completed_at", DateTime(timezone=True), nullable=False),
    Column("competitions", Integer, nullable=True),
    Column("teams", Integer, nullable=True),
)

# Sezon rozliczony poza systemem: kto i kiedy go zamknął. Same kwoty siedzą we
# wpisach klubów (`province_club_entries`, source="season-close"), więc saldo
# i suma rozliczenia liczą się na żywo z jednego miejsca.
province_club_season_closures = Table(
    "province_club_season_closures",
    metadata,
    Column("province", String, primary_key=True),
    Column("season", String, primary_key=True),
    Column("closed_at", DateTime(timezone=True), nullable=False),
    Column("closed_by", String, nullable=True),
)


# 18.2) Tabele odległości okręgowych per województwo
okreg_distances = Table(
    "okreg_distances",
    metadata,
    Column("province", String, primary_key=True),  # np. "ŚLĄSKIE"
    Column("content", JSON, nullable=False),       # pełny JSON tabeli odległości dla okręgu
    Column("enabled", Boolean, nullable=False, server_default=text("false")),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

# 18.3) Młodzi sędziowie (per województwo)
young_referees = Table(
    "young_referees",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("full_name", String, nullable=False),          # imię i nazwisko młodego sędziego
    Column("base_judge_id", String, nullable=True),       # ID bazowe (np. z systemu głównego)
    Column("is_active", Boolean, nullable=False, server_default=text("true")),
    Column("province", String, nullable=False, index=True),  # województwo jak w innych tabelach
    # Etap: "course" (kurs sędziowski) albo "young" - `app/young_stage.py`.
    Column("stage", String, nullable=False, server_default="young"),
    Column("stage_at", DateTime(timezone=True), nullable=True),
)

# 18.4) Oceny młodych sędziów
young_referee_ratings = Table(
    "young_referee_ratings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("rating_date", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("province", String, nullable=False, index=True),      # województwo
    Column("mentor_name", String, nullable=False),               # imię i nazwisko mentora
    Column("young_referee_name", String, nullable=False),        # imię i nazwisko młodego sędziego (kopią)
    Column("young_referee_id", Integer, nullable=False, index=True),  # ID z tabeli young_referees
    Column("young_referee2_name", String, nullable=True),
    Column("young_referee2_id", Integer, nullable=True, index=True),
    Column("rating_json", JSON, nullable=False),                 # JSON z oceną
)

# 18.5) Szablony ocen młodych sędziów per województwo
young_referee_rating_templates = Table(
    "young_referee_rating_templates",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, unique=True, index=True),
    Column("template_json", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

Index("ix_yrrt_province", young_referee_rating_templates.c.province)

# 18.6) Widoczność ocen dla młodych sędziów (per województwo)
young_referee_ratings_visibility = Table(
    "young_referee_ratings_visibility",
    metadata,
    Column("province", String, primary_key=True),  # np. "ŚLĄSKIE"
    Column("enabled", Boolean, nullable=False, server_default=text("false")),  # czy młodzi widzą oceny
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

Index("ix_yrrv_province", young_referee_ratings_visibility.c.province)

# 18.7) Wydarzenia okręgowe (per województwo)
province_events = Table(
    "province_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),  # np. "ŚLĄSKIE"

    # data wydarzenia (UTC w DB, app i tak pokazuje w lokalnej strefie)
    Column("event_date", DateTime(timezone=True), nullable=False, index=True),

    Column("name", String, nullable=False),
    Column("description", Text, nullable=True),

    # Przebudowa 17.09.2026 - na produkcji dokłada je blok ALTER przy starcie.
    Column("event_type", String, nullable=True),
    Column("end_date", DateTime(timezone=True), nullable=True),
    Column("cancelled_at", DateTime(timezone=True), nullable=True),
    Column("cancel_reason", Text, nullable=True),
    Column("deleted_at", DateTime(timezone=True), nullable=True),
    Column("series_id", String, nullable=True),
    Column("created_by", String, nullable=True),
    Column("created_by_name", String, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=True),
    # Stabilny identyfikator jednego naciśnięcia „Dodaj wydarzenie". Telefon
    # może ponowić POST po utracie odpowiedzi, ale serwer zwróci te same wiersze.
    Column("create_request_id", String, nullable=True),

    # Dowolny JSON: targetowanie, lista invited/present, metadane, etc.
    Column(
        "data_json",
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    ),

    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

Index("ix_province_events_prov_date", province_events.c.province, province_events.c.event_date)
Index(
    "ix_province_events_create_request",
    province_events.c.province,
    province_events.c.created_by,
    province_events.c.create_request_id,
)

# 18.7a) Wydarzenia okręgowe - przebudowa z 17.09.2026 (`app/province_event_rules.py`).
# Nowe kolumny `province_events` dokłada blok ALTER przy starcie (tabela istnieje
# na produkcji). Odpowiedzi i obecność w osobnych tabelach, a nie w `data_json`:
# sędzia wbijający się kodem i komisja zaznaczająca listę piszą równocześnie
# i jeden zapis nie może zjeść drugiego.
province_event_responses = Table(
    "province_event_responses",
    metadata,
    Column("event_id", Integer, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("status", String, nullable=False),  # yes | no
    Column("reason", Text, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

province_event_attendance = Table(
    "province_event_attendance",
    metadata,
    Column("event_id", Integer, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("status", String, nullable=False),  # present | excused
    Column("source", String, nullable=False, server_default="manual"),  # manual | qr | code | legacy
    Column("marked_by", String, nullable=True),
    Column("marked_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

province_event_templates = Table(
    "province_event_templates",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("name", String, nullable=False),
    Column("payload", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("created_by", String, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# Jedno powiadomienie danego rodzaju na osobę i wydarzenie - przejście w tle
# może się powtórzyć po restarcie i nie wolno mu wysłać drugi raz.
province_event_notifications = Table(
    "province_event_notifications",
    metadata,
    Column("event_id", Integer, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("kind", String, primary_key=True),
    Column("sent_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# (18.8) Province Travel – zapisy przejazdów per sędzia (wszystkie sezony w data_json)
province_travel = Table(
    "province_travel",
    metadata,
    Column("judge_id", String, primary_key=True),                 # id usera (sędziego)
    Column("full_name", String, nullable=False),                  # imię i nazwisko
    Column("province", String, nullable=False, index=True),       # województwo (np. "ŚLĄSKIE")
    Column(
        "data_json",
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),                       # JSON z przejazdami (np. mapa sezonów)
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# (18.9) Mentor Grades – zapis statystyk ocen (rated/pending) per sędzia
mentor_grades = Table(
    "mentor_grades",
    metadata,
    Column("judge_id", String, primary_key=True),                 # id sędziego
    Column("full_name", String, nullable=False),                  # imię i nazwisko
    Column("province", String, nullable=False, index=True),       # województwo (np. "ŚLĄSKIE")
    Column(
        "grades_json",
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),                       # JSON z licznikami
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# 19) Hale
hall_reports = Table(
    "hall_reports",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("Hala_nazwa", String, nullable=False),
    Column("Hala_miasto", String, nullable=False),
    Column("Hala_ulica", String, nullable=False),
    Column("Hala_numer", String, nullable=False),
    Column("Druzyny", ARRAY(String), nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    # jeżeli chcesz śledzić, które zgłoszenia już przerobiłeś:
    Column("is_processed", Boolean, nullable=False, server_default=text("false")),
)

# 19.1) Hale odrzucone – żeby blokować ponowne zgłoszenia
rejected_halls = Table(
    "rejected_halls",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("Hala_nazwa", String, nullable=False),
    Column("Hala_miasto", String, nullable=False),
    Column("Hala_ulica", String, nullable=False),
    Column("Hala_numer", String, nullable=False),
    # klucz normalizowany do szybkiego porównania (bez znaków diakrytycznych/spacji/znaków specjalnych)
    Column("norm_key", String, nullable=False, unique=True, index=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)


# 20) Kalendarzowe wydarzenia Google (opcjonalnie rozbijemy później)
calendar_events = Table(
    "calendar_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("event_id", String, nullable=False),       # Google Calendar event ID
    Column("summary", String, nullable=False),        # tytuł wydarzenia
    Column("start", DateTime(timezone=True), nullable=False),
    Column("end", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True),
           server_default=func.now(), nullable=False),
)

# 21) ProEl - Mecze rozegrane w ProElu
saved_matches = Table(
    "proel_matches", metadata,
    Column("match_number", String, primary_key=True, index=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    Column("data_json", JSON, nullable=False),
    # is_finished zachowane dla zgodności ze starszymi klientami; backend utrzymuje
    # je jako pochodną statusu: is_finished = status in ("finished","approved").
    Column("is_finished", Boolean, nullable=False, server_default=text("false")),
    # NOWE: status meczu — "in_progress" | "finished" | "approved".
    # Edycja (PUT) blokowana DOPIERO przy "approved", nie przy "finished".
    Column("status", String, nullable=False, server_default=text("'in_progress'")),
    # ZPRP `match.Id` przepisane z bloba (`data_json.matchConfig.matchId`).
    #
    # Klucz główny tej tabeli to NUMER meczu ("OSK/12"), a ten jest unikalny
    # w rozgrywkach, NIE między sezonami. Bez tej kolumny mecz z nowego sezonu
    # nadpisywał protokół meczu o tym samym numerze sprzed roku: `POST` wracał
    # z 409, aplikacja logowała to do konsoli, a następny `PUT` przechodził.
    # Guard w `proel_match_state` tego nie łapał, bo stoi wyłącznie w `/ensure`.
    #
    # NULL = mecz założony ręcznie (nie ma odpowiednika w ZPRP) albo zapis
    # sprzed tej kolumny. Guard porównuje tylko wtedy, gdy obie strony wiedzą,
    # o który mecz chodzi.
    Column("zprp_match_id", String, nullable=True, index=True),
    # Wersja TREŚCI meczu i jej autor (`app/proel_doc_version.py`). Rośnie
    # wyłącznie przy przyjętym pełnym zapisie; bicie serca, patch pola i sama
    # zmiana statusu jej nie ruszają. Bez tego telefon nie miał czym odróżnić
    # "ktoś inny zmienił protokół" od "mój zapis doszedł, tylko odpowiedź nie".
    # 0 = wiersz sprzed wersjonowania - nie ma z czym porównać.
    Column("doc_rev", Integer, nullable=False, server_default=text("0")),
    Column("doc_writer_install", String, nullable=True),
    Column("doc_writer_judge", String, nullable=True),
    Column("doc_writer_name", String, nullable=True),
    Column("doc_written_at", DateTime(timezone=True), nullable=True),
    # Zapis szkoleniowy przeniesiony do oficjalnego (`app/proel_promote_rules.py`).
    # Wiersz szkoleniowy zostaje nietknięty i wskazuje, dokąd poszedł protokół.
    Column("promoted_to", String, nullable=True),
    Column("promoted_at", DateTime(timezone=True), nullable=True),
    Column("promoted_from_rev", Integer, nullable=True),
)

# 21.05) ProEl - stan współpracy nad meczem (overlay pól + leasing prowadzenia)
#
# CELOWO osobna tabela, nie kolumny na `proel_matches`. Powód: lista
# „Wczytaj z serwera" w aplikacji czyta `GET /proel/?finished=false`
# (ModulStolikowScreen.tsx:868) i pokazuje KAŻDY wiersz `proel_matches` jako
# mecz do wznowienia. Gdyby sędzia potwierdzający badania trzy godziny przed
# meczem zakładał tam wiersz, na liście pojawiłby się widmowy „mecz w toku",
# a guard 2-minutowy nazwałby go „Mecz w trakcie!". Wiersz w `proel_matches`
# ma powstawać dopiero przy pierwszym realnym zapisie rozgrywki — tak jak dziś.
#
# `fields_json` jest ŹRÓDŁEM PRAWDY dla ścieżek z rejestru (app/proel_fields.py).
# `proel_matches.data_json` jest widokiem pochodnym: przy KAŻDYM zapisie (także
# tym ze starej wersji aplikacji, która nic o overlayu nie wie) serwer nakłada
# overlay z powrotem na blob w tej samej transakcji. Dzięki temu potwierdzenie
# badań nie znika, gdy telefon prowadzącego wysyła swój pełny snapshot co 60 s.
proel_match_state = Table(
    "proel_match_state", metadata,
    Column("match_number", String, primary_key=True, index=True),
    # ZPRP `match.Id` — guard przed kolizją RozgrywkiCode między sezonami.
    Column("zprp_match_id", String, nullable=True, index=True),
    # Odcisk meczu BEZ identyfikatora ZPRP (numer + obie drużyny). Druga
    # warstwa tego samego guardu: mecz zakładany ręcznie żadnego `match.Id`
    # nie ma, więc pierwsza warstwa go nie widziała i wchodził w wiersz
    # prawdziwego meczu o tym samym numerze. Liczy go `proel_match_key`.
    Column("local_key", String, nullable=True),
    # {hostTeamName, guestTeamName, matchDate} — druga warstwa guardu.
    Column("guard_json", JSON, nullable=True),
    Column("rev", BigInteger, nullable=False, server_default=text("0")),
    Column("fields_json", JSON, nullable=False, server_default=text("'{}'")),
    # Współdzielona migawka badań zawodników. Telefon zapisuje ją po świeżym
    # odczycie rosteru, a wszystkie urządzenia czytają ten sam stan po dniu
    # meczu. Osobne kolumny nie obciążają lekkiego `fields_json` ani listy
    # zapisanych protokołów.
    Column("exam_snapshot_json", JSON, nullable=True),
    Column("exam_snapshot_rev", BigInteger, nullable=False, server_default=text("0")),
    Column("exam_snapshot_date", String, nullable=True),
    Column("exam_snapshot_hash", String, nullable=True),
    Column("exam_snapshot_at", DateTime(timezone=True), nullable=True),
    # Ring ostatnich zmian + zużyte op_id (idempotencja ponowień z outboxa).
    Column("audit_json", JSON, nullable=False, server_default=text("'[]'")),
    # Znacznik przejścia PRE → LIVE. NULL = faza przedmeczowa.
    Column("live_started_at", DateTime(timezone=True), nullable=True),
    # Kopia proel_matches.status, żeby /state nie musiał robić joina.
    Column("status_cache", String, nullable=True),
    # Leasing prowadzenia meczu (dokładnie jeden pisarz bloba w fazie LIVE).
    Column("lease_install", String, nullable=True),
    Column("lease_judge_id", String, nullable=True),
    Column("lease_name", String, nullable=True),
    Column("lease_kind", String, nullable=True),      # 'app' | 'legacy'
    Column("lease_epoch", Integer, nullable=False, server_default=text("0")),
    Column("lease_until", DateTime(timezone=True), nullable=True),
    # Blob przysłany przez starego klienta w czasie cudzego leasingu. Nie
    # odrzucamy go (stary klient i tak zignorowałby błąd), tylko odkładamy.
    Column("quarantine_json", JSON, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# 21.06) ProEl - archiwum usuniętych zapisów meczów
#
# Usunięcie zapisu było do niedawna jedyną nieodwracalną operacją w module: dwa
# twarde DELETE i tyle. W praktyce sędzia kasuje zapis, żeby posprzątać listę,
# a nie żeby zniszczyć protokół - i zdarza się, że kasuje nie ten. Dlatego
# wiersz nie znika, tylko przenosi się TUTAJ na rok.
#
# Trzymamy komplet: `data_json` (protokół) i `state_json` (overlay pól razem z
# tym, kto co wpisał). Bez tego drugiego przywrócenie oddałoby sam wynik, bez
# śladu autorstwa - a to właśnie ono jest najcenniejsze przy reklamacji.
proel_deleted_matches = Table(
    "proel_deleted_matches", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("match_number", String, nullable=False, index=True),
    Column("zprp_match_id", String, nullable=True, index=True),
    # Status, jaki mecz miał W CHWILI usunięcia - przy przywracaniu wraca ten sam.
    Column("status", String, nullable=True),
    Column("data_json", JSON, nullable=False),
    # Kopia wiersza proel_match_state (overlay + audyt). NULL, gdy mecz nigdy
    # nie miał stanu współpracy (starsze zapisy).
    Column("state_json", JSON, nullable=True),
    Column("deleted_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    Column("deleted_by_judge_id", String, nullable=True, index=True),
    Column("deleted_by_name", String, nullable=True),
    Column("deleted_by_install", String, nullable=True),
    Column("deleted_by_verified", Boolean, nullable=False, server_default=text("false")),
    # Po tej dacie wiersz nadaje się do wyczyszczenia (365 dni od usunięcia).
    Column("expires_at", DateTime(timezone=True), nullable=True, index=True),
    # Ustawiane przy przywróceniu - wpis zostaje jako ślad, ale przestaje być
    # ofertą do przywrócenia po raz drugi.
    Column("restored_at", DateTime(timezone=True), nullable=True),
    Column("restored_by_judge_id", String, nullable=True),
)

# 21.065) ProEl - historia wersji treści, które przegrały
#
# Konflikt wersji (`app/proel_doc_version.py`) kończy się wyborem sędziego,
# a wybór zawsze kogoś kosztuje: albo telefon porzuca swoją treść, albo serwer
# traci cudzą. Żadna z nich nie znika bez śladu - ląduje tutaj na rok, żeby
# administrator mógł przy reklamacji zobaczyć, co było w wersji, która
# przegrała. `reason`: "rejected_local" (telefon oddał swoją) albo
# "overwritten_by_choice" (sędzia nadpisał wersję z serwera swoją).
proel_doc_history = Table(
    "proel_doc_history", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("match_number", String, nullable=False, index=True),
    Column("doc_rev", Integer, nullable=True),
    Column("data_json", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    Column("status", String, nullable=True),
    Column("writer_install", String, nullable=True),
    Column("writer_judge", String, nullable=True),
    Column("writer_name", String, nullable=True),
    Column("written_at", DateTime(timezone=True), nullable=True),
    Column("archived_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    Column("archived_by_judge", String, nullable=True),
    Column("archived_by_name", String, nullable=True),
    Column("archived_by_install", String, nullable=True),
    Column("reason", String, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=True, index=True),
)

# 21.066) ProEl - migawki z KAŻDEGO przyjętego zapisu treści
#
# Historia wyżej trzyma tylko wersje przegrane w sporze, a `proel_matches`
# trzyma jedną, bieżącą. Gdy protokół zepsuje się po cichu - skasowany skład,
# nadpisany przebieg, ktoś na cudzym urządzeniu - nie ma do czego wrócić.
# Ta tabela odpowiada na dwa pytania naraz: „jak ten mecz wyglądał o 18:40"
# i „kto to zmienił".
#
# TREŚĆ JEST SKOMPRESOWANA I ODCHUDZONA - reguły w `app/snapshot_rules.py`.
# Podpisy nie wchodzą (są w overlayu, który i tak nakłada się przy zapisie),
# a wszystko, po czym się szuka, stoi w osobnych kolumnach: do środka nigdy
# nie zaglądamy zapytaniem. Zmierzone: ~12 KB bloba schodzi do ~1,5 KB.
#
# DWA ŹRÓDŁA. `server` to migawka z zapisu, który serwer widział sam.
# `device` przysyła telefon po ciszy sieciowej - to DEKLARACJA urządzenia,
# nie obserwacja serwera, i panel musi to rozróżniać.
proel_match_snapshots = Table(
    "proel_match_snapshots", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    # Klucz kanoniczny meczu (`proelMatchKey`) - ten sam, co w `proel_matches`.
    Column("match_number", String, nullable=False, index=True),
    # IdZawody; NULL dla meczu zakładanego ręcznie, który go nigdy nie ma.
    Column("zprp_match_id", String, nullable=True),
    # Rok startu sezonu (2026 = 2026/2027), granica SIERPNIOWA - patrz
    # `app/season_rules.py`. NULL, gdy mecz nie ma czytelnej daty.
    Column("season", Integer, nullable=True),
    Column("doc_rev", Integer, nullable=True),
    # Odcisk treści PO odchudzeniu. Para z numerem meczu jest unikalna, więc
    # zapis, który niczego nie zmienił, nie tworzy drugiego wiersza.
    Column("content_hash", String, nullable=False),
    # zlib(json(blob bez podpisów)). NULL = treść była za duża; wiersz zostaje,
    # żeby wersja była widoczna w osi czasu mimo braku treści.
    Column("payload", LargeBinary, nullable=True),
    # zlib(json(overlay bez wartości podpisów)). Overlay NIE jest wersjonowany
    # nigdzie indziej - bez tego historia uwag i obsady nie istnieje.
    Column("overlay", LargeBinary, nullable=True),
    # Rozmiar PRZED kompresją - po nim widać, dlaczego czegoś nie ma.
    Column("payload_bytes", Integer, nullable=True),
    Column("phase", String, nullable=True),
    Column("status", String, nullable=True),
    # start / live / halftime / end / approve / unapprove / conflict / restore.
    # NULL = zwykły takt autozapisu. Kamienie milowe żyją dłużej.
    Column("milestone", String, nullable=True, index=True),
    # Do listy bez rozpakowywania treści.
    Column("score_host", Integer, nullable=True),
    Column("score_guest", Integer, nullable=True),
    Column("main_time_ms", Integer, nullable=True),
    Column("first_half", Boolean, nullable=True),
    Column("protocol_len", Integer, nullable=True),
    # OSTATNIE zdarzenie protokołu w tej wersji - żeby panel narysował kafelek
    # (bramka, kartka z numerem, kara) bez rozpakowywania treści. Co się
    # WYDARZYŁO między wersjami, wynika z porównania sąsiednich wierszy:
    # protokół urósł = to zdarzenie doszło, skrócił się = cofnięcie, stoi
    # w miejscu = zwykły takt zegara.
    Column("last_event_type", String, nullable=True),
    Column("last_event_team", String, nullable=True),
    Column("last_event_player", Integer, nullable=True),
    Column("last_event_ms", Integer, nullable=True),
    #: Krótki znacznik zdarzenia - numer czasu dla drużyny („T1"). Czas dla
    #: drużyny nie ma zawodnika, więc bez tego kafelek pokazywał przy nim 0.
    Column("last_event_tag", String, nullable=True),
    Column("signatures_count", Integer, nullable=True),
    Column("writer_judge", String, nullable=True),
    Column("writer_name", String, nullable=True),
    Column("writer_install", String, nullable=True),
    # "server" albo "device" - patrz nota wyżej.
    Column("source", String, nullable=False, server_default=text("'server'")),
    # Kiedy ta wersja POWSTAŁA. Dla migawek z telefonu to jego czas, nie nasz.
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    # Kiedy DOTARŁA do serwera. Równe `created_at` dla źródła "server";
    # przy dosyłce po ciszy sieciowej te dwie liczby się rozjeżdżają i to
    # właśnie po nich widać, że telefon pracował poza zasięgiem.
    Column("received_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=True, index=True),
    UniqueConstraint("match_number", "content_hash", name="uq_snapshot_match_hash"),
    Index("ix_snapshot_match_time", "match_number", "created_at"),
)

# 21.06b) ProEl - ślad zegara meczu (`app/match_clock.py`)
#
# Pary (prawdziwa godzina, czas meczu) wyciągnięte z migawek, zanim zwykłe
# migawki wygasną po 7 dniach. Z nich nagranie meczu dla mentora dowiaduje
# się, o której godzinie zegar pokazywał 12:34. Kilkadziesiąt kilobajtów na
# mecz zamiast całych treści; `last_snapshot_id` pozwala dokładać przyrostowo.
proel_match_clock_trace = Table(
    "proel_match_clock_trace", metadata,
    Column("match_number", String, primary_key=True),
    # JSON: [[ściana_ms, czas_meczu_ms, połowa 0/1/2, zegar_w_ruchu 0/1], ...]
    Column("points_json", Text, nullable=False),
    Column("last_snapshot_id", Integer, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# 21.07) ProEl - dziennik zdarzeń meczu
#
# Do tej pory na pytanie „kto zakończył ten mecz" nie było odpowiedzi. Połowa
# tożsamości płynęła już po drucie (`X-Judge-Id`, `X-Installation-Id`,
# `X-Actor-Name` przy KAŻDYM wywołaniu ProEla), ale `POST /proel/` i
# `PUT /proel/{nr}` w ogóle jej nie czytały - więc założenie, zakończenie
# i zatwierdzenie meczu były anonimowe.
#
# Osobna tabela, nie ring w `proel_match_state.audit_json`: tamten trzyma 50
# ostatnich zmian PÓL jednego meczu i jest stanem roboczym, który przy każdym
# zapisie się nadpisuje. Dziennik ma przeżyć mecz, sezon i reklamację.
#
# Wpis NIGDY nie blokuje operacji, którą opisuje - `log_match_event` łyka
# wszystkie wyjątki. Protokół jest ważniejszy od swojej historii.
proel_activity_log = Table(
    "proel_activity_log", metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("match_number", String, nullable=False, index=True),
    Column("zprp_match_id", String, nullable=True, index=True),
    # Nazwa zdarzenia, np. "match.created", "field.changed", "zprp.players_sent".
    Column("event", String, nullable=False, index=True),
    Column("actor_judge_id", String, nullable=True, index=True),
    Column("actor_name", String, nullable=True),
    Column("actor_install", String, nullable=True),
    Column("actor_verified", Boolean, nullable=False, server_default=text("false")),
    # Szczegóły zdarzenia: lista zmienionych ścieżek, stary i nowy status itd.
    Column("details_json", JSON, nullable=True),
    Column("app_version", String, nullable=True),
    Column("client_ip", String, nullable=True),
    # Klucz idempotencji. Bicie serca leasingu co 25 s nie może mnożyć wpisów,
    # a ponowienie z outboxa nie może dopisać zdarzenia drugi raz.
    Column("event_key", String, nullable=True, unique=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
)

# 21.075) ProEl - mecz jako materiał dowodowy
#
# Administrator oznacza w Dzienniku meczu, że ten mecz jest WAŻNY (reklamacja,
# sprawa dyscyplinarna, spór o karę). Od tej chwili nic z jego historii nie
# znika: migawki nie wygasają (także dobowy limit przestaje obowiązywać),
# wersje przegrane w sporze nie wygasają, a samego zapisu nie da się usunąć -
# ani pojedynczo, ani grupowo. Reguły: `app/proel_evidence_rules.py`.
#
# Wiersz NIE znika przy zdjęciu oznaczenia - dostaje `released_at`. Ślad, że
# mecz był chroniony i kto ochronę zdjął, jest częścią tego samego materiału.
proel_evidence_holds = Table(
    "proel_evidence_holds", metadata,
    Column("match_number", String, primary_key=True),
    Column("zprp_match_id", String, nullable=True),
    Column("reason", Text, nullable=True),
    Column("marked_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("marked_by_judge", String, nullable=True),
    Column("marked_by_name", String, nullable=True),
    Column("marked_by_install", String, nullable=True),
    # NULL = ochrona trwa. Ponowne oznaczenie zeruje te trzy pola.
    Column("released_at", DateTime(timezone=True), nullable=True, index=True),
    Column("released_by_judge", String, nullable=True),
    Column("released_by_name", String, nullable=True),
    Column("release_reason", Text, nullable=True),
)

# 21.076) ProEl - teczki dowodowe: zamrożony KOMPLET zapisu meczu
#
# Migawki są odchudzone (bez podpisów), a bieżący zapis meczu da się jeszcze
# zmienić po cofnięciu zatwierdzenia. Teczka to zrzut WSZYSTKIEGO na daną
# chwilę - zapis z podpisami, overlay, każda wersja, dziennik, spory, PDF-y -
# spakowany i opatrzony sumą SHA-256. Format jest ten sam co
# `tools/raport_dowodowy/zrzut.py`, więc z pobranej teczki od razu powstaje
# raport (`raport.py --z-pliku`).
#
# TECZEK NIE KASUJE NIC: nie ma trasy usuwania, nie ma sprzątania i zdjęcie
# oznaczenia ich nie rusza. Każda nowa teczka to nowy wiersz.
proel_evidence_packages = Table(
    "proel_evidence_packages", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("match_number", String, nullable=False, index=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("created_by_judge", String, nullable=True),
    Column("created_by_name", String, nullable=True),
    Column("reason", Text, nullable=True),
    # gzip(json zrzutu). Suma liczona z TYCH bajtów - plik pobrany z panelu
    # ma dokładnie tę samą sumę.
    Column("payload", LargeBinary, nullable=False),
    Column("sha256", String, nullable=False),
    Column("payload_bytes", Integer, nullable=True),
    Column("counts_json", JSON, nullable=True),
)

# 21.077) ProEl - alarmy meczu: usunięte i przeniesione kary
#
# Wiersz liczy skaner w tle (`app/proel_alarm_scan.py`) z historii wersji, tą
# samą analizą co raport (`app/raport_dowodowy/alarmy.py`). Lista Dziennika
# czyta stąd plakietkę, zamiast rozpakowywać setki migawek przy każdym wejściu.
# Tabela jest pochodna - można ją wyczyścić, przeliczy się sama.
proel_match_alarms = Table(
    "proel_match_alarms", metadata,
    Column("match_number", String, primary_key=True),
    # "podejrzane" | "uwaga" | NULL (przeliczono, nic nie ma)
    Column("level", String, nullable=True, index=True),
    Column("headline", Text, nullable=True),
    Column("findings_json", JSON, nullable=True),
    Column("findings_count", Integer, nullable=False, server_default=text("0")),
    # Do której migawki (`proel_match_snapshots.id`) przeliczono - nowa = liczymy znowu.
    Column("last_snapshot_id", Integer, nullable=True),
    Column("computed_at", DateTime(timezone=True), nullable=True),
    # Odcisk zbioru PODEJRZANYCH znalezisk, o których już powiadomiono -
    # push idzie tylko, gdy pojawi się nowe, a nie przy każdym przeliczeniu.
    Column("pushed_fingerprint", String, nullable=True),
    Column("pushed_at", DateTime(timezone=True), nullable=True),
)

# 21.08) ProEl - podsumowanie meczu do statystyk
#
# Panel „Statystyki ProEla" pokazuje WSZYSTKIE mecze naraz, a blob jednego
# meczu (składy, przebieg, stos cofania) potrafi ważyć setki kilobajtów.
# Czytanie ich wszystkich przy każdym otwarciu panelu to ten sam błąd, który
# kiedyś zrobił z `GET /proel/` kilkunastomegabajtowe żądanie.
#
# Tu leży mecz spłaszczony do liczb (`app/proel_stats_rules.match_summary`),
# bez danych osobowych zawodników. Wiersz przelicza się TYLKO wtedy, gdy
# `proel_matches.updated_at` jest inne niż zapamiętane `source_updated_at` -
# pierwsze otwarcie panelu płaci za wszystkie mecze, każde następne za te,
# które się od tamtej pory zmieniły. Tabela jest pochodna: można ją w każdej
# chwili wyczyścić, odtworzy się sama.
proel_match_stats = Table(
    "proel_match_stats", metadata,
    Column("match_number", String, primary_key=True),
    Column("source_updated_at", DateTime(timezone=True), nullable=True),
    Column("summary_json", JSON().with_variant(JSONB, "postgresql"), nullable=False),
    Column("computed_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# 21.2) Beach ProEl - mecze (analogiczne do proel_matches, ale status jako String)
# tournament_id / schedule_match_id: kopiowane z data_json.matchConfig.extras, aby
# wiązać mecz ProEl z konkretnym meczem konkretnego turnieju (match_number bywa
# współdzielony między turniejami w starszych danych).
beach_proel_matches = Table(
    "beach_proel_matches", metadata,
    Column("match_number", String, primary_key=True, index=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    Column("data_json", JSON, nullable=False),
    Column("status", String, nullable=False, server_default=text("'in_progress'")),
    Column("tournament_id", Integer, nullable=True, index=True),
    Column("schedule_match_id", String, nullable=True, index=True),
)

# 21.1) ProEl - podpisy
# Wymagane przez app/signatures.py

signatures = Table(
    "signatures",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),

    # właściciel podpisu (ID sędziego)
    Column("judge_id", String, nullable=False, index=True),

    # opcjonalnie: imię i nazwisko (kopiowane z payloadu)
    Column("judge_name", String, nullable=True),

    # ścieżka do pliku w static, np. "/static/<uuid>.<ext>"
    Column("image_url", String, nullable=False),

    # Kiedy podpis ZOSTAŁ ZŁOŻONY (czas z urządzenia). Różni się od
    # `created_at` tylko wtedy, gdy podpis czekał w kolejce dosyłkowej na
    # powrót sieci - patrz `app/signature_time.py`. Puste dla wszystkiego,
    # co powstało przed 15.09.2026.
    Column("signed_at", DateTime(timezone=True), nullable=True),

    # timestamps
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# 22) Wersje aplikacji / bazy
app_versions = Table(
    "app_versions",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("version", String, nullable=False, unique=True, index=True),  # np. "1.23.14"
    Column("name", String, nullable=False),                              # nazwa wersji
    Column("description", Text, nullable=True),                          # opis zmian
    Column("to_show", Boolean, nullable=False, server_default="false"),   # czy pokazywać w aplikacji
    # Dostępność w sklepach — wersja niewidoczna na danej platformie nie pojawia
    # się tam ani w nowościach, ani w wymuszaniu aktualizacji.
    # Istniejące wiersze backfillujemy na TRUE (patrz komenda SQL), żeby po
    # wdrożeniu nic nie zniknęło użytkownikom; nowe wersje domyślnie FALSE,
    # żeby przypadkowo nie wypchnąć aktualizacji przed publikacją w sklepie.
    Column("available_ios", Boolean, nullable=False, server_default=text("false")),
    Column("available_android", Boolean, nullable=False, server_default=text("false")),
    # Premiery 2 (schema 2): zrzuty/filmy do okna "Premiera" i karty na Domu przed
    # aktualizacją (do 12, klucze R2 w assetach pokazu), wymuszenie i linki do sklepów.
    Column("preview_shots", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("required", Boolean, nullable=False, server_default=text("false")),
    Column("store_urls", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    # Wymuszenie dotyczy też tabletów tylko przy TRUE; bez tego tablet nie widzi wymaganej wersji.
    Column("required_tablets", Boolean, nullable=False, server_default=text("false")),
    # Automat tabletów (app/release_tablets.py): chwila, gdy wersja stała się wymagana na obu
    # platformach; wstrzymanie automatu; kto ustawił required_tablets ("admin" | "auto").
    Column("required_since", DateTime(timezone=True), nullable=True),
    Column("required_tablets_auto", Boolean, nullable=False, server_default=text("true")),
    Column("required_tablets_source", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# Pełnoekranowe premiery nowych wersji (BAZA Release Stories).
# Konfiguracja slajdów jest dokumentem JSONB, bo zestaw bezpiecznych presetów
# może rosnąć bez migracji kolumn przy każdym nowym rodzaju animacji.
release_experiences = Table(
    "release_experiences",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "version_id",
        Integer,
        ForeignKey("app_versions.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    ),
    Column("status", String, nullable=False, server_default=text("'draft'")),
    Column(
        "experience_mode",
        String,
        nullable=False,
        server_default=text("'story_then_changelog'"),
    ),
    Column("display_generation", Integer, nullable=False, server_default=text("1")),
    Column(
        "headline",
        String,
        nullable=False,
        server_default=text("'BAZA przekracza kolejne granice'"),
    ),
    Column("slides", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("published_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

release_story_assets = Table(
    "release_story_assets",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "experience_id",
        Integer,
        ForeignKey("release_experiences.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("object_key", String(1024), nullable=False, unique=True),
    Column("original_name", String(512), nullable=True),
    Column("content_type", String(128), nullable=False, server_default=text("'image/webp'")),
    Column("width", Integer, nullable=False),
    Column("height", Integer, nullable=False),
    Column("byte_size", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# 23) Niedyspozycje partnera
partner_offtimes = Table(
    "partner_offtimes",
    metadata,
    Column("judge_id", String, primary_key=True),      # ID sędziego (unikatowy)
    Column("full_name", String, nullable=False),       # Imię i nazwisko
    Column("partner_id", String, nullable=True),       # ID partnera (opcjonalne)
    Column("data_json", JSON, nullable=False),         # JSON z niedyspozycjami
    Column("updated_at", DateTime(timezone=True),
           server_default=func.now(), onupdate=func.now())
)

# 24) Rejestr wysyłek "wyniku skróconego"
short_result_records = Table(
    "short_result_records",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("match_number", String, nullable=False, index=True),
    Column("author_id", String, nullable=False, index=True),      # ID osoby wpisującej (np. judge_id)
    Column("author_name", String, nullable=True),                 # Imię i nazwisko (opcjonalnie)
    Column("payload", JSON, nullable=False),                      # Pełny JSON wysyłany na serwer
)

# 25) Dokumenty agenta 
agent_documents = Table(
    "agent_documents",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("title", String(255), nullable=False),
    Column("source_type", String(50), nullable=False, default="pdf"),  # 'pdf', 'note', etc.
    Column("source_path", String(1024), nullable=True),  # np. ścieżka do pliku w storage
    Column("created_at", DateTime, default=datetime.utcnow, nullable=False),
    Column("updated_at", DateTime, default=datetime.utcnow, nullable=False),
)

# 26) Fragmenty dokumentów agenta z embeddingami
agent_document_chunks = Table(
    "agent_document_chunks",
    metadata,
    Column("id", Integer, primary_key=True),
    Column(
        "document_id",
        Integer,
        ForeignKey("agent_documents.id", ondelete="CASCADE"),
        nullable=False,
    ),
    Column("chunk_index", Integer, nullable=False),
    Column("content", Text, nullable=False),
    Column("embedding", Text, nullable=False),  # JSON-owy string listy floatów
    Column("created_at", DateTime, default=datetime.utcnow, nullable=False),
)

# -------------------------
# NEW: Push (tokens + schedules)
# -------------------------

push_tokens = Table(
    "push_tokens",
    metadata,
    Column("installation_id", String, primary_key=True),
    Column("token_type", String, nullable=False),  # device_fcm | device_apns | unknown
    Column("token", Text, nullable=False),
    Column("platform", String, nullable=True),     # ios | android | web
    Column("app_variant", String, nullable=True),
    # applicationId / bundleIdentifier. `app_variant` jest "baza" zarówno dla
    # wydania sklepowego, jak i DEV, więc nie potrafi ich rozróżnić.
    Column("app_id", String, nullable=True),
    # Wersja aplikacji (np. "2.1.3"). Brak = starsza aplikacja, która jej nie
    # wysyła; push dostępny dopiero od nowej wersji (oferty obsadowego) do niej nie trafia.
    Column("app_version", String, nullable=True),
    # Kto siedzi na tym urządzeniu — potrzebne, żeby wysłać push konkretnemu
    # sędziemu (np. odpowiedź admina na zgłoszenie). Nullable, bo starsze
    # wersje aplikacji nie wysyłają tego pola przy rejestracji tokenu.
    Column("judge_id", String, nullable=True, index=True),
    # Kanoniczny slug województwa (np. SLASKIE).
    Column("province", String, nullable=True, index=True),
    # Preferencje są per instalacja, bo ten sam sędzia może mieć kilka urządzeń.
    Column(
        "notification_prefs",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# Trwała skrzynka zdarzeń administracyjnych. Push jest tylko kanałem
# dostarczenia — administrator ma zobaczyć ten sam alert również po ponownym
# wejściu do aplikacji, nawet jeśli system operacyjny zgubił baner.
#
# Jeden wiersz przypada na administratora, nie na urządzenie. Dzięki temu zmiana
# telefonu nie urywa historii, a kilka telefonów tego samego admina nie mnoży
# wpisów w panelu.
admin_alert_notifications = Table(
    "admin_alert_notifications",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("kind", String, nullable=False, index=True),
    Column("reference", String, nullable=True, index=True),
    # NULL oznacza zdarzenie, którego celowo nie deduplikujemy. Unikalność pary
    # chroni przed dwoma wpisami tego samego alertu po ponowieniu operacji.
    Column("event_key", String, nullable=True),
    Column("title", String, nullable=False),
    Column("body", Text, nullable=False),
    Column(
        "data_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    ),
    UniqueConstraint(
        "judge_id",
        "event_key",
        name="uq_admin_alert_notification_judge_event",
    ),
)

push_schedules = Table(
    "push_schedules",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("installation_id", String, nullable=False, index=True),
    Column("send_at_utc", DateTime(timezone=True), nullable=False, index=True),
    Column("send_hour_utc", Integer, nullable=False, index=True),  # floor(timestamp/3600)
    # Stabilny klucz logicznego przypomnienia. NULL pozostaje dozwolony dla
    # starszych producentów jednorazowych wiadomości; klient BAZA zawsze go
    # dostaje i zapisuje przez atomowy upsert.
    Column("dedupe_key", String, nullable=True, unique=True),
    Column("title", String, nullable=False),
    Column("body", Text, nullable=False),
    Column("data_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("status", String, nullable=False, server_default=text("'pending'")),  # pending|processing|sent|failed
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_error", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

Index("ix_push_sched_install_hour", push_schedules.c.installation_id, push_schedules.c.send_hour_utc)

# -------------------------
# BAZA: serwerowy monitor meczów wojewódzkich
# -------------------------

province_matches = Table(
    "province_matches",
    metadata,
    Column("province", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("season", String, nullable=True),
    Column("match_at", DateTime(timezone=True), nullable=True, index=True),
    Column("match_code", String, nullable=True, index=True),
    Column("state_json", JSON().with_variant(JSONB, "postgresql"), nullable=False, server_default=text("'{}'")),
    Column("fingerprint", String, nullable=False),
    Column("approved", Boolean, nullable=False, server_default=text("false")),
    Column("active", Boolean, nullable=False, server_default=text("true")),
    Column("missing_full_runs", Integer, nullable=False, server_default=text("0")),
    Column("first_seen_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("last_seen_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("last_deep_checked_at", DateTime(timezone=True), nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

province_match_judges = Table(
    "province_match_judges",
    metadata,
    Column("province", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("season", String, nullable=True),
    Column("active", Boolean, nullable=False, server_default=text("true")),
    Column("missing_runs", Integer, nullable=False, server_default=text("0")),
    Column("first_seen_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("last_seen_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)
Index("ix_province_match_judges_judge", province_match_judges.c.judge_id, province_match_judges.c.active)

province_match_events = Table(
    "province_match_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_key", String, nullable=False, unique=True),
    Column("province", String, nullable=False, index=True),
    Column("match_id", String, nullable=False, index=True),
    Column("match_code", String, nullable=True),
    Column("event_type", String, nullable=False),
    Column("title", String, nullable=False),
    Column("body", Text, nullable=False),
    Column("data_json", JSON().with_variant(JSONB, "postgresql"), nullable=False, server_default=text("'{}'")),
    Column("target_judge_ids", JSON().with_variant(JSONB, "postgresql"), nullable=False, server_default=text("'[]'")),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
)

province_match_notifications = Table(
    "province_match_notifications",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_id", Integer, ForeignKey("province_match_events.id", ondelete="CASCADE"), nullable=False),
    Column("installation_id", String, nullable=False, index=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("title", String, nullable=False),
    Column("body", Text, nullable=False),
    Column("data_json", JSON().with_variant(JSONB, "postgresql"), nullable=False, server_default=text("'{}'")),
    Column("send_at_utc", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    Column("status", String, nullable=False, server_default=text("'pending'")),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_error", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    Column("sent_at", DateTime(timezone=True), nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    UniqueConstraint("event_id", "installation_id", name="uq_province_match_notification_event_installation"),
)

# Potwierdzenie lokalnego fallbacku: monitor może odkryć przydział później
# niż telefon. Receipt jest osobny od preferencji i przetrwa rotację tokenu.
push_local_match_receipts = Table(
    "push_local_match_receipts", metadata,
    Column("installation_id", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("observed_at", DateTime(timezone=True), nullable=False),
)

province_match_sync_runs = Table(
    "province_match_sync_runs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("mode", String, nullable=False),
    Column("cycle_key", String, nullable=False, unique=True),
    Column("status", String, nullable=False, server_default=text("'running'")),
    Column("matches_seen", Integer, nullable=False, server_default=text("0")),
    Column("details_fetched", Integer, nullable=False, server_default=text("0")),
    Column("events_created", Integer, nullable=False, server_default=text("0")),
    Column("error", Text, nullable=True),
    Column("started_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("finished_at", DateTime(timezone=True), nullable=True),
)

# Krótka, odnawiana dzierżawa per województwo. Chroni przed równoczesnym
# zapisem lekkiego i pełnego przebiegu także wtedy, gdy Railway ma kilka replik.
province_match_sync_leases = Table(
    "province_match_sync_leases",
    metadata,
    Column("province", String, primary_key=True),
    Column("holder", String, nullable=False),
    Column("locked_until", DateTime(timezone=True), nullable=False, index=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# -------------------------
# Giełda meczów - wymiana obsady między sędziami
# -------------------------
#
# Trzy tabele, bo odpowiadają na trzy różne pytania:
#
#   `match_market_offers`  - co jest wystawione i w jakim stanie,
#   `match_market_claims`  - kto się zgłosił do której oferty,
#   `province_module_config` - czy okręg w ogóle ma ten moduł i na jakich zasadach.
#
# `match_snapshot` to KOPIA `province_matches.state_json` z chwili wystawienia.
# Mecz potrafi się zmienić między wystawieniem a decyzją (przesunięty termin,
# inna hala), a obsadowy musi widzieć to, na co sędzia się wtedy zgadzał - i
# osobno to, co jest w bazie związku dzisiaj.

match_market_offers = Table(
    "match_market_offers",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("match_id", String, nullable=False, index=True),
    Column("match_code", String, nullable=True),
    # Gniazdo protokołu: sedzia1 | sedzia2 | sekretarz | czas.
    # Delegaci świadomie poza giełdą - patrz `match_market_rules.TRADEABLE_SLOTS`.
    Column("slot", String, nullable=False),
    Column("from_judge_id", String, nullable=False, index=True),
    Column("reason", Text, nullable=True),
    Column("status", String, nullable=False, server_default=text("'open'"), index=True),
    # Do kiedy wolno się zgłaszać. Liczone przy wystawieniu z progu okręgu, żeby
    # późniejsza zmiana progu nie przesuwała ofert już stojących na giełdzie.
    Column("deadline_at", DateTime(timezone=True), nullable=True, index=True),
    Column("match_at", DateTime(timezone=True), nullable=True, index=True),
    Column(
        "match_snapshot",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column("decided_by", String, nullable=True),
    Column("decided_at", DateTime(timezone=True), nullable=True),
    Column("applied_at", DateTime(timezone=True), nullable=True),
    Column("error", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# Jedno gniazdo nie może wisieć na giełdzie dwa razy. Warunek obejmuje WYŁĄCZNIE
# stany żywe - odrzucona albo wycofana oferta ma prawo zostać w historii obok
# nowej próby oddania tego samego meczu.
Index(
    "uq_match_market_live_slot",
    match_market_offers.c.province,
    match_market_offers.c.match_id,
    match_market_offers.c.slot,
    unique=True,
    postgresql_where=text("status IN ('approval_pending', 'open', 'applying')"),
)

# Niedyspozycje nachodzące na obsadę centralną ZPRP.
#
# Konfiguracja jest globalna: centrala ma jedną skrzynkę niezależnie od
# województwa sędziego. Kategorie są kodami z numeru meczu (IIM, LCM, MP...),
# tymi samymi, które aplikacja pokazuje na kolorowych plakietkach.
zprp_unavailability_settings = Table(
    "zprp_unavailability_settings",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("recipient_email", String, nullable=False, server_default=text("''")),
    Column(
        "recipient_emails",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column(
        "delegate_recipient_email",
        String,
        nullable=False,
        server_default=text("'mystkowski@zprp.org.pl'"),
    ),
    Column(
        "sender_email",
        String,
        nullable=False,
        server_default=text("'obsady@catchapp.com.pl'"),
    ),
    Column(
        "sender_name",
        String,
        nullable=False,
        server_default=text("'Niedyspo BAZA'"),
    ),
    Column(
        "categories",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column("discord_webhook_url", Text, nullable=False, server_default=text("''")),
    Column(
        "province_cc",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column("updated_by", String, nullable=True),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

# Trwała kolejka maili. Zapis niedyspozycji nie zależy od odpowiedzi Brevo:
# po sukcesie w ZPRP koperta już leży w bazie i przetrwa restart Railway.
zprp_unavailability_mail_outbox = Table(
    "zprp_unavailability_mail_outbox",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_id", String, nullable=False, unique=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("judge_name", String, nullable=False),
    # „Nazwisko Imię" do tytułu maila; brak = stary wiersz sprzed zmiany.
    Column("subject_name", String, nullable=True),
    Column("province", String, nullable=True, index=True),
    Column("date_from", Date, nullable=False),
    Column("date_to", Date, nullable=False),
    Column("reason", Text, nullable=False),
    Column(
        "matches_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column("status", String, nullable=False, server_default=text("'pending'")),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("due_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("last_error", Text, nullable=True),
    Column("brevo_message_id", String, nullable=True),
    Column("email_sent_at", DateTime(timezone=True), nullable=True),
    Column("discord_sent_at", DateTime(timezone=True), nullable=True),
    Column("discord_message_id", String, nullable=True),
    Column("sent_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)
Index(
    "ix_zprp_unavailability_mail_due",
    zprp_unavailability_mail_outbox.c.status,
    zprp_unavailability_mail_outbox.c.due_at,
)

# Czuwanie nad meczem bez terminu (`app/zprp_unavailability_watch.py`).
# Niedyspozycja nachodząca na okno kolejki meczu BEZ daty nie wysyła maila od
# razu: serwer sprawdza mecz, aż pojawi się termin albo do początku
# niedyspozycji zostaną 3 dni. Stany: watching -> notify_overlap /
# notify_clear / notify_unknown (decyzja zapisana PRZED wysyłką, przetrwa
# restart) -> done_*; cancelled = niedyspozycja usunięta, gone = sędzia zniknął
# z obsady, expired = niedyspozycja minęła bez terminu.
zprp_unavailability_watches = Table(
    "zprp_unavailability_watches",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_id", String, nullable=False),
    Column("judge_id", String, nullable=False, index=True),
    Column("judge_name", String, nullable=False),
    Column("subject_name", String, nullable=True),
    Column("province", String, nullable=True),
    Column("match_id", String, nullable=False),
    Column("match_code", String, nullable=False),
    Column("date_from", Date, nullable=False),
    Column("date_to", Date, nullable=False),
    Column("reason", Text, nullable=False),
    Column("offtime_id", String, nullable=True),
    Column("window_start", Date, nullable=True),
    Column("window_end", Date, nullable=True),
    Column(
        "match_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column("state", String, nullable=False, server_default=text("'watching'")),
    Column("outcome_key", String, nullable=True),
    Column("resolved_match_at", DateTime(timezone=True), nullable=True),
    Column("mail_queued_at", DateTime(timezone=True), nullable=True),
    Column("push_sent_at", DateTime(timezone=True), nullable=True),
    Column("last_checked_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
    UniqueConstraint("request_id", "match_id", name="uq_zprp_unavail_watch_request_match"),
)
Index(
    "ix_zprp_unavail_watch_state",
    zprp_unavailability_watches.c.state,
    zprp_unavailability_watches.c.judge_id,
)
Index(
    "ix_match_market_offers_province_status",
    match_market_offers.c.province,
    match_market_offers.c.status,
)

match_market_claims = Table(
    "match_market_claims",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "offer_id",
        Integer,
        ForeignKey("match_market_offers.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("judge_id", String, nullable=False, index=True),
    Column("note", Text, nullable=True),
    Column("status", String, nullable=False, server_default=text("'pending'")),
    # Kolizje policzone w chwili zgłoszenia - do pokazania, nie do blokowania.
    # Obsadowy i tak dostaje świeży rachunek przy otwarciu zgłoszenia; ten wpis
    # mówi, co widział sam zgłaszający, gdy klikał.
    Column(
        "conflicts_json",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'[]'"),
    ),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    UniqueConstraint("offer_id", "judge_id", name="uq_match_market_claim_offer_judge"),
)

# Osobiste preferencje DODATKOWEGO strumienia administratora giełdy.
#
# Kluczem jest konto, a nie instalacja: zmiana na jednym telefonie obowiązuje
# na wszystkich urządzeniach administratora. Brak wiersza oznacza komplet
# włączony, dzięki czemu wdrożenie nie wycisza dotychczasowych administratorów.
admin_market_notification_preferences = Table(
    "admin_market_notification_preferences",
    metadata,
    Column("judge_id", String, primary_key=True),
    Column("new_offers", Boolean, nullable=False, server_default=text("true")),
    Column("claims", Boolean, nullable=False, server_default=text("true")),
    Column("decisions", Boolean, nullable=False, server_default=text("true")),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

# Dziennik giełdy meczów - kto, kiedy i co zrobił.
#
# Stany na `match_market_offers` mówią, GDZIE sprawa jest teraz; ten dziennik
# mówi, JAK do tego doszło. Bez niego historia okręgu gubiła wszystko, co
# nadpisał późniejszy stan: wycofane zgłoszenia, nieudane zapisy do bazy
# związku (razem z kodem odmowy) i ponowienia po nich, a przy odrzuceniu -
# nazwisko tego, kto odrzucił.
#
# Wiersze są NIEZMIENNE i nigdy nie kasujemy ich razem z ofertą (`offer_id`
# bez klucza obcego, świadomie): dziennik ma przeżyć swój przedmiot.
#
# `payload` trzyma to, co dotyczy tylko danego rodzaju zdarzenia - notatkę
# chętnego, kod odmowy ZPRP, poprzednie i nowe ustawienia okręgu. Kolumny
# zostają dla tego, po czym się filtruje.
match_market_events = Table(
    "match_market_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    # Zdarzenia konfiguracji okręgu nie dotyczą żadnej oferty - stąd nullable.
    Column("offer_id", Integer, nullable=True, index=True),
    Column("match_id", String, nullable=True, index=True),
    Column("match_code", String, nullable=True),
    Column("slot", String, nullable=True),
    # Rodzaj zdarzenia - katalog w `app/match_market_journal.py`.
    Column("kind", String, nullable=False, index=True),
    # Kto to zrobił. Numer sędziego, bo nazwisko może się zmienić na liście
    # okręgu, a dziennik ma zostać przy tej samej osobie. Nazwisko zapisujemy
    # OBOK, w postaci z chwili zdarzenia - sędzia skreślony z listy nie może
    # zniknąć z historii.
    Column("actor_judge_id", String, nullable=True, index=True),
    Column("actor_name", String, nullable=True),
    # Osoba, KTÓREJ zdarzenie dotyczy, gdy różni się od sprawcy: chętny wybrany
    # przez obsadowego, oddający przy odrzuceniu.
    Column("subject_judge_id", String, nullable=True, index=True),
    Column("subject_name", String, nullable=True),
    Column("ok", Boolean, nullable=True),
    Column("message", Text, nullable=True),
    Column(
        "payload",
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        server_default=text("'{}'"),
    ),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
)

Index(
    "ix_match_market_events_province_time",
    match_market_events.c.province,
    match_market_events.c.created_at.desc(),
)


# ── Bomby: zgłoszenia, że sędziego nie było na meczu ────────────────────────
#
# Rejestr okręgowy prowadzony przez komisję sędziowską. Wiersz mówi o CUDZEJ
# rzetelności, więc trzyma się tu wszystko, co pozwala go później sprawdzić:
# kto zgłosił, o kim, w jakiej roli, przy którym meczu - i co się z tym
# zgłoszeniem stało.
#
# MIGAWKA MECZU, nie klucz obcy do terminarza. Zgłaszać wolno przy każdym
# meczu z listy sędziego, także centralnym albo turniejowym, którego okręg u
# siebie nie ma - a rejestr ma się czytać po latach, gdy tamten mecz dawno
# wypadł z bazy. Numer meczu, data i drużyny są więc KOPIĄ z chwili zgłoszenia.
match_bombs = Table(
    "match_bombs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    # Okręg AUTORA - to jego komisja prowadzi rejestr i to ona go czyta.
    Column("province", String, nullable=False, index=True),
    # Rok początku sezonu (2025 = 2025/26); NULL dla meczu bez daty, bo
    # zgadywanie przestawiłoby wpis w cudzym rankingu.
    Column("season", Integer, nullable=True, index=True),
    Column("match_id", String, nullable=False, index=True),
    Column("match_code", String, nullable=True),
    Column("match_at", DateTime(timezone=True), nullable=True),
    Column("host_team", String, nullable=True),
    Column("guest_team", String, nullable=True),
    Column("hall", String, nullable=True),
    # Czy obsadę dało się potwierdzić terminarzem okręgu ("province"), czy
    # przyszła z aplikacji ("app"). Komisja ma prawo wiedzieć, którego wpisu
    # nikt poza autorem nie potwierdził.
    Column("crew_source", String, nullable=False, server_default=text("'app'")),
    # Kogo dotyczy. Numer, gdy rozpoznany na liście okręgu - nazwisko ZAWSZE, w
    # postaci z chwili zgłoszenia: sędzia skreślony z listy nie może zniknąć z
    # rejestru.
    Column("subject_judge_id", String, nullable=True, index=True),
    Column("subject_name", String, nullable=False),
    Column("subject_slot", String, nullable=False),
    Column("author_judge_id", String, nullable=False, index=True),
    Column("author_name", String, nullable=False),
    Column("author_slot", String, nullable=True),
    Column("note", Text, nullable=True),
    # "active" | "withdrawn" (autor się rozmyślił) | "voided" (komisja
    # unieważniła). Dwie ostatnie to RÓŻNE rzeczy i rejestr je rozróżnia.
    Column("status", String, nullable=False, server_default=text("'active'")),
    Column("void_reason", Text, nullable=True),
    Column("void_by", String, nullable=True),
    Column("void_by_name", String, nullable=True),
    Column("voided_at", DateTime(timezone=True), nullable=True),
    Column("withdrawn_at", DateTime(timezone=True), nullable=True),
    # Kiedy o zgłoszeniu dowiedziała się osoba zgłoszona. NULL znaczy „jeszcze
    # nie" - doba karencji jest po to, żeby cofnięta pomyłka nie zdążyła
    # narobić hałasu.
    Column("subject_notified_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False, index=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    # Skąd wpis (06.10.2026): "crew" - obsada z ekranu meczu, "manual" - komisja
    # dopisała go ręcznie w Rejestrze (sędzia z listy okręgu, mecz numerem albo
    # nazwą, data i godzina). `match_label` to wpisana nazwa meczu.
    Column("source", String, nullable=False, server_default=text("'crew'")),
    Column("match_label", String, nullable=True),
    # Kara za nieobecność: kwota potrącana z wypłaty okręgu PO podatku
    # (`settlement_bombs`). Wpisuje ją komisja w Rejestrze albo panel Rozliczeń.
    Column("penalty", Numeric(10, 2), nullable=True),
    Column("penalty_by", String, nullable=True),
    Column("penalty_by_name", String, nullable=True),
    Column("penalty_at", DateTime(timezone=True), nullable=True),
    # Skąd kwota (07.10.2026): "auto" - z skali okręgu wg kolejnej bomby
    # sędziego w sezonie (`bomb_penalty_rules`), "manual" - wpisana ręcznie
    # i wtedy liczy się `penalty` (pusto = bez kary).
    Column("penalty_mode", String, nullable=True, server_default=text("'auto'")),
)

# Skala kar za nieobecność okręgu (07.10.2026): kwota pierwszej bomby sędziego
# w sezonie i przyrost za każdą kolejną. Brak wiersza = 60 zł i +30 zł.
province_bomb_penalty_scale = Table(
    "province_bomb_penalty_scale",
    metadata,
    Column("province", String, primary_key=True),
    Column("start", Numeric(10, 2), nullable=False),
    Column("step", Numeric(10, 2), nullable=False),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)

# Ten sam człowiek nie zgłasza tej samej osoby przy tym samym meczu dwa razy.
# Warunek na `status` puszcza ponowne zgłoszenie po cofnięciu - to ta sama
# sprawa, więc nie mnożymy wierszy, ale i nie zabraniamy zmiany zdania.
Index(
    "uq_match_bombs_live",
    match_bombs.c.match_id,
    match_bombs.c.subject_slot,
    match_bombs.c.author_judge_id,
    unique=True,
    postgresql_where=text("status = 'active'"),
    sqlite_where=text("status = 'active'"),
)
Index(
    "ix_match_bombs_province_season",
    match_bombs.c.province,
    match_bombs.c.season,
    match_bombs.c.created_at.desc(),
)


# Ustawienia okręgu. Wiersza może nie być - wtedy obowiązują wartości domyślne
# z `match_market_rules`, a moduł jest WYŁĄCZONY. Włączenie jest świadomą
# decyzją administratora, nie stanem domyślnym.
province_module_config = Table(
    "province_module_config",
    metadata,
    Column("province", String, primary_key=True),
    Column("market_enabled", Boolean, nullable=False, server_default=text("false")),
    Column("offer_deadline_hours", Integer, nullable=False, server_default=text("48")),
    # "own" = własne konto ZPRP_ASSIGN_*, "same_as_sync" = to samo, którym chodzi
    # monitor meczów. Same hasła zostają w Railway - tu leży wyłącznie wybór.
    Column("assign_account_mode", String, nullable=False, server_default=text("'own'")),
    # Odznaki, które w tym okręgu WIDZĄ zgłoszenia i rozstrzygają wymiany na
    # giełdzie meczów. Pusta/brakująca lista = domyślnie "Obsadowy";
    # administrator aplikacji przechodzi zawsze, niezależnie od listy.
    Column("approver_badges", JSON, nullable=True),
    # Admini otrzymują zdarzenia giełdy tego okręgu tylko po świadomym włączeniu.
    Column("notify_admins", Boolean, nullable=False, server_default=text("false")),
    # Ukrycie przed zwykłymi sędziami, kto się zgłosił na ofertę (widzi obsadowy i admin).
    Column("hide_claimers", Boolean, nullable=False, server_default=text("false")),
    # Wymiana meczów SPOZA obsady okręgu (I liga i wyżej, obce II ligi) -
    # boiskowe gniazda takich meczów wchodzą na giełdę dopiero po włączeniu,
    # a zapis idzie wtedy „trasą sędziego". Domyślnie wyłączone, świadomie.
    Column("foreign_matches_enabled", Boolean, nullable=False, server_default=text("false")),
    # Boiskowe gniazda II ligi mają osobny rygiel. Nawet liga powierzona
    # okręgowi nie trafia na giełdę bez świadomej zgody administratora.
    Column("second_league_field_enabled", Boolean, nullable=False, server_default=text("false")),
    # II ligi powierzone temu okręgowi (lista prefiksów, np. ["IIM4", "IIK4"]).
    # NULL = katalog domyślny z `match_market_rules.DEFAULT_MANAGED_PREFIXES`;
    # pusta lista = okręg nie prowadzi żadnej II ligi.
    Column("managed_prefixes", JSON, nullable=True),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)


# `province_match_assignability` - pamiec sondy uprawnien.
#
# Sedzia widzi w aplikacji wszystkie swoje mecze, ale okreg obsadza tylko czesc
# z nich: Superlige, ligi centralne i turnieje mlodziezowe obsadza zwiazek, a
# konto wojewodzkie nie ma tam czego kliknac. Odpowiedz na pytanie „czy okreg
# obsadza ten mecz" przychodzi z formularza obsady w ZPRP i kosztuje wejscie na
# ich serwer, wiec ja zapisujemy. TTL i sens kodow leza w
# `app.match_market_rules`.
#
# To jest PAMIEC PODRECZNA, nie zrodlo prawdy. Skasowanie tej tabeli w niczym
# nie przeszkadza - sonda zapyta jeszcze raz.
province_match_assignability = Table(
    "province_match_assignability",
    metadata,
    Column("province", String, primary_key=True),
    Column("match_id", String, primary_key=True),
    Column("assignable", Boolean, nullable=False),
    # Kod odpowiedzi sondy: OK / NO_FORM / NO_OPTIONS / NO_ACCOUNT / PROBE_FAILED.
    Column("reason", String, nullable=True),
    # Nazwisko, ktore konto obsadowe widzialo w gniezdzie przy sprawdzaniu -
    # wylacznie do diagnostyki, bo rozstrzyga swiezy odczyt przy zapisie.
    Column("holder", String, nullable=True),
    # Ktorym kontem pytalismy. Zmiana trybu w panelu uniewaznia stary werdykt.
    Column("account_mode", String, nullable=True),
    Column("checked_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)


# -------------------------
# NEW: BAZA VIPs (logowania bez judgeId)
# -------------------------

baza_vips = Table(
    "baza_vips",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),

    # login do baza.zprp.pl (unikat)
    Column("username", String, nullable=False, unique=True, index=True),

    # jeżeli kiedyś uda się wyliczyć judge_id – można uzupełnić
    Column("judge_id", String, nullable=True, index=True),

    # województwo (string) – np. "ŚLĄSKIE"
    Column("province", String, nullable=True, index=True),

    # uprawnienia jako JSON (Twoja dowolna struktura)
    Column(
        "permissions_json",
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    ),

    # info o logowaniu (np. user-agent, platforma, app_version, ip, cokolwiek)
    Column(
        "login_info_json",
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    ),

    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
    Column(
        "last_login_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
)

# Oceny sędziów wystawiane przez delegatów ZPRP. Treść jest wersjonowana przez
# content_hash; source_key zapewnia idempotencję kolejnych synchronizacji.
delegate_evaluations = Table(
    "delegate_evaluations", metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("source_key", String, nullable=False, unique=True, index=True),
    Column("match_id", String, nullable=False, index=True),
    Column("season", String, nullable=False, index=True),
    Column("province", String, nullable=False, index=True),
    Column("match_number", String, nullable=True),
    Column("match_date", String, nullable=True),
    Column("referee_ids", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("referee_names", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("delegate_name", String, nullable=True),
    Column("source_kind", String, nullable=False, server_default="html"),
    Column("source_fingerprint", String, nullable=False),
    Column("content_hash", String, nullable=False),
    Column("evaluation_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("submitted_by", String, nullable=False, index=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

delegate_evaluation_access = Table(
    "delegate_evaluation_access", metadata,
    Column("province", String, primary_key=True),
    Column("judge_id", String, primary_key=True),
    Column("can_view_stats", Boolean, nullable=False, server_default=text("false")),
    Column("can_view_full", Boolean, nullable=False, server_default=text("false")),
    Column("updated_by", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

delegate_evaluation_versions = Table(
    "delegate_evaluation_versions", metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("evaluation_id", BigInteger, ForeignKey("delegate_evaluations.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("content_hash", String, nullable=False),
    Column("evaluation_json", JSONB, nullable=False),
    Column("captured_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("evaluation_id", "content_hash", name="uq_delegate_evaluation_version"),
)

# Czy sędzia udostępnia swoje arkusze delegatów (Ustawienia -> Udostępniane dane).
# Brak wiersza = udostępnia, jak dotąd. Arkusze dalej się zapisują; serwer
# przestaje wydawać treść arkusza dopiero, gdy wyłączyli OBAJ sędziowie pary.
delegate_evaluation_sharing = Table(
    "delegate_evaluation_sharing", metadata,
    Column("judge_id", String, primary_key=True),
    Column("sharing_enabled", Boolean, nullable=False, server_default=text("true")),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

# -------------------------
# BEACH: nowe tabele (nowa appka)
# -------------------------

beach_badges = Table(
    "beach_badges",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String, nullable=False, unique=True, index=True),
    Column("config_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

beach_users = Table(
    "beach_users",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),

    Column("judge_id", String, nullable=True, index=True),
    Column("person_id", Integer, nullable=True, index=True),
    Column("player_id", Integer, nullable=True, index=True),

    Column("full_name", String, nullable=False),              # "NAZWISKO Imię"
    Column("province", String, nullable=True, index=True),
    Column("city", String, nullable=True),

    Column("phone", String, nullable=True),                   # 9 cyfr, bez prefiksu
    Column("email", String, nullable=True),

    # ── Weryfikacja adresu e-mail (Brevo) ──
    # email_normalized = email po trim()+lower(); unikalny (partial unique index
    # tworzony przez skrypt migracyjny migrate_email_verification.py).
    Column("email_normalized", String, nullable=True, index=True),
    Column("email_verified", Boolean, nullable=False, server_default=text("false")),
    Column("email_verified_at", DateTime(timezone=True), nullable=True),
    # Czy e-mail jest widoczny dla innych użytkowników (kafelki kontaktu).
    # false = "Nie chcę podawać" — adres pozostaje zweryfikowany, ale ukryty.
    Column("email_public", Boolean, nullable=False, server_default=text("true")),
    # Ustawiane przez webhook Brevo przy hard_bounce / invalid.
    Column("email_delivery_blocked", Boolean, nullable=False, server_default=text("false")),
    # Termin (90 dni), po którym niezweryfikowane konto bez roli może zostać usunięte.
    Column("email_verification_deadline", DateTime(timezone=True), nullable=True),

    Column("login", String, nullable=False, unique=True, index=True),
    Column("password_hash", String, nullable=False),

    # np. ["judge", "player"] albo [{type:"companion", role:"TRENER"}]
    Column("roles", JSONB, nullable=False, server_default=text("'[]'::jsonb")),

    # dowolna struktura (np. dict {badge:true} albo list ["A","B"])
    Column("badges", JSONB, nullable=False, server_default=text("'{}'::jsonb")),

    Column("last_login_at", DateTime(timezone=True), nullable=True),
    Column("app_opens", Integer, nullable=False, server_default=text("0")),
    Column("app_version", String, nullable=True),

    # identyfikatory urządzeń (np. installation_id) – wiele urządzeń
    Column("device_ids", ARRAY(String), nullable=False, server_default=text("'{}'")),
    Column("device_infos", JSONB, nullable=False, server_default=text("'{}'::jsonb")),

    # preferencje powiadomień: {type: bool}; default = all true
    Column("notification_prefs", JSONB, nullable=False, server_default=text(
        "'{\"tournament_reminder_24h\":true,\"tournament_reminder_5h\":true,"
        "\"match_reminder_30min\":true,\"new_guideline\":true,\"new_announcement\":true,"
        "\"new_match_my_team\":true,\"new_match_as_judge\":true,\"points_awarded\":true,"
        "\"tournament_assigned\":true,\"new_tournament_calendar\":true,\"report_reply\":true}'::jsonb"
    )),

    # aktywność konta: False = konto dezaktywowane (anonimizacja)
    Column("is_active", Boolean, nullable=False, server_default=text("true")),

    # hasło tymczasowe (po resecie admina) — apka wymusza ustawienie własnego;
    # czyszczone przy każdej zmianie hasła
    Column("must_change_password", Boolean, nullable=False, server_default=text("false")),

    # globalny domyślny skład per drużyna: {"<team_id>": {"default_players": [...], "default_companions": [...]}}
    Column("default_squad_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),

    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

beach_verification_requests = Table(
    "beach_verification_requests",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, nullable=False, index=True),
    Column("role", String, nullable=False),        # "judge" | "coach" | "player"
    Column("status", String, nullable=False, server_default=text("'pending'")),  # pending | approved | rejected
    Column("meta", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    # meta dla trenera/zawodnika:
    #   { "team_id": 688, "person_id": 13627, "player_id": 40671, "license_number": "0083/24" }
    Column("admin_note", String, nullable=True),
    Column("reviewed_by_user_id", Integer, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

beach_admins = Table(
    "beach_admins",
    metadata,
    Column(
        "user_id",
        Integer,
        ForeignKey("beach_users.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column("judge_id", String, nullable=True, index=True),
    Column("full_name", String, nullable=False),
    Column("province", String, nullable=True, index=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# Niedyspozycje sędziowskie
beach_judge_availability = Table(
        "beach_judge_availability",
        metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column(
            "user_id",
            Integer,
            ForeignKey("beach_users.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
            index=True,
        ),
        # Dict: {"YYYY-MM-DD": "available" | "unavailable"}
        # A date absent from the dict means the judge has not indicated status for that day.
        Column(
            "availability_json",
            JSONB,
            nullable=False,
            server_default=text("'{}'::jsonb"),
        ),
        Column(
            "updated_at",
            DateTime(timezone=True),
            nullable=False,
            server_default=func.now(),
            onupdate=func.now(),
        ),
    )

# Turnieje – analogicznie do province_events, ale targetowane po jednym badge
beach_tournaments = Table(
    "beach_tournaments",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),

    # badge wymagany do widoczności; NULL => widoczne dla wszystkich
    Column("badge", String, nullable=True, index=True),

    Column("event_date", DateTime(timezone=True), nullable=False, index=True),
    Column("end_date",  DateTime(timezone=True), nullable=True),
    Column("name", String, nullable=False),
    Column("description", Text, nullable=True),
    Column("location",  String, nullable=True),
    Column("category",  String, nullable=True),
    Column("competition_type", String, nullable=True),
    # Explicit MP season and phase.  Keeping these outside data_json makes the
    # eligibility query deterministic and indexable.
    Column("season_id", String, nullable=True, index=True),
    Column("mp_phase", String, nullable=True, index=True),

    # jak u Ciebie: target/invited_ids/present_ids + dowolne dodatkowe pola
    Column("data_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),

    # unikalny prefiks numeracji meczów (np. "YRC", "YRC2") — globalnie unikalny
    Column("match_prefix", String, nullable=True, unique=True, index=True),

    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

# Categories for which an MP final enforces an elimination appearance.  The
# setting is intentionally versioned by season rather than being a global flag.
beach_mp_eligibility_settings = Table(
    "beach_mp_eligibility_settings",
    metadata,
    Column("season_id", String, primary_key=True),
    Column(
        "enabled_categories",
        JSONB,
        nullable=False,
        server_default=text(r"""'["Senior"]'::jsonb"""),
    ),
    Column("updated_by_id", Integer, nullable=True),
    Column("updated_by_name", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

# Immutable, revisioned copy of a team's "Do protokołu" list.  Exactly one
# active revision exists per tournament/team; old revisions are kept for audit.
beach_tournament_protocol_snapshots = Table(
    "beach_tournament_protocol_snapshots",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tournament_id", Integer, nullable=False, index=True),
    Column("team_id", Integer, nullable=False, index=True),
    Column("season_id", String, nullable=False, index=True),
    Column("category", String, nullable=True, index=True),
    Column("gender", String, nullable=True, index=True),
    Column("team_name", String, nullable=True),
    Column("revision", Integer, nullable=False),
    Column("first_match_at", DateTime(timezone=True), nullable=False),
    Column("frozen_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("protocol_player_ids", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("protocol_extra_players", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("source", String, nullable=False, server_default=text("'auto'")),
    Column("reason", Text, nullable=True),
    Column("frozen_by_id", Integer, nullable=True),
    Column("frozen_by_name", String, nullable=True),
    Column("supersedes_snapshot_id", Integer, nullable=True),
    Column("is_active", Boolean, nullable=False, server_default=text("true"), index=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("tournament_id", "team_id", "revision", name="uq_beach_protocol_snapshot_revision"),
)
Index(
    "ix_beach_protocol_snapshot_active_team",
    beach_tournament_protocol_snapshots.c.tournament_id,
    beach_tournament_protocol_snapshots.c.team_id,
    beach_tournament_protocol_snapshots.c.is_active,
)

# -------------------------
# BEACH: wersje aplikacji (analogicznie do app_versions)
# -------------------------

beach_app_versions = Table(
    "beach_app_versions",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("version", String, nullable=False, unique=True, index=True),   # np. "1.23.14"
    Column("name", String, nullable=False),                               # nazwa wersji
    Column("description", Text, nullable=True),                           # opis zmian
    Column("to_show", Boolean, nullable=False, server_default=text("false")),  # czy pokazywać w appce
    Column("available_ios", Boolean, nullable=False, server_default=text("false")),  # dostępna w App Store
    Column("available_android", Boolean, nullable=False, server_default=text("false")),  # dostępna w Play Store
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

Index("ix_beach_app_versions_to_show", beach_app_versions.c.to_show)

# -------------------------
# BEACH: ustawienia aplikacji (klucz-wartość)
# -------------------------

beach_app_settings = Table(
    "beach_app_settings",
    metadata,
    Column("key", String, primary_key=True),
    Column("value", Text, nullable=True),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
)

# -------------------------
# BEACH: teams (lokalna kopia drużyn plażowych)
# -------------------------

beach_teams = Table(
    "beach_teams",
    metadata,
    # ID drużyny z baza.zprp.pl
    Column("id", Integer, primary_key=True, autoincrement=False),

    Column("team_name", String, nullable=False, index=True),

    # np. "K" / "M"
    Column("gender", String, nullable=True, index=True),
    Column("gender_label", String, nullable=True),

    # np. "1", "2", "3", "4"
    Column("category_id", String, nullable=True, index=True),
    Column("category", String, nullable=True, index=True),

    # np. "4771"
    Column("club_id", String, nullable=True, index=True),
    Column("club", String, nullable=True, index=True),

    # np. "14", "12"
    Column("province_id", String, nullable=True, index=True),
    Column("province", String, nullable=True, index=True),

    # np. "7"
    Column("season_id", String, nullable=True, index=True),
    Column("season", String, nullable=True, index=True),

    Column("contact_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("squad_url", Text, nullable=True),

    # lokalnie zapisane składy
    Column("roster_json", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("companions_json", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("historical_players_json", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("squad_last_synced_at", DateTime(timezone=True), nullable=True),

    # nadpisania numerów zawodników: {"<player_id>": "<custom_number>"}
    Column("jersey_overrides", JSONB, nullable=False, server_default=text("'{}'::jsonb")),

    # badania lekarskie: {"<player_id>": {"valid_until": "2027-05-04", "source": "WZPR" | null}}
    Column("medical_exams_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("medical_exams_checked_at", DateTime(timezone=True), nullable=True),

    # pomocniczo: skąd dane i kiedy były ostatnio synchronizowane
    Column("source", String, nullable=False, server_default=text("'zprp'")),
    Column("last_synced_at", DateTime(timezone=True), nullable=True),

    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

Index("ix_beach_teams_name_gender", beach_teams.c.team_name, beach_teams.c.gender)
Index(
    "ix_beach_teams_filters",
    beach_teams.c.season_id,
    beach_teams.c.province_id,
    beach_teams.c.gender,
    beach_teams.c.category_id,
)

# -------------------------
# BEACH: Wytyczne i interpretacje
# -------------------------

beach_guidelines = Table(
    "beach_guidelines",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("title", String, nullable=False),
    Column("content", Text, nullable=False),
    # opcjonalne powiązanie z rozdziałem przepisów (chapter.id z rules JSON)
    Column("chapter_id", String, nullable=True),
    # verified | pending | rejected
    Column("status", String, nullable=False, server_default=text("'verified'")),
    # autor
    Column("author_id", Integer, nullable=False, index=True),
    Column("author_name", String, nullable=False),
    # jeśli dodane w kontekście turnieju
    Column("tournament_id", Integer, nullable=True),
    Column("tournament_name", String, nullable=True),
    # weryfikacja / odrzucenie
    Column("rejection_comment", Text, nullable=True),
    Column("reviewed_by_id", Integer, nullable=True),
    Column("reviewed_by_name", String, nullable=True),
    Column("reviewed_at", DateTime(timezone=True), nullable=True),
    # timestamps
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

Index("ix_beach_guidelines_status", beach_guidelines.c.status)
Index("ix_beach_guidelines_chapter", beach_guidelines.c.chapter_id)
Index("ix_beach_guidelines_tournament", beach_guidelines.c.tournament_id)

# ─────────────────── BEACH: Standings (tabela ligowa) ───────────────────
beach_standings = Table(
    "beach_standings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),

    # drużyna
    Column("team_id", Integer, nullable=False, index=True),
    Column("team_name", String, nullable=False),

    # klucz rankingowy
    Column("gender", String, nullable=False),            # "M" | "K"
    Column("competition_type", String, nullable=False),  # "SLASKIE" | "MP" | "INNE:Liga"
    Column("category", String, nullable=False),          # "Senior" | "Junior" | ...
    Column("season_id", String, nullable=False),         # "8" = 2025/2026

    # historia: tablica wpisów { type:"tournament"|"manual", ... }
    Column("tournaments_json", JSONB, nullable=False, server_default=text("'[]'::jsonb")),

    Column("updated_at", DateTime(timezone=True), nullable=False,
           server_default=func.now(), onupdate=func.now()),
)

Index(
    "ix_beach_standings_team_key",
    beach_standings.c.team_id,
    beach_standings.c.competition_type,
    beach_standings.c.category,
    beach_standings.c.season_id,
    beach_standings.c.gender,
    unique=True,
)
Index(
    "ix_beach_standings_filter",
    beach_standings.c.competition_type,
    beach_standings.c.category,
    beach_standings.c.season_id,
    beach_standings.c.gender,
)

# -------------------------
# BEACH: Etapowe turnieje (bez punktów) — tylko marker etapu + awansu
# Tabela liczona na żywo ze schematu; tutaj trzymamy tylko metadane.
# -------------------------
beach_stage_grants = Table(
    "beach_stage_grants",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),

    Column("tournament_id", Integer, nullable=False, index=True),

    # klucz rankingowy (jak beach_standings, ale bez gender — etap wspólny dla turnieju)
    Column("competition_type", String, nullable=False),
    Column("category", String, nullable=False),
    Column("season_id", String, nullable=False),

    # etap: "quarterfinal" | "semifinal" | "final"
    Column("stage", String, nullable=False),

    # liczba awansujących osobno dla M i K (0 = finał / brak awansu)
    Column("advancing_men", Integer, nullable=False, server_default=text("0")),
    Column("advancing_women", Integer, nullable=False, server_default=text("0")),

    Column("created_by_id", Integer, nullable=True),
    Column("created_by_name", String, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False,
           server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False,
           server_default=func.now(), onupdate=func.now()),
)

Index(
    "ix_beach_stage_grants_key",
    beach_stage_grants.c.tournament_id,
    beach_stage_grants.c.competition_type,
    beach_stage_grants.c.category,
    beach_stage_grants.c.season_id,
    unique=True,
)
Index(
    "ix_beach_stage_grants_filter",
    beach_stage_grants.c.competition_type,
    beach_stage_grants.c.category,
    beach_stage_grants.c.season_id,
)

# -------------------------
# BOARD: Tablica Komisji Okręgowej
# -------------------------

# board_posts: posty/ogłoszenia/notatki/linki per prowincja
board_posts = Table(
    "board_posts",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    # announcement | decision | note | link
    Column("type", String, nullable=False, server_default=text("'announcement'")),
    Column("title", String, nullable=True),
    Column("content", Text, nullable=True),
    Column("url", String, nullable=True),          # dla type="link"
    Column("author_id", String, nullable=True),    # judge_id autora
    Column("author_name", String, nullable=True),
    Column("pinned", Boolean, nullable=False, server_default=text("false")),
    Column("order_index", Integer, nullable=False, server_default=text("0")),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    # Kosz tablicy (16.09.2026): usunięte wracają przez 30 dni.
    Column("deleted_at", DateTime(timezone=True), nullable=True),
)

# board_tasks: zadania w stylu Kanban per prowincja
board_tasks = Table(
    "board_tasks",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("title", String, nullable=False),
    Column("description", Text, nullable=True),
    # todo | in_progress | done
    Column("status", String, nullable=False, server_default=text("'todo'")),
    # low | medium | high
    Column("priority", String, nullable=True),
    Column("assignee_ids", ARRAY(String), nullable=False, server_default=text("'{}'")),
    Column("due_date", String, nullable=True),     # YYYY-MM-DD
    Column("order_index", Integer, nullable=False, server_default=text("0")),
    Column("checklist", JSONB, nullable=False, server_default=text("'[]'")),  # [{id, text, done}]
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    Column("created_by", String, nullable=True),       # klucz autora z tokenu (judge:123 / org:login)
    Column("created_by_name", String, nullable=True),
    Column("completed_at", DateTime(timezone=True), nullable=True),
    Column("deleted_at", DateTime(timezone=True), nullable=True),
)

# board_members: członkowie komisji okręgowej per prowincja
board_members = Table(
    "board_members",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("judge_id", String, nullable=True),     # opcjonalne powiązanie z sędzią
    Column("name", String, nullable=False),
    Column("role", String, nullable=True),         # Przewodniczący | Sekretarz | Członek itp.
    Column("icon", String, nullable=True),         # nazwa Ionicons
    Column("color", String, nullable=True),        # kolor hex
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    # Skład z odznaki „Komisja Sędziowska” (16.09.2026): `badge` dopisuje serwer,
    # `manual` dopisał człowiek. Wiersz z odznaki bez odznaki = były członek.
    Column("description", Text, nullable=True),
    Column("source", String, nullable=False, server_default=text("'manual'")),
    Column("active", Boolean, nullable=False, server_default=text("true")),
    Column("updated_at", DateTime(timezone=True), nullable=True),
    Column("deleted_at", DateTime(timezone=True), nullable=True),
)

# board_rankings: rankingi/tablice wyników per prowincja
board_rankings = Table(
    "board_rankings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("title", String, nullable=False),
    # [{pos, name, score, note}, ...]
    Column("rows_json", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
)

# board_events: wydarzenia komisji okręgowej (kalendarz)
board_events = Table(
    "board_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("title", String, nullable=False),
    Column("description", Text, nullable=True),
    Column("date", String, nullable=False),        # YYYY-MM-DD
    Column("time_start", String, nullable=True),   # HH:MM
    Column("time_end", String, nullable=True),     # HH:MM
    Column("location", String, nullable=True),
    # low | medium | high
    Column("priority", String, nullable=True),
    Column("color", String, nullable=True),        # hex
    Column("assignee_id", Integer, nullable=True), # board_member id
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False),
    Column("created_by", String, nullable=True),
    Column("created_by_name", String, nullable=True),
    Column("deleted_at", DateTime(timezone=True), nullable=True),
)

# board_comments: komentarze pod wpisami i zadaniami tablicy
board_comments = Table(
    "board_comments",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("target_type", String, nullable=False),   # post | task
    Column("target_id", Integer, nullable=False),
    Column("author_key", String, nullable=False),     # judge:123 / org:login - z tokenu
    Column("author_name", String, nullable=False),
    Column("author_judge_id", String, nullable=True),
    Column("body", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=True),
    Column("deleted_at", DateTime(timezone=True), nullable=True),
    Index("ix_board_comments_target", "target_type", "target_id"),
)

# board_attachments: PDF i zdjęcia przy wpisach, zadaniach i komentarzach.
# Plik leży w bazie i wychodzi tylko trasą, która sprawdza dostęp komisji -
# publiczny adres jak w zgłoszeniach wystawiłby dokumenty komisji każdemu.
board_attachments = Table(
    "board_attachments",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),
    Column("target_type", String, nullable=False),   # post | task | comment
    Column("target_id", Integer, nullable=False),
    Column("name", String, nullable=False),
    Column("mime", String, nullable=False),
    Column("size", Integer, nullable=False),
    Column("data", LargeBinary, nullable=False),
    Column("uploaded_by", String, nullable=True),
    Column("uploaded_by_name", String, nullable=True),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("deleted_at", DateTime(timezone=True), nullable=True),
    Index("ix_board_attachments_target", "target_type", "target_id"),
)

# board_activity: oś zdarzeń komisji (kto co dodał, przesunął, skomentował).
# Najwyższe `id` okręgu jest też wersją tablicy dla odświeżania na żywo.
board_activity = Table(
    "board_activity",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False),
    Column("actor_key", String, nullable=True),
    Column("actor_name", String, nullable=True),
    Column("action", String, nullable=False),        # created | updated | moved | deleted | restored | commented | attached
    Column("target_type", String, nullable=False),   # post | task | event | member | comment | attachment
    Column("target_id", Integer, nullable=True),
    Column("title", String, nullable=True),
    Column("details_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Index("ix_board_activity_province_id", "province", "id"),
)

# board_visits: ostatnia wizyta na tablicy - z niej „nowe od ostatniej wizyty”.
board_visits = Table(
    "board_visits",
    metadata,
    Column("province", String, primary_key=True),
    Column("user_key", String, primary_key=True),
    Column("seen_at", DateTime(timezone=True), nullable=False),
)

# ─────────────────── BEACH: Reports (system zgłoszeń) ───────────────────

beach_reports = Table(
    "beach_reports",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "user_id",
        Integer,
        ForeignKey("beach_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    # awaria | pytanie | pomysl | info
    Column("type", String, nullable=False),
    # open | in_progress | closed
    Column("status", String, nullable=False, server_default=text("'open'")),
    # snapshot kontaktów usera przy tworzeniu (dla wygody admina)
    Column("user_name", String, nullable=False),
    Column("user_phone", String, nullable=True),
    Column("user_email", String, nullable=True),
    # flagi nieprzeczytania
    Column("unread_by_admin", Boolean, nullable=False, server_default=text("true")),
    Column("unread_by_user", Boolean, nullable=False, server_default=text("false")),
    # tytuł generowany asynchronicznie przez OpenAI
    Column("title", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
)

beach_report_messages = Table(
    "beach_report_messages",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "report_id",
        Integer,
        ForeignKey("beach_reports.id", ondelete="CASCADE"),
        nullable=False,
    ),
    # "user" | "admin"
    Column("sender_type", String, nullable=False),
    Column("sender_user_id", Integer, nullable=False),
    Column("sender_name", String, nullable=True),
    Column("content", Text, nullable=False),
    Column("attachment_url", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

beach_password_reset_requests = Table(
    "beach_password_reset_requests",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, ForeignKey("beach_users.id", ondelete="CASCADE"), nullable=True, index=True),
    Column("login", String, nullable=False, index=True),
    Column("user_name", String, nullable=True),
    Column("user_phone", String, nullable=True),
    Column("user_email", String, nullable=True),
    Column("city", String, nullable=True),
    Column("province", String, nullable=True),
    Column("contact_method", String, nullable=True),
    Column("provided_contact", String, nullable=True),
    Column("provided_city", String, nullable=True),
    Column("provided_province", String, nullable=True),
    Column("status", String, nullable=False, server_default=text("'pending'"), index=True),
    Column("attempt_no", Integer, nullable=False, server_default=text("1")),
    Column("admin_note", Text, nullable=True),
    # Magic-login z powiadomienia push: jednorazowy token (hash SHA-256),
    # ważność i znacznik użycia.
    Column("claim_token_hash", String, nullable=True, index=True),
    Column("claim_expires_at", DateTime(timezone=True), nullable=True),
    Column("claim_used_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

# -------------------------
# BEACH: powiadomienia in-app
# -------------------------
beach_notifications = Table(
    "beach_notifications",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("type", String, nullable=False, index=True),       # enum: report_reply, new_announcement, ...
    Column("title", String, nullable=False),
    Column("body", Text, nullable=False),
    Column("data_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("target_user_ids", ARRAY(Integer), nullable=False),   # kto powinien zobaczyć
    Column("read_user_ids", ARRAY(Integer), nullable=False, server_default=text("'{}'")),  # kto odczytał
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("expires_at", DateTime(timezone=True), nullable=False),  # created_at + 7 days
)


# -------------------------
# Assignment drafts (obsadowe)
# -------------------------
assignment_drafts = Table(
    "assignment_drafts",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("province", String, nullable=False, index=True),         # e.g. "ŚLĄSKIE"
    Column("created_by", String, nullable=False),                   # judge_id or username
    Column("id_rozgr", String, nullable=True),                     # competition id
    Column("label", String, nullable=True),                        # user-friendly draft name
    Column("assignments", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    # assignments: [{ IdZawody, slots: {sedzia1: "5512", ...}, hall_id?, status: "draft"|"submitted" }]
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# ─────────────────── BEACH: Custom team templates ───────────────────

beach_custom_team_templates = Table(
    "beach_custom_team_templates",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String, nullable=False),
    Column("gender", String, nullable=False),                    # "M" | "K"
    Column("category", String, nullable=False, server_default=text("''")),
    Column("players", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("companions", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("default_players", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("default_companions", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("coach_user_id", Integer, nullable=True, index=True),
    Column("coach_name", String, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

# ─────────────────── BEACH: Activity Log (audit history) ───────────────────

beach_activity_log = Table(
    "beach_activity_log",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    # area: "tournament" | "proel" | "user" | "judge" | "document" | "standings" | "system"
    Column("area", String, nullable=False, index=True),
    # e.g. "tournament.created", "proel.match_status_changed", "user.self_verified"
    Column("action", String, nullable=False),
    # who performed the action (NULL for system/anonymous)
    Column("actor_user_id", Integer, nullable=True, index=True),
    # denormalized full_name at time of action
    Column("actor_name", String, nullable=True),
    # primary entity ID (tournament_id, match_number, user_id, etc.)
    Column("target_id", String, nullable=True, index=True),
    # human-readable label at time of action
    Column("target_label", String, nullable=True),
    # full diff / extra details
    Column("details_json", JSONB, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

Index("ix_beach_activity_log_area_created", beach_activity_log.c.area, beach_activity_log.c.created_at.desc())
Index("ix_beach_activity_log_actor_created", beach_activity_log.c.actor_user_id, beach_activity_log.c.created_at.desc())

# ─────────────────── BEACH: MVP Votes ───────────────────

beach_mvp_votes = Table(
    "beach_mvp_votes",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tournament_id", Integer, nullable=False, index=True),
    Column("voter_user_id", Integer, nullable=False, index=True),
    Column("vote_type", String, nullable=False),          # "mvp" | "goalkeeper"
    Column("player_id", Integer, nullable=True),          # null dla custom team playerów
    Column("custom_player_id", String, nullable=True),    # "ct_<uuid>:<player_uuid>"
    Column("player_name", String, nullable=False),
    Column("team_name", String, nullable=False),
    Column("jersey_number", String, nullable=True),
    Column("photo_url", String, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("tournament_id", "voter_user_id", "vote_type",
                     name="uq_beach_mvp_vote_per_type"),
)

# ─────────────────── BEACH: Tournament final surveys ───────────────────

beach_tournament_survey_responses = Table(
    "beach_tournament_survey_responses",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "tournament_id",
        Integer,
        ForeignKey("beach_tournaments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column(
        "user_id",
        Integer,
        ForeignKey("beach_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("status", String, nullable=False, server_default=text("'draft'")),
    Column("perspective_roles", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("answers_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("respondent_snapshot_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("template_version", Integer, nullable=False, server_default=text("1")),
    Column("submitted_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    UniqueConstraint(
        "tournament_id",
        "user_id",
        name="uq_beach_tournament_survey_response_user",
    ),
)

Index(
    "ix_beach_tournament_survey_status",
    beach_tournament_survey_responses.c.tournament_id,
    beach_tournament_survey_responses.c.status,
)

# ─────────────────── BEACH: Tutorials ────────────────────────────────────────

beach_tutorials = Table(
    "beach_tutorials",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String, nullable=False),
    Column("description", Text, nullable=True),
    Column("youtube_id", String, nullable=False),           # 11-char YouTube video ID
    Column("color", String, nullable=False, server_default=text("'#A78BFA'")),
    Column("category", String, nullable=False, server_default=text("'general'")),  # general | judges | coaches | players
    Column("order_index", Integer, nullable=False, server_default=text("0"), index=True),
    Column("view_count", Integer, nullable=False, server_default=text("0")),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

beach_tutorial_views = Table(
    "beach_tutorial_views",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tutorial_id", Integer, ForeignKey("beach_tutorials.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("user_id", Integer, ForeignKey("beach_users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("viewed_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

Index("ix_beach_tutorial_views_unique", beach_tutorial_views.c.tutorial_id, beach_tutorial_views.c.user_id, unique=True)

# -------------------------
# BEACH: kody weryfikacji e-mail
# -------------------------

beach_email_verification_codes = Table(
    "email_verification_codes",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column(
        "user_id",
        Integer,
        ForeignKey("beach_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    # HMAC-SHA256 hex — kod NIGDY nie jest zapisywany jawnie
    Column("code_hash", String, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=True),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_sent_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)
# Indeks po user_id zapewnia już index=True na kolumnie powyżej
# (ix_email_verification_codes_user_id) — bez osobnego Index(), aby create_all
# nie próbował go zakładać dwukrotnie.

# -------------------------
# BEACH: zdarzenia dostarczenia (webhook Brevo)
# -------------------------

beach_email_delivery_events = Table(
    "email_delivery_events",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column("provider", String, nullable=False, server_default=text("'brevo'")),
    Column("event", String, nullable=False, index=True),
    Column("email", String, nullable=True, index=True),
    Column("message_id", String, nullable=True, index=True),
    Column("payload_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# -------------------------
# BEACH: kody weryfikacji e-mail PRZED utworzeniem konta (pre-signup)
# -------------------------

beach_pre_signup_email_codes = Table(
    "pre_signup_email_codes",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column("email_normalized", String, nullable=False, index=True),
    Column("code_hash", String, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=True),       # skonsumowany przy rejestracji
    Column("verified_at", DateTime(timezone=True), nullable=True),    # poprawny kod wpisany
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_sent_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)
# (indeks po email_normalized zapewnia index=True na kolumnie)

# -------------------------
# BEACH: kody resetu hasła wysyłane na e-mail
# -------------------------

beach_password_reset_email_codes = Table(
    "password_reset_email_codes",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column(
        "user_id",
        Integer,
        ForeignKey("beach_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("code_hash", String, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=True),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_sent_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)
# (indeks po user_id zapewnia index=True na kolumnie)

# -------------------------
# BEACH: zdarzenia rate-limitingu (limiter oparty o bazę — działa między instancjami)
# -------------------------

beach_email_rate_events = Table(
    "email_rate_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("scope", String, nullable=False),       # np. "send_user" | "verify_ip"
    Column("ref", String, nullable=False),          # user_id / email / ip
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

Index("ix_email_rate_events_lookup", beach_email_rate_events.c.scope, beach_email_rate_events.c.ref, beach_email_rate_events.c.created_at)


# -------------------------
# BAZA: rekordy mini-gier (wspólny ranking)
# -------------------------
#
# Jeden wiersz = jeden rekord życiowy zgłoszony przez aplikację (klient wysyła
# TYLKO po pobiciu własnego rekordu lokalnego, więc ruch jest znikomy).
# Historii nie kasujemy — ranking miesięczny liczy MAX(score) z okna czasowego,
# a ranking wieczny z całej tabeli. Dzięki temu jeden zapis obsługuje oba
# zakresy i nie trzeba nocnego przeliczania.
game_scores = Table(
    "game_scores",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("judge_id", String, nullable=False, index=True),
    Column("game", String, nullable=False, index=True),
    Column("difficulty", String, nullable=False, server_default=text("''")),
    Column("score", Integer, nullable=False),
    Column("display_name", String, nullable=False),
    Column("province", String, nullable=True),
    # Metryki dodatkowe gry (np. średni i najlepszy czas reakcji w ms).
    Column("extra", JSON, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

Index(
    "ix_game_scores_board",
    game_scores.c.game,
    game_scores.c.difficulty,
    game_scores.c.score,
)


# ─────────────────────── dziennik generowania protokołów ───────────────────────
#
# Każde wygenerowanie PDF-a zostawia tu ślad: kto, kiedy i Z JAKIEGO STANU.
# Stan trzymamy w całości (spakowany), bo bez niego pytanie „jak wyglądał
# oryginał, zanim ktoś przy nim grzebał" nie ma odpowiedzi — znacznik w samym
# pliku da się usunąć jednym poleceniem, a „drukuj do PDF" gubi go sam z siebie.
#
# `code` jest krótki i czytelny dla człowieka (BZ-8F3A-2C91), bo trafia do
# metadanych pliku i to po nim admin trafia do wpisu.
protocol_audit = Table(
    "protocol_audit",
    metadata,
    Column("code", String, primary_key=True),
    # IdZawody ZPRP i numer meczu — dwie drogi dojścia do wpisu, gdy ktoś
    # wyczyścił metadane i został sam wydruk.
    Column("match_id", String, nullable=True, index=True),
    Column("match_number", String, nullable=True, index=True),
    Column("judge_id", String, nullable=True, index=True),
    Column("actor_name", String, nullable=True),
    Column("installation_id", String, nullable=True),
    #: True gdy para (installation_id, judge_id) zgadza się z `push_tokens`.
    Column("verified", Boolean, nullable=False, server_default=text("false")),
    Column("state_sha256", String, nullable=False, index=True),
    Column("pdf_sha256", String, nullable=True, index=True),
    Column("state_gzip", LargeBinary, nullable=False),
    #: Tekst wydrukowanej strony w chwili wygenerowania (spakowany).
    #: Bez tego da się powiedzieć TYLKO „plik został zmieniony"; z tym —
    #: co konkretnie ktoś podmienił. Nullable, bo wpisy sprzed tej wersji
    #: go nie mają i nie ma skąd go odtworzyć.
    Column("pdf_text_gzip", LargeBinary, nullable=True),
    #: Podpis RSA-PSS: payload_b64.sig_b64. Pozwala potwierdzić autora i stan
    #: komuś, kto ma sam plik i klucz publiczny — bez dostępu do tej bazy.
    Column("signature", Text, nullable=True),
    Column("app_version", String, nullable=True),
    Column("client_ip", String, nullable=True),
    #: Protokół z ćwiczenia na kursokonferencji.
    #:
    #: Wpis POWSTAJE, tak jak przy prawdziwym meczu - inaczej sto protokołów
    #: wygenerowanych jednego dnia nie zostawiłoby żadnego śladu, a dziennik ma
    #: odpowiadać na pytanie „kto to zrobił" także wtedy. Różni się tym, że
    #: panel administratora domyślnie go odfiltrowuje: między prawdziwymi
    #: protokołami ćwiczenia byłyby szumem.
    Column("training", Boolean, nullable=False, server_default=text("false")),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    ),
)


# ─────────────────────── PROEL: konta „per ProEl" ───────────────────────
#
# Konta dla osób prowadzących protokół elektroniczny BEZ konta sędziego w BAZA
# (stolikowi z tokenem meczu, kluby). Schemat 1:1 z `beach_users` minus rzeczy
# czysto beachowe (role/badges/preferencje powiadomień/skład) — CELOWO osobna
# tabela, nie kolumna „app" w beach_users: światy mają osobne loginy, osobne
# sekrety tokenów i żaden kod jednego nie może przypadkiem uwierzytelnić
# drugiego.

proel_users = Table(
    "proel_users",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    #: Numer sędziego ZPRP.
    #:
    #: Wpisany przy zakładaniu konta jest CZYSTO INFORMACYJNY - nikt go nie
    #: sprawdza, więc nie wolno na nim opierać żadnego uprawnienia. Dopiero
    #: `judge_id_verified_at` mówi, że numer został DOWIEDZIONY: konto
    #: zalogowało się do baza.zprp.pl, a serwer odczytał `NrSedzia` z sesji
    #: (patrz `app/official_role.py`). Od tej chwili rola w meczu stoi na
    #: numerze, a nie na zbieżności nazwisk.
    Column("judge_id", String, nullable=True, index=True),
    Column("judge_id_verified_at", DateTime(timezone=True), nullable=True),
    Column("full_name", String, nullable=False),              # "NAZWISKO Imię"
    Column("province", String, nullable=True, index=True),
    Column("city", String, nullable=True),
    Column("phone", String, nullable=True),                   # 9 cyfr, bez prefiksu
    Column("email", String, nullable=True),
    # email_normalized = trim+lower; partial unique index zakładany w migracji
    # startowej main.py (zwykły UNIQUE odrzucałby wiele kont bez e-maila).
    Column("email_normalized", String, nullable=True, index=True),
    Column("email_verified", Boolean, nullable=False, server_default=text("false")),
    Column("email_verified_at", DateTime(timezone=True), nullable=True),
    Column("email_delivery_blocked", Boolean, nullable=False, server_default=text("false")),
    Column("email_verification_deadline", DateTime(timezone=True), nullable=True),
    Column("login", String, nullable=False, unique=True, index=True),
    Column("password_hash", String, nullable=False),
    Column("last_login_at", DateTime(timezone=True), nullable=True),
    Column("app_opens", Integer, nullable=False, server_default=text("0")),
    Column("app_version", String, nullable=True),
    Column("device_ids", ARRAY(String), nullable=False, server_default=text("'{}'")),
    Column("device_infos", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("is_active", Boolean, nullable=False, server_default=text("true")),
    Column("must_change_password", Boolean, nullable=False, server_default=text("false")),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

# Kody e-mail ProEl — WŁASNE tabele, nie beachowe. Kod wydany w jednym świecie
# nie może niczego odblokować w drugim (HMAC i tak jest kluczowany innym
# kontekstem, ale osobne tabele zamykają temat na poziomie danych).

proel_email_verification_codes = Table(
    "proel_email_verification_codes",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column("user_id", Integer, ForeignKey("proel_users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("code_hash", String, nullable=False),              # HMAC-SHA256, nigdy jawnie
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=True),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_sent_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

proel_pre_signup_email_codes = Table(
    "proel_pre_signup_email_codes",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column("email_normalized", String, nullable=False, index=True),
    Column("code_hash", String, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=True),      # skonsumowany przy rejestracji
    Column("verified_at", DateTime(timezone=True), nullable=True),   # poprawny kod wpisany
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_sent_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)

proel_password_reset_email_codes = Table(
    "proel_password_reset_email_codes",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column("user_id", Integer, ForeignKey("proel_users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("code_hash", String, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True), nullable=True),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("last_sent_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()),
)


# Mecze dopisane RECZNIE do statystyk okregowych.
#
# Powod istnienia: sa rozgrywki, ktorych ZPRP w ogole nie prowadzi w systemie -
# przede wszystkim mecze miedzypanstwowe (turnieje EHF w Szczyrku). Sedziowie
# okregu obsluguja przy nich stolik, ale w eksporcie terminarza nie ma po nich
# sladu, wiec bez tej tabeli znikaja z kazdego zestawienia.
#
# Wiersz stad NIGDY nie wchodzi do rozliczen finansowych - nie ma dla tych
# rozgrywek zadnej tabeli stawek ZPRP, a zgadnieta kwota wygladalaby jak dane.
#
# Tabela niesie DWA rodzaje dopiskow, rozroznia je kolumna `kind`:
#   "match"     - caly mecz, ktorego w ZPRP nie ma wcale (EHF). Powstaje z niego
#                 nowa pozycja w statystykach.
#   "officials" - sama OBSADA STOLIKOWA doklejana do meczu, ktory w ZPRP JEST,
#                 tylko ma pusty stolik. Mecz zostaje danymi ZPRP; reczna jest
#                 wylacznie informacja, kto przy tym stoliku siedzial - a to
#                 akurat okreg wie lepiej niz terminarz.
#
# `source_key` jest naturalnym kluczem importu (zrodlo + wojewodztwo + sezon +
# data + druzyny). Dzieki niemu ten sam arkusz wgrany drugi raz niczego nie
# duplikuje.
province_manual_matches = Table(
    "province_manual_matches",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("source_key", String, nullable=False, unique=True, index=True),
    # "match"    - caly mecz, ktorego ZPRP w ogole nie ma (miedzypanstwowe EHF)
    # "officials"- LATKA OBSADY na mecz, ktory w ZPRP jest, ale ma pusty stolik
    Column("kind", String, nullable=False, server_default="match"),
    Column("province", String, nullable=False, index=True),
    Column("season", String, nullable=False, index=True),
    Column("comp_code", String, nullable=False),          # "EHF"
    Column("match_code", String, nullable=False),         # "EHF/1"
    Column("played_at", DateTime(timezone=True), nullable=True),
    Column("home", String, nullable=False, server_default=""),
    Column("away", String, nullable=False, server_default=""),
    Column("hall", String, nullable=False, server_default=""),
    Column("city", String, nullable=False, server_default=""),
    # Nazwiska obsady tak, jak zapisal je autor arkusza ("Pazur L."). Numerow
    # sedziowskich zrodlo nie zna - dopasowanie po nazwisku robi przegladarka,
    # bo tylko ona ma wczytana liste sedziow okregu.
    Column("officials", JSON, nullable=False, server_default="{}"),
    Column("source", String, nullable=False, server_default=""),   # skad to jest
    Column("note", String, nullable=False, server_default=""),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


# ─────────────────────────── Dodatkowy raport ───────────────────────────
#
# Raport sędziów / delegata: opisy czerwonych kartek, kar ławki i incydentów,
# które trafiają na osobny formularz związku (patrz `app/extra_report_pdf.py`).
#
# Dlaczego OSOBNA tabela, a nie pole w blobie ProEla: opis jednego incydentu
# to setki znaków, a blob jedzie w całości przy każdym zapisie meczu. Do tego
# raport ma żyć dłużej niż mecz w aplikacji - delegat pisze go czasem dzień
# później, z innego urządzenia niż to, na którym mecz był prowadzony.
#
# KLUCZ. `match_key` to `matchId` z ZPRP, a dla meczów zakładanych ręcznie
# `n:<numer>`. Sam numer meczu kluczem być nie może: ten sam numer w innym
# sezonie to inny mecz (patrz `app/proel_match_key.py`). Numer i identyfikator
# ZPRP zostają obok - do diagnozy, nie do wyszukiwania.
extra_reports = Table(
    "extra_reports",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("match_key", String, nullable=False, index=True),
    Column("kind", String, nullable=False),  # "referees" | "delegate"
    Column("match_number", String, nullable=True, index=True),
    Column("zprp_match_id", String, nullable=True, index=True),
    Column("entries", JSON, nullable=False, server_default="[]"),
    Column("updated_by", String, nullable=True),
    Column("updated_by_name", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("generated_by", String, nullable=True),
    Column("generated_by_name", String, nullable=True),
    Column("generated_at", DateTime(timezone=True), nullable=True),
    # Podpisy złożone POD RAPORTEM (ścieżki PNG z /signatures/upload) - dla
    # raportu pisanego dzień po meczu, gdy protokół podpisów nie ma. Kolejność
    # stała: sędziowie [ref1, ref2], delegat [delegat]. To NIE są podpisy
    # meczu i nigdy do bloba meczu nie wracają - działa tylko w tę stronę.
    Column("signatures", JSON, nullable=True),
    # Rejestracja zawodow (video) - para kratek TAK/NIE na formularzu PDF.
    # NULL = sędzia jeszcze nie wybrał i generowanie jest wtedy zablokowane:
    # do 14.09.2026 brak danych z ProEla stawiał za niego krzyżyk przy NIE,
    # czyli twierdzenie na dokumencie, którego nigdy nie widział.
    Column("video", Boolean, nullable=True),
    UniqueConstraint("match_key", "kind", name="uq_extra_reports_key_kind"),
)

# Historia składania raportów - DOPISYWANA, nigdy nienadpisywana.
#
# Dlaczego osobna tabela, skoro `extra_reports` ma `generated_by`/`generated_at`:
# tamten wiersz jest JEDEN na mecz i rodzaj (`uq_extra_reports_key_kind`), więc
# każde kolejne złożenie zamazuje poprzednie. Zostaje ostatnie, a pytanie brzmi
# „kto i kiedy składał raporty", nie „kto złożył ostatni".
#
# Dlaczego nie dziennik meczu: `log_by_zprp_id` świadomie MILCZY, gdy nie da się
# ustalić numeru meczu (mecz, który nigdy nie miał protokołu w aplikacji). To
# dokładnie te raporty, które powstają na ekranie szczegółów meczu - czyli
# historia oparta na dzienniku gubiłaby systematycznie połowę zdarzeń.
#
# `origin` mówi, z którego ekranu aplikacji raport został złożony:
# "summary" = podsumowanie meczu, "details" = szczegóły meczu.
extra_report_history = Table(
    "extra_report_history",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("match_key", String, nullable=False, index=True),
    Column("kind", String, nullable=False),
    Column("match_number", String, nullable=True, index=True),
    Column("zprp_match_id", String, nullable=True, index=True),
    # Nazwy drużyn i kategoria zapisane W CHWILI złożenia. Kategorię liczy
    # aplikacja z numeru meczu, a numer bywa poprawiany - historia ma pokazywać
    # to, co było wtedy, a nie to, co jest teraz.
    Column("category", String, nullable=True, index=True),
    Column("team_host", String, nullable=True),
    Column("team_guest", String, nullable=True),
    Column("generated_by", String, nullable=True, index=True),
    Column("generated_by_name", String, nullable=True),
    Column("generated_at", DateTime(timezone=True), nullable=False, server_default=func.now(), index=True),
    Column("origin", String, nullable=True),
    Column("entries_count", Integer, nullable=False, server_default="0"),
    # Wynik automatycznej kopii na Discord: "sent" | "partial" | "failed" |
    # "skipped" | "disabled". Serwer i tak go zna, więc nie ma powodu zgadywać.
    Column("discord_status", String, nullable=True),
)

# Adresaci raportu wg kategorii rozgrywek. Kategorię liczy aplikacja z numeru
# meczu (`utils/matchCategoryColor.ts`) - tu trzymamy tylko przypisanie
# kategoria -> skrzynki, żeby dało się je zmienić bez wydawania nowego APK.
extra_report_recipients = Table(
    "extra_report_recipients",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String, nullable=False),
    Column("categories", JSON, nullable=False, server_default="[]"),
    Column("emails", JSON, nullable=False, server_default="[]"),
    Column("discord_webhook_url", String, nullable=True),
    Column("order_index", Integer, nullable=False, server_default="0"),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

# Adresaci dodatkowego raportu PER OKRĘG.
#
# Osobna tabela, a nie kolejna kolumna w `extra_report_recipients`, bo to jest
# inne pytanie. Tamta odpowiada „kto czyta tę kategorię rozgrywek w całym
# kraju"; ta - „kto czyta ją w TYM okręgu". Rozgrywki od II ligi w dół prowadzą
# związki wojewódzkie, więc raport z meczu młodzieżowego w Katowicach nie ma po
# co jechać do Gdańska.
#
# Klucz to SLUG bez ogonków (`SLASKIE`), ten sam, którym reszta serwera nazywa
# województwa (`normalize_province` w `app/zprp_accounts.py`). Nazwa z ogonkami
# i herb powstają z niego po stronie aplikacji.
extra_report_province_recipients = Table(
    "extra_report_province_recipients",
    metadata,
    Column("province", String, primary_key=True),
    Column("emails", JSON, nullable=False, server_default="[]"),
    Column("discord_webhook_url", String, nullable=True),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


# Potwierdzenia zapoznania się z klauzulą informacyjną RODO.
#
# Osobna tabela, a nie kolumny przy użytkowniku, bo liczy się HISTORIA: gdy
# treść klauzuli się zmienia, podnosimy wersję i pytamy ponownie, a poprzednie
# potwierdzenie musi zostać. Kolumny przy koncie nadpisywałyby je i za rok nie
# dałoby się odpowiedzieć, na jaką treść ktoś się wtedy zgodził.
#
# Dwa światy w jednej tabeli (`subject_type`): konto ProEl ma własny
# identyfikator, a sędzia logujący się do baza.zprp.pl - swój numer sędziego.
# Ten sam człowiek może mieć jedno, drugie albo oba, i to są osobne zgody.
privacy_consents = Table(
    "privacy_consents",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True),
    Column("subject_type", String, nullable=False, index=True),   # "proel" | "zprp"
    Column("subject_id", String, nullable=False, index=True),
    Column("version", Integer, nullable=False),
    #: Nazwisko w chwili potwierdzenia - do listy audytowej. Konto może
    #: zmienić nazwisko albo zniknąć, a wpis ma zostać czytelny.
    Column("full_name", String, nullable=True),
    #: Dobrowolna zgoda na numer telefonu. Oddzielona od potwierdzenia
    #: klauzuli, bo tylko ona jest zgodą w rozumieniu RODO i tylko ją da się
    #: wycofać bez unieruchamiania konta.
    Column("phone_consent", Boolean, nullable=False, server_default=text("false")),
    Column("source", String, nullable=False, server_default="login"),  # signup|login|in_app
    Column("app_version", String, nullable=True),
    Column("accepted_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


from app.mentoring_tables import define_tables as _define_mentoring_tables
mentoring_config, mentoring_pairs, mentoring_members, mentoring_assignments, mentoring_audit = _define_mentoring_tables(metadata)

# Oceny mentora (arkusz jak u delegata ZPRP) - schemat w osobnym module.
from app.mentor_evaluation_tables import define_tables as _define_mentor_evaluation_tables
mentor_evaluations, mentor_evaluation_versions, mentor_evaluation_requests, mentor_match_videos = _define_mentor_evaluation_tables(metadata)

# Panel „Mentor" pary (21.10.2026) - schemat w osobnym module, kontrakt
# w `docs/mentor-panel.md`.
from app.mentor_panel_tables import define_tables as _define_mentor_panel_tables
(
    mentor_panels,
    mentor_match_flags,
    mentor_categories,
    mentor_clips,
    mentor_compilations,
    mentor_compilation_items,
    mentor_threads,
    mentor_comments,
    mentor_reads,
    mentor_uploads,
    mentor_reports,
    mentor_web_sessions,
    mentor_qr_logins,
    mentor_audit,
    mentor_short_links,
    mentor_stream_searches,
    mentor_thread_prefs,
    mentor_thread_reads,
    mentor_sheet_seen,
    mentor_comment_reactions,
) = _define_mentor_panel_tables(metadata)

# Handball Bastion na komputerze (parowanie QR/kod/link, sesje urządzeń) - schemat w osobnym module.
from app.bastion_device_tables import define_tables as _define_bastion_device_tables
bastion_pairings, bastion_app_codes, bastion_devices = _define_bastion_device_tables(metadata)

# Handball Bastion w Mentorze (etap 1, za flagą BASTION_ENABLED) - schemat w osobnym module.
from app.mentor_bastion_tables import define_tables as _define_mentor_bastion_tables
(
    mentor_bastion_connections,
    mentor_bastion_login_attempts,
    mentor_bastion_clip_jobs,
    mentor_clip_assets,
) = _define_mentor_bastion_tables(metadata)

# Wideoteka Bastionu w Mentorze (06.12.2026): polecenia klipów parze (`app/mentor_vl_tables.py`).
from app.mentor_vl_tables import define_tables as _define_mentor_vl_tables
(mentor_vl_shares, mentor_vl_clip_cache, mentor_vl_activity, mentor_vl_user_stats,
 mentor_klip_status, mentor_vl_answers, mentor_vl_lessons, mentor_klip_preview,
 mentor_klip_thumbs, mentor_nudges, mentor_vl_pair_clips, mentor_vl_flags,
 mentor_vl_done_days) = _define_mentor_vl_tables(metadata)

# Wyścig po wiedzę w Wideotece (10.12.2026): zgoda, rejestr zdarzeń, odpowiedzi, dziennik przypomnień (`app/mentor_race_tables.py`).
from app.mentor_race_tables import define_tables as _define_mentor_race_tables
(mentor_race_members, mentor_race_events, mentor_race_answers, mentor_race_reminders) = _define_mentor_race_tables(metadata)

# Trybuna Mentora (28.10.2026): cudze mecze oglądane przez parę, obserwowani, kolejka, półki (`app/mentor_trybuna_tables.py`).
from app.mentor_trybuna_tables import define_tables as _define_mentor_trybuna_tables
(
    mentor_watched_matches,
    mentor_trybuna_follows,
    mentor_trybuna_queue,
    mentor_trybuna_shelves,
    mentor_trybuna_shelf_clips,
    mentor_trybuna_clip_tags,
    mentor_trybuna_opinions,
    mentor_trybuna_notified,
    mentor_trybuna_thumbs,
    mentor_trybuna_feed_cache,
    mentor_trybuna_today,
) = _define_mentor_trybuna_tables(metadata)

# Automat nagran w dniu meczu (30.10.2026): proby, wynik i "widzialem" (`app/mentor_auto_found_tables.py`).
from app.mentor_auto_found_tables import define_tables as _define_mentor_auto_found_tables
mentor_auto_found, mentor_auto_found_seen = _define_mentor_auto_found_tables(metadata)

# Teczka pary - Dysk Google (30.10.2026): polaczenie, ksiega zapisow i pamiec podfolderow (`app/mentor_drive_tables.py`).
from app.mentor_drive_tables import define_tables as _define_mentor_drive_tables
mentor_drive_connections, mentor_drive_files, mentor_drive_folders, mentor_drive_log = _define_mentor_drive_tables(metadata)

# Zrzuty klatek Mentora (02.11.2026): tabela `mentor_shots` (`app/mentor_shot_tables.py`, kontrakt `docs/mentor-panel.md` sekcja 13).
from app.mentor_shot_tables import define_tables as _define_mentor_shot_tables
(mentor_shots,) = _define_mentor_shot_tables(metadata)

# Miejsce oglądania nagrania (17.11.2026): `mentor_watch_progress` (`app/mentor_watch_tables.py`), moje miejsce per nagranie.
from app.mentor_watch_tables import define_tables as _define_mentor_watch_tables
(mentor_watch_progress,) = _define_mentor_watch_tables(metadata)

# Montaż zestawienia w jeden film (12.11.2026): zamówienia i księga odcinków (`app/mentor_montage_tables.py`, sekcja 15 kontraktu).
from app.mentor_montage_tables import define_tables as _define_mentor_montage_tables
mentor_montages, mentor_montage_assets = _define_mentor_montage_tables(metadata)

# Kanały YouTube pary (18.11.2026): przegląd kanału i propozycje meczów (`app/mentor_channel_tables.py`, sekcja 16 kontraktu).
from app.mentor_channel_tables import define_tables as _define_mentor_channel_tables
mentor_channels, mentor_channel_videos = _define_mentor_channel_tables(metadata)

# Sytuacje z arkuszy: wspólnie poprawiony czas w nagraniu (23.11.2026, `app/mentor_situation_tables.py`, sekcja 17 kontraktu).
from app.mentor_situation_tables import define_tables as _define_mentor_situation_tables
(mentor_situation_times,) = _define_mentor_situation_tables(metadata)

# Mecze ręczne wspólne (31.10.2026) i ręczne podpięcie ProEla w panelu pary (`app/shared_match_tables.py`, kontrakt `docs/mecze-wspolne-api.md`).
from app.shared_match_tables import define_tables as _define_shared_match_tables
(
    shared_matches,
    shared_match_members,
    shared_match_blocks,
    shared_match_log,
    mentor_proel_links,
    shared_match_pdfs,
) = _define_shared_match_tables(metadata)

# Dobowy licznik odczytów składów z protokołu - „Wczytaj składy" (02.11.2026, `app/lineup_read_tables.py`, `docs/mecze-wspolne-api.md`).
from app.lineup_read_tables import define_tables as _define_lineup_read_tables
(lineup_read_usage,) = _define_lineup_read_tables(metadata)

# Kreator nowych sędziów na baza.zprp.pl - historia założonych osób okręgu (09.11.2026, `app/referee_onboarding_tables.py`, `docs/kreator-nowych-sedziow.md`).
from app.referee_onboarding_tables import define_tables as _define_referee_onboarding_tables
(province_referee_onboarding, province_referee_onboarding_badges) = _define_referee_onboarding_tables(metadata)
from app.course_cert_tables import define_tables as _define_course_cert_tables
(course_cert_projects, course_cert_assets, course_cert_links, course_cert_jobs) = _define_course_cert_tables(metadata)

# Zapisane stany zakładek „Raporty i podsumowania ZPRP" (10.11.2026, `app/zprp_report_snapshot_tables.py`, `docs/raporty-zprp-zapisany-stan.md`).
from app.zprp_report_snapshot_tables import define_tables as _define_zprp_report_snapshot_tables
(zprp_report_snapshots,) = _define_zprp_report_snapshot_tables(metadata)

# Alerty mailowe o saldzie klubów (Rozliczenia BAZA_web) - schemat w osobnym module.
from app.province_alert_tables import define_tables as _define_alert_tables
province_alert_settings, province_alert_state = _define_alert_tables(metadata)

# Powiadomienia okręgu z Obsady (mecz bez obsady, kolizja po zmianie terminu)
# - schemat w osobnym module.
from app.district_alert_tables import define_tables as _define_district_alert_tables
(
    province_district_alert_settings,
    province_district_alert_marks,
    province_district_alert_outbox,
    province_district_alert_times,
) = _define_district_alert_tables(metadata)

# Faktury PDF wczytywane jako wpłaty klubów (panel klubów) - schemat w osobnym module.
from app.province_invoice_tables import define_tables as _define_invoice_tables
province_invoice_batches, province_invoice_items, province_club_nips = _define_invoice_tables(metadata)

# Obsada 2.0: pary mentorskie, wspólny szkic kolejki i dziennik zapisów do ZPRP
# - schemat w osobnym module.
from app.assignment_board_tables import define_tables as _define_board_tables
(
    province_mentor_pairs,
    province_assignment_board_drafts,
    province_zprp_write_journal,
) = _define_board_tables(metadata)

# Oferty obsadowego na giełdzie meczów (25.10.2026) - schemat w osobnym module.
from app.match_market_crew_tables import (
    MIGRATIONS as _CREW_MARKET_MIGRATIONS,
    define_invites as _define_crew_invites,
    define_tables as _define_crew_market_tables,
)
(
    match_market_crew_offers,
    match_market_crew_claims,
) = _define_crew_market_tables(metadata)
match_market_crew_invites = _define_crew_invites(metadata)

# Role sędziów z listy ZPRP (Sędzia / Delegat / Stolikowy) dla Automatu obsady
# - schemat w osobnym module.
from app.assignment_role_tables import define_tables as _define_role_tables
(province_judge_zprp_roles,) = _define_role_tables(metadata)

# Podział puli sędziego na listy sędziowskie (Rozliczenia, 25.09.2026)
# - schemat w osobnym module.
from app.settlement_split_tables import define_tables as _define_split_tables
(province_settlement_splits,) = _define_split_tables(metadata)

# Rejestr oficjalnych dokumentów rozliczeń (06.10.2026): numeracja ciągła
# w roku, szkice poza rejestrem - schemat w osobnym module.
from app.settlement_register_tables import define_tables as _define_register_tables
(
    province_settlement_register,
    province_settlement_register_settings,
    province_settlement_doc_settings,
    province_accounting_codes,
) = _define_register_tables(metadata)

# SMS z wynikiem meczu (08.10.2026): konfiguracja centralna i per okręg oraz
# okręg prowadzący mecz - schemat w osobnym module.
from app.sms_config_tables import define_tables as _define_sms_tables
(sms_config, match_province_cache) = _define_sms_tables(metadata)

# Ogólnopolska tabela odległości zasilana wyłącznie ryczałtami PDF ZPRP.
from app.national_distance_tables import define_tables as _define_national_distance_tables
(
    national_distance_sources,
    national_distance_cities,
    national_distance_connections,
    national_distance_judges,
) = _define_national_distance_tables(metadata)

from app.delegate_evaluation_archive_tables import define_tables as _define_delegate_archive_tables

delegate_evaluation_documents = _define_delegate_archive_tables(metadata)

# Publiczna hurtownia rozgrywek ZPRP (bez logowania do baza.zprp.pl).
# Schemat jest osobno, bo to kilkanaście spójnych tabel o wspólnym prefiksie.
from app.zprp_public_tables import define_tables as _define_zprp_public_tables

(
    zprp_public_seasons,
    zprp_public_associations,
    zprp_public_clubs,
    zprp_public_club_licenses,
    zprp_public_teams,
    zprp_public_players,
    zprp_public_team_rosters,
    zprp_public_competitions,
    zprp_public_rounds,
    zprp_public_matchdays,
    zprp_public_matches,
    zprp_public_match_players,
    zprp_public_match_staff,
    zprp_public_standings,
    zprp_public_scorers,
    zprp_public_raw_snapshots,
    zprp_public_changes,
    zprp_public_sync_runs,
    zprp_public_sync_state,
    zprp_public_corrections,
) = _define_zprp_public_tables(metadata)

# Wstępne wyniki skrócone (nakładka na tabelę ZPRP do czasu oficjalnego przeliczenia).
from app.standings_provisional_tables import define_table as _define_provisional_results_table

zprp_public_provisional_results = _define_provisional_results_table(metadata)

# Pamięć geokodera miast portalu (Nominatim, 1 zapytanie/s, porażka ponawiana po 30 dniach).
from app.zprp_public_geocode_tables import define_tables as _define_zprp_public_geocode_tables

zprp_public_geocode_cache = _define_zprp_public_geocode_tables(metadata)
# Adresy hal (ulica) z tego samego geokodera - pinezka na hali, nie w środku miasta.
from app.zprp_public_geocode_tables import define_venue_table as _define_zprp_public_venue_geocode_table

zprp_public_venue_geocode_cache = _define_zprp_public_venue_geocode_table(metadata)
# Ekran „Statystyki" portalu: trwałe streszczenia protokołów ProEl (`app/zprp_public/stats.py`).
from app.zprp_public_stats_tables import define_tables as _define_zprp_public_stats_tables

zprp_public_stats_snapshots = _define_zprp_public_stats_tables(metadata)

# Zgłoszenia błędów rysowania z przeglądarki portalu (`app/client_errors.py`) - bez danych osobowych.
from app.client_error_tables import define_tables as _define_client_error_tables

client_error_reports = _define_client_error_tables(metadata)

# Metryki ruchu serwera, zrzut co minutę (`app/ops_metrics.py`) - bez danych osobowych.
from app.ops_metrics_tables import define_tables as _define_ops_metrics_tables

ops_metrics_minute = _define_ops_metrics_tables(metadata)

# Wynik ostatniej kopii zewnętrznej do R2 (`scripts/backup_external.py`, GET /public/ops/backup-status).
from app.backup_status_tables import define_tables as _define_backup_status_tables

backup_status = _define_backup_status_tables(metadata)

# Funkcje produktowe BAZA pod RĘKĄ: raporty, sesje klubowe i Talenty.
from app.pod_reka_tables import define_tables as _define_pod_reka_tables

(
    pod_reka_reports,
    pod_reka_club_sessions,
    pod_reka_talent_templates,
    pod_reka_talent_submissions,
    pod_reka_talent_audit,
    pod_reka_push_subscriptions,
) = _define_pod_reka_tables(metadata)

# Transmisje meczow portalu (kanaly, wykryte transmisje, limit YouTube API) - `docs/streams.md`.
from app.stream_tables import define_tables as _define_stream_tables

(
    stream_channels,
    match_streams,
    stream_quota,
) = _define_stream_tables(metadata)

# Autor stolikowego dopisanego z aplikacji - kto może go usunąć z ZPRP.
from app.table_official_authors import define_tables as _define_table_official_authors

zprp_table_official_authors = _define_table_official_authors(metadata)

# Egzamin z przepisów (bank pytań, egzaminy, podejścia, zdarzenia) - schemat w osobnym module.
from app.exam_tables import define_tables as _define_exam_tables

(
    exam_banks,
    exam_bank_questions,
    exam_definitions,
    exam_attempts,
    exam_answers,
    exam_events,
    exam_reminders_sent,
) = _define_exam_tables(metadata)

# Egzamin na żywo (sesje, uczestnicy, odpowiedzi) - też w osobnym module.
from app.exam_live_tables import define_tables as _define_exam_live_tables

(
    exam_live_sessions,
    exam_live_participants,
    exam_live_answers,
) = _define_exam_live_tables(metadata)

# Egzamin na komputerze (kody QR, komputer + telefon-strażnik, sesje w przeglądarce).
from app.exam_web_tables import define_tables as _define_exam_web_tables

(
    exam_web_codes,
    exam_web_links,
    exam_web_sessions,
) = _define_exam_web_tables(metadata)

# Strona publiczna wyników egzaminu (bazapodreka.app/wyniki/<kod>) - link, poziom jawności, licznik.
from app.exam_public_tables import define_tables as _define_exam_public_tables

(exam_public_links,) = _define_exam_public_tables(metadata)

# Wyniki egzaminu spoza BAZA (bot na Discordzie) dołączane przez komisję - `app/exam_discord_tables.py`.
from app.exam_discord_tables import define_tables as _define_exam_discord_tables

(exam_external_results,) = _define_exam_discord_tables(metadata)

# Zakresy pytań egzaminu (nazwane zestawy wyłączeń okręgu, 13.12.2026) - `app/exam_scope_tables.py`.
from app.exam_scope_tables import define_tables as _define_exam_scope_tables

(exam_scopes,) = _define_exam_scope_tables(metadata)

# Formularze okręgowe i listy deklaracji (docs/formularze-okregowe.md) - schemat w osobnym module.
from app.district_forms_tables import define_tables as _define_district_forms_tables

(
    district_forms,
    district_form_entries,
    district_form_log,
    district_form_pairs,
    district_form_notifications,
    district_form_uploads,
    district_form_retired_codes,
) = _define_district_forms_tables(metadata)

# Atlas tras - wspolna pamiec odleglosci drogowych (km + polilinia) i porazek pomiaru.
from app.route_atlas_tables import define_tables as _define_route_atlas_tables

route_atlas, route_atlas_failures = _define_route_atlas_tables(metadata)

# Niedyspozycje wpisane sędziom przez obsadowego/Calendar Mastera/admina (`app/offtime_assignments_tables.py`).
from app.offtime_assignments_tables import define_tables as _define_offtime_assignments_tables

(silesia_offtime_assignments,) = _define_offtime_assignments_tables(metadata)

# Szkice ocen młodych sędziów (`app/young_rating_drafts_tables.py`).
from app.young_rating_drafts_tables import define_tables as _define_young_rating_drafts_tables

(young_rating_drafts,) = _define_young_rating_drafts_tables(metadata)

# Panel okręgowy (/panel): logowanie komputera kodem QR z aplikacji (`app/panel_web_auth.py`).
from app.panel_web_tables import define_tables as _define_panel_web_tables

(panel_web_qr_logins,) = _define_panel_web_tables(metadata)

# Tryb prezentacji (`app/presentation.py`): stan, dziennik udawanych operacji, nakładka.
from app.presentation_tables import define_tables as _define_presentation_tables

presentation_state, presentation_ops, presentation_overlay = _define_presentation_tables(metadata)

# Wdrożenie okręgu (`app/district_onboarding.py`, `docs/wdrozenie-okregu.md`).
from app.district_onboarding_tables import define_tables as _define_district_onboarding_tables

(
    district_onboarding,
    district_onboarding_events,
    district_onboarding_files,
    sealed_secrets,
    onboarding_sealing_keys,
) = _define_district_onboarding_tables(metadata)
# Kody wejścia okręgu: wiele naraz, per osoba (02.12.2026).
from app.district_onboarding_tables import define_codes_table as _define_district_onboarding_codes

district_onboarding_codes = _define_district_onboarding_codes(metadata)

engine = create_engine(DATABASE_URL)
metadata.create_all(engine)

# Indexes created separately with IF NOT EXISTS to survive restarts
with engine.connect() as _conn:
    # Pilne oddanie meczu (< próg okręgu) najpierw czeka na zgodę obsadowego.
    # Taki wniosek również zajmuje gniazdo, więc nie może obok niego powstać
    # zwykła oferta. Indeks istniał wcześniej z dwoma stanami; trzeba go
    # odtworzyć, bo CREATE IF NOT EXISTS nie zmienia warunku częściowego.
    _conn.execute(text("DROP INDEX IF EXISTS uq_match_market_live_slot"))
    _conn.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_match_market_live_slot "
            "ON match_market_offers (province, match_id, slot) "
            "WHERE status IN ('approval_pending', 'open', 'applying')"
        )
    )
    # ProEl | Scorekeeper: trening na meczu zakończonym (13.12.2026).
    _conn.execute(text("ALTER TABLE scorekeeper_run ADD COLUMN IF NOT EXISTS practice boolean NOT NULL DEFAULT false"))
    # `rev` to godzina zapisu w ms (Date.now() z telefonu) - nie mieści się w int32 i każdy autozapis
    # przebiegu kończył się błędem 500 (13.12.2026). Zmiana typu tylko raz, gdy kolumna jest jeszcze integer.
    _conn.execute(text(
        "DO $$ BEGIN IF (SELECT data_type FROM information_schema.columns WHERE table_name = 'scorekeeper_run' "
        "AND column_name = 'rev') = 'integer' THEN ALTER TABLE scorekeeper_run ALTER COLUMN rev TYPE bigint; END IF; END $$"
    ))
    # Premiery schema 2 (13.11.2026): idempotentne, zob. docs/migracja_release_stories_v2.sql
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS preview_shots jsonb NOT NULL DEFAULT '[]'::jsonb"))
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS required boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS store_urls jsonb NOT NULL DEFAULT '{}'::jsonb"))
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS required_tablets boolean NOT NULL DEFAULT false"))
    # Automat tabletów (25.11.2026): idempotentne, backfill tylko wierszy bez wartości.
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS required_since timestamptz"))
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS required_tablets_auto boolean NOT NULL DEFAULT true"))
    _conn.execute(text("ALTER TABLE app_versions ADD COLUMN IF NOT EXISTS required_tablets_source text"))
    # Backfill jednorazowy i idempotentny (rusza tylko wiersze bez required_since): stare wersje
    # z minionym terminem dostają required_tablets=true po cichu, bez powiadomienia adminów.
    from app.release_tablets import backfill_values as _tablet_backfill
    _now_bf = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    for _r in _conn.execute(text(
        "SELECT id, required, available_ios, available_android, required_tablets, required_tablets_auto, "
        "required_since, updated_at, created_at FROM app_versions "
        "WHERE required AND available_ios AND available_android AND required_since IS NULL"
    )).mappings().all():
        _vals = _tablet_backfill(dict(_r), _now_bf)
        if _vals:
            _sets = ", ".join(f"{k} = :{k}" for k in _vals)
            _conn.execute(text(f"UPDATE app_versions SET {_sets} WHERE id = :_id AND required_since IS NULL"), {**_vals, "_id": _r["id"]})
    _conn.execute(text("UPDATE app_versions SET required_tablets_source = 'admin' WHERE required AND required_tablets AND required_tablets_source IS NULL"))
    # Kalendarze drugorzędne Google: obie tabele stoją na produkcji.
    _conn.execute(text("ALTER TABLE calendar_tokens ADD COLUMN IF NOT EXISTS scope varchar"))
    _conn.execute(text("ALTER TABLE event_mappings ADD COLUMN IF NOT EXISTS calendar_id varchar"))
    _conn.execute(text("ALTER TABLE calendar_secondary ADD COLUMN IF NOT EXISTS job_kept json"))
    _conn.execute(text("ALTER TABLE calendar_secondary ADD COLUMN IF NOT EXISTS job_note text"))
    _conn.execute(text("ALTER TABLE calendar_secondary ADD COLUMN IF NOT EXISTS legacy_left boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE calendar_secondary ADD COLUMN IF NOT EXISTS color_pending varchar"))
    # Strona wyników egzaminu (08.12.2026): ustawienia strony publicznej {audience, level, theme, sections}.
    _conn.execute(text("ALTER TABLE exam_public_links ADD COLUMN IF NOT EXISTS page_json text"))
    # Globalna polityka zewnętrznych pushy i identyfikator konkretnego buildu.
    # Obie tabele istnieją na produkcji, więc samo metadata.create_all nie
    # dołoży nowych kolumn przy wdrożeniu.
    # Faktury "oczekujące na płatność": NULL w payment_status = opłacona (stare dane).
    _conn.execute(text("ALTER TABLE province_invoice_items ADD COLUMN IF NOT EXISTS payment_status varchar"))
    _conn.execute(text("ALTER TABLE province_invoice_items ADD COLUMN IF NOT EXISTS paid_day date"))
    _conn.execute(text("ALTER TABLE province_invoice_items ADD COLUMN IF NOT EXISTS paid_by varchar"))
    _conn.execute(text("ALTER TABLE province_invoice_items ADD COLUMN IF NOT EXISTS paid_at timestamptz"))
    _conn.execute(text("ALTER TABLE province_invoice_items ADD COLUMN IF NOT EXISTS deleted_at timestamptz"))
    _conn.execute(text("ALTER TABLE province_invoice_items ADD COLUMN IF NOT EXISTS deleted_by varchar"))
    _conn.execute(text("ALTER TABLE admin_settings ADD COLUMN IF NOT EXISTS allow_dev_pushes boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE admin_settings ADD COLUMN IF NOT EXISTS mentor_committee_toggle boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE route_atlas ADD COLUMN IF NOT EXISTS default_km double precision"))
    _conn.execute(text("ALTER TABLE route_atlas ADD COLUMN IF NOT EXISTS default_polyline text"))
    _conn.execute(text("ALTER TABLE push_tokens ADD COLUMN IF NOT EXISTS app_id varchar"))
    _conn.execute(text("ALTER TABLE push_tokens ADD COLUMN IF NOT EXISTS app_version varchar"))
    _conn.execute(text("ALTER TABLE push_schedules ADD COLUMN IF NOT EXISTS dedupe_key varchar"))
    _conn.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_push_schedules_dedupe_key "
            "ON push_schedules (dedupe_key) WHERE dedupe_key IS NOT NULL"
        )
    )
    # Rejestr urządzeń w login_records zna applicationId już od poprzednich
    # wydań. Uzupełniamy nim istniejące tokeny od razu przy wdrożeniu, żeby
    # blokada DEV działała bez oczekiwania na ponowne uruchomienie aplikacji.
    try:
        # SAVEPOINT: nawet nieprzewidziany historyczny kształt JSON nie zatruje
        # transakcji, w której wykonywane są dalsze migracje startowe.
        with _conn.begin_nested():
            _conn.execute(
                text(
                    """
                    UPDATE push_tokens AS token
                       SET app_id = device.value ->> 'app_id'
                      FROM login_records AS login
                      CROSS JOIN LATERAL jsonb_each(
                          CASE
                              WHEN jsonb_typeof(login.config_json::jsonb -> 'devices') = 'object'
                              THEN login.config_json::jsonb -> 'devices'
                              ELSE '{}'::jsonb
                          END
                      ) AS device
                     WHERE token.installation_id = device.value ->> 'installation_id'
                       AND COALESCE(token.app_id, '') = ''
                       AND COALESCE(device.value ->> 'app_id', '') <> ''
                    """
                )
            )
    except Exception:
        # To tylko przyspieszający backfill. Nowe aplikacje zapisują app_id przy
        # rejestracji tokenu, więc nietypowy stary rekord nie może zablokować
        # uruchomienia całego API.
        pass
    # Jedno potwierdzenie na podmiot i wersję. Ponowne kliknięcie tej samej
    # wersji (druga instalacja, powrót z ProEla) ma NADPISAĆ wpis, a nie
    # rozmnażać go - inaczej lista audytowa zamieniłaby się w dziennik wejść.
    _conn.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_privacy_consents_subject_version "
            "ON privacy_consents (subject_type, subject_id, version)"
        )
    )
    _conn.execute(text("ALTER TABLE mentoring_pairs ADD COLUMN IF NOT EXISTS baseline_at timestamptz"))
    # Program pary (15.10.2026). Blokada pary przed komisją zależała dotąd od
    # tego, czy autor JEST DZIŚ na liście adminów - liczona przy każdym
    # odczycie, bez śladu w samej parze. Teraz para niesie znacznik. Wiersze
    # bez znacznika dostają go raz: para administratora i międzyokręgowa to
    # „Mentor 2028", reszta jest wojewódzka. Nowe pary zawsze mają znacznik,
    # więc ten UPDATE po pierwszym przebiegu nie ma już czego dotknąć.
    _conn.execute(text("ALTER TABLE mentoring_pairs ADD COLUMN IF NOT EXISTS program varchar"))
    _conn.execute(
        text(
            """
            UPDATE mentoring_pairs AS p
               SET program = CASE
                   WHEN p.province = 'MIĘDZYOKRĘGOWE'
                     OR EXISTS (SELECT 1 FROM admin_settings a
                                 WHERE p.created_by = ANY(a.allowed_admins))
                   THEN 'mentor2028' ELSE 'province' END
             WHERE p.program IS NULL
            """
        )
    )
    # Unieważnione numery list sędziowskich (25.09.2026). Księga dokumentów
    # istnieje na produkcji, więc `create_all` kolumny nie doda.
    _conn.execute(text("ALTER TABLE province_settlement_documents ADD COLUMN IF NOT EXISTS status varchar"))
    # Turniej ręczny jako jedna pozycja (02.12.2026) - tabela ręcznych meczów
    # stoi na produkcji, więc `create_all` kolumn nie doda.
    for _manual_sql in (
        "ALTER TABLE province_manual_charges ADD COLUMN IF NOT EXISTS kind varchar NOT NULL DEFAULT 'match'",
        "ALTER TABLE province_manual_charges ADD COLUMN IF NOT EXISTS name varchar",
        "ALTER TABLE province_manual_charges ADD COLUMN IF NOT EXISTS day_to date",
        "ALTER TABLE province_manual_charges ADD COLUMN IF NOT EXISTS hall varchar",
    ):
        _conn.execute(text(_manual_sql))
    # Deklaracja stolikowego od klubu działa na obciążenia od wskazanego dnia
    # (18.09.2026). Tabela istnieje na produkcji, więc `create_all` kolumny nie doda.
    _conn.execute(
        text("ALTER TABLE province_club_assignment ADD COLUMN IF NOT EXISTS table_by_club_since date")
    )
    # Rola w obsadzie (25.09.2026): tabela istnieje na produkcji, więc
    # `create_all` kolumny nie doda.
    _conn.execute(
        text("ALTER TABLE province_judge_settings ADD COLUMN IF NOT EXISTS assign_role varchar")
    )
    # „Nie sędziuje sam" (01.10.2026) - ta sama sprawa, kolumna dochodzi ręcznie.
    _conn.execute(
        text(
            "ALTER TABLE province_judge_settings "
            "ADD COLUMN IF NOT EXISTS no_solo boolean NOT NULL DEFAULT false"
        )
    )
    # Ogłoszenia: miniatura i czas aktywności (reakcje/komentarze). Tabela stoi na produkcji.
    _conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS thumb_url varchar"))
    _conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS activity_at timestamptz"))
    # Tablica Komisji (16.09.2026): kosz, autorstwo i skład z odznaki. Tabele
    # istnieją na produkcji, więc `create_all` tych kolumn nie dołoży.
    for _board_sql in (
        "ALTER TABLE board_posts ADD COLUMN IF NOT EXISTS deleted_at timestamptz",
        "ALTER TABLE board_tasks ADD COLUMN IF NOT EXISTS created_by varchar",
        "ALTER TABLE board_tasks ADD COLUMN IF NOT EXISTS created_by_name varchar",
        "ALTER TABLE board_tasks ADD COLUMN IF NOT EXISTS completed_at timestamptz",
        "ALTER TABLE board_tasks ADD COLUMN IF NOT EXISTS deleted_at timestamptz",
        "ALTER TABLE board_members ADD COLUMN IF NOT EXISTS description text",
        "ALTER TABLE board_members ADD COLUMN IF NOT EXISTS source varchar NOT NULL DEFAULT 'manual'",
        "ALTER TABLE board_members ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true",
        "ALTER TABLE board_members ADD COLUMN IF NOT EXISTS updated_at timestamptz",
        "ALTER TABLE board_members ADD COLUMN IF NOT EXISTS deleted_at timestamptz",
        "ALTER TABLE board_events ADD COLUMN IF NOT EXISTS created_by varchar",
        "ALTER TABLE board_events ADD COLUMN IF NOT EXISTS created_by_name varchar",
        "ALTER TABLE board_events ADD COLUMN IF NOT EXISTS deleted_at timestamptz",
    ):
        _conn.execute(text(_board_sql))
    # Wydarzenia okręgowe (17.09.2026): typ, koniec, odwołanie, kosz i seria.
    for _event_sql in (
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS event_type varchar",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS end_date timestamptz",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS cancelled_at timestamptz",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS cancel_reason text",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS deleted_at timestamptz",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS series_id varchar",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS created_by varchar",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS created_by_name varchar",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS created_at timestamptz",
        "ALTER TABLE province_events ADD COLUMN IF NOT EXISTS create_request_id varchar",
        "CREATE INDEX IF NOT EXISTS ix_province_events_create_request ON province_events (province, created_by, create_request_id)",
        "CREATE INDEX IF NOT EXISTS ix_province_event_attendance_judge ON province_event_attendance (judge_id)",
        "CREATE INDEX IF NOT EXISTS ix_province_event_responses_judge ON province_event_responses (judge_id)",
    ):
        _conn.execute(text(_event_sql))
    # Pod Ręką runda 3: rzuty karne meczu (`dogrywka_karne_gosp/gosc`). `create_all`
    # nie dokłada kolumn do istniejącej tabeli, więc ALTER + jednorazowy backfill
    # z surowego payloadu (flaga w zprp_public_sync_state, żeby nie skanować co start).
    for _shootout_sql in (
        "ALTER TABLE zprp_public_matches ADD COLUMN IF NOT EXISTS shootout_home integer",
        "ALTER TABLE zprp_public_matches ADD COLUMN IF NOT EXISTS shootout_away integer",
        # Ekran „Statystyki": migawka sezonu czyta mecze sezonu po dacie.
        "CREATE INDEX IF NOT EXISTS ix_zprp_public_matches_season_sched ON zprp_public_matches (season_id, scheduled_at)",
    ):
        _conn.execute(text(_shootout_sql))
    _conn.commit()
    try:
        _done = _conn.execute(text("SELECT 1 FROM zprp_public_sync_state WHERE key = 'shootout_backfill_v1'")).first()
        if not _done:
            _conn.execute(text(
                "UPDATE zprp_public_matches SET "
                "shootout_home = (regexp_match(source_json::text, '\"dogrywka_karne_gosp\": \"?([0-9]+)\"?[,}]'))[1]::int, "
                "shootout_away = (regexp_match(source_json::text, '\"dogrywka_karne_gosc\": \"?([0-9]+)\"?[,}]'))[1]::int "
                "WHERE shootout_home IS NULL AND source_json::text ~ '\"dogrywka_karne_gosp\": \"?[0-9]+\"?[,}]' "
                "AND source_json::text ~ '\"dogrywka_karne_gosc\": \"?[0-9]+\"?[,}]'"
            ))
            _conn.execute(text(
                "UPDATE zprp_public_matches SET shootout_home = NULL, shootout_away = NULL "
                "WHERE shootout_home = 0 AND shootout_away = 0"
            ))
            _conn.execute(text(
                "INSERT INTO zprp_public_sync_state (key, value_json) VALUES ('shootout_backfill_v1', '{}') "
                "ON CONFLICT (key) DO NOTHING"
            ))
        _conn.commit()
    except Exception:  # noqa: BLE001 - backfill jest pomocniczy, start aplikacji ma przejść
        _conn.rollback()
    _conn.execute(text("ALTER TABLE mentoring_active_members ADD COLUMN IF NOT EXISTS seen_at timestamptz"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_mentoring_mentor ON mentoring_assignments (mentor_id, ended_at)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_reports_user_id ON beach_reports (user_id)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_reports_status ON beach_reports (status)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_report_messages_report_id ON beach_report_messages (report_id)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_notifications_type ON beach_notifications (type)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_notifications_created_at ON beach_notifications (created_at)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_notifications_expires_at ON beach_notifications (expires_at)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_password_reset_login ON beach_password_reset_requests (login)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_beach_password_reset_status ON beach_password_reset_requests (status)"))
    _conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_beach_tutorial_views_unique ON beach_tutorial_views (tutorial_id, user_id)"))
    # Dziennik ProEl: oś czasu meczu i oś czasu całości. Stronicowanie idzie po
    # `id` malejąco (kursor), więc te dwa indeksy obsługują komplet zapytań.
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_proel_log_match_id ON proel_activity_log (match_number, id DESC)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_proel_log_id_desc ON proel_activity_log (id DESC)"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_proel_log_actor ON proel_activity_log (actor_judge_id, id DESC)"))
    # Odcisk meczu bez identyfikatora ZPRP. `create_all` nie dokłada kolumn do
    # istniejących tabel, a ta tabela na produkcji istnieje od dawna.
    _conn.execute(text("ALTER TABLE proel_match_state ADD COLUMN IF NOT EXISTS local_key varchar"))
    # Współdzielone migawki badań. `create_all` nie dokłada kolumn do
    # istniejącej tabeli produkcyjnej, więc migracja musi być idempotentna.
    # Egzamin: tabele powstały wcześniej niż te kolumny (create_all ich nie dołoży).
    _conn.execute(text("ALTER TABLE exam_definitions ADD COLUMN IF NOT EXISTS client_key varchar"))
    _conn.execute(text("CREATE INDEX IF NOT EXISTS ix_exam_definitions_client_key ON exam_definitions (created_by, client_key)"))
    _conn.execute(text("ALTER TABLE exam_live_sessions ADD COLUMN IF NOT EXISTS projector_token varchar"))
    _conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_exam_live_sessions_projector_token ON exam_live_sessions (projector_token)"))
    _conn.execute(text("ALTER TABLE proel_match_state ADD COLUMN IF NOT EXISTS exam_snapshot_json json"))
    _conn.execute(text("ALTER TABLE proel_match_state ADD COLUMN IF NOT EXISTS exam_snapshot_rev bigint NOT NULL DEFAULT 0"))
    _conn.execute(text("ALTER TABLE proel_match_state ADD COLUMN IF NOT EXISTS exam_snapshot_date varchar"))
    _conn.execute(text("ALTER TABLE proel_match_state ADD COLUMN IF NOT EXISTS exam_snapshot_hash varchar"))
    _conn.execute(text("ALTER TABLE proel_match_state ADD COLUMN IF NOT EXISTS exam_snapshot_at timestamptz"))
    # Wersja treści meczu i przeniesienie zapisu szkoleniowego do oficjalnego.
    # `proel_matches` istnieje na produkcji od dawna, więc `create_all` tych
    # kolumn nie dołoży. `DEFAULT 0` bez przepisywania tabeli (Postgres 11+),
    # a 0 znaczy "nigdy niewersjonowany" i niczego nie blokuje.
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS doc_rev integer NOT NULL DEFAULT 0"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS doc_writer_install varchar"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS doc_writer_judge varchar"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS doc_writer_name varchar"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS doc_written_at timestamptz"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS promoted_to varchar"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS promoted_at timestamptz"))
    _conn.execute(text("ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS promoted_from_rev integer"))
    # Odcisk policzony kiedyś z PEŁNEGO klucza (`M5346E331EHF1|…` zamiast
    # `EHF1|…`) blokował każdy zapis meczu ręcznego i szkoleniowego jako
    # `match.id_conflict`. Kasujemy tylko takie odciski; pusty wiersz przyjmie
    # poprawny przy następnym zapisie (IDENTITY_ADOPT). Idempotentne.
    _conn.execute(text(
        "UPDATE proel_match_state SET local_key = NULL "
        "WHERE match_number ~* '^[TM]-' AND local_key IS NOT NULL "
        "AND local_key LIKE upper(regexp_replace(match_number, '[^A-Za-z0-9]', '', 'g')) || '|%'"
    ))
    # Ostatnie zdarzenie wersji protokołu - kafel w panelu historii. Tabela
    # migawek powstała WCZEŚNIEJ niż te kolumny, więc `create_all` ich nie
    # dołożył, a każdy `SELECT` po niej kończył się błędem: panel mówił
    # "Nie udało się pobrać historii wersji", a `record_snapshot` (który nigdy
    # nie rzuca) po cichu przestawał cokolwiek odkładać.
    _conn.execute(text("ALTER TABLE proel_match_snapshots ADD COLUMN IF NOT EXISTS last_event_type varchar"))
    _conn.execute(text("ALTER TABLE proel_match_snapshots ADD COLUMN IF NOT EXISTS last_event_team varchar"))
    _conn.execute(text("ALTER TABLE proel_match_snapshots ADD COLUMN IF NOT EXISTS last_event_player integer"))
    _conn.execute(text("ALTER TABLE proel_match_snapshots ADD COLUMN IF NOT EXISTS last_event_ms integer"))
    _conn.execute(text("ALTER TABLE proel_match_snapshots ADD COLUMN IF NOT EXISTS last_event_tag varchar"))
    # Okresy szkoleniowe (29.09.2026): tabela istnieje na produkcji z jednym
    # wierszem, więc `create_all` nowych kolumn nie doda. Stary wiersz dostaje
    # klucz ze swojego `payload.id` - tylko najnowszy przy powtórzeniu, żeby
    # indeks unikalny dało się założyć. SAVEPOINT, żeby nietypowy stan tabeli
    # nie zatruł reszty migracji startowych.
    _conn.execute(text("ALTER TABLE training_event ADD COLUMN IF NOT EXISTS event_key varchar"))
    _conn.execute(text("ALTER TABLE training_event ADD COLUMN IF NOT EXISTS archived boolean NOT NULL DEFAULT false"))
    try:
        with _conn.begin_nested():
            _conn.execute(
                text(
                    """
                    UPDATE training_event AS t
                       SET event_key = t.payload ->> 'id'
                     WHERE t.event_key IS NULL
                       AND coalesce(t.payload ->> 'id', '') <> ''
                       AND NOT EXISTS (
                           SELECT 1 FROM training_event o
                            WHERE o.event_key = t.payload ->> 'id'
                       )
                       AND t.id = (
                           SELECT max(i.id) FROM training_event i
                            WHERE i.payload ->> 'id' = t.payload ->> 'id'
                       )
                    """
                )
            )
            _conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS ux_training_event_key "
                    "ON training_event (event_key) WHERE event_key IS NOT NULL"
                )
            )
    except Exception:
        # Bez klucza stary okres dalej działa: zapis z panelu dołoży klucz
        # sam (patrz `app/training.py`), a analiza odtworzy go z przebiegów.
        pass
    # Podpisy pod dodatkowym raportem - tabela na produkcji istnieje, więc
    # `create_all` kolumny nie dołoży.
    # Czas złożenia podpisu - kolumna dołożona 15.09.2026 do tabeli, która
    # istnieje na produkcji od dawna, więc `create_all` sam jej nie doda.
    _conn.execute(text("ALTER TABLE signatures ADD COLUMN IF NOT EXISTS signed_at timestamptz"))
    # Etap na liście Młodych (29.12.2026): kurs sędziowski albo młody sędzia.
    _conn.execute(text("ALTER TABLE young_referees ADD COLUMN IF NOT EXISTS stage varchar NOT NULL DEFAULT 'young'"))
    _conn.execute(text("ALTER TABLE young_referees ADD COLUMN IF NOT EXISTS stage_at timestamptz"))
    _conn.execute(text("ALTER TABLE extra_reports ADD COLUMN IF NOT EXISTS signatures json"))
    _conn.execute(text("ALTER TABLE extra_reports ADD COLUMN IF NOT EXISTS video boolean"))
    _conn.execute(text("ALTER TABLE extra_report_recipients ADD COLUMN IF NOT EXISTS discord_webhook_url varchar"))
    _conn.execute(text("ALTER TABLE extra_report_province_recipients ADD COLUMN IF NOT EXISTS discord_webhook_url varchar"))
    _conn.execute(text("ALTER TABLE province_module_config ADD COLUMN IF NOT EXISTS approver_badges json"))
    _conn.execute(text("ALTER TABLE province_module_config ADD COLUMN IF NOT EXISTS notify_admins boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE province_module_config ADD COLUMN IF NOT EXISTS hide_claimers boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE province_module_config ADD COLUMN IF NOT EXISTS foreign_matches_enabled boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE province_module_config ADD COLUMN IF NOT EXISTS second_league_field_enabled boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE province_module_config ADD COLUMN IF NOT EXISTS managed_prefixes json"))
    # Bomby w rozliczeniu (06.10.2026): wpis ręczny komisji i kara. Tabela
    # istnieje na produkcji, więc `create_all` kolumn nie doda.
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS source varchar NOT NULL DEFAULT 'crew'"))
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS match_label varchar"))
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS penalty numeric(10, 2)"))
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS penalty_by varchar"))
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS penalty_by_name varchar"))
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS penalty_at timestamptz"))
    # Kara naliczana w sezonie (07.10.2026). Kolumna BEZ domyślnej wartości,
    # żeby istniejące wiersze zostały puste i dało się je przepiąć niżej -
    # domyślne „auto" dochodzi dopiero po przepięciu.
    _conn.execute(text("ALTER TABLE match_bombs ADD COLUMN IF NOT EXISTS penalty_mode varchar"))
    # Przepięcie wpisów sprzed naliczania (jednorazowe - tylko puste tryby):
    # kwota równa domyślnej skali dla swojej kolejności (60, 90, 120...) albo
    # brak kwoty -> „auto" i od teraz przelicza się na żywo; inna kwota to
    # świadoma decyzja człowieka -> „manual". Sprawdzone 07.10.2026: wszystkie
    # cztery kary na produkcji zgadzały się ze skalą.
    _conn.execute(
        text(
            """
            UPDATE match_bombs AS m
            SET penalty_mode = CASE
                WHEN m.penalty IS NULL OR r.n IS NULL THEN 'auto'
                WHEN m.penalty = 60 + 30 * (r.n - 1) THEN 'auto'
                ELSE 'manual'
            END
            FROM (
                SELECT b.id,
                       CASE WHEN b.status = 'active' THEN ROW_NUMBER() OVER (
                           PARTITION BY b.season, (b.status = 'active'),
                                        COALESCE(NULLIF(b.subject_judge_id, ''), lower(b.subject_name))
                           ORDER BY b.match_at NULLS LAST, b.created_at, b.id
                       ) END AS n
                FROM match_bombs b
            ) AS r
            WHERE m.id = r.id AND m.penalty_mode IS NULL
            """
        )
    )
    _conn.execute(text("ALTER TABLE match_bombs ALTER COLUMN penalty_mode SET DEFAULT 'auto'"))
    # Podział na listy w okresach wypłat (06.10.2026): klucz dostaje okres,
    # bo dwa okresy mogą mieć ten sam miesiąc wypłaty. Stary indeks bez okresu
    # blokowałby drugi podział w tym samym miesiącu.
    _conn.execute(text("ALTER TABLE province_settlement_splits ADD COLUMN IF NOT EXISTS period_id varchar NOT NULL DEFAULT ''"))
    _conn.execute(text("DROP INDEX IF EXISTS ux_province_settlement_splits_key"))
    _conn.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_province_settlement_splits_period_key "
            "ON province_settlement_splits (province, period_year, period_month, period_id, judge_id)"
        )
    )
    # Wygląd dokumentów (07.10.2026): kolejne pola - tabela jest już na produkcji.
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS show_subtitle boolean NOT NULL DEFAULT true"))
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS period_display varchar NOT NULL DEFAULT 'all'"))
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS penalty_list varchar NOT NULL DEFAULT 'A'"))
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS absences_list varchar NOT NULL DEFAULT 'A'"))
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS show_absences boolean NOT NULL DEFAULT true"))
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS show_outside boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS outside_list varchar NOT NULL DEFAULT 'A'"))
    # Plik ksiegowej (04.11.2026): ustawienia "Ksiegowosc", wzor numeru i data
    # wyplaty w rejestrze. Kazdy wzor numeru ma wlasny licznik, wiec stary
    # indeks unikalnosci bez wzoru ustepuje nowemu.
    _conn.execute(text("ALTER TABLE province_settlement_doc_settings ADD COLUMN IF NOT EXISTS extra_json text NOT NULL DEFAULT '{}'"))
    _conn.execute(text("ALTER TABLE province_settlement_register ADD COLUMN IF NOT EXISTS number_scheme varchar NOT NULL DEFAULT 'season'"))
    _conn.execute(text("ALTER TABLE province_settlement_register ADD COLUMN IF NOT EXISTS accounting_json text NOT NULL DEFAULT '{}'"))
    _conn.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_province_settlement_register_scheme_number "
            "ON province_settlement_register (province, kind, number_scheme, number_year, seq)"
        )
    )
    _conn.execute(text("DROP INDEX IF EXISTS ux_province_settlement_register_number"))
    # Decyzja „Zostaw" przy podpowiedzi zdjęcia meczu (06.10.2026) - tabela
    # wyjątków istnieje na produkcji, więc `create_all` kolumny nie doda.
    _conn.execute(
        text("ALTER TABLE province_match_overrides ADD COLUMN IF NOT EXISTS kept boolean NOT NULL DEFAULT false")
    )
    # Listy sędziowskie z numerami zniknęły (06.10.2026): podział dzieli pulę
    # na części, a numer dostaje dopiero oficjalne Zestawienie z Rejestru.
    # Wydane podziały wracają do zwykłych zapisanych (części zostają), a stare
    # numery LS przestają cokolwiek blokować. Idempotentne - wydań już nie ma.
    _conn.execute(
        text(
            "UPDATE province_settlement_splits SET status = 'draft', numbers_json = '[]', "
            "document_ids_json = '[]', snapshot_json = '{}', rev = rev + 1 "
            "WHERE status = 'issued'"
        )
    )
    # Odswiezanie danych okregu sezonami: znak zycia i zakres przebiegu.
    # Tabela przebiegow istnieje na produkcji, wiec `create_all` ich nie doloży.
    _conn.execute(text("ALTER TABLE province_settlement_runs ADD COLUMN IF NOT EXISTS heartbeat_at timestamptz"))
    _conn.execute(text("ALTER TABLE province_settlement_runs ADD COLUMN IF NOT EXISTS seasons varchar"))
    _conn.execute(text("ALTER TABLE province_settlement_runs ADD COLUMN IF NOT EXISTS stage varchar"))
    _conn.execute(text("ALTER TABLE province_settlement_runs ADD COLUMN IF NOT EXISTS stage_done integer"))
    _conn.execute(text("ALTER TABLE province_settlement_runs ADD COLUMN IF NOT EXISTS stage_total integer"))
    # Home city frozen at the moment of settlement (06.11.2026).
    _conn.execute(text("ALTER TABLE province_settlement_matches ADD COLUMN IF NOT EXISTS home_locked_doc varchar"))
    _conn.execute(text("ALTER TABLE province_settlement_matches ADD COLUMN IF NOT EXISTS home_locked_at timestamptz"))
    _conn.execute(text("ALTER TABLE province_zprp_write_journal ADD COLUMN IF NOT EXISTS date_before varchar"))
    _conn.execute(text("ALTER TABLE province_zprp_write_journal ADD COLUMN IF NOT EXISTS date_after varchar"))
    # Mecze międzypaństwowe (02.11.2026): rodzaj meczu wspólny dla obsady i jednorazowe włączenie statystyk.
    _conn.execute(text("ALTER TABLE shared_matches ADD COLUMN IF NOT EXISTS match_kind varchar"))
    _conn.execute(text("ALTER TABLE shared_matches ADD COLUMN IF NOT EXISTS age_group varchar"))
    _conn.execute(text("ALTER TABLE shared_match_members ADD COLUMN IF NOT EXISTS kind_stats_applied boolean NOT NULL DEFAULT false"))
    _conn.execute(text("ALTER TABLE shared_match_members ADD COLUMN IF NOT EXISTS no_auto_link boolean NOT NULL DEFAULT false"))
    # Tuleja klucza protokołu meczu ręcznego (M-<tuleja>/<numer>); tabela shared_matches jest już na produkcji.
    _conn.execute(text("ALTER TABLE shared_matches ADD COLUMN IF NOT EXISTS proel_stem varchar"))
    # Dziennik giełdy powstał później niż sama giełda, więc oferty sprzed jego
    # wprowadzenia nie mają ani jednego wpisu. Dopisujemy je WSTECZ z własnych
    # stempli czasu wiersza - tyle, ile z nich wynika. Sprawca jest znany tylko
    # przy wystawieniu i decyzji (`from_judge_id`, `decided_by`); nazwiska nie
    # dorabiamy, bo dziennik ma nie kłamać - serwer dociąga je przy odczycie.
    #
    # 16.12.2026: pierwsza wersja biegła przy KAŻDYM starcie dla WSZYSTKICH
    # ofert. Pilna prośba nie ma wpisu `offer_created` (ma `late_offer_requested`),
    # więc każdy deploy dosypywał jej fałszywe „Wystawił mecz", a oferta
    # odrzucona, wycofana czy wygasła (ma `decided_at`) dostawała fałszywe
    # „Zatwierdził wymianę". Odtąd:
    #   1. usuwamy odtworzone wpisy, których nie powinno być: z czasów, gdy
    #      dziennik już działał, „Wystawił" przy pilnej prośbie i „Zatwierdził"
    #      przy ofercie, która nie poszła do zapisu;
    #   2. odtwarzamy wyłącznie to, co działo się PRZED pierwszym prawdziwym
    #      wpisem dziennika, i tylko tam, gdzie stan oferty to potwierdza.
    _journal_backfill_msg = "Wpis odtworzony ze stanu oferty - dziennik zaczął działać później."
    _journal_start = (
        "(SELECT MIN(x.created_at) FROM match_market_events x "
        f"WHERE x.message IS DISTINCT FROM '{_journal_backfill_msg}')"
    )
    _conn.execute(
        text(
            f"""
            DELETE FROM match_market_events e
            WHERE e.message = '{_journal_backfill_msg}'
              AND (
                    e.created_at >= {_journal_start}
                 OR (e.kind = 'offer_created' AND EXISTS (
                        SELECT 1 FROM match_market_events l
                        WHERE l.offer_id = e.offer_id AND l.kind = 'late_offer_requested'))
                 OR (e.kind = 'offer_created' AND EXISTS (
                        SELECT 1 FROM match_market_offers o
                        WHERE o.id = e.offer_id
                          AND o.status IN ('approval_pending', 'approval_rejected')))
                 OR (e.kind = 'decision_approved' AND EXISTS (
                        SELECT 1 FROM match_market_offers o
                        WHERE o.id = e.offer_id
                          AND o.applied_at IS NULL
                          AND o.status NOT IN ('done', 'applying')))
              )
            """
        )
    )
    for kind, stamp_column, extra_where, actor_column in (
        (
            "offer_created", "created_at",
            "AND o.status NOT IN ('approval_pending', 'approval_rejected')",
            "from_judge_id",
        ),
        (
            "decision_approved", "decided_at",
            "AND o.decided_at IS NOT NULL "
            "AND (o.applied_at IS NOT NULL OR o.status IN ('done', 'applying'))",
            "decided_by",
        ),
        ("zprp_applied", "applied_at", "AND o.applied_at IS NOT NULL", "decided_by"),
    ):
        _conn.execute(
            text(
                f"""
                INSERT INTO match_market_events
                    (province, offer_id, match_id, match_code, slot, kind,
                     actor_judge_id, ok, message, payload, created_at)
                SELECT o.province, o.id, o.match_id, o.match_code, o.slot, '{kind}',
                       o.{actor_column},
                       NULL,
                       '{_journal_backfill_msg}',
                       '{{"backfilled": true}}',
                       o.{stamp_column}
                FROM match_market_offers o
                WHERE o.{stamp_column} IS NOT NULL
                  {extra_where}
                  AND (
                      {_journal_start} IS NULL
                      OR o.{stamp_column} < {_journal_start}
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM match_market_events e
                      WHERE e.offer_id = o.id
                        AND e.kind IN ('{kind}', 'late_offer_requested')
                  )
                """
            )
        )
    # Giełda meczów: zgłoszenia do pierwszego gwizdka (16.12.2026). Oferty
    # wystawione wcześniej miały termin `próg oddania` przed meczem i znikały z
    # giełdy na dwa dni przed spotkaniem, choć dalej były otwarte. Żywym ofertom
    # przesuwamy termin na godzinę meczu - wracają na giełdę. Idempotentne.
    _conn.execute(
        text(
            """
            UPDATE match_market_offers
            SET deadline_at = match_at, updated_at = now()
            WHERE status IN ('open', 'approval_pending', 'applying')
              AND match_at IS NOT NULL
              AND match_at > now()
              AND deadline_at IS DISTINCT FROM match_at
            """
        )
    )
    # Ogólnopolska tabela odległości: węzły miejscowości i szczegóły
    # dokumentów (15.10.2026) - lista w `app/national_distance_tables.py`.
    from app.national_distance_tables import MIGRATIONS as _NATIONAL_DISTANCE_MIGRATIONS

    for _statement in _NATIONAL_DISTANCE_MIGRATIONS:
        _conn.execute(text(_statement))
    # Nagrania meczu dla mentorów: podgląd, znaczniki, status prośby (15.10.2026)
    # - lista w `app/mentor_evaluation_tables.py`.
    from app.mentor_evaluation_tables import MIGRATIONS as _MENTOR_EVALUATION_MIGRATIONS

    for _statement in _MENTOR_EVALUATION_MIGRATIONS:
        _conn.execute(text(_statement))
    _conn.commit()

# Panel „Mentor": indeksy na numerach sędziów w hurtowni i archiwum
# (`app/mentor_panel_tables.py`). Każdy osobno - brak jednego (np. inna
# baza w trybie deweloperskim) nie może zatrzymać startu serwera.
from app.mentor_panel_tables import MIGRATIONS as _MENTOR_PANEL_MIGRATIONS

for _statement in _MENTOR_PANEL_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Indeks panelu Mentor nie powstał: %s", _statement, exc_info=True)

# Bastion: kolumna `external_id` nagrań (`app/mentor_bastion_tables.py`) - kazda migracja osobno.
from app.mentor_bastion_tables import MIGRATIONS as _MENTOR_BASTION_MIGRATIONS

for _statement in _MENTOR_BASTION_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja Bastion nie przeszla: %s", _statement, exc_info=True)

# Wideoteka: kolumna `activity_synced_at` liczb osoby i dni „wszystko rozwiazane” (`app/mentor_vl_tables.py`) - kazda migracja osobno.
from app.mentor_vl_tables import MIGRATIONS as _MENTOR_VL_MIGRATIONS

for _statement in _MENTOR_VL_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja Wideoteki nie przeszla: %s", _statement, exc_info=True)

# Teczka pary: kolumna `verified_at` ksiegi zapisow (`app/mentor_drive_tables.py`) - kazda migracja osobno.
from app.mentor_drive_tables import MIGRATIONS as _MENTOR_DRIVE_MIGRATIONS

for _statement in _MENTOR_DRIVE_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja Teczki pary nie przeszla: %s", _statement, exc_info=True)

# Miejsce oglądania: indeksy `mentor_watch_progress` (tabelę zakłada create_all) - idempotentne, każda osobno.
from app.mentor_watch_tables import MIGRATIONS as _MENTOR_WATCH_MIGRATIONS

for _statement in _MENTOR_WATCH_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Indeks miejsca oglądania nie powstał: %s", _statement, exc_info=True)

# Zrzuty klatek: indeksy `mentor_shots` (`app/mentor_shot_tables.py`) - idempotentne, kazda migracja osobno.
from app.mentor_shot_tables import MIGRATIONS as _MENTOR_SHOT_MIGRATIONS

for _statement in _MENTOR_SHOT_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja zrzutow klatek nie przeszla: %s", _statement, exc_info=True)

# Montaż zestawień: indeksy `mentor_montages` i `mentor_montage_assets` - idempotentne, każda migracja osobno.
from app.mentor_montage_tables import MIGRATIONS as _MENTOR_MONTAGE_MIGRATIONS

for _statement in _MENTOR_MONTAGE_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja montażu zestawień nie przeszła: %s", _statement, exc_info=True)

# Trybuna: klucz idempotencji nagrań i jego unikalny indeks (`app/mentor_trybuna_tables.py`) - kazda migracja osobno.
from app.mentor_trybuna_tables import MIGRATIONS as _MENTOR_TRYBUNA_MIGRATIONS

for _statement in _MENTOR_TRYBUNA_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja Trybuny nie przeszla: %s", _statement, exc_info=True)

# Transmisje meczow: indeksy (`app/stream_tables.py`) - kazdy osobno, brak jednego nie zatrzymuje startu.
from app.stream_tables import MIGRATIONS as _STREAM_MIGRATIONS

for _statement in _STREAM_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Indeks transmisji nie powstal: %s", _statement, exc_info=True)

# Egzamin: kosz teczki (kolumny deleted_* w exam_attempts i exam_definitions) - `app/exam_tables.py`.
from app.exam_tables import MIGRATIONS as _EXAM_MIGRATIONS

for _statement in _EXAM_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja egzaminu nie przeszla: %s", _statement, exc_info=True)

# Zakresy pytań: indeks domyślnego zakresu i seed „Okręg śląski" (idempotentny, po create_all).
from app.exam_scope_tables import MIGRATIONS as _EXAM_SCOPE_MIGRATIONS, SEED_STATEMENTS as _EXAM_SCOPE_SEED

for _statement in [*_EXAM_SCOPE_MIGRATIONS, *_EXAM_SCOPE_SEED]:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Zakresy pytan egzaminu: zdanie nie przeszlo: %s", _statement[:80], exc_info=True)

for _statement in _CREW_MARKET_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja gieldy obsadowego nie przeszla: %s", _statement, exc_info=True)

# Formularze okręgowe: indeks „jedno wydarzenie - jeden formularz" (`app/district_forms_tables.py`).
from app.district_forms_tables import MIGRATIONS as _DISTRICT_FORMS_MIGRATIONS

for _statement in _DISTRICT_FORMS_MIGRATIONS:
    try:
        with engine.connect() as _conn:
            _conn.execute(text(_statement))
            _conn.commit()
    except Exception:  # noqa: BLE001
        import logging as _logging

        _logging.getLogger("app.db").warning("Migracja formularzy okręgowych nie przeszła: %s", _statement, exc_info=True)

# Indeksy wyszukiwarki publicznej (pg_trgm, numer meczu) - w tle, nie blokują startu.
try:
    from app.zprp_public.search_index import ensure_in_background as _search_indexes

    _search_indexes(engine)
except Exception:  # noqa: BLE001
    pass

# Brak obsady w terminarzu ZPRP ("--- ---" i podobne) jako NULL w istniejacych meczach -
# idempotentne, partiami, w watku w tle (app/zprp_public/referee_placeholder.py).
try:
    from app.zprp_public.referee_placeholder import cleanup_in_background as _referee_placeholders

    _referee_placeholders(engine)
except Exception:  # noqa: BLE001
    pass
