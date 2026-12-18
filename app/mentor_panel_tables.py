"""
Tabele panelu „Mentor" (21.10.2026) - same schematy, bez połączenia z bazą.

Kontrakt: `docs/mentor-panel.md`, sekcja 2. Identyfikatory tekstowe (uuid4 hex).
JSON jako Text (jak `mentor_evaluation_tables`): sterownik `databases` oddaje
JSONB napisem, więc każdy odczyt i tak rozbiera go `json_value`.

Do kontraktu dołożone (tylko wewnętrznie, bez zmiany kształtu odpowiedzi):
  - `mentor_audit.rev/scope/match_id` - z nich `GET /changes` wie, CO się
    zmieniło od numeru `since`,
  - `mentor_qr_logins.user_agent` - podpowiedź „Chrome na Windows" przy
    zatwierdzaniu logowania w aplikacji.
"""

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    func,
    text,
)


def define_tables(metadata):
    panels = Table(
        "mentor_panels",
        metadata,
        Column("pair_id", String, ForeignKey("mentoring_pairs.id"), primary_key=True),
        Column("enabled", Boolean, nullable=False, server_default=text("false")),
        Column("enabled_by", String, nullable=True),
        Column("enabled_at", DateTime(timezone=True), nullable=True),
        Column("rev", BigInteger, nullable=False, server_default=text("0")),
        Column("settings_json", Text, nullable=False, server_default=text("'{}'")),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    flags = Table(
        "mentor_match_flags",
        metadata,
        Column("pair_id", String, primary_key=True),
        Column("match_id", String, primary_key=True),
        Column("starred", Boolean, nullable=False, server_default=text("false")),
        Column("star_reason", String, nullable=True),
        Column("starred_by", String, nullable=True),
        Column("submitted", Boolean, nullable=False, server_default=text("false")),
        Column("submitted_by", String, nullable=True),
        Column("submitted_at", DateTime(timezone=True), nullable=True),
        Column("due_at", DateTime(timezone=True), nullable=True),
        Column("review_status", String, nullable=True),
        Column("note", String, nullable=True),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    categories = Table(
        "mentor_categories",
        metadata,
        Column("id", String, primary_key=True),
        #: NULL = kategoria globalna administratora (widzą ją wszystkie pary).
        Column("pair_id", String, nullable=True, index=True),
        Column("key", String, nullable=True),
        Column("name", String, nullable=False),
        Column("color", String, nullable=False),
        Column("icon", String, nullable=False),
        Column("description", String, nullable=True),
        Column("sort", Integer, nullable=False, server_default=text("0")),
        Column("archived", Boolean, nullable=False, server_default=text("false")),
        Column("created_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    clips = Table(
        "mentor_clips",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False),
        Column("match_id", String, nullable=False),
        Column("video_id", String, nullable=False, index=True),
        Column("start_s", Float, nullable=False),
        Column("end_s", Float, nullable=False),
        Column("title", String, nullable=True),
        Column("note", Text, nullable=True),
        Column("category_ids", Text, nullable=False, server_default=text("'[]'")),
        Column("source", String, nullable=False, server_default=text("'manual'")),
        Column("source_key", String, nullable=True),
        Column("match_ms", BigInteger, nullable=True),
        Column("half", Integer, nullable=True),
        Column("author_id", String, nullable=False),
        Column("acted_by", String, nullable=True),  # admin działający okiem mentora
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("deleted_at", DateTime(timezone=True), nullable=True),
        #: Kto wrzucił do kosza (25.11.2026). Ustawiony = pozycja w koszu pary na 30 dni (`mentor_trash`).
        Column("deleted_by", String, nullable=True),
        Column("mp4_status", String, nullable=False, server_default=text("'none'")),
        Column("mp4_key", String, nullable=True),
        Column("mp4_size", BigInteger, nullable=True),
        Column("public_token", String, nullable=True, unique=True),
        Column("published_at", DateTime(timezone=True), nullable=True),
        # Znaki klipu (26.10.2026), jak „Istotny” i „Do omówienia” na meczu; NULL = false.
        Column("important", Boolean, nullable=True, server_default=text("false")),
        Column("to_discuss", Boolean, nullable=True, server_default=text("false")),
        #: Rewizja pliku klipu (Bastion, etap 4): rośnie przy zmianie zakresu; wynik starej rewizji nie liczy się dla nowej.
        Column("media_rev", Integer, nullable=False, server_default=text("1")),
        #: Pobieranie (30.10.2026): źródło MP4 przeliczone z innego nagrania meczu {video_id, start_s, end_s} (JSON).
        Column("mp4_source_json", Text, nullable=True),
        #: Osobny wariant pliku z planszą tytułową (2 s): none | queued | working | ready | failed.
        Column("card_status", String, nullable=False, server_default=text("'none'")),
        Column("card_key", String, nullable=True),
        Column("card_size", BigInteger, nullable=True),
        Column("card_sig", String, nullable=True),
        #: Ścieżka zoomu (03.11.2026): JSON [{s, cx, cy, zoom}], `s` = bezwzględna sekunda nagrania; NULL = brak.
        Column("zoom_track_json", Text, nullable=True),
        #: Ocena klipu (17.11.2026): `good` | `bad` | `discuss`; NULL = bez oceny. Dawniej to były trzy kategorie.
        Column("verdict", String, nullable=True),
    )
    Index("ix_mentor_clips_pair_match", clips.c.pair_id, clips.c.match_id)
    Index("ix_mentor_clips_pair_created", clips.c.pair_id, clips.c.created_at)
    compilations = Table(
        "mentor_compilations",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False, index=True),
        Column("name", String, nullable=False),
        Column("description", Text, nullable=True),
        Column("mode", String, nullable=False, server_default=text("'free'")),
        Column("created_by", String, nullable=False),
        Column("acted_by", String, nullable=True),  # admin działający okiem mentora
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("public_token", String, nullable=True, unique=True),
        Column("published_at", DateTime(timezone=True), nullable=True),
        #: Kosz (25.11.2026): zestawienie wraca z pozycjami przez 30 dni (`mentor_trash`).
        Column("deleted_at", DateTime(timezone=True), nullable=True),
        Column("deleted_by", String, nullable=True),
    )
    compilation_items = Table(
        "mentor_compilation_items",
        metadata,
        Column("compilation_id", String, primary_key=True),
        Column("clip_id", String, primary_key=True),
        Column("position", Integer, nullable=False, server_default=text("0")),
        Column("column", String, nullable=True),
        Column("note", String, nullable=True),
        # Etykieta klipu w playliście (24.10.2026): „Dobra decyzja”, „Balans”
        # albo dowolny tekst. Stare zestawienia „kontrast” mają ją pustą - A/B
        # zamienia na etykiety klient (`legacy_label`).
        Column("label", String, nullable=True),
    )
    threads = Table(
        "mentor_threads",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False),
        Column("target_kind", String, nullable=False),
        Column("target_id", String, nullable=False),
        Column("match_id", String, nullable=True),
        Column("title", String, nullable=True),
        Column("kind", String, nullable=False, server_default=text("'question'")),
        Column("status", String, nullable=False, server_default=text("'open'")),
        Column("created_by", String, nullable=False),
        Column("acted_by", String, nullable=True),  # admin działający okiem mentora
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("last_comment_at", DateTime(timezone=True), nullable=True),
        # Wątek zdarzenia ProEla (`target_kind=event`): migawka zdarzenia do karty (04.11.2026).
        Column("event_json", Text, nullable=True),
    )
    Index("ix_mentor_threads_target", threads.c.pair_id, threads.c.target_kind, threads.c.target_id)
    comments = Table(
        "mentor_comments",
        metadata,
        Column("id", String, primary_key=True),
        Column("thread_id", String, nullable=False, index=True),
        Column("author_id", String, nullable=False),
        Column("acted_by", String, nullable=True),  # admin działający okiem mentora
        Column("body", Text, nullable=False),
        Column("video_id", String, nullable=True),
        Column("video_s", Float, nullable=True),
        Column("drawing_json", Text, nullable=True),
        Column("mentions", Text, nullable=False, server_default=text("'[]'")),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("edited_at", DateTime(timezone=True), nullable=True),
        Column("deleted_at", DateTime(timezone=True), nullable=True),
        # Czat dyskusji klipu (16.12.2026): idempotentna wysyłka, cytat, miękkie usunięcie (zostaje pusty ślad w wątku).
        Column("client_id", String, nullable=True),
        Column("reply_to", String, nullable=True),
        Column("removed_at", DateTime(timezone=True), nullable=True),
    )
    reads = Table(
        "mentor_reads",
        metadata,
        Column("pair_id", String, primary_key=True),
        Column("judge_id", String, primary_key=True),
        Column("seen_rev", BigInteger, nullable=False, server_default=text("0")),
        Column("seen_at", DateTime(timezone=True), nullable=True),
    )
    uploads = Table(
        "mentor_uploads",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False, index=True),
        Column("match_id", String, nullable=False),
        Column("video_id", String, nullable=True),
        Column("uploader_id", String, nullable=False),
        Column("filename", String, nullable=False),
        Column("size", BigInteger, nullable=False),
        Column("content_type", String, nullable=True),
        Column("r2_key", String, nullable=True),
        Column("upload_id", String, nullable=True),
        Column("status", String, nullable=False, server_default=text("'uploading'"), index=True),
        Column("duration_s", Float, nullable=True),
        Column("width", Integer, nullable=True),
        Column("height", Integer, nullable=True),
        Column("play_key", String, nullable=True),
        Column("poster_key", String, nullable=True),
        Column("error", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=True),
        #: Skąd plik (02.11.2026): NULL = wgrany przez przeglądarkę, `youtube` = kopia filmu YouTube robiona przez serwer
        #: (`app/mentor_youtube_copy.py`; wtedy `source_url` = adres filmu, `video_id` puste, nagranie wskazuje kopię
        #: przez `mentor_match_videos.mirror_upload_id`).
        Column("origin", String, nullable=True),
        Column("source_url", Text, nullable=True),
        #: Odświeżenie gotowej kopii YouTube (07.11.2026): kiedy zamówiono nadpisanie; NULL = brak. Kopia zostaje `ready`
        #: (gra dalej), worker pobiera film od nowa i nadpisuje te same klucze R2 - `app/mentor_youtube_copy.py`.
        Column("refresh_at", DateTime(timezone=True), nullable=True),
        #: Nagranie z kilku plików (07.11.2026, `app/mentor_upload_groups.py`): wspólne `group_id` plików jednego nagrania,
        #: `group_index` = kolejność sklejania (0..N-1), `group_count` = N. Część 0 trzyma stan grupy (nagranie, gotowy
        #: plik, błąd). `recorded_at` = czas nagrania z metadanych pliku (podpowiedź klienta). NULL = pojedynczy plik.
        Column("group_id", String, nullable=True, index=True),
        Column("group_index", Integer, nullable=True),
        Column("group_count", Integer, nullable=True),
        Column("recorded_at", DateTime(timezone=True), nullable=True),
    )
    reports = Table(
        "mentor_reports",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=False, index=True),
        Column("title", String, nullable=False),
        Column("config_json", Text, nullable=False, server_default=text("'{}'")),
        Column("snapshot_json", Text, nullable=False, server_default=text("'{}'")),
        Column("created_by", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("public_token", String, nullable=True, unique=True),
        Column("published_at", DateTime(timezone=True), nullable=True),
        Column("pdf_key", String, nullable=True),
    )
    web_sessions = Table(
        "mentor_web_sessions",
        metadata,
        Column("id", String, primary_key=True),
        Column("judge_id", String, nullable=False, index=True),
        Column("session_hash", String, nullable=False, unique=True),
        Column("csrf_hash", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("last_seen_at", DateTime(timezone=True), nullable=True),
        Column("revoked_at", DateTime(timezone=True), nullable=True),
        Column("user_agent", String, nullable=True),
    )
    qr_logins = Table(
        "mentor_qr_logins",
        metadata,
        Column("code", String, primary_key=True),
        Column("poll_hash", String, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("approved_by", String, nullable=True),
        Column("approved_at", DateTime(timezone=True), nullable=True),
        Column("consumed_at", DateTime(timezone=True), nullable=True),
        Column("user_agent", String, nullable=True),
    )
    # Krótki adres „bazapodreka.app/m/7K2Q" z ekranu telefonu (przepisanie na
    # komputerze). Kod = klucz, ścieżka panelu, ważność 24 h (`mentor_handoff_rules`).
    short_links = Table(
        "mentor_short_links",
        metadata,
        Column("code", String, primary_key=True),
        Column("path", String, nullable=False),
        Column("created_by", String, nullable=True),
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
        Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
        Column("hits", Integer, nullable=False, server_default=text("0")),
    )
    audit = Table(
        "mentor_audit",
        metadata,
        Column("id", String, primary_key=True),
        Column("pair_id", String, nullable=True),
        Column("actor_id", String, nullable=True),
        Column("action", String, nullable=False),
        Column("data", Text, nullable=False, server_default=text("'{}'")),
        Column("rev", BigInteger, nullable=True),
        Column("scope", String, nullable=True),
        Column("match_id", String, nullable=True),
        Column("acted_by", String, nullable=True),  # admin działający okiem mentora (`actor_id` = mentor)
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    Index("ix_mentor_audit_pair_rev", audit.c.pair_id, audit.c.rev)
    # Powiadomienia i kropki nowości (24.10.2026): stan per osoba, tylko dopisywany.
    thread_prefs = Table(
        "mentor_thread_prefs",
        metadata,
        Column("thread_id", String, primary_key=True),
        Column("judge_id", String, primary_key=True),
        Column("mode", String, nullable=False),  # follow | mute (brak wiersza = auto)
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    thread_reads = Table(
        "mentor_thread_reads",
        metadata,
        Column("thread_id", String, primary_key=True),
        Column("judge_id", String, primary_key=True),
        Column("seen_at", DateTime(timezone=True), nullable=False),
        Column("last_read_id", String, nullable=True),  # najdalsza przeczytana wiadomość (czat dyskusji klipu)
    )
    # Reakcje na wiadomości (18.12.2026): jedna reakcja jednej osoby na wiadomość (zmiana podmienia wiersz).
    comment_reactions = Table(
        "mentor_comment_reactions",
        metadata,
        Column("comment_id", String, primary_key=True),
        Column("judge_id", String, primary_key=True),
        Column("emoji", String, nullable=False),  # like | ok | dislike | haha | heart | clap | fire
        Column("acted_by", String, nullable=True),  # administrator działający okiem mentora
        Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    Index("ix_mentor_comment_reactions_comment", comment_reactions.c.comment_id)
    sheet_seen = Table(
        "mentor_sheet_seen",
        metadata,
        Column("evaluation_id", String, primary_key=True),
        Column("judge_id", String, primary_key=True),
        Column("seen_at", DateTime(timezone=True), nullable=False),
    )
    # Wyszukiwanie nagrania meczu na YouTube na żądanie pary (24.10.2026,
    # `app/mentor_panel_streams.py`): licznik dobowy (doba warszawska), ostatni
    # wynik (wspólny dla sędziów i mentorów) i odrzucone filmy („Nie ten").
    stream_searches = Table(
        "mentor_stream_searches",
        metadata,
        Column("pair_id", String, primary_key=True),
        Column("match_id", String, primary_key=True),
        Column("day", String, nullable=True),
        Column("day_count", Integer, nullable=False, server_default=text("0")),
        Column("searched_at", DateTime(timezone=True), nullable=True),
        Column("searched_by", String, nullable=True),
        Column("last_count", Integer, nullable=True),
        Column("found_json", Text, nullable=False, server_default=text("'[]'")),
        Column("rejected_json", Text, nullable=False, server_default=text("'[]'")),
        Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    )
    return (
        panels,
        flags,
        categories,
        clips,
        compilations,
        compilation_items,
        threads,
        comments,
        reads,
        uploads,
        reports,
        web_sessions,
        qr_logins,
        audit,
        short_links,
        stream_searches,
        thread_prefs,
        thread_reads,
        sheet_seen,
        comment_reactions,
    )


#: Wykonywane przy starcie przez `app/db.py` (PostgreSQL). Indeksy na numerach
#: sędziów - lista meczów pary pyta hurtownię i archiwum po obu numerach.
MIGRATIONS = (
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS acted_by VARCHAR",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS important BOOLEAN DEFAULT false",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS to_discuss BOOLEAN DEFAULT false",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS mp4_source_json TEXT",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS card_status VARCHAR NOT NULL DEFAULT 'none'",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS card_key VARCHAR",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS card_size BIGINT",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS card_sig VARCHAR",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS zoom_track_json TEXT",
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS verdict VARCHAR",
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS origin VARCHAR",
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS source_url TEXT",
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS refresh_at TIMESTAMPTZ",
    # Nagranie z kilku plików (07.11.2026).
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS group_id VARCHAR",
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS group_index INTEGER",
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS group_count INTEGER",
    "ALTER TABLE mentor_uploads ADD COLUMN IF NOT EXISTS recorded_at TIMESTAMPTZ",
    "CREATE INDEX IF NOT EXISTS ix_mentor_uploads_group_id ON mentor_uploads (group_id)",
    "ALTER TABLE mentor_compilations ADD COLUMN IF NOT EXISTS acted_by VARCHAR",
    "ALTER TABLE mentor_threads ADD COLUMN IF NOT EXISTS acted_by VARCHAR",
    "ALTER TABLE mentor_threads ADD COLUMN IF NOT EXISTS event_json TEXT",
    "ALTER TABLE mentor_comments ADD COLUMN IF NOT EXISTS acted_by VARCHAR",
    "ALTER TABLE mentor_audit ADD COLUMN IF NOT EXISTS acted_by VARCHAR",
    "ALTER TABLE mentor_comments ADD COLUMN IF NOT EXISTS client_id VARCHAR",
    "ALTER TABLE mentor_comments ADD COLUMN IF NOT EXISTS reply_to VARCHAR",
    "ALTER TABLE mentor_comments ADD COLUMN IF NOT EXISTS removed_at TIMESTAMPTZ",
    "ALTER TABLE mentor_thread_reads ADD COLUMN IF NOT EXISTS last_read_id VARCHAR",
    # Reakcje na wiadomości i przestrzeń powiadomień (18.12.2026).
    "CREATE TABLE IF NOT EXISTS mentor_comment_reactions (comment_id VARCHAR NOT NULL, judge_id VARCHAR NOT NULL, "
    "emoji VARCHAR NOT NULL, acted_by VARCHAR, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (comment_id, judge_id))",
    "CREATE INDEX IF NOT EXISTS ix_mentor_comment_reactions_comment ON mentor_comment_reactions (comment_id)",
    "ALTER TABLE mentor_nudges ADD COLUMN IF NOT EXISTS seen_at TIMESTAMPTZ",
    "CREATE INDEX IF NOT EXISTS ix_mentor_comments_client ON mentor_comments (author_id, client_id) WHERE client_id IS NOT NULL",
    "ALTER TABLE mentor_compilation_items ADD COLUMN IF NOT EXISTS label VARCHAR",
    # Kosz pary (25.11.2026): klipy, zrzuty, zestawienia i filmy wracają przez 30 dni.
    "ALTER TABLE mentor_clips ADD COLUMN IF NOT EXISTS deleted_by VARCHAR",
    "ALTER TABLE mentor_compilations ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ",
    "ALTER TABLE mentor_compilations ADD COLUMN IF NOT EXISTS deleted_by VARCHAR",
    # Wątki przy klipie (26.10.2026): dawny jedyny, płaski wątek klipu (bez tytułu)
    # staje się pierwszym wątkiem „Rozmowa”. Nowe wątki klipu tytuł mają zawsze.
    "UPDATE mentor_threads SET title = 'Rozmowa' WHERE target_kind = 'clip' AND (title IS NULL OR title = '')",
    # Wątki klipów na ścianie Biblioteki: zbiorczo po target_id.
    "CREATE INDEX IF NOT EXISTS ix_mentor_comments_thread_created ON mentor_comments (thread_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_zprp_public_matches_referee_1 ON zprp_public_matches (referee_1_id)",
    "CREATE INDEX IF NOT EXISTS ix_zprp_public_matches_referee_2 ON zprp_public_matches (referee_2_id)",
    "CREATE INDEX IF NOT EXISTS ix_zprp_archive_matches_ref_first ON zprp_archive_matches ((slim_json->'refs'->>'first'))",
    "CREATE INDEX IF NOT EXISTS ix_zprp_archive_matches_ref_second ON zprp_archive_matches ((slim_json->'refs'->>'second'))",
    # Arkusze delegatów pary pytają `referee_ids @> [a] AND referee_ids @> [b]` - bez GIN to skan całej tabeli.
    "CREATE INDEX IF NOT EXISTS ix_delegate_evaluations_referee_ids ON delegate_evaluations USING gin (referee_ids jsonb_path_ops)",
)
