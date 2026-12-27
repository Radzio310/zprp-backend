# Mentor - panel mentorski pary (kontrakt web + aplikacja + backend)

Decyzje właściciela z 21.10.2026. Ten plik jest JEDYNYM kontraktem między
`zprp-backend` (API), `BAZA_web` (panel na komputerze, trasa `/mentor`) i `BAZA`
(pełny panel natywnie). Zmiana kształtu odpowiedzi = zmiana tutaj najpierw.

## 1. Decyzje (stan na 21.10.2026)

| Temat | Decyzja |
|---|---|
| Nazwa | **Mentor**. Web: `https://www.bazapodreka.app/mentor` (lista moich par) i `/mentor/{pairId}` (stały link pary). |
| Technologia web | BAZA_web (Expo Router web, system projektowy Pod Ręką, Reanimated), nowa grupa tras `app/(mentor)/`. Telefon w przeglądarce: ekran „Otwórz na komputerze albo w aplikacji BAZA” (publiczne klipy/zestawienia/raporty działają też na telefonie). |
| Logowanie web | Kod QR na komputerze → zatwierdzenie w aplikacji BAZA (zalogowany sędzia). Zapasowo login+hasło ZPRP. Sesja w ciasteczku httpOnly 30 dni + CSRF (wzór: `pod_reka` club session). |
| Dostęp | Para (2 sędziów) + jej aktywni mentorzy + admin: pełny. Komisja/menedżerowie mentoringu okręgu: podgląd swoich par okręgowych. Publiczne linki tylko do wybranych klipów, zestawień i raportów. |
| Włączanie panelu | Admin (wszystkie pary, w tym Mentor 2028) + menedżerowie mentoringu okręgu (pary okręgowe swojego okręgu). |
| Mecze | Wszystkie mecze pary z całej historii (sezony jako rozdziały), nowe dokładają się same. Gwiazdka „istotny” ręcznie (z powodem). Zgłoszenie meczu do omówienia (tablica „Do omówienia”, termin). |
| Układ web | Pulpit pary (bento) + oś sezonu z meczami; mecz otwiera **Pokój meczu**. |
| Odtwarzacz | Tryb **Studio** (wideo + zdarzenia ProEl/klipy obok, oś z falą meczu, skróty) i **Kino** (pełny ekran, akcje wysuwają się z krawędzi i chowają). |
| Zestawienia | Klipy łączone w nazwane zestawienia („kontrast” - dwie kolumny przeciwstawne, „podobne”, „wolne”), „Dodaj do zestawienia” z dowolną nazwą, odtwarzanie kolejką. |
| Wątki | Przy meczu i przy klipie; odpowiedzi, @wzmianki, kotwica w sekundzie wideo, status pytanie/rozwiązane. Push (BAZA) + e-mail. Na żywo bez odświeżania. |
| Źródła wideo | YouTube + Vimeo (pełne API) + **własne nagrania** (upload do Cloudflare R2). Facebook/Twitch tylko jako zwykły link zewnętrzny (bez synchronizacji). |
| Klipy | **Wirtualne klipy** zawsze (zakres z oryginału, pętla). **MP4** z własnych nagrań (cięcie ffmpeg na serwerze). YouTube: dawne „NIE (regulamin, blokada IP)” zastąpiła decyzja z 02.11.2026 - film YouTube można na żądanie przegrać na serwer jako kopię 1080p (sekcja 14), wtedy klipy tego filmu dostają MP4. |
| Retencja | Pełne wgrane nagrania 12 mies. od meczu, klipy do ręcznego usunięcia. Publiczny link do klipu z meczu młodzieżowego - ostrzeżenie przed publikacją. |
| Kategorie | Per para + domyślne (5 dzisiejszych) + globalne admina; nazwa, kolor z palety, ikona z biblioteki, opis; „Przywróć domyślne”; klip może mieć kilka kategorii. |
| Uprawnienia klipów | Para i mentorzy tworzą klipy, znaczniki, kategorie, komentarze; edytują/usuwają tylko swoje (autor widoczny). Komisja: podgląd. |
| Arkusze | Wszystkie arkusze delegatów pary (nowa reguła dostępu), arkusze mentorów z wersjami, trendy (sekcje I-X w czasie, priorytety, delegat vs mentor), kluczowe sytuacje z arkusza jako znaczniki na osi wideo. |
| Raporty | Kreator z podglądem A4 na żywo (zakres: mecz/okres/sezon; sekcje do zaznaczenia), PDF + publiczny link. |
| Aplikacja | Pełny panel natywnie; kafel „Mentor” w Więcej (gdy mam parę z włączonym panelem); w szczegółach meczu dotychczasowa ikona (wideo + prośba o ocenę) rozbudowana do huba „Mentor” tego meczu; „Otwórz na komputerze” (kopiuj link / wyślij / QR). |
| Hosting nagrań | Cloudflare R2 tym samym schematem co kopie zapasowe (`BACKUP_S3_*`), z własnym prefiksem i opcjonalnym nadpisaniem `MENTOR_S3_*`. Cięcie i transkodowanie ffmpeg na serwerze. |
| Etapy | Wszystko w jednej rundzie. |

## 2. Model danych (nowe tabele, `app/mentor_panel_tables.py`)

Schemat jak reszta repo: `define_tables(metadata)` + rejestracja w `app/db.py`
(`create_all` + `ALTER ... IF NOT EXISTS` przy starcie). Identyfikatory tekstowe (uuid4 hex).

- `mentor_panels`: `pair_id` PK (FK `mentoring_pairs.id`), `enabled` bool, `enabled_by`, `enabled_at`,
  `rev` BigInteger (licznik zmian - long-poll), `settings_json` JSON, `updated_at`.
- `mentor_match_flags`: PK (`pair_id`, `match_id`), `starred` bool, `star_reason` (≤120), `starred_by`,
  `submitted` bool, `submitted_by`, `submitted_at`, `due_at`, `review_status` (`open|discussed|closed`), `note` (≤500), `updated_at`.
- `mentor_categories`: `id`, `pair_id` (NULL = globalna admina), `key` (np. `dobra`, dla domyślnych), `name` (≤40),
  `color` (token z palety, np. `emerald`), `icon` (nazwa z biblioteki ikon, np. `checkmark-circle`), `description` (≤160),
  `sort`, `archived` bool, `created_by`, `created_at`.
  Domyślne (seed per para przy pierwszym wejściu): dobra „Dobra decyzja” emerald, zla „Zła decyzja” rose,
  dyskusja „Do dyskusji” amber, pytanie „Pytanie do mentora” sky, kluczowa „Kluczowa akcja meczu” pink.
- `mentor_clips`: `id`, `pair_id`, `match_id`, `video_id` (FK `mentor_match_videos.id`), `start_s` float, `end_s` float
  (≤600 s długości), `title` (≤80), `note` (≤1000), `category_ids` JSON[], `source` (`manual|proel|sheet|marker`),
  `source_key` (klucz zdarzenia ProEl / sytuacji arkusza), `match_ms`, `half`, `author_id`, `created_at`, `updated_at`,
  `deleted_at`, `mp4_status` (`none|queued|working|ready|failed`), `mp4_key`, `mp4_size`, `public_token`, `published_at`.
- `mentor_compilations`: `id`, `pair_id`, `name` (≤60), `description` (≤500), `mode` (`contrast|similar|free`),
  `created_by`, `created_at`, `updated_at`, `public_token`, `published_at`.
- `mentor_compilation_items`: PK (`compilation_id`, `clip_id`), `position` int, `column` (`a|b`, dla `contrast`), `note` (≤280), `label` (≤40, od 24.10.2026).
- `mentor_threads`: `id`, `pair_id`, `target_kind` (`match|clip|shot|event|compilation|pair`), `target_id`, `match_id` (gdy dotyczy),
  `title` (≤120), `kind` (`question|note|task`), `status` (`open|resolved`), `created_by`, `created_at`, `updated_at`, `last_comment_at`.
- `mentor_comments`: `id`, `thread_id`, `author_id`, `body` (≤4000), `video_id`, `video_s` (kotwica), `drawing_json`
  (strzałki/kółka na stopklatce, ≤20 kształtów), `mentions` JSON[], `created_at`, `edited_at`, `deleted_at`.
- `mentor_reads`: PK (`pair_id`, `judge_id`), `seen_rev`, `seen_at` (nieprzeczytane w pulpicie).
- `mentor_uploads`: `id`, `pair_id`, `match_id`, `video_id` (po zakończeniu), `uploader_id`, `filename`, `size`,
  `content_type`, `r2_key`, `upload_id` (multipart), `status` (`uploading|processing|ready|failed|expired`; plik grupy także
  `uploaded` i `removed`), `duration_s`, `width`, `height`, `play_key` (H.264 MP4 faststart), `poster_key`, `error`, `created_at`,
  `expires_at` (+12 mies. od meczu); od 07.11.2026 `group_id`, `group_index`, `group_count`, `recorded_at` (nagranie z kilku plików, 4.5).
- `mentor_reports`: `id`, `pair_id`, `title`, `config_json` (zakres + sekcje), `snapshot_json`, `created_by`, `created_at`,
  `public_token`, `published_at`, `pdf_key`.
- `mentor_web_sessions`: jak `pod_reka_club_sessions`: `id`, `judge_id`, `session_hash`, `csrf_hash`, `created_at`,
  `expires_at` (30 dni), `last_seen_at`, `revoked_at`, `user_agent`.
- `mentor_qr_logins`: `code` PK (8 znaków bez dwuznacznych), `poll_hash`, `created_at`, `expires_at` (+3 min),
  `approved_by`, `approved_at`, `consumed_at`.
- `mentor_audit`: `id`, `pair_id`, `actor_id`, `action`, `data` JSON, `created_at`.

Istniejące i zostające: `mentoring_*` (pary, mentorzy), `mentor_match_videos` (+ nowe kolumny:
`kind` `link|upload`, `upload_id`), `mentor_evaluations*`, `delegate_evaluations*`.
Istniejące znaczniki (`markers_json`) zostają dla aplikacji; panel pokazuje znaczniki z zakresem (`end_s`)
jako klipy tylko do odczytu („z aplikacji”), a przycisk „Zrób klip” kopiuje je do `mentor_clips`.

## 3. Uprawnienia (`app/mentor_panel_rules.py`, czyste, z testami)

`role_in_pair(actor, pair, assignments, config) -> "pair" | "mentor" | "admin" | "committee" | None`
- `pair`: `actor.judge_id in pair.judge_ids`.
- `mentor`: aktywny wiersz `mentoring_assignments` (ended_at IS NULL) dla tej pary.
- `admin`: `is_admin(judge_id)`.
- `committee`: menedżer okręgu pary (`mentoring_config.manager_ids` albo odznaka „Komisja sędziowska” tego okręgu wg `may_manage`); nigdy dla par `mentor2028`/`MIĘDZYOKRĘGOWE` (tam tylko admin).

| Akcja | pair | mentor | admin | committee |
|---|---|---|---|---|
| widzieć panel (gdy włączony) | ✓ | ✓ | ✓ (także wyłączony) | ✓ (podgląd) |
| gwiazdka / zgłoszenie meczu | ✓ | ✓ | ✓ | - |
| wideo: dodać link / wgrać | ✓ | ✓ | ✓ | - |
| klip / komentarz / zestawienie: tworzyć | ✓ | ✓ | ✓ | - |
| edytować / usuwać | tylko swoje | tylko swoje | wszystko | - |
| kategorie pary: dodać/zmienić/przywróć domyślne | ✓ | ✓ | ✓ | - |
| publikować link (klip/zestawienie/raport) | ✓ | ✓ | ✓ | - |
| włączyć/wyłączyć panel | - | - | ✓ | ✓ tylko okręgowe swojego okręgu |
| arkusze delegatów pary | ✓ | ✓ | ✓ | ✓ |

## 4. API (prefiks `/mentor-panel`, router `app/mentor_panel.py` + moduły)

Uwierzytelnianie: **albo** nagłówek `Authorization: Bearer <JWT sędziego>` (aplikacja BAZA),
**albo** ciasteczko `baza_mentor_session` + nagłówek `X-CSRF-Token` przy zapisie (web).
Wspólna zależność `mentor_actor` → `{judge_id, display_name, is_admin, province, via: "jwt"|"web"}`.
Błędy: `{detail: {code, message}}` po polsku, kody HTTP 401/403/404/409/422/429.
Każdy zapis podbija `mentor_panels.rev` i zwraca świeży obiekt (klient podmienia bez drugiego zapytania).

### 4.1 Logowanie web
- `POST /auth/qr` → `{code, poll_token, expires_at, approve_url}`; `approve_url` = `https://www.bazapodreka.app/mentor/zaloguj/{code}` (QR na komputerze; telefon z BAZA otwiera deep link `refhandballapp://mentor/login/{code}`, przeglądarka telefonu pokazuje „Otwórz w aplikacji BAZA”).
- `GET /auth/qr/{code}?poll_token=&wait=20` (long-poll) → `{status: "waiting"|"approved"|"expired"}`; przy `approved` ustawia ciasteczka sesji (+ `baza_mentor_csrf` czytelne dla JS) i zwraca `me`.
- `POST /auth/qr/{code}/approve` (JWT sędziego, z aplikacji) → `{ok, device_hint}`.
- `POST /auth/login` `{username, password}` (ZPRP, jak `exam_live._web_login`, z limitem prób) → ustawia sesję.
- `GET /auth/me` → `{judge_id, display_name, is_admin, csrf}`; `POST /auth/logout`.
- `GET /auth/csrf` → odświeża token CSRF.

### 4.2 Pary i włączanie
- `GET /pairs` → `{pairs: PairCard[]}` - pary, do których mam dostęp (jako para / mentor / admin / komisja), z `enabled`, `role`, `unread`, `next_match`, `counts`.
- `PATCH /pairs/{pairId}/panel` `{enabled}` (admin / komisja okręgu) → `PanelState`. Aplikacja: przełącznik na karcie pary w zakładce Mentoring.
- `GET /pairs/{pairId}` → `PairDashboard`:
  ```
  { pair: {id, program, province, judges:[{judge_id, full_name, photo_url}], mentors:[...], created_at},
    role, enabled, rev, me,
    next_match: MatchCard|null, last_match: MatchCard|null,
    to_discuss: MatchCard[] (zgłoszone, open), starred_recent: MatchCard[],
    new_clips: Clip[] (ostatnie 8), open_threads: ThreadSummary[] (ostatnie 8),
    sheets_summary: {delegate:{count, last_points, trend:[{date, points}]}, mentor:{count, last_points}},
    seasons: [{season, label, matches, starred, clips}],
    links: {web: "https://www.bazapodreka.app/mentor/{pairId}", app: "refhandballapp://mentor/{pairId}"} }
  ```

### 4.3 Mecze
- `GET /pairs/{pairId}/matches?season=&starred=&submitted=&q=` → `{matches: MatchCard[], seasons:[...]}`.
  Źródło: `zprp_public_matches` gdzie oba numery sędziów = para (dowolna kolejność) + `province_matches`
  (bieżący sezon, gdy publiczne nie mają) + `zprp_archive_matches` (starsze sezony). Indeksy na `referee_1_id`,`referee_2_id`.
  `MatchCard = {match_id, season, scheduled_at, competition_name, category, round_name, home:{name, logo_url, score}, away:{...},
   halftime, venue_city, match_code, delegate_name, starred, star_reason, submitted, review_status, due_at,
   has_proel, videos:{count, uploads}, clips:{count}, threads:{open, total}, sheets:{delegate: points|null, mentor: points|null},
   stream_url}`
- `GET /pairs/{pairId}/matches/{matchId}` → `MatchRoom`:
  ```
  { match: MatchCard, videos: Video[], clips: Clip[], markers_from_app: Clip[] (tylko odczyt),
    timeline: {available, half_minutes, break_minutes, events: TimelineEvent[], clock?},  // jak /mentor-evaluations/match/{id}/timeline
    sheet_situations: [{source:"delegate"|"mentor", author, category, description, time, match_ms}],
    delegate_sheets: DelegateSheet[], mentor_sheets: MentorSheet[],
    threads: Thread[] (z komentarzami), rev }
  ```
- `PUT /pairs/{pairId}/matches/{matchId}/flag` `{starred?, star_reason?, submitted?, due_at?, review_status?, note?}` → `MatchCard`.
  Zgłoszenie (`submitted=true`) wysyła push + e-mail do mentorów (para zgłasza) albo do pary (mentor zgłasza).

### 4.4 Wideo
- `POST /pairs/{pairId}/matches/{matchId}/videos` `{url}` → `Video` (link YouTube/Vimeo/inne; reużywa `mentor_evaluations` add + link preview + stream start).
  Nagłówek `Idempotency-Key: <uuid>` (28.10.2026; klienci wysyłają jeden na próbę dodania i ten sam przy ponowieniu, 8-80 znaków `[A-Za-z0-9._:-]`, inaczej 422 `BAD_IDEMPOTENCY_KEY`): powtórka zwraca to samo `Video` bez duplikatu (klucz zapisany w `mentor_match_videos.idempotency_key`, unikalny indeks para+mecz+klucz domyka wyścig dwóch równoległych żądań); ten sam klucz z innym adresem = 409 `IDEMPOTENCY_KEY_REUSED`. Bez nagłówka działa jak dotąd (jeden wiersz na adres).
- `PATCH .../videos/{videoId}` `{sync}` → `Video` (kotwice: `match_start_s`, `second_half_s`, ...; jak dziś).
- `DELETE .../videos/{videoId}` (autor albo admin).
- `Video = {id, kind:"link"|"upload", provider:"youtube"|"vimeo"|"upload"|"facebook"|..., url, title, thumbnail_url,
   duration_s, sync, added_by, created_at, playable: bool, play_url? (upload: presigned GET 6 h), poster_url?, upload_status?}`

### 4.5 Wgrywanie nagrań (R2)
- `POST /pairs/{pairId}/matches/{matchId}/uploads` `{filename, size, content_type}` (≤ 20 GB) → `{upload_id, part_size, parts:[{n, url}]}` (presigned multipart; partie po 64 MB; kolejne partie: `POST .../uploads/{id}/parts?from=n`).
- `POST .../uploads/{uploadId}/complete` `{parts:[{n, etag}]}` → `{status:"processing"}`; serwer w tle: ffprobe → transkodowanie do H.264/AAC MP4 faststart (≤1080p, CRF 23, preset veryfast) + plakat JPG → `Video(kind=upload)`.
- `GET .../uploads/{uploadId}` → postęp `{status, progress, error}`; `DELETE` przerywa.
- Kolejka: tabela `mentor_uploads` + pętla w procesie (maks. 1 transkodowanie naraz), ffmpeg w obrazie (dodać do Dockerfile).
- Retencja: zadanie dzienne kasuje oryginał po udanym transkodowaniu i całe nagranie po `expires_at`.

#### Nagranie z kilku plików (07.11.2026)
Mecz nagrany w kilku plikach (kamera dzieli nagranie, np. GoPro `GX010123.MP4`, `GX020123.MP4`) wysyła się jako jedno nagranie;
serwer skleja części bez widocznego szwu. Kod: `app/mentor_upload_groups.py` (trasy, worker), czysta logika z testami:
`app/mentor_upload_group_rules.py`. Prawa jak przy `/uploads` (`action="video"`).
- Kolejność ustala klient (aplikacja i web): czas nagrania z metadanych, bez niego numeracja kamery w nazwie, potem nazwa;
  podgląd miniatur i długości, przeciągnięcie przed wysłaniem. Serwer skleja dokładnie w kolejności tablicy `files`.
- `POST /pairs/{pairId}/matches/{matchId}/upload-groups`
  `{files:[{filename, size, content_type, recorded_at?: ISO|null, duration_s?: number|null}], order_source?: "recorded"|"manual"}`
  → `{group_id, count, order_source, uploads:[{index, upload_id, part_size, total_parts, parts:[{n, url}], expires_at}]}`.
  2-12 plików (`422 UPLOAD_GROUP_COUNT`), każdy jak pojedyncze wgrywanie (błąd z numerem pliku, np. „Plik 2 (a.png): …”),
  razem do 20 GB (`422 UPLOAD_TOO_BIG`). Każdy plik ma własny multipart w R2 (`parts` w tym samym kształcie co start pojedynczego
  pliku). Telefon wysyła pliki PO KOLEI, jeden łączny pasek postępu, każdy plik wznawialny.
- Dla każdego pliku bez zmian działają `POST .../uploads/{uploadId}/parts?from=n` i `POST .../uploads/{uploadId}/complete`:
  - plik nie ostatni → `{status:"waiting_group", group_id, done, count}` (nagrania jeszcze nie ma),
  - ostatni brakujący → JEDNO nagranie (`kind=upload`, `upload_id` = plik o `index` 0, nazwa „<pierwszy plik bez rozszerzenia> (N części)”),
    praca dla kolejki ffmpeg → `{status:"processing", video_id, group_id}`,
  - kolejność domknięć dowolna, powtórka idempotentna (po zamknięciu grupy: `{status, video_id, group_id, error}`).
- `GET .../upload-groups/{groupId}` → `{group_id, status: "uploading"|"processing"|"ready"|"failed"|"removed", progress (0..1, przy
  processing; ready = 1), error, video_id, done, count, files:[{index, upload_id, filename, size, status}]}`. Status pliku:
  `uploading` → `uploaded` (czeka na resztę) → `processing` → `ready` | `failed` | `removed`.
- `DELETE .../upload-groups/{groupId}` (właściciel albo admin) przerywa multiparty w toku, kasuje wysłane pliki, status `removed`;
  nagranie w toku znika jak przy przerwaniu wgrywania. Gotowa grupa → `409 UPLOAD_GROUP_READY` (usuwa się ją jak nagranie).
  `DELETE .../uploads/{uploadId}` pliku grupy przerywa całą grupę. `GET .../uploads/{uploadId}` pliku grupy działa dalej.
- Worker (ta sama kolejka, jedna praca naraz; pracę grupy niesie plik 0): ffprobe każdej części (wymiary po obrocie, fps, kodeki,
  dźwięk, czas), potem wspólny format:
  - wszystkie części H.264 + AAC z tym samym obrazem (wymiary, obrót, fps, profil, poziom, piksele yuv420p) i dźwiękiem,
    do 1080p → concat demuxer + `-c copy` + faststart (bez przekodowania, szybko; tylko obraz i dźwięk, ścieżki danych kamer odpadają),
  - inaczej każda część wyrównana: wysokość min(1080, najwyższa część), szerokość najszerszych proporcji (parzyste wymiary,
    węższa część wpisana z pasami), fps = najczęstszy zaokrąglony fps części (maks. 60, remis - wcześniejsza część), H.264 jak
    zwykłe wgrywanie (CRF 23, veryfast), AAC 48 kHz stereo (cisza, gdy część nie ma dźwięku); potem concat `-c copy`.
  - Postęp z sumy czasów części (wyrównanie 0-95 %, sklejenie do 99 %). Plakat jak dziś.
- Błąd jednej części = cała grupa `failed` z polskim powodem, np. „Część 3 (GX030123.MP4) nie daje się odczytać.”.
- Nagranie ma pole `parts: null | [{index, filename, start_s, duration_s}]` (lista nagrań meczu, pokój): `start_s` w czasie
  gotowego filmu, rosnąco, część 0 od 0; czasy rzeczywiste po sklejeniu. Pojedynczy plik, stare nagrania i sklejanie w toku: `null`.
  Klient rysuje z tego znaczniki części na osi i pasku filmu („Część 2 od 31:12”) i propozycję granicy II połowy w kalibracji.
- Retencja jak dziś: oryginały części żyją do udanego sklejenia (potem dzienne sprzątanie je kasuje), całe nagranie do
  `expires_at`; plik czekający na resztę grupy ponad dobę jest porzucany jak niedokończone wgrywanie. Usunięcie gotowego
  nagrania kasuje też oryginały pozostałych części.
- Schemat (migracje przy starcie, idempotentne): `mentor_uploads.group_id` (indeks), `group_index`, `group_count`, `recorded_at`;
  `mentor_match_videos.parts_json`.

### 4.6 Klipy i kategorie
- `GET /pairs/{pairId}/categories` → `{categories: Category[], palette:[...], icons:[...]}` (seed domyślnych przy pierwszym wywołaniu).
- `POST /pairs/{pairId}/categories` `{name, color, icon, description}`; `PATCH /categories/{id}`; `DELETE` (archiwizuje); `POST /pairs/{pairId}/categories/reset` (przywraca domyślne, własne archiwizuje).
- Każda kategoria w `GET` ma `clips_count` (żywe klipy pary). `PUT /pairs/{pairId}/categories/order` `{ids}` → pozycja = `sort` (klawisz 1-9 w pokoju meczu), globalne pomijane, brakujące na koniec. `POST /categories/{id}/merge` `{into}` → klipy dostają docelową, źródło do archiwum, odpowiedź = payload kategorii + `merged: {from, into, clips: [{id, added}]}`; `POST /categories/{id}/unmerge` `{into, clips}` cofa scalanie co do klipu.
- `POST /pairs/{pairId}/clips` `{match_id, video_id, start_s, end_s, title?, note?, category_ids[], source?, source_key?, match_ms?, half?}` → `Clip`.
- `PATCH /clips/{clipId}`, `DELETE /clips/{clipId}` (autor albo admin; miękkie).
- **Ścieżka zoomu klipu (03.11.2026, addytywnie).** `Clip.zoom_track` = `[{s, cx, cy, zoom}]` albo `null`: `s` to BEZWZGLĘDNA sekunda nagrania (przycięcie klipu nie psuje ścieżki), `cx`/`cy` 0..1 (środek kadru), `zoom` 1..6; punkt z `zoom: 1` = cała klatka. Przyjmowane w `POST /pairs/{p}/clips` i `PATCH /clips/{id}` (prawa jak reszta edycji klipu): w PATCH brak pola = bez zmian, `null` albo `[]` kasuje. Walidacja: najwyżej 2000 punktów, `s` ściśle rosnące (bez porównania z długością filmu), zakresy jak wyżej; błąd 422 `CLIP_ZOOM_INVALID`. Pusta lista normalizuje się do `null`. Zwracane wszędzie, gdzie wraca pełny klip (`clip_shape`: pokój meczu, lista i Biblioteka, klip po zapisie/PATCH, zestawienia, raporty, panel). Cięcie pliku i pobieranie MP4 bez zmian (plik bez zoomu). Kolumna `mentor_clips.zoom_track_json` TEXT (`ADD COLUMN IF NOT EXISTS`); stare klipy `null`.
- `GET /pairs/{pairId}/clips?category=&match_id=&author=&q=&markers=1` → `{clips: Clip[]}` (biblioteka klipów pary). Z `markers=1` (27.10.2026) lista niesie też znaczniki z aplikacji jako klipy (`source=marker`, `read_only`, `author`, `category_ids` po kluczu kategorii) - bez tych, z których już jest klip (także usunięty = nagrobek).
- Klipem jest KAŻDY ręczny znacznik (`marker_is_clip`): REC, z kategorią/komentarzem, oznaczony punkt i zwykły ręczny punkt; punkt dostaje zakres -5 s / +3 s. Nieoznaczony punkt z importu osi ProEla (ma `type`/`source_key`) klipem nie jest.
- `POST /pairs/{pairId}/clips/from-marker` `{video_id, marker_id}` → `Clip` - idempotentnie zamienia znacznik-klip w prawdziwy klip (`source=marker`, `source_key`=id znacznika, komentarz = notatka). Klient woła to przed pierwszą zmianą znacznika (flaga, kategoria, zestawienie, rozmowa).
- `POST /clips/{clipId}/mp4` → `{mp4_status}` (tylko klipy z `kind=upload`; ffmpeg `-ss/-to -c copy`, a gdy precyzja ważna - przekodowanie samego klipu); `GET /clips/{clipId}/mp4` → `{url}` (presigned 1 h, `Content-Disposition: attachment; filename="..."`).
- `Clip = {id, match_id, video_id, start_s, end_s, title, note, category_ids, source, source_key, match_ms, half,
   author:{judge_id, name}, created_at, updated_at, can_edit, mp4_status, public_url|null, thread:{id, open, comments}|null}`

### 4.7 Zestawienia
- `GET /pairs/{pairId}/compilations` → `{compilations:[{id, name, mode, description, items_count, cover_clip, created_by, updated_at, public_url}]}`.
- `POST /pairs/{pairId}/compilations` `{name, mode, description?}`; `PATCH /compilations/{id}`; `DELETE`.
- `PUT /compilations/{id}/items` `{items:[{clip_id, column?, note?, label?}], mode?}` (całość w kolejności) → `Compilation`; `POST /compilations/{id}/items` `{clip_id, column?, note?, label?}` („Dodaj do zestawienia”).
- `GET /compilations/{id}` → `{..., items:[{clip: Clip, column, note, label, position}]}`.
- **Podpowiedzi zestawień dla klipu (12.11.2026, addytywnie).** `GET /pairs/{pairId}/compilations/suggest?match_id=&category_ids=a,b&clip_id=`
  → `{suggestions:[{id, name, items_count, has_clip, can_edit, score, reasons:[{kind:"match", count} | {kind:"category",
  category_id, name, count, total, in_name} | {kind:"recent"}], reason_text}]}` (najwyżej 6; `app/mentor_compilation_suggest.py`).
  Kolejność: zestawienia z tym klipem (`has_clip`), potem z klipami z tego meczu, potem po kategorii (udział, nazwa kategorii
  w nazwie zestawienia), dopełnienie do trzech „Ostatnio używane”. Bez prawa edycji zestawienie wraca tylko, gdy ma już ten klip.
  Przy wycinaniu nowego klipu bez `clip_id`. `DELETE /compilations/{id}/items/{clipId}` zdejmuje jeden klip (przełącznik przy klipie).
- **Playlista (24.10.2026, addytywnie).** Zestawienie = nazwa + opis („co pokazujemy”) + dowolna liczba klipów z różnych meczów; każdy klip ma `label` (podpowiedzi: Dobra decyzja, Zła decyzja, Balans, Dysproporcja, Wzorzec, Do poprawy, albo dowolny tekst ≤40) i `note` (≤280). Nowi klienci tworzą i zapisują `mode: "free"`. Stary `contrast` czytany jako playlista: `label` pusty = z kolumny (`a` → „Wzorzec”, `b` → „Do poprawy”, `rules.legacy_label`); `PUT .../items` z `mode:"free"` albo `PATCH {mode:"free"}` przepisuje go na playlistę (kolejność A1, B1, A2..., `rules.playlist_items`). Publiczny odczyt oddaje też `label`. Klip w `GET /compilations/{id}` ma też `match` (skrót karty: `match_id, season, scheduled_at, match_code, category, competition_name, home, away`, `rules.slim_match`) - klient dzieli playlistę na sekcje meczów (herby, numer, data, wynik). Migracja: `ALTER TABLE mentor_compilation_items ADD COLUMN IF NOT EXISTS label`.

### 4.8 Wątki
- `GET /pairs/{pairId}/threads?target_kind=&target_id=&status=` → `{threads: Thread[]}`.
- `POST /pairs/{pairId}/threads` `{target_kind, target_id, title?, kind, body, video_id?, video_s?, drawing?, mentions?}` → `Thread`.
- `POST /threads/{threadId}/comments` `{body, video_id?, video_s?, drawing?, mentions?}` → `Comment`; `PATCH/DELETE /comments/{id}` (autor).
- `PATCH /threads/{threadId}` `{status?, title?}`.
- Powiadomienia: nowy wątek/komentarz/wzmianka → push (`kind=mentor_panel`, `{pairId, matchId?, clipId?, threadId}`) do pozostałych osób pary i mentorów (preferencja `mentorPanel`), e-mail zbiorczy (Brevo) najwyżej co 30 min na osobę.
- `Thread = {id, target_kind, target_id, match_id, title, kind, status, created_by:{judge_id,name}, created_at, last_comment_at, comments: Comment[]}`;
  `Comment = {id, author:{judge_id,name,role}, body, video_id, video_s, drawing, mentions, created_at, edited_at, can_edit}`.
- Wątki przy klipie (26.10.2026, `target_kind=clip`), wiele na klip, te same funkcje co wątki meczu (follow/mute, wzmianki, `unread`, jeden push na wątek):
  - kotwica ZAWSZE w czasie oryginału (`video_id` klipu + `video_s`). Wejście: `video_s` (web) albo `clip_s` (sekunda od początku klipu, aplikacja/MP4), serwer liczy `video_s = start_s + clip_s`; poza zakresem ±5 s → 422 `ANCHOR_RANGE`;
  - `Thread` klipu ma dodatkowo `clip: {id, match_id, video_id, start_s, end_s, title, source, match_ms, half, category_ids, deleted}` i `anchor: {comment_id, video_id, video_s, clip_s, in_range} | null` (pierwszy komentarz z sekundą); `Comment` w wątku klipu ma `clip_s` i `in_range` (po przycięciu klipu kotwica może wypaść poza zakres);
  - wątek klipu bez tytułu: pierwszy = „Rozmowa”, kolejne = początek treści; stary płaski wątek dostał „Rozmowa” migracją;
  - `Clip.threads = {total, open, comments, unread, last_at, pins:[{thread_id, title, status, video_id, video_s, clip_s, in_range, author:{judge_id, initials}, unread}]}`; `Clip.thread` (pierwszy wątek) zostaje dla starszych buildów;
  - push wątku klipu: `clipId`, `threadId`, `clipS`, `videoS` (sekunda kotwicy: komentarza, a bez niej wątku), link web `/mentor/{pair}/klipy?klip={id}&watek={threadId}`.
- Wątki przy zdarzeniu ProEla (04.11.2026, `target_kind=event`), wiele na zdarzenie, te same funkcje co wątki meczu:
  - `target_id` = `key` zdarzenia z `MatchRoom.timeline.events` (`typ:drużyna:zawodnik:ms`, jak `source_key` klipu ze zdarzenia; unikalny w meczu), w ciele OBOWIĄZKOWO `match_id`; opcjonalnie `event: {type?, label?, half?, score?}` (migawka z osi klienta). Typ, drużyna, zawodnik i chwila zawsze z klucza (`R.event_snapshot`); nieznany typ albo niezgodny `event.type` -> 422 `EVENT_KEY`, brak `match_id` -> 422 `THREAD_TARGET`;
  - kotwica = start akcji: klient wysyła `video_id` + `video_s` = sekunda zdarzenia minus wyprzedzenie (ta sama, od której startuje klip ze zdarzenia); bez tytułu tytuł = początek treści;
  - `Thread` zdarzenia ma dodatkowo `event: {key, type, kind, label, clock, half, team, player, score, match_ms}` (kolumna `mentor_threads.event_json`, migawka z chwili założenia) i `anchor: {comment_id, video_id, video_s} | null`;
  - push: `eventKey`, `videoS`, link web `/mentor/{pair}/mecz/{match}?zakladka=watki&watek={threadId}`. Migracja: `ALTER TABLE mentor_threads ADD COLUMN IF NOT EXISTS event_json TEXT`.

### 4.9 Arkusze
- `GET /pairs/{pairId}/sheets?season=` → `{delegate: DelegateSheet[], mentor: MentorSheet[], trends: {sections:[{key, label, points:[{date, value, source}]}], priorities:[{text, count, last}], delegate_vs_mentor:[{match_id, delegate, mentor}]}}`.
  Nowa reguła: rola w parze (pair/mentor/admin/committee) widzi arkusze delegatów meczów tej pary (`delegate_evaluations.referee_ids` = para).

### 4.10 Zmiany na żywo
- `GET /pairs/{pairId}/changes?since={rev}&wait=25` (long-poll, wspólny zegar jak `zprp_public/live.py`) → `{rev, changed: bool, scopes:["matches","clips","threads","compilations","sheets","videos"], match_ids:[...], viewers:[{judge_id, name, where}]}`.
- `POST /pairs/{pairId}/presence` `{where: "dashboard"|"match:{id}"|"clip:{id}"}` co 30 s (wskaźnik „Mentor ogląda teraz”; w pamięci procesu, TTL 60 s).

### 4.11 Raporty
- `POST /pairs/{pairId}/reports/preview` `{scope:{kind:"match"|"range"|"season", match_id?, from?, to?, season?}, sections:[...], title?}` → `{html}` (A4, ten sam szablon co PDF).
  Sekcje: `summary` (liczby, forma), `matches` (lista), `clips` (miniatury + link/QR do każdego), `compilations`, `threads` (pytania i odpowiedzi), `sheets` (oceny delegatów/mentorów), `trends`, `priorities`, `goals` (notatka mentora).
- `POST /pairs/{pairId}/reports` (ta sama treść) → `{id, pdf_url, public_url?}`; `GET /pairs/{pairId}/reports`.

### 4.12 Publiczne linki (bez logowania)
- Publikacja: `POST /clips/{id}/publish`, `/compilations/{id}/publish`, `/reports/{id}/publish` → `{public_url}`; `DELETE .../publish` wyłącza (nowy token przy ponownej publikacji).
- Odczyt: `GET /mentor-panel/public/{token}` → `{kind:"clip"|"compilation"|"report", ...}` (bez nazwisk zawodników, bez arkuszy; klip: źródło + zakres + kategoria + opis; mecz młodzieżowy - ostrzeżenie przy publikacji, nie blokada).
- Web: `https://www.bazapodreka.app/mentor/k/{token}` (klip), `/mentor/z/{token}` (zestawienie), `/mentor/r/{token}` (raport) - działają też na telefonie.

### 4.13 Szczegóły backendu (wdrożone 21.10.2026, wszystko dodatkowe - kształty z 4.1-4.12 bez zmian)
- Moduły: `app/mentor_panel.py` (pary, pulpit, mecze, flagi, arkusze, zmiany), `_auth`, `_library` (kategorie, klipy, zestawienia, wątki, publiczne), `_media` (wideo, R2, ffmpeg, retencja), `_reports`, `_notify`, `_core`, czyste reguły `_rules` (testy `tests/test_mentor_panel_*.py`).
- Błędy zawsze `{detail: {code, message}}`; 401 `UNAUTHENTICATED` / `SESSION_EXPIRED`, 403 `NO_ACCESS` / `PANEL_DISABLED` / `READ_ONLY` / `NOT_OWNER` / `CSRF` / `NO_TOGGLE`, 404 `PAIR_NOT_FOUND` / `MATCH_NOT_FOUND` / `NOT_FOUND`, 409 `MP4_NOT_READY` / `MP4_LINK_VIDEO` / `QR_USED`, 422 kody walidacji (`CLIP_TOO_LONG`, `CLIP_RANGE`, `CATEGORY_COLOR`...), 429 `RATE_LIMITED`, 503 `STORAGE_OFF`.
- `me` = `{judge_id, display_name, is_admin, province, photo_url, via}` (+ `csrf` w `GET /auth/me`; `null` dla JWT). `POST /auth/qr` zwraca też `app_url` (`refhandballapp://mentor/login/{code}`); `GET /auth/qr/{code}` przy `approved` zwraca `{status, me, csrf}`; `POST /auth/login` → `{me, csrf}`. Token CSRF nie wygasa przy `GET /auth/me` (druga karta działa), wymienia go dopiero `GET /auth/csrf`.
- `PairCard = {id, program, province, judges, mentors, created_at, ended_at, enabled, role, unread, next_match, counts:{matches, clips, open_threads, to_discuss}, links}`; `GET /pairs` zwraca też `me`.
- `PairDashboard` ma dodatkowo `can: {flag, video, create, categories, publish, toggle}` i `compilations` (6 ostatnich, kształt z 4.7). `ThreadSummary` = Thread bez `comments`, z `comments_count` i `last_comment: {author, body (≤160), created_at}`. `MatchRoom` ma też `can`.
- `PanelState = {pair_id, enabled, enabled_by, enabled_at, rev}`. `GET /mentoring/management` - każda para ma `panel_enabled`.
- `Video` ma `can_edit`; dla `kind=upload` `url` = `play_url` (podpisany, 6 h), `thumbnail_url` = `poster_url`. `PATCH .../videos/{id}` przyjmuje też `title`; `sync` jest łączony z dotychczasowym.
- Wgrywanie: start → `{upload_id, part_size, total_parts, parts:[{n, url}] (do 40 naraz), expires_at}`; `complete` → `{status:"processing", video_id}` (nagranie od razu na liście z `upload_status`). R2 musi mieć CORS dla `PUT` z `bazapodreka.app` z `ExposeHeaders: ETag`.
- `Category = {id, key, name, color, icon, description, sort, archived, global, created_by}`; `GET` zwraca też zarchiwizowane (`archived: true`) - stare klipy mają czym się narysować. `POST` z `global: true` tylko admin; `PATCH` z `archived: false` przywraca z archiwum.
- `Clip` z `source=marker` w `markers_from_app` ma `read_only: true` i `category_key` (dawna kategoria znacznika).
- Zestawienie: `Compilation = {id, pair_id, name, mode, description, created_by, created_at, updated_at, public_url, can_edit, items}`; `POST` przyjmuje też `items`. Zmiana pozycji = edycja (tylko autor / admin).
- `Thread` i `Comment` mają `can_edit`; status wątku zmienia każdy z pary/mentorów, tytuł - autor.
- Publikacja → `{public_url, youth_warning: bool, warning: string|null}` (ostrzeżenie dla meczu młodzieżowego). Raport: `POST /reports/{id}/publish` i `DELETE`, `POST /pairs/{id}/reports` przyjmuje `publish: true`; `pdf_url` to podpisany adres R2 (1 h) albo `/mentor-panel/reports/{id}/pdf` (z logowaniem). Publiczny raport ma `pdf_url` = `/mentor-panel/public/{token}/pdf`.
- `GET /changes` → `scopes` z: `matches, clips, threads, compilations, sheets, videos, categories, reports, panel`; `since` większe niż `rev` = `changed: true` ze wszystkimi zakresami.
- `MatchRoom.suggested_streams: Stream[]` (22.10.2026, dodatkowe) - transmisje meczu wykryte dla portalu (`docs/streams.md`): tylko YouTube, pewność `official`/`confirmed`, bez filmów już dodanych do pokoju (porównanie po identyfikatorze filmu YouTube); `Stream = {id, match_id, platform, url, embed_url, video_id, title, thumbnail_url, channel, state, starts_at, duration_s, confidence}`. Web/aplikacja może pokazać je jako „Dodaj nagranie” (dalej zwykłe `POST .../videos` z `url`). Błąd odczytu = pusta lista.
- Push: `data = {type:"mentor_panel", kind:"mentor_panel", pairId, matchId?, clipId?, threadId?}`, przełącznik `mentorPanel`. E-mail zbiorczy z kolejki w pamięci procesu (po restarcie oczekujące listy przepadają, push już poszedł).

### 4.14 Nagrania z YouTube (24.10.2026, dodatkowe, `app/mentor_panel_streams.py`)
- `MatchRoom.suggested_streams` = transmisje meczu z `match_streams` (to samo `match_id`): YouTube, `official`/`confirmed` albo znalezione przez tę parę (także `possible` - pokazywać przygaszone), bez filmów dodanych do pokoju i bez odrzuconych przez parę.
- `MatchRoom.stream_search` = `StreamSearch | null` (null = błąd odczytu): `{allowed, reason, message, left, per_day, searched_at, last_found, channels}`. `reason`: `null` (wolno szukać), `FOUND` (są podpowiedzi), `ROLE` (tylko para i mentorzy), `OFF` (brak `YOUTUBE_API_KEY`), `TOO_EARLY` (przed dniem meczu), `LIMIT` (3 na mecz na dobę na parę), `QUOTA` (wspólna pula dobowa). `message` = gotowe zdanie („Spróbuj jutro albo wklej link."). `channels` = nazwy kanałów do animacji radaru (do 6).
- `POST /pairs/{pair}/matches/{id}/streams/search` → `{streams: Stream[], search: StreamSearch, cached: bool}`. Gdy są podpowiedzi albo poprzednie szukanie (< 6 h) coś znalazło - zwraca je bez YouTube (`cached: true`). Inaczej jedno `search.list` z puli `app/streams` (w dniu meczu przed startem `upcoming`, w trakcie `live`, potem zwykłe filmy od 2 h przed meczem) + `videos.list`, dopasowanie `rules.best_match` (pula meczów ±18 h), zapis do `match_streams` (`source = mentor`). Wynik wspólny dla pary i mentorów, podbija `rev` (zakres `videos`). Odpowiedź (też z `GET` pokoju przez `stream_state`) ma `in_match: [{video_id, url, title, thumbnail_url}]` = filmy YouTube, które mecz już ma (kaseta "Już w meczu"); gdy `streams` puste, a któryś z nich jest już znany (portal albo poprzednie szukanie pary), zwraca `cached: true` bez YouTube - pula nietknięta. Odmowy: 403 `NO_ACCESS`, 409 `STREAM_SEARCH_EARLY`, 429 `STREAM_SEARCH_LIMIT` / `STREAM_SEARCH_QUOTA`, 503 `STREAM_SEARCH_OFF` / `STREAM_SEARCH_FAILED` (próba się liczy - jednostki poszły).
- `POST /pairs/{pair}/matches/{id}/streams/reject` `{video_id}` → `{streams, search}`. Chowa film tylko w tej parze (portal dalej go pokazuje).
- „Dodaj do meczu" = zwykłe `POST .../videos` z `url` podpowiedzi.
- Tabela `mentor_stream_searches` (pair_id + match_id): `day`, `day_count`, `searched_at`, `searched_by`, `last_count`, `found_json`, `rejected_json`.

## 5. Web (BAZA_web, `app/(mentor)/`)
- `/mentor` - lista moich par (karty par, nieprzeczytane, następny mecz) albo logowanie QR.
- `/mentor/zaloguj/{code}` - strona dla telefonu bez aplikacji (otwórz w BAZA / pobierz).
- `/mentor/{pairId}` - **Pulpit**: bento (najbliższy mecz, Do omówienia, Nowe klipy, Otwarte wątki, Forma w arkuszach, Zestawienia) + **oś sezonu** (mecze jako pigułki na osi czasu, gwiazdki, ikony wideo/klipów/wątków, filtry, przełącznik sezonów).
- `/mentor/{pairId}/mecz/{matchId}` - **Pokój meczu**: tryb **Studio** (wideo 16:9 + prawa kolumna: Zdarzenia ProEl / Klipy / Wątki / Arkusze; pod wideo oś czasu z falą meczu, klipami, znacznikami z arkusza; skróty: Spacja, J/K/L, ←/→ 5 s, Shift+←/→ poprzednie/następne zdarzenie, M znacznik, I/O początek/koniec klipu, Enter zapisz klip, F tryb Kino, 1-9 kategoria) i tryb **Kino** (pełny ekran, bilety najbliższych zdarzeń przy krawędzi, pasek akcji wysuwany ruchem myszy, chowa się po 2 s, REC/I/O/M bez wychodzenia).
- `/mentor/{pairId}/klipy` - biblioteka klipów (siatka kafli z kategorią, filtry, zaznaczanie wielu → „Dodaj do zestawienia”).
- `/mentor/{pairId}/zestawienia/{id}` - zestawienie (kontrast: dwie kolumny A/B; odtwarzanie kolejką, przeciąganie kolejności).
- `/mentor/{pairId}/arkusze` - arkusze + trendy. `/mentor/{pairId}/raport` - kreator raportu z podglądem A4. `/mentor/{pairId}/ustawienia` - kategorie (kolor, ikona, przywróć domyślne).
- Odtwarzacz: `PlayerAdapter` (YouTube IFrame API, Vimeo player.js, HTML5 `<video>` dla nagrań) - `load/play/pause/seek/getTime/setRate/onTime/onState`, wirtualny klip = pętla `start..end`.
- Telefon w przeglądarce: ekran „Mentor najlepiej działa na komputerze albo w aplikacji BAZA” (+ otwórz w aplikacji, wyślij link na komputer); publiczne `/mentor/k|z|r/...` w pełni działają.

## 6. Aplikacja BAZA
- Kafel „Mentor” w Więcej (szeroki, gdy `GET /mentor-panel/pairs` zwraca co najmniej jedną włączoną parę).
- Pełny panel natywnie: lista par → pulpit → mecze (oś sezonu pionowo) → pokój meczu (istniejący `MatchVideoPlayer` rozszerzony o klipy, kategorie pary, zestawienia, wątki, arkusze) → biblioteka klipów → zestawienia → ustawienia kategorii.
- Szczegóły meczu: dotychczasowa ikona w nagłówku (wideo + prośba o ocenę) otwiera **hub „Mentor” meczu**: nagrania, prośba o ocenę (jak dziś), gwiazdka/zgłoś do omówienia, klipy i wątki meczu, „Otwórz pokój meczu”, „Otwórz na komputerze”.
- Logowanie QR: skaner (aparat) + deep link `refhandballapp://mentor/login/{code}` → arkusz „Zalogować komputer?” → `POST /auth/qr/{code}/approve`.
- „Otwórz na komputerze”: animowana karta z linkiem (Kopiuj / Wyślij / QR).
- Reguła iOS jednego modala (`docs/claude/modale-ios.md`) obowiązuje.

## 7. Projekt i ruch (wspólne)
- Zasady jak Communio (`Communio/docs/motion.md`): sprężyna osiada raz (`damping 24, stiffness 240, mass .85`), sukces `{13,240,.7}`; animujemy tylko transform/opacity; stan końcowy = stan bazowy; kaskady 45-90 ms, max ~8; reduced-motion; pętle tylko gdy widać.
- Web: system projektowy Pod Ręką (`components/pod-reka/ds`), ciemny motyw domyślny, tryb lekki na dotyku. Wektorowe ilustracje pustych stanów (np. pusta oś = tablica z gwizdkiem).
- Kolory kategorii z palety tokenów (bez hexów w ekranach).

## 5. Dopiski 24.10.2026: act_as, powiadomienia, kropki

- `?act_as=<judge_id mentora>` na trasach panelu: tylko administrator i tylko mentor tej pary (inaczej 403 `ACT_AS_FORBIDDEN` / `ACT_AS_NOT_MENTOR`). Wpisy mają autora = mentor oraz `acted_by` + `acted_by_name` (null gdy brak); ślad w `mentor_audit.acted_by`.
- Push `kind=mentor_panel`: `pairId, matchId, threadId, messageId, sheetId, target (sheet|thread|message), tag, notificationTag, notificationColor=#FF7A59` (+ `notificationSilent/Priority` przy cichej aktualizacji, `notificationImage` herb gospodarza). Tag: `mentor-thread-<threadId>`, `mentor-sheet-<matchId>`.
- Wątek: `my_follow` (`auto|follow|mute`), `unread`; `PUT /threads/{id}/follow {mode}`; `POST /threads/{id}/seen`.
- Kropki: `unread_threads`, `new_sheets` na liście par i w pulpicie; `unseen: {threads, sheet}` na karcie meczu (oś i pokój); `POST /pairs/{id}/matches/{mid}/sheet/seen`.

## 8. Handball Bastion (etap 1, 27.10.2026, za flagą `BASTION_ENABLED`)

Specyfikacja: handoff Bastion; wyniki bramki: `docs/bastion-integration.md`. Kod: `app/mentor_bastion*.py`.
`BASTION_ENABLED=false` (domyślnie) wyłącza wszystko: trasy niżej odpowiadają 404 `BASTION_DISABLED` (poza `GET /bastion/status`),
link do portalu jest zwykłym linkiem (`provider:"video"`), YouTube/Vimeo/uploady działają jak dotąd.

### 8.1 Zasady
- Trzy różne rzeczy: sesja BAZY, sesja Bastionu (tylko w connectorze), czasowy adres Bunny (tylko w odpowiedzi `playback`, `Cache-Control: no-store`, nigdy w bazie ani logach).
- Zarządzanie połączeniami używa PRAWDZIWEGO aktora (`base_actor`); `?act_as=` jest ignorowane (zapisywane tylko jako `acted_as_judge_id` próby). Połączenie domyślne tworzy/odnawia/rozłącza tylko prawdziwy admin (inaczej 403 `BASTION_CONNECTION_FORBIDDEN`).
- Dostęp do pokoju w `playback` sprawdzają zwykłe reguły Mentora (także `act_as`), ale połączenie wybiera prawdziwy użytkownik: domyślne, potem jego własne. Osobista sesja nigdy nie jest pożyczana.
- Błędy Bastionu nigdy nie są 401 (nie wylogowują): 409 `BASTION_AUTH_REQUIRED`, 403 `BASTION_RESOURCE_FORBIDDEN`, 503 `BASTION_UNAVAILABLE`, 429 `BASTION_RATE_LIMITED`. Awaria sieci lub portalu nie zmienia stanu sesji.
- `expires_at` połączenia = zawsze `null` (TTL sesji Bastionu nieznany).
- Odpowiedzi tras `/bastion/*` i `playback`: `Cache-Control: no-store`.

### 8.2 Wideo
`POST .../videos {url}` dla adresu `https://portal.handball-bastion.pl/game?bunny_item_id=N` (dokładny host, bez userinfo i portu) daje `Video` z `provider:"bastion"`, `url` kanonicznym (bez `at`), `external_id:"N"`, `playable:true`, bez `play_url`. Bez pobierania podglądu. Ten sam film = jeden wiersz. Pole `external_id` jest null u innych źródeł.

### 8.3 API
`ConnectionState = {enabled, status:"unconfigured|checking|ready|reauth_required|unavailable|revoked", last_known_status?, can_reconnect, account_label|null, last_validated_at|null, expires_at:null, last_error_code|null, generation}`

- `GET /bastion/status` -> `{enabled, service:"ok|unavailable|unconfigured|disabled", default: ConnectionState|null, personal: ConnectionState|null, effective_scope:"default|personal"|null, last_validated_at, expires_at:null, is_admin}`. `effective_scope` to podpowiedź, nie gwarancja dostępu do meczu. Przy awarii connectora `status:"unavailable"` + `last_known_status`.
- `POST /bastion/default/check` (admin), `POST /bastion/personal/check` -> `{checked:bool, connection: ConnectionState}` (`checked` tylko gdy ustawiono `BASTION_PROBE_BUNNY_ITEM_ID` i odczyt się udał).
- `POST /bastion/login-attempts {scope:"default|personal", return_context?:{pair_id,match_id,video_id,clip_id,video_s,start_s,end_s}, probe_bunny_item_id?}` -> `{id, scope, status, expires_at, error, return_context, ticket, ticket_ttl_s, ws_url, resumed}`. `ticket` jednorazowy (60 s), idzie w 1. wiadomości WSS `{"type":"auth","ticket":...}`, nie w URL. `return_context` przyjmuje tylko identyfikatory i liczby (nigdy URL). 409 `BASTION_LOGIN_BUSY`, gdy trwa próba innej osoby.
- `GET /bastion/login-attempts/{id}` -> `{id, scope, status:"creating|waiting_for_user|verifying|succeeded|failed|cancelled|expired", expires_at, error, return_context, connection?, service?}`. Sukces (`succeeded`, z `connection`) wyłącznie ze statusu connectora; zamknięcie okna to nie sukces. Cudza próba osobista (także dla admina) = 404 `BASTION_ATTEMPT_NOT_FOUND`.
- `POST /bastion/login-attempts/{id}/ticket` -> `{id, ticket, ticket_ttl_s, ws_url}` (odświeżenie karty); `POST .../cancel` -> stan próby.
- `DELETE /bastion/default` (admin), `DELETE /bastion/personal` -> `{ok:true, status:"revoked", scope}`. Zaimportowane klipy zostają; aktywne zadania klipów przechodzą w `waiting_for_auth`.
- `POST /pairs/{p}/matches/{m}/videos/{v}/playback` (no-store) -> `{provider:"bastion", mode:"bunny_embed", embed_url, expires_at|null, connection_scope:"default|personal", capabilities:{seek:true, rate:false, mute:false}, duration_s|null, video_state, bunny_item_id}`.
  Kolejność: domyślne, potem osobiste (odmowa 403 na domyślnym też próbuje własne konto). Błędy mają kopertę `{error, code, message, connections:{scope:"auth_required|forbidden|..."}, can_connect_personal, can_renew_default}`:
  409 `BASTION_AUTH_REQUIRED` ("Połączenie domyślne jest niedostępne. Możesz użyć własnego konta."), 403 `BASTION_RESOURCE_FORBIDDEN` ("To konto nie ma dostępu do tego nagrania."), 503 `BASTION_UNAVAILABLE` ("Bastion chwilowo nie odpowiada. Spróbuj ponownie za chwilę."), 429 `BASTION_RATE_LIMITED`, 422 `VIDEO_NOT_BASTION`, 404 `VIDEO_NOT_FOUND`, 403 `NO_ACCESS`.

### 8.4 Dane (`app/mentor_bastion_tables.py`)
`mentor_bastion_connections` (unikalny `connection_key` = `default` albo `personal-<judge_id>`, CHECK scope/owner), `mentor_bastion_login_attempts`, `mentor_bastion_clip_jobs` (unikalne `clip_id`+`clip_revision`, stany z `mentor_bastion_rules.JOB_STATES`, lease, przypięcie do `connection_id` i `external_identity_id`), `mentor_clip_assets` (`origin_provider`, `source_start_s`/`source_end_s` osobno; `mentor_clips.source` bez zmian), kolumna `mentor_match_videos.external_id`. Eksport do Bastionu (etap 4): całe sekundy zaokrąglone na zewnątrz, 2-300 s (`bastion_clip_range`). Worker kolejki MP4: 8.5-8.7.

### 8.5 Podgląd linku (bilet meczu, 27.10.2026)
`POST /pairs/{p}/matches/{m}/bastion/resolve {url}` -> `{bunny_item_id, match_summary|null, same_match: true|false|null, access: "ok|auth_required|forbidden|rate_limited|unavailable", connection_scope, video_state}`.
Bez embedu i bez zapisu (connector `/playback?include_embed=false`). `match_summary = {home, away, date, competition, code, zprp_match_id, zprp_season_id, zprp_competition_id}` (tylko pola, które game-context ma; ksztalt klucza `match` nie jest publiczna umowa, connector zwraca tez nazwy pol `match_keys` do sprawdzenia na zywo). `same_match`: najpierw ID ZPRP meczu, potem para drużyn (obie kolejności), potem kod; `null` = brak danych (np. konto bez dostępu: wtedy `match_summary: null`, `access` mówi dlaczego, a nagranie można dodać dalej). 422 `BAD_BASTION_URL`, 404 `BASTION_DISABLED`.

### 8.6 Klipy MP4 z nagrań Bastion (etap 4, za `BASTION_ENABLED`)
**MP4 nie powstaje samo.** Przy zapisie klipu z nagrania Bastion użytkownik wybiera: "zapisz też jako MP4" albo "tylko znaczniki czasu" (klip wirtualny: gra z pełnego meczu, bez cięcia w Bastionie). `source` klipu bez zmian (pochodzenie sytuacji).
- `POST /pairs/{p}/clips` i `PATCH /clips/{id}` przyjmują `mp4: true|false` (domyślnie false). `true` zakłada zadanie w tej samej operacji. Odpowiedź ma dodatkowo `mp4_offer` (dla dialogu, tylko nagrania Bastion przy włączonej integracji): `{estimated_s: 90, min_s: 2, max_s: 300, eligible, reason|null, connection: {ok, scope: default|personal|null, account_label|null}}`. Zakres do Bastionu: całe sekundy zaokrąglone na zewnątrz (początek w dół, koniec w górę); poza 2-300 s MP4 niedostępne (`eligible:false`), klip wirtualny działa.
- `POST /pairs/{p}/clips/{c}/mp4 {action: "order"|"cancel"}` (domyślnie `order`; autor/admin): `order` = zamówienie później, idempotentne po rewizji (`{mp4_status, media, mp4_offer}`; 404 `BASTION_DISABLED`, 422 `CLIP_RANGE`, 409 `MP4_LINK_VIDEO`); `cancel` = anuluje zadanie, jeśli nic nie poszło do Bastionu albo leży w błędzie (`{cancelled, mp4_status, media}`), po wysłaniu 409 `MP4_CANCEL_TOO_LATE`. Stare `POST /clips/{id}/mp4` dla klipu Bastion robi to samo co `order`.
- Zmiana zakresu (`PATCH start_s/end_s`) podbija `mentor_clips.media_rev`. Klip, który miał MP4 (zadanie albo plik), dostaje nowe zadanie nowej rewizji; klip wirtualny zostaje wirtualny. Zadania starszych rewizji są anulowane, spóźniony wynik nie nadpisuje nowej rewizji (kontrola przy zapisie), stary plik zostaje do sukcesu nowego (potem jest kasowany), nigdy nie jest oznaczany jako plik nowego zakresu. Usunięcie klipu anuluje zadania i kasuje pliki; worker nie przywraca usuniętego klipu.
- `Clip.media` (null dla nagrań spoza Bastionu = zakres oryginału jak dotąd): `{kind: "virtual"|"mp4", mode: "asset"|"source_range"|"waiting", status, stage: saved|bastion_cutting|storing|ready|waiting_for_auth|failed|null, message (PL, §11.6), revision, video_id, range:{start_s,end_s}, eligible, can_order_mp4, can_resume, can_cancel, file_offset_s, asset: {id,revision,duration_s,width,height,size,has_poster,source_start_s,source_end_s}|null, job: {state, attempts, error_code, next_attempt_at, updated_at, sent_range}|null}`. `status`: `ready`, etap zadania, `virtual`, `not_exported` (poza 2-300 s) albo `waiting_for_source`. `needs_reconciliation` = stage `failed` + `job.error_code NEEDS_RECONCILIATION` (nie wiadomo, czy Bastion przyjął klip; zero automatycznych ponowień). Stary `mp4_status` jest wyprowadzany z `media` (`ready|working|failed|none`). Zmiany stanu podbijają `rev` (zakres `clips` w `GET /changes`).
- **Resolver odtwarzania** (`mentor_bastion_rules.resolve_clip_playback`, jeden dla pokoju, biblioteki, kina, kolejek, zestawień i publicznego klipu): gotowy plik BIEŻĄCEJ rewizji -> `mode:"asset"` (plik BAZY gra 0..`asset.duration_s`); w przygotowaniu, wirtualny albo po błędzie -> `mode:"source_range"` (zakres oryginału `range` + `status`); brak źródła -> `mode:"waiting"`. Kotwice wątków zostają w czasie oryginału; `clip_s` = `video_s - clip.start_s` (liczone przy odczycie). Czas w pliku: `file_s = video_s - asset.source_start_s` (= `clip_s + file_offset_s`, bo cięcie Bastionu zaczyna od całej sekundy w dół), przycinany do 0..duration (`file_time`).
- `GET /clips/{id}/playback` (no-store): resolver + podpisane adresy gotowego pliku `{play_url, poster_url, download_url (attachment, nazwa pliku z numeru meczu i tytułu), play_expires_in, download_expires_in}`; R2 obsługuje Range. Działa po odłączeniu Bastionu i przy wyłączonej fladze. `GET /clips/{id}/media` = sam blok `media`. `GET /clips/{id}/mp4` (istniejące) daje adres pobrania gotowego MP4. Publiczny klip z Bastionu: `media` z `play_url` gotowego pliku (bez adresu portalu, embedu i sesji).
- `POST /clips/{id}/media/resume` ("Wznów"; 404 `BASTION_DISABLED`): `waiting_for_auth`, `failed`, `retryable_failed`, `needs_reconciliation` wracają do kolejki. Zadanie ze zdalnym id wraca TYLKO na to samo połączenie i konto zewnętrzne (409 `BASTION_WRONG_ACCOUNT`, 409 `BASTION_AUTH_REQUIRED`; cudze konto osobiste 403 `BASTION_CONNECTION_FORBIDDEN`). Niepewny wynik wznawiany ręcznie dostaje nowy odcisk (może powstać drugi, prywatny klip w Bastionie). Po odnowieniu sesji tego samego konta zadania `waiting_for_auth` wracają same.

### 8.7 Worker i connector
- Stan i dzierżawa w bazie (`lease_until`, `worker_id`, UPDATE z warunkiem wolnej dzierżawy), `run_bastion_worker` startuje w `main.py` tylko przy `BASTION_ENABLED` (2 pętle; restart wznawia od zapisanego kroku; zdalne id raz zapisane nie wraca do cięcia). Backoff błędów 15 s .. 15 min z jitterem +-25% (maks. 8 prób), pytania o gotowość co 10-45 s (maks. 40). Pobranie: osobny klient bez ciasteczek, host z `BASTION_DOWNLOAD_HOST_SUFFIXES`, limit `BASTION_MAX_DOWNLOAD_MB` (400), ffprobe zgodny z zakresem (+-2 s), miniatura, upload do `MENTOR_S3_*` (fallback `BACKUP_S3_*`) pod `<prefiks>/<para>/clips/<klip>/r<rewizja>.mp4|jpg`, `ready` po uploadzie i metadanych. Błąd R2 = ponowienie pobrania i zapisu bez nowego zlecenia.
- `GET /bastion/jobs?limit=30` (tylko prawdziwy admin, no-store): `{jobs:[{id, clip_id, pair_id, match_id, state, attempts, range:{start_s,end_s}, error_code, updated_at, revision, can_resume}], counts:{state:n}}` - taśmociąg kolejki w pulsie połączenia (web); „Wznów” = `POST /clips/{id}/media/resume`. Bez anulowanych.
- Connector: `POST /clips {scope, judge_id, bunny_item_id, start_s, end_s, fingerprint, correlation}` (idempotentne po odcisku; ONLY_ME, NORMAL, PLAY_ON, treść "BAZA Mentor <korelacja>"; 200 / 202 needs_reconciliation / 422), `GET /clips/{remote_id}` (`ready`), `POST /clips/{remote_id}/download-url` (podpisany adres po walidacji hostów; plik pobiera BAZA bez ciasteczek). `/playback` zwraca też `match` (podsumowanie meczu).

### 8.7a Trzymanie sesji i logowanie z telefonu (05.11.2026, decyzje właściciela)
- **Wniosek z 3-5.11:** połączenie domyślne zalogowane 3.11 było rozłączone 5.11, mimo że ciasteczko portalu ma termin +7 dni. Sesja Bastionu gaśnie po stronie portalu wcześniej (najpewniej bez ruchu). Dlatego sesja jest teraz podtrzymywana i odnawiana sama.
- **Podtrzymanie** (`app/mentor_bastion_watch.py`, start w `main.py` za `BASTION_ENABLED`): co `BASTION_KEEPALIVE_SECONDS` (domyślnie 10800; 0 wyłącza; pierwszy przebieg 10 min po starcie) odczyt game-context bez embedu dla każdego połączenia `ready` i `reauth_required`, potem `sync_connection(fresh)`. Connector przy każdym odczycie zapisuje odświeżone ciasteczka. Awaria connectora przerywa przebieg i niczego nie zmienia.
- **Cicha odnowa** (connector, `BASTION_AUTO_RENEW`, domyślnie włączona; przerwa po porażce `BASTION_RENEW_COOLDOWN_SECONDS`=1800): logowanie przez okno connectora zapisuje obok stanu portalu OSOBNY zaszyfrowany stan Discorda (`<klucz>.discord.enc`, AAD `<klucz>:discord`, tylko cookie i localStorage originu discord.com). Gdy odczyt dostaje 401, connector raz próbuje: portal -> „Zaloguj przez Discord” -> (zgoda zapamiętana, ewentualnie „Autoryzuj”) -> weryfikacja game-context -> nowa generacja. Inne konto niż zapisane = porażka (nigdy podmiana). Rozłączenie kasuje oba pliki. Status connectora: `auto_renew`, `renewed_at`, `renew_count`, `auth_lost_at`.
- **Push o rozłączeniu**: przejście `ready -> reauth_required` (z dowolnego odczytu) wysyła jeden push: osobiste - właścicielowi, domyślne - adminom (`admin_settings.allowed_admins`). Dane: `type=mentor_panel`, `target=bastion`, `tag=mentor-bastion-<klucz>`; aplikacja otwiera okno połączeń. W aplikacji dodatkowo pasek „Bastion się rozłączył · Połącz” u dołu panelu.
- **Logowanie w oknie aplikacji** (BAZA, moduł `modules/webview-cookies`): `GET /bastion/app-login` -> `{portal_url, cookie_host, is_admin}`. Aplikacja otwiera prawdziwą stronę portalu w WebView, a gdy okno stoi na portalu, przekazuje ciasteczka TEGO hosta: `POST /bastion/import {scope, cookies[]}` (domyślne tylko admin). Connector zapisuje je dopiero po udanym game-context (`POST /connections/import`); 409 `BASTION_AUTH_REQUIRED` = jeszcze niezalogowano (aplikacja czeka dalej). Sesji Discorda telefon NIE przekazuje, więc konto połączone z telefonu jest podtrzymywane, ale cicha odnowa działa dla logowań przez okno connectora (web).

### 8.8 Zapis klipu i pytanie o MP4 (web i aplikacja jednakowo, 27.10.2026)
- Nowy klip z nagrania Bastion zapisuje się ZAWSZE od razu jako znaczniki czasu (`mp4:false`); dopiero potem klient pokazuje dialog „Jak zapisać ten klip?” z `mp4_offer` z odpowiedzi zapisu (prawda serwera, bez lokalnych szacunków). Dotyczy każdej ścieżki zapisu (arkusz klipu, gest na osi, I/O, REC). Edycja istniejącego klipu nie pyta.
- „Zapisz też jako MP4” = `POST .../clips/{id}/mp4 {action:"order"}`. Zamknięcie dialogu (Esc, tło, Wstecz) = same znaczniki, klip już istnieje; zamknięcie nie jest zapamiętanym wyborem. Błąd zamówienia pokazuje karta klipu („Ciemnia”), nie toast.
- `eligible` w `mp4_offer` dotyczy zakresu 2-300 s. Brak połączenia konta NIE blokuje zamówienia: zadanie czeka (`waiting_for_auth`) i rusza samo po połączeniu konta. Dialog mówi to wprost; gdy serwer nie poda stanu połączenia, klient niczego o koncie nie twierdzi.
- Klienty zapominają dane poprzedniej osoby (status, adresy `play_url`/`download_url`, stany MP4) przy wylogowaniu i przy zmianie `act_as`.

### 8.9 Usuwanie nagrania i kosz (28.10.2026)
- `GET /pairs/{p}/matches/{m}/videos/{v}/delete-impact` -> `{video_id, virtual_clips, kept_clips, threads, comments, orphan_clips, orphans_permanent, restorable, retention_days:30}` (bez zapisu; arkusz "Usunąć nagranie?"). `orphan_clips` (28.10, poprawka) = klipy tego nagrania bez gotowego pliku MP4 (po usunięciu nie mają czego odtworzyć); `orphans_permanent: true` gdy to wgrane nagranie (`restorable:false`) - klipy zostaną na zawsze bez źródła, arkusz ostrzega wprost. Uwaga: od 28.10 klipy NIGDY nie znikają razem z nagraniem, więc `virtual_clips` jest zawsze 0, a całość klipów liczy `kept_clips`. `virtual_clips` = klipy bez gotowego MP4 (znikają), `kept_clips` = klipy z gotowym plikiem (`mentor_clip_assets` ready; zostają w Bibliotece jako samodzielne), `comments` = komentarze zakotwiczone w nagraniu lub w wątkach znikających klipów, `threads` = wątki, które przez to opustoszały.
- `DELETE .../videos/{v}` -> `{ok, trashed:true, virtual_clips, kept_clips, threads, comments, orphan_clips, expires_at}`. Link (YouTube/Vimeo/Bastion/inny) idzie do kosza na 30 dni: wiersz dostaje `deleted_at`, `deleted_by`, `trash_json` (id klipów, komentarzy i migawki wątków do przywrócenia). Wgrane nagranie (`kind=upload`) kasuje się od razu: `{ok, trashed:false, orphan_clips, kept_clips}`, bez Przywróć (`restorable:false`). Przeniesienie do kosza, przywrócenie i "Usuń na zawsze" to JEDNA transakcja każde, z warunkiem na `deleted_at` (równoległe usunięcie/przywrócenie/sprzątanie nie zrobi niczego dwa razy: drugie usunięcie 404 `VIDEO_NOT_FOUND`, drugie przywrócenie/trwałe 409 `VIDEO_NOT_IN_TRASH`).
- `POST .../videos/{v}/restore` -> `{ok, clips, comments, threads, video}`; 409 `VIDEO_NOT_IN_TRASH`, gdy nagranie nie leży w koszu (też po 30 dniach). Dodanie tego samego adresu przez `POST .../videos` też przywraca nagranie z kosza.
- Prawa: ten, kto może dodać nagranie (akcja `video`: para, mentor, admin), może je usunąć i przywrócić. Komisja: 403 `READ_ONLY`. Błędy w kopercie `{"error": ...}`, nigdy 401.
- `MatchRoom.trashed_videos: TrashedVideo[]` = `{id, provider, kind, url, title, thumbnail_url, duration_s, deleted_at, deleted_by, expires_at, virtual_clips, kept_clips, threads, comments}`. `videos[]` nie zawiera nagrań z kosza; `Video.can_delete` = prawo do usunięcia. Klipy z MP4 po usuniętym nagraniu nie wchodzą do `clips[]` pokoju, są w Bibliotece.
- Sprzątanie: dzienna retencja (`retention_once`, liczba `trash`) po 30 dniach zamyka kosz: wiersz znika, a gdy trzyma klipy z MP4, zostaje ukrytym nagrobkiem (`trash_json:{"purged":true}`).
- `DELETE .../videos/{v}/permanent` ("Usuń na zawsze", z kosza) -> `{ok, purged:true, tombstone, virtual_clips, kept_clips, threads, comments}` (liczby z migawki kosza). Te same prawa co usuwanie (akcja `video`), robi to samo co sprzątanie po 30 dniach (`purge_row`): wiersz znika, a gdy trzyma klipy z MP4 - ukryty nagrobek (`tombstone:true`). Przy trwałym usunięciu i sprzątaniu znikają też (na twardo) komentarze schowane razem z nagraniem oraz miękko usunięte komentarze zakotwiczone w nim. Klipy z MP4 zostają w Bibliotece. 409 `VIDEO_NOT_IN_TRASH`, gdy pozycji nie ma w koszu. Bez cofania.
- Walidacja adresu: `discord.com`/`discordapp.com`/`discord.gg` = 422 `VIDEO_URL` "To link do rozmowy na Discordzie, nie nagranie. Wklej link z portalu Bastion (portal.handball-bastion.pl/game?bunny_item_id=...)".

### 8.10 Szukaj w Bastionie („Archiwista”) i nagrania sezonu (28.10.2026)
Kod: `app/mentor_bastion_search.py` (testy `tests/test_mentor_bastion_search.py`). Meczotekę czyta wyłącznie sesja connectora (`GET /games/search`), połączenie jak przy `playback`: domyślne, potem własne prawdziwego użytkownika (`act_as` nie pożycza sesji). Niczego nie dodajemy sami: zapis to zwykłe `POST .../videos {url}` z `url` kasety.
- `POST /pairs/{p}/matches/{m}/bastion/search {q?}` (uprawnienie `video`, no-store) -> `{games: Game[], best: bunny_item_id|null, queries: string[], connection_scope, match: SlimMatch}`.
  `Game = {bunny_item_id, url (portal.handball-bastion.pl/game?bunny_item_id=N), title, home, away, date, competition, code, score, video_state, video_coverage, duration_s, confidence: 0..100, sure, signals: {code: true|"case"|false|null, teams: "both|one|none"|null, date: "same|near|far"|null}, added}`.
  Bez `q`: zapytania po kolei kod meczu, rdzeń gospodarza, rdzeń gościa (maks. 3, koniec po pewnym trafieniu); z `q`: tylko ten tekst (do 80 znaków). Do 12 kaset, od najpewniejszej. `added` = to nagranie jest już w pokoju. `best` = pierwsza niedodana z pewnością >= 60 ORAZ kodem zgodnym co do litery (`signals.code === true`; bez kodu meczu albo przy samej zgodności bez wielkości liter nikt nie jest „najlepszy”, wybiera człowiek).
  Odpowiedź (28.10): `Game.signals` ma też `category`, `Game.thumbnail_url` i `duration_s` (miniatura i długość, null gdy brak; patrz 8.11), a `Game.referees` = `[{name, judge_id, position}]` (gdy Meczoteka je poda). Wyniki Meczoteki są pamiętane na serwerze ~10 min (na użytkownika i zapytanie), prawdziwe zapytania do connectora mają limit 120 na 5 min na użytkownika (ponad: 429 `BASTION_RATE_LIMITED`); gdy pierwsza strona nie ma żadnej kasety, a portal zgłasza `has_more`, serwer czyta też drugą.
  Pewność (serwer): kod co do litery +40 (pisownia ZPRP, "JmK" != "JMK"), zgodny tylko bez wielkości liter +15 (`"case"`, wskazówka), różny -15; drużyny (bez form prawnych KS/MKS/SPR..., bez polskich znaków, kolejność obojętna) obie +40, jedna +15, żadna -10; dzień meczu (Bastion: "YYYY-MM-DD HH:MM:SS" czasu polskiego) ten sam +20, sąsiedni +10, dalszy -25; kategoria rozgrywek (U18/U16/juniorzy/młodzik/kadet, kobiety) to osobny sygnał `category` = `same|diff|null` - inna kategoria -25 i nigdy `sure` (juniorzy bez numeru pasują do każdego U..). `sure` (pieczątka, zaznaczenie) = kod co do litery + obie drużyny + ten sam dzień, wtedy 100.
  Błędy (nigdy 401, koperta jak `playback`: `connections`, `can_connect_personal`, `can_renew_default`): 404 `BASTION_DISABLED` („Szukanie w Bastionie jest wyłączone na serwerze. YouTube i wklejony link działają dalej.”), 503 `BASTION_UNAVAILABLE` (też: integracja bez connectora), 409 `BASTION_AUTH_REQUIRED` („Bastion nie jest połączony. Połącz konto w Ustawieniach Mentora...”), 403 `BASTION_RESOURCE_FORBIDDEN`, 429 `BASTION_RATE_LIMITED`, 422 `BAD_QUERY`.
- `POST /pairs/{p}/videos/season-proposals {season?, match_ids?, bastion?: true}` (uprawnienie `video`, no-store) -> `{items: [{match: SlimMatch, proposals: Proposal[]}], scanned, proposals, limit: 40, youtube: {state, message}, bastion: {state: "ok|disabled|unconfigured|auth_required|forbidden|unavailable|rate_limited", message|null, scope, partial?}}`.
  Mecze: z sezonu (pusty = wszystkie), bez nagrania, dzień meczu dziś albo wcześniej, najnowsze najpierw, najwyżej 40. `Proposal = {source: "youtube"|"bastion", key, url, title, confidence, sure, stream?: Stream, game?: Game}`.
  YouTube = tylko transmisje przypisane już przez portal (`match_streams`, official/confirmed albo znalezione przez parę, bez „Nie ten”), zero jednostek dobowej puli; do 2 na mecz, `sure` dla official/confirmed. Bastion = najlepsza kaseta >= 55 z kodem zgodnym co do litery (kod, potem gospodarz; 3 mecze naraz). Łączny czas przebiegu `SEASON_DEADLINE_S` = 100 s (po nim reszty meczów nie szukamy: `bastion.deadline:true`, `partial:true`, `skipped`); odpowiedź 429 portalu jest ponawiana raz po 3 s. Pierwszy twardy werdykt Bastionu kończy przebieg i trafia do `bastion.state/message` (`partial: true`, gdy część już znaleziono); YouTube działa dalej. Klient zaznacza `sure`, użytkownik zatwierdza („Dodaj wybrane” = kolejne `POST .../videos`).

### 8.11 Trybuna (28.10.2026, za flagą `BASTION_ENABLED` tylko tam, gdzie wymaga Meczoteki)

Kod: `app/mentor_trybuna.py` (mecz, bilet, półki, oznaczenia, głosy), `app/mentor_trybuna_feed.py` (szukanie, obserwowani, kanał, kalendarz, kolejka, karta sędziego, dzienny push), `app/mentor_trybuna_rules.py` (reguły), `app/mentor_trybuna_tables.py` (schemat). Testy: `tests/test_mentor_trybuna.py`. Decyzje: pamięć `trybuna-decyzje`.

**Zasady.**
- Mecz z Trybuny = cudzy mecz oglądany przez PARĘ (widzi go para + jej mentorzy, te same reguły dostępu co mecze pary; dodawanie i zdejmowanie to akcja `video`, półki i oznaczenia to `create`, komisja tylko ogląda). Nie ma oceny meczu (ani mentora, ani pary).
- Jeden model, nie drugi system: `match_id` ma przedrostek `tr_` (np. `tr_3f2a...`), a CAŁY pokój (nagrania, odtwarzanie, REC i znaczniki, klipy, wątki, zdarzenia ProEla, synchronizacja, Biblioteka, Zestawienia, MP4 „Ciemnia", kosz nagrań, szukanie w Bastionie) działa na tych samych trasach `/pairs/{p}/matches/{matchId}/...` i `/pairs/{p}/clips...`. `C.match_card` buduje kartę z `mentor_watched_matches`. Mecze z Trybuny NIE wchodzą do `GET /pairs/{p}/matches`, pulpitu, liczników i raportów pary; mają własną listę (niżej).
- Błędy w kopercie `{"error", "code", "message"}` (jak reszta 8.x); Bastion nigdy nie daje 401 (409 `BASTION_AUTH_REQUIRED`, 403 `BASTION_RESOURCE_FORBIDDEN`, 503 `BASTION_UNAVAILABLE`, 429 `BASTION_RATE_LIMITED`, 404 `BASTION_DISABLED`). Wyjątek: brak sesji BAZY (kody `UNAUTHENTICATED` / `SESSION_EXPIRED` z 4.1) jest jak wszędzie. Sprawy użytkownika (obserwowani, kolejka, kanał, karta sędziego, kalendarz) używają prawdziwego aktora; `act_as` ich nie pożycza. Odpowiedzi z Meczoteką: `Cache-Control: no-store`.

**`MatchCard` meczu z Trybuny** = zwykła karta + `watched: true`, `origin` (`bastion|youtube|link`), `bunny_item_id`, `title`, `zprp_match_id|null`, `proel_key|null`, `referees: [{name, judge_id|null, position|null}]`, `note`, `added_by`, `added_at`, `link_state: {zprp, proel, video}` (każde `auto|manual|candidates|none`; wideo także `auto_added`), `can_evaluate: false`, `has_proel` = jest protokół. `sheets` zawsze `{delegate:null, mentor:null}`. `MatchRoom` (`GET /pairs/{p}/matches/tr_...`) ma `watched: true`, puste `delegate_sheets`/`mentor_sheets`, a oś ProEla (`timeline`) liczy z powiązanego meczu ZPRP i protokołu (`proel_key` ma pierwszeństwo przed kodem).

**Zakaz oceny.** `GET/PUT /pairs/{p}/matches/tr_.../evaluation` i `.../evaluation/publish` -> 409 `TRYBUNA_NO_EVALUATION` („Mecz z Trybuny nie ma oceny - to materiał do oglądania i omawiania, nie do oceniania."). Klient nie pokazuje arkusza ani „Poproś o ocenę" dla `watched`.

#### Dodawanie i bilet spinający
- `POST /pairs/{p}/trybuna/matches` (akcja `video`, nagłówek `Idempotency-Key` opcjonalny)
  `{url?, bunny_item_id?, game?: Game, home?, away?, date?, competition?, code?, referees?, note?, link?: true}` -> `{created, match: MatchCard, videos: Video[], links: LinkState, rev}`.
  Źródła: kaseta Bastionu (`bunny_item_id` + opcjonalnie `game` z wyniku szukania; bez `game` serwer czyta podsumowanie z game-context, a numer meczu ZPRP, który poda Bastion, to dowód `sure`), wynik YouTube (`url` z `GET .../trybuna/youtube`) albo wklejony link (YouTube/Vimeo/inny; drużyny i datę serwer próbuje wyczytać z tytułu filmu, resztę dopisuje człowiek w `home/away/date/code`). Ten sam adres w parze = ten sam mecz (`created:false`). Błędy: 422 `VIDEO_URL`, 403 `NO_ACCESS|READ_ONLY|PANEL_DISABLED`.
- `LinkState = {zprp, proel, video, zprp_match_id, proel_key, referees}`; każde źródło: `{state: auto|manual|candidates|none, confidence: 0..100, sure, chosen, candidates[]}`.
  - `zprp`: kandydaci z hurtowni ZPRP po kodzie (okno +-3 dni), dniu (+-1 dzień) albo rdzeniu nazwy drużyny; ocena jak Archiwista (`score_game`: kod, drużyny, dzień, kategoria). `chosen = {zprp_match_id, confidence, sure, signals, match: {match_id, scheduled_at, match_code, competition_name, round_name, home, away}, referees}`. `auto` gdy `sure` albo wynik >= 75 z luką >= 15 do drugiego; dwóch pewnych naraz = `candidates` (decyduje człowiek). Wybrany mecz ZPRP uzupełnia puste pola karty (rozgrywki, kolejka, miasto, herby) i nadpisuje listę `referees` obsadą ZPRP; pola znane z Bastionu albo wpisane ręcznie zostają.
  - `proel`: protokół oficjalny (klucz = numer meczu) albo szkoleniowy (`T-XXXXXXXX/NUMER`, `proel_training_key`); zgodność `zprp_match_id` podnosi pewność, rozjazd ID (ten sam numer, inny sezon) wyklucza. `chosen = {key, kind: official|training, status, confidence}`.
  - `video` (drugie źródło): dla meczu z Bastionu transmisje YouTube przypisane przez portal do meczu ZPRP (bez puli dobowej); dla YouTube/linku kasety z Meczoteki (dwa zapytania, wymaga połączenia). `state`: `auto_added` (jeden PEWNY kandydat dochodzi do pokoju sam; `added = {video_id, url, source}`), `candidates`, `none`; `message` + `bastion_state` mówią, czemu nie szukano (brak połączenia, limit...). `candidates[] = {source: youtube|bastion, key, url, title, confidence, sure, thumbnail_url?, channel?, game?}`; kandydat już będący w pokoju znika z listy.
- `GET /pairs/{p}/trybuna/matches/{m}/links` -> `{links: LinkState, rev}` (zapisany stan, bez liczenia).
- `POST /pairs/{p}/trybuna/matches/{m}/relink {kinds?: ["zprp","proel","video"], force?: false}` -> `{links, match, rev}`. Ręczne poprawki zostają, dopóki nie `force:true`.
- `PUT /pairs/{p}/trybuna/matches/{m}/links {zprp_match_id?, proel_key?, video_url?}` -> `{links, match, rev}` (poprawka jednym kliknięciem). `zprp_match_id: "<id>"` ustawia `state:"manual"` (pewność 100, automat jej nie ruszy), `""` zdejmuje (też trwale); `proel_key` analogicznie; po zmianie ZPRP protokół liczy się od nowa (chyba że ręczny); `video_url` dodaje kandydata do pokoju. 404 `ZPRP_MATCH_NOT_FOUND` / `PROEL_NOT_FOUND`, 422 `VIDEO_URL`.
- `PATCH /pairs/{p}/trybuna/matches/{m} {note?, home?, away?, date?, competition?, code?, referees?}` -> jak `POST` (z `created:false`); zmiana drużyn/daty/kodu liczy ZPRP i ProEl od nowa.
- `DELETE /pairs/{p}/trybuna/matches/{m}` -> `{ok, match_id}` (miękko; nagrania, klipy i wątki zostają w bazie).
- `GET /pairs/{p}/trybuna/matches?q=&referee=&origin=&season=` -> `{matches: MatchCard[] (ostatnio dodane najpierw), seasons, rev}`.
- `POST /pairs/{p}/trybuna/matches/bulk {items:[{bunny_item_id, game?}]}` (do 20) -> `{created: [match_id], existing: [match_id], failed: [{bunny_item_id, code}], rev}`; bez szukania drugiego źródła wideo (tylko ZPRP i ProEl z bazy).

#### Szukanie
- `POST /pairs/{p}/trybuna/search {q?, referee?, video?: "any"|"with", offset?}` (akcja `video`; wymagane `q` albo `referee`) -> `{games: TGame[], offset, next_offset|null, connection_scope, query}`; `TGame = {bunny_item_id, url, title, home, away, date, competition, code, score, video_state, video_coverage, duration_s, referees: [{name, judge_id, position}], state: "video"|"waiting", added, match_id|null}` (`added`/`match_id` = ten mecz jest już w Trybunie tej pary). Meczoteka szuka po sędzi: connector przekazuje nazwisko w parametrze `REFEREE_PARAM` (domyślnie `q`; do potwierdzenia próbą, patrz niżej). Błędy: jak `playback` + 422 `BAD_QUERY`.
- `GET /pairs/{p}/trybuna/youtube?q=` -> `{streams: [{video_id, url, title, thumbnail_url, channel, starts_at, confidence, zprp_match_id}], query}`: transmisje YouTube znane portalowi (ostatnie 120 dni), bez jednostek z puli dobowej. Cokolwiek innego z YouTube wchodzi wklejonym linkiem.

#### Obserwowani, kanał, kalendarz
- `GET /trybuna/follows` -> `{follows: Follow[], limit: 60}`; `Follow = {id, kind: referee|pair, name, judge_ids[], names[], created_at}`.
- `POST /trybuna/follows {kind: "referee"|"pair", name? | names?, judge_id? | judge_ids?}` -> `{follow, created, follows}`. Numer sędziego serwer uzupełnia z listy sędziów, gdy nazwisko jest jednoznaczne (kolejność i polskie znaki bez znaczenia). Powtórka = `created:false`. 422 `FOLLOW_NAMES` / `FOLLOW_LIMIT`.
- `DELETE /trybuna/follows/{id}` -> `{ok, follows}`.
- `GET /trybuna/feed?days=14&follow_id=` -> „Nowe od obserwowanych": `{items: FeedItem[] (do 60, najnowsze najpierw), follows, truncated, window: {from, to}, zprp, bastion: {state: ok|disabled|unconfigured|auth_required|forbidden|unavailable|rate_limited, message|null, scope, partial?}}`. Odpytuje najwyżej 12 obserwowanych (reszta w `truncated`). Obsada ZPRP skrzyżowana z Meczoteką po (kod, drużyny, dzień, kategoria; próg 75). `FeedItem = {key, date, home, away, score:[h,a], competition, code, zprp_match_id|null, referees, followed: [follow_id], state: "video"|"waiting", bastion: {bunny_item_id, url, video_state, title}|null, watched_in: [{pair_id, match_id}]}`; `waiting` = „czeka na nagranie" (mecz z obsady ZPRP bez kasety albo kaseta w przetwarzaniu). Brak odpowiedzi Meczoteki nie psuje kanału: zostaje obsada ZPRP, a `bastion.state` mówi czemu.
- `POST /trybuna/follows/{id}/harvest {season?: "2026/2027", pages?: 3 (1-6)}` -> „Wczytaj sezon obserwowanego": `{games: TGame[] (nowe najpierw), pages, season, partial, bastion}`; łączny czas przebiegu `SEASON_DEADLINE_S` (100 s), jedno ponowienie po 429. Niczego nie dodaje: wybrane kasety idą do `.../trybuna/matches/bulk`.
- `GET /trybuna/calendar?days=30` -> `{items: [{zprp_match_id, date, home, away, competition, code, venue_city, referees, followed[]}], follows, days, unresolved: [nazwy bez numeru sędziego]}`: nadchodzące mecze obserwowanych z obsady ZPRP.
- **Dzienny push (paczka)**: patrz "Runda 4" niżej (od 29.10 jeden push dziennie o 19:00, nie na każde nagranie).

#### Kolejka „Do obejrzenia", półki, oznaczenia, głosy, karta sędziego
- `GET /trybuna/queue` -> `{items: [{pair_id, match_id, position, progress_s, video_id, video, added_at, done_at, match: SlimMatch + {origin, referees}}], pending, done, limit: 200}` (pozycje z utraconym dostępem do pary są pomijane). `POST /trybuna/queue {pair_id, match_id, video_id?}`, `PATCH /trybuna/queue/{pair_id}/{match_id} {progress_s?, done?, position?, video_id?}`, `DELETE ...`, `PUT /trybuna/queue/order {items:[{pair_id, match_id}]}` - wszystkie zwracają świeżą kolejkę. Klient zapisuje postęp co kilka sekund (`progress_s`).
- Półki tematyczne pary: `GET /pairs/{p}/trybuna/shelves` -> `{shelves: [{id, name, color, sort, archived, clip_ids[], clips_count, created_by}], by_clip: {clip_id: [shelf_id]}, limit: 40, rev}`; `POST .../shelves {name, color?}` (422 `SHELF_LIMIT`, 409 `SHELF_EXISTS`), `PATCH .../shelves/{id} {name?, color?, archived?, sort?}`, `DELETE`, `PUT .../shelves/{id}/clips {clip_ids}` (cała zawartość w kolejności), `POST .../shelves/{id}/clips {clip_id}`, `DELETE .../shelves/{id}/clips/{clipId}`. Ten sam klip może leżeć na wielu półkach; wszystkie zwracają świeże `shelves`.
- Oznaczenie sędziów na klipie: `GET /clips/{id}/referees` -> `{referees: [{name, judge_id, role: A|B|?, position, created_by}], suggestions (sędziowie meczu z Trybuny), roles}`; `PUT /clips/{id}/referees {referees:[{name, judge_id?, role?, position?}]}` zastępuje całość (do 4; 422 `TAG_ROLE` / `TAG_LIMIT`). To wskazanie, kogo dotyczy fragment, nie ocena.
- „Twoje zdanie" w wątku klipu: `GET /threads/{id}/opinion` -> `{counts: {agree, differ, unsure}, total, mine, labels, voters: [{judge_id, name, vote}]}`; `PUT /threads/{id}/opinion {vote: "agree"|"differ"|"unsure"|null}` (null cofa; 422 `BAD_VOTE`). Etykiety: Zgadzam się / Inaczej / Nie wiem. Jeden głos na osobę; nie jest oceną. Akcja `create`.
- `GET /trybuna/referees/card?name=&judge_id=` -> karta sędziego: `{referee: {name, judge_id}, follow: Follow|null, zprp: {judge_id, matches, seasons: [{season, matches}], recent[], upcoming[], proel_protocols}, available: {games: TGame[] (do 12), bastion}, my_clips: [{id, pair_id, match_id, video_id, title, start_s, end_s, tagged}]}`. `my_clips` = moje klipy z moich par, na których oznaczono sędziego albo z meczu z Trybuny, w którym sędziuje. Brak Meczoteki = `available.bastion.state` zamiast listy.

#### Do sprawdzenia próbą na produkcji
Kształt wiersza Meczoteki po sędzi (nazwa parametru wyszukiwania i pole z sędziami) jest NIEPOTWIERDZONY: connector przekazuje nazwisko w parametrze z listy (`q|referee|referees|referee_name|judge|sedzia`, `REFEREE_PARAM` w `mentor_bastion_search.py`) i zwraca `row_keys` (nazwy pól pierwszego wiersza) oraz `games[].referees` (tolerancyjny parser pól `referee*/judge*/sedzi*`). Polecenie próby: `bastion-integration.md`, sekcja „Meczoteka po sędzi".

#### Uzupełnienie 28.10 (kształt `nominees`, delegaci, przyszłe mecze)
- Obsada z portalu (`nominees` = grupy `{role: referees|delegates, names: ["NAZWISKO Imię"]}`) jest zamieniana na `referees: [{name: "Imię Nazwisko", id, role: referee|delegate, position}]` (sędziowie A, B; delegaci D1, D2). Porównania osób nie zależą od wielkości liter, polskich znaków i kolejności słów. `MatchCard` meczu z Trybuny: `referees` (tylko sędziowie) i `delegates`; obsada ZPRP też niesie delegatów (`role`).
- Szukanie po sędzi: `q` z nazwiskiem; wynik zostaje tylko dla wierszy, w których `nominees` zawierają tę osobę w tej roli (brak obsady portalu = odpada). Mecze bez nagrania (`bunny_item_id` null, `video_state` NONE) zostają: `TGame.bunny_item_id` bywa null, doszły `unscheduled` i `time_known` (00:00:00 przy `unscheduled` = brak godziny).
- `Follow.kind` ma też `delegate` (obserwowanie delegata: te same trasy, porównanie po roli delegata).
- Kanał (`/trybuna/feed`) pokazuje tylko mecze rozegrane (data <= dziś, nie `unscheduled`); przyszłe i bez terminu idą do `GET /trybuna/calendar`, którego `items[]` mają teraz `source: zprp|bastion`, `time_known`, `unscheduled`, `bunny_item_id`, a odpowiedź blok `bastion` (mecz z Meczoteki, którego nie ma w obsadzie ZPRP, pokazuje się z `source:"bastion"`).
- Connector zwraca `row_keys`, `rows_raw`, `rows_kept`, `raw_sample` tylko przy `debug=true`.

#### Filtr czasu, mapa dni, miniatury i podgląd (28.10, drugi dopisek)
- **Filtr czasu w szukaniu.** `POST /pairs/{p}/trybuna/search` przyjmuje też `date_from`, `date_to` (`"RRRR-MM-DD"`|null; dzień = obie równe; jedna z dwóch = otwarty zakres), `time_from`, `time_to` (`"GG:MM"`|null, czas polski; okno przez północ, gdy od > do). Łączy się z `q`/`referee`; samo z datami to przegląd okresu (bez `q`). Mecze `unscheduled` i bez godziny przechodzą filtr godzin ("godzina nieznana"). Odpowiedź ma `range: {date_from, date_to, time_from, time_to, pages, truncated, local_filter}` (w trybie zakresu `next_offset` jest null, wynik do 100). Błędy: 422 `BAD_DATE`, `BAD_TIME`, `RANGE_TOO_LONG` (> 366 dni). Kaseta w wyniku może mieć `bunny_item_id: null` (mecz bez nagrania).
  Czy portal sam filtruje daty - NIEPOTWIERDZONE (`mentor_bastion_search.PORTAL_DATE_PARAMS = None`): BAZA pobiera strony po 50 (`SCAN_PAGE`, do 10 stron, pamięć 10 min), kończy wcześniej, gdy daty wierszy idą malejąco i ostatnia jest przed początkiem zakresu, i filtruje lokalnie; `range.truncated:true` = urwane na 10 stronach. Po próbie wystarczy wpisać nazwy parametrów w `PORTAL_DATE_PARAMS`.
  `GET /pairs/{p}/trybuna/youtube` przyjmuje te same cztery filtry (`date_from`, `date_to`, `time_from`, `time_to`; start transmisji w czasie polskim, brak godziny startu = "godzina nieznana") i zwraca `range`.
- **Mapa dni (kalendarz nagrań).** `GET /pairs/{p}/trybuna/days?from=RRRR-MM-DD&to=RRRR-MM-DD` (najwyżej 62 dni, 422 `RANGE_TOO_LONG` / `BAD_DATE`) -> `{days: [{date, with_video, total, followed}], bastion: {state, truncated}}` dla każdego dnia zakresu (także zer). `total` = wiersze Meczoteki z tego dnia, `with_video` = z gotowym nagraniem, `followed` = mecze obserwowanych (obsada `nominees` z portalu oraz obsada ZPRP, bez podwójnego liczenia; mecz tylko z ZPRP liczy się w `followed`, nie w `total`). Wynik pamiętany 10 min na użytkownika i zakres; `bastion.state` jak w kanale (przy braku Meczoteki zostaje tylko `followed` z ZPRP).
- **Miniatury i długość kaset.** `Game` (`bastion/search`), `TGame` (`trybuna/search`), propozycje `season-proposals` (`proposal.thumbnail_url`, `proposal.duration_s`, a `game` je też niesie), `FeedItem.bastion` i karta sędziego mają `thumbnail_url` i `duration_s` (null = brak, bez błędu). Źródło: miniatura z obiektu `video` w game-context (connector `GET /playback?include_embed=false`, ta sama droga co bilet meczu; wiersze listy Meczoteki miniatury nie mają), tylko https z hostów Bunny (`BASTION_EMBED_HOST_SUFFIXES`); wzbogacane są pierwsze 12 kaset odpowiedzi, wynik w pamięci 6 h (brak wyniku 10 min), limit czasu 12 s. Dopóki portal nie poda miniatury w `video`, pola są null; connector zwraca `video_keys` (nazwy pól `video`), więc kształt da się potwierdzić na produkcji.
- **Wyniki YouTube** (`GET .../trybuna/youtube`): `{video_id, url, title, thumbnail_url (hqdefault z i.ytimg.com, gdy portal nie zna własnej), thumbnail_maxres_url (maxresdefault, może nie istnieć - klient robi fallback), duration_s, channel, starts_at, published_at, confidence, official (official|confirmed), zprp_match_id}`.
- **Podgląd przed dodaniem.** `POST /pairs/{p}/trybuna/preview {bunny_item_id}` (akcja `video`) -> `{provider:"bastion", mode:"bunny_embed", embed_url, expires_at, connection_scope, capabilities, duration_s, video_state, bunny_item_id, thumbnail_url}`. Krótko ważny adres (~2 h), `Cache-Control: no-store`, nigdy nie zapisywany ani logowany; te same zasady co `playback` (połączenie domyślne, potem osobiste prawdziwego użytkownika; błędy w kopercie `{error, code, message, connections, can_connect_personal, can_renew_default}`: 409 `BASTION_AUTH_REQUIRED`, 403 `BASTION_RESOURCE_FORBIDDEN`, 503 `BASTION_UNAVAILABLE`, 429 `BASTION_RATE_LIMITED`, 404 `BASTION_DISABLED`; nigdy 401). Wcześniej istniał tylko `POST .../videos/{v}/playback` (wymaga dodanego nagrania) i `bastion/resolve` (bez embedu); podgląd kasety jeszcze niedodanej to ta trasa.

#### Zakres dat: wyszukiwanie binarne (28.10, trzeci dopisek; zastępuje "10 stron od początku")
Próba produkcyjna: portal NIE filtruje dat (5 wariantów parametrów, `total` bez zmian), a lista bez parametrów jest posortowana MALEJĄCO po dacie i zaczyna od przyszłości (np. 2027-04). Dlatego zakres dat bez `q`/`referee` (wyszukiwanie, mapa dni) działa tak: pierwsza strona (50 wierszy) daje `total`; jeśli jej pierwszy dzień jest po `date_to`, BAZA szuka binarnie po stronie (offset co 50) najmniejszej strony, której pierwszy wiersz ma dzień <= `date_to` (około log2(total/50) żądań), cofa się o jedną stronę i czyta kolejne (do 10) aż do dnia < `date_from`. Strona startowa jest pamiętana 10 min na użytkownika, `video` i `date_to`, strony 10 min (lista rośnie). Sortowanie jest sprawdzane (pierwsze/ostatnie dni stron nierosnące); gdy nie jest monotoniczne albo brak `total`, BAZA schodzi do zwykłego skanu od początku z `range.truncated:true`. `range.mode` = `binary`|`linear`, `range.requests` = liczba żądań do portalu. Z `q`/`referee` (total małe) czytane jest wszystko do 5 stron i filtrowane lokalnie. `video: "with"` w szukaniu zmniejsza `total` (mniej wierszy); mapa dni liczy `total` i `with_video` z JEDNEGO przebiegu zakresu z `video=any` (z `with` nie dałoby się policzyć `total`). Kanał obserwowanych idzie po nazwisku (małe `total`), nie po zakresie.

#### UI Meczoteki: stolikowi, filtry kandydujące, tryb q z datą (28.10, czwarty dopisek)
- **Obsada ma trzecią rolę.** `nominees` niesie też grupy stolikowych (rola zawierająca `table|secretar|timek|stolik`): `referees[].role` = `referee|delegate|table`, pozycje A, B / D1, D2 / S1, S2. Obsada ZPRP: sekretarz = S1, czasowy = S2 (`role:"table"`). `MatchCard` meczu z Trybuny ma `referees`, `delegates` i `tables`. Obserwowanie dotyczy tylko sędziów i delegatów; stolikowy nie jest sędzią. Wiersz portalu niesie też `halftime` ("15:11", nazwy pól połowy niepotwierdzone, czytane tolerancyjnie), `series`, `type_id`, `type_code`.
- **Próba filtrów portalu** (`scripts/probe_meczoteka_referee.py`, sekcja FILTRY): `q` z datą w kilku zapisach, `OR` dat, sędzia + data, `-wykluczenie`, oraz kandydaci parametrów Rozegrane (`status|state|played|when|games|scope|period|time|mode` = played/past/finished/rozegrane), Kategoria (`category|kategoria|age|age_group`), Płeć (`gender|sex|plec`), Okręg (`district|okreg|region`), Rozgrywki (`competition|league|rozgrywki|type_id|series`), `season_id`, `role`. Skrypt pokazuje tylko parametry, które zmieniają `total`. Connector przekazuje je przez `portal=k=v&...` (klucze z białej listy, wartości do 80 znaków).
- **Przełączniki w kodzie (domyślnie wyłączone, `mentor_bastion_search.py`):** `PORTAL_PLAYED_PARAM = ("param", "wartość")` - dla zakresów kończących się w przeszłości lista zaczyna się od przeszłości (zamiast od przyszłości), wyszukiwanie binarne zostaje; `QUERY_DATE_FORMAT = "%Y-%m-%d"` - zakres do 14 dni idzie jako jedno `q="d1 OR d2 ..."` (total małe, bez połowienia); `PORTAL_FILTER_PARAMS = {"category": ..., "gender": ...}` - miejsce na parametry kategorii i płci dla sygnału `category`. Włączane po wyniku próby; połowienie po offsecie zostaje zapasem.

#### Runda 2 (28.10, piąty dopisek; zmienia kształt ankiety z §8.11)
- **Ankieta „Twoje zdanie" - tylko mecze `tr_`** (poza nimi 409 `OPINION_TRYBUNA_ONLY`). `GET /threads/{id}/opinion` -> `{total, mine, my_reason, my_rule_ref (własny powód i odsyłacz do edycji), counts|null, voters|null, mentor_vote|null, mentor_voted (bool: sam fakt głosu mentora, widoczny parze przed odsłonięciem - pieczęć "Mentor zagłosował"), reveal, labels, disputed}`. Wyniki (`counts`, `voters`) widać dopiero po własnym głosie (mentor, administrator i komisja od razu). `voters[] = {judge_id, name, vote, reason, rule_ref, is_mentor}`. `mentor_vote = {name, vote, reason, rule_ref}` para dostaje dopiero, gdy OBAJ sędziowie pary zagłosowali (`reveal:true`); do tego czasu głos mentora nie wchodzi parze do `total`, `counts` ani `voters`. `PUT {vote: agree|differ|unsure|null, reason?: <=200 zn., rule_ref?: "8:5b"}`: powód i odsyłacz tylko przy `differ` (422 `REASON_ONLY_DIFFER`), format odsyłacza `N`, `N:M`, `N:Ma` (422 `BAD_RULE_REF`; do katalogu przepisów nie jest porównywany), odpowiedź jak `GET`. Rozdzielenie `ankieta` -> `opinion` jak wcześniej.
- **Sporne.** `disputed: bool` na klipie (`Clip`, w `MatchRoom.clips`, Bibliotece i `GET /pairs/{p}/clips`): wśród głosów NIE-mentorów są i `agree`, i `differ`, razem >= 2 (głos mentora nie zdradza sporu). `GET .../trybuna/shelves` zaczyna się od półki systemowej `{id:"disputed", system:true, name:"Sporne", clip_ids[], clips_count}` (zwykłe półki mają `system:false`; operacje na `disputed` -> 422 `SHELF_SYSTEM`; `by_clip` zawiera `"disputed"`).
- **Eksport półki.** `POST /pairs/{p}/trybuna/shelves/{id}/export {target: "zestawienie"|"seans"}` (też `id:"disputed"`) -> `{id, kind, url_path, name, clips}`; tworzy Zestawienie istniejącym mechanizmem (`POST /pairs/{p}/compilations`, tryb `free`, klipy w kolejności półki); `seans` = ta sama operacja z nazwą "Seans: <półka>" i opisem seansu. `url_path` = `/mentor/{pairId}/zestawienia/{id}` (ścieżka widoku web zestawienia - ZAŁOŻONA, do potwierdzenia po stronie UI). 422 `SHELF_EMPTY`.
- **Miniatury trzymane u nas.** `thumbnail_url` (bez zmian nazwy) wskazuje teraz na NASZ plik: stały podpisany adres `/mentor-panel/trybuna/thumb/{bunny_item_id}.jpg?s=<podpis>` (względem API, bez logowania, 302 na krótko ważny adres z magazynu, `Cache-Control: public, max-age=1800`). Klatkę (~5 min meczu albo 10% długości) robi connector (`POST /frame`, Chromium z sesją połączenia, jedna naraz), zapis do magazynu BAZY `<prefiks>/trybuna/thumbs/<id>.jpg` na stałe (jedna na kasetę, wspólna), zadanie w tle z kolejką w bazie (jedna klatka naraz, ponowienia 5 min x2^n, po 5 próbach `failed` = null bez `thumb_pending`). Do czasu wykonania `thumbnail_url: null` i `thumb_pending: true`; miniatura z game-context (gdy portal ją poda) ma pierwszeństwo przed zleceniem klatki, a nasz plik przed nią. Pola: `Game`, `TGame`, propozycje sezonu, `FeedItem.bastion`, karta sędziego.
- **Kanał w tle.** `GET /trybuna/feed` (domyślnie 14 dni, wszyscy obserwowani) zwraca od razu zapis z bazy `{items, ..., computed_at, refreshing}`; liczy go pętla co 30 min (`mentor_trybuna_feed_cache`). Brak zapisu albo starszy niż 40 min uruchamia liczenie (`refreshing:true`, pierwszy raz `items:[]`, `computed_at:null`); `?refresh=1` wymusza liczenie nie częściej niż co 2 min. Inne `days`/`follow_id` są liczone na żywo (`refreshing:false`). `watched_in` jest przeliczane przy odczycie.
- **Herby.** `home_crest` / `away_crest` (url|null, ten sam zbiór `zprp_public_clubs.logo_url` co na karcie meczu, dopasowanie po nazwie i rdzeniu nazwy) w `FeedItem`, wynikach szukania Bastionu (`Game`, `TGame`), liście `GET .../trybuna/matches` („w BAZIE"), kalendarzu i karcie sędziego (`zprp.recent/upcoming`, `season_form`).
- **Mentor poleca.** `POST /pairs/{p}/trybuna/recommend {match_id? | bunny_item_id? | url? | clip_id?, note <= 280}` (tylko mentor pary: 403 `NOT_MENTOR`; 422 `RECOMMEND_TARGET`, `NOT_TRYBUNA`) -> `{ok, match_id, clip_id, created_match, queued[]}`. Mecz z Trybuny powstaje, gdy go nie ma. Pozycja trafia na POCZĄTEK kolejki obu sędziów pary; `GET /trybuna/queue` ma w pozycji `recommended_by {judge_id, name}`, `note`, `recommended_at`, `clip_id`. Push „Mentor poleca" (`target=trybuna`, deep link do meczu albo klipu).
- **Sugestie.** `GET /trybuna/follows/suggestions` -> tablica (do 12, bez już obserwowanych) `[{kind: referee|pair, name, judge_id|null, names/judge_ids (para), reason, matches_with_video|null, crest|null}]`. Źródła: częsty współsędzia obserwowanych (obsada ZPRP), ta sama liga / rozgrywki, sędziowie z meczów dodanych przez pary; stały duet (>= 3 mecze razem) daje propozycję pary. `matches_with_video` = mecze z nagraniem z pierwszej strony Meczoteki (null bez połączenia). `crest` jest na razie zawsze null (brak pojedynczego herbu sędziego).
- **„Dziś sędziuje".** Pętla o 8:00 czasu polskiego (po starcie między 8 a 12 od razu): jeden zbiorczy cichy push na osobę o meczach obserwowanych DZIŚ (obsada ZPRP + nadchodzące z Meczoteki), `target=trybuna_calendar`, `tag=mentor-trybuna-today`; ślad `mentor_trybuna_today` (osoba + dzień) daje brak powtórek.
- **Komplet.** `LinkState.complete: bool` (ZPRP i ProEl `auto|manual`, co najmniej jedno wideo w pokoju, brak oczekujących kandydatów wideo) i `LinkState.completed_at` (pierwszy moment kompletu, zapisywany; zeruje się, gdy komplet znika).
- **Karta sędziego** (`GET /trybuna/referees/card`) ma dodatkowo: `season_form [{date, code, home, away, has_video, role, position, home_crest, away_crest}]` (rozegrane mecze bieżącego sezonu, nowe najpierw; `has_video` z Meczoteki), `top_partner {name, count}`, `competitions [{name, count}]` (5), `videos_count` (mecze z nagraniem w Meczotece, do 5 stron), `matches_count`, `province {name, crest}` (`crest` = `/exam-live/assets/img/okregi/<okreg>.png`, null bez herbu okręgu).

#### Przebudowa wyszukiwania (29.10): trafność wobec zapytania, jedna lista, cel dodania
- **Błąd naprawiony (YouTube "LCM/32").** Wyniki YouTube miały pieczątkę "pewne" z samej oficjalności kanału. Teraz `confidence` (0..100) i `sure` liczy `mentor_trybuna_rank.query_score` WOBEC ZAPYTANIA i meczu, do którego film przypisano (karta ZPRP; bez niej drużyny z tytułu, kod w tytule "XXX/NN" jeśli jest): kod meczu z zapytania co do litery (`LCM/32`), drużyny (słowa zapytania w nazwach), dzień (data w zapytaniu albo filtr dnia). Kod różny od kodu meczu filmu = `confidence 0` (wynik odpada), sam kod zgodny bez wielkości liter = podpowiedź, nie pewność. `sure` = kod zgodny i drużyny nie sprzeczne, albo obie drużyny + ten sam dzień. Film, którego tytuł mówi o innych drużynach niż przypisany mecz, jest tłumiony (<= 35, nigdy `sure`). `official` (kanał oficjalny / potwierdzone przez portal) jest OSOBNYM polem i daje co najwyżej +5; stare `confidence` (napis official/confirmed/possible) zmieniło nazwę na `portal_confidence`.
- **`POST /pairs/{p}/trybuna/search`** dostaje: `ranked`, `best`, `youtube` (+ dotychczasowe `games`, `range`...). `ranked` = jedna lista (do 40) wyników `bastion` | `youtube` | `baza` ("baza" = mecze tej pary i jej Trybuny pasujące do zapytania), posortowana: pewne najpierw, potem pewność, potem data (nowsze wyżej). Wpis: `{source, key ("bastion:<id>" | "game:<id>" | "yt:<video_id>" | "pair:<match_id>" | "trybuna:<tr_id>"), confidence, sure, signals{code,teams,date}, title, date, home, away, code, thumbnail_url, state?, official?, ref {bunny_item_id,game_id | video_id,url | match_id}, target}`; wyniki poniżej 25 nie trafiają na listę. `best` = `key` pierwszego pewnego (null, gdy dwa różne pewne mecze o różnych kodach) albo lidera bez pieczątki (>= 70 i +25 nad drugim), inaczej null. Bez `q` (sam sędzia / sam zakres dat) pewność jest stała (60 przy sędzi, 40 bez), czyli nikt nie jest `sure`.
- **Cel dodania `target`** (też na `games[]` i `youtube[]`): `{kind: "pair_match", match_id, label: "Mecz pary: A - B"}` gdy wynik pasuje do meczu TEJ pary (ID ZPRP przypisane filmowi albo kod + dzień + drużyny >= 75 bez sprzecznego kodu/kategorii) - dodanie idzie istniejącym `POST /pairs/{p}/matches/{m}/videos` (mecz do oceny); inaczej `{kind: "trybuna", match_id: null, label: "Trybuna (cudzy mecz)"}` (dla wpisu "baza" z Trybuny `match_id` = `tr_...`). Klient może nadpisać.
- **`GET /pairs/{p}/trybuna/youtube`** zwraca te same pola (`confidence`, `sure`, `signals`, `code`, `home`, `away`, `date`, `target`) oraz `best`; lista posortowana wg trafności, nie wg daty. Bez `q` lista to ostatnie transmisje (pewność 40, nikt `sure`).

#### Runda "lepiej niż Google" (29.10): podpowiedzi, ludzie, kosz meczu, pola grupowania
- **Podpowiedzi w trakcie pisania.** `GET /pairs/{p}/trybuna/suggest?q=&limit=8` (akcja `video`) -> `{items: [{kind: team|referee|code|competition|match, label, sub, value, crest|null, match_id?}]}`. Z LOKALNEJ bazy (indeks z hurtowni ZPRP z ostatnich ~800 dni: drużyny, sędziowie i delegaci z obsad, kody meczów, rozgrywki; do tego mecze pary i jej Trybuny), bez portalu Bastionu; indeks w pamięci procesu odświeżany co 10 min. Dopasowanie bez wielkości liter i polskich znaków, każde słowo zapytania to PREFIKS słowa wpisu ("wisla plo" -> ORLEN Wisła Płock); kody dopasowują się po zapisie bez ukośnika i spacji ("sm/3" -> SM/3, SM/38; tylko gdy zapytanie ma cyfrę albo "/"). `value` wstawia się do pola szukania (nazwa, nazwisko, kod, rozgrywki; dla `match` kod meczu albo gospodarz), `match_id` dotyczy meczu pary / Trybuny (`sub` mówi który). Kolejność: lepszy prefiks, potem rodzaj (kod, mecz, drużyna, sędzia, rozgrywki), potem częstość. Zapytanie < 2 znaki -> pusta lista.
- **Ludzie do obserwowania.** `GET /trybuna/people?q=&limit=20` -> `[{kind: referee|delegate, name, judge_id|null, province, crest|null, matches_count}]` z obsad ZPRP (ten sam indeks), malejąco po liczbie meczów; `province` z listy sędziów (null bez numeru), `crest` = herb okręgu (`/exam-live/assets/img/okregi/<okreg>.png`, względem API). Wynik wystarcza do `POST /trybuna/follows` (`kind` delegat -> `delegate`).
- **Kosz meczu z Trybuny.** `DELETE .../trybuna/matches/{m}` -> `{ok, match_id, impact: {clips, threads, queue}, expires_at}` (impact = żywe klipy, wątki i wpisy w kolejkach „Do obejrzenia" dotknięte ukryciem); mecz trafia do kosza na 30 dni, klipy zostają w Bibliotece, wpisy kolejki wracają przy przywróceniu. `POST .../trybuna/matches/{m}/restore` -> `{ok, match, rev}` (409 `NOT_IN_TRASH`, 409 `TRASH_EXPIRED` po 30 dniach). `GET .../trybuna/matches?trashed=1` -> `{matches: [karta + deleted_at, deleted_by, expires_at, impact], trashed: true}` (tylko z ostatnich 30 dni).
- **Pola do grupowania w `GET .../trybuna/matches`.** Każdy mecz ma `home`/`away` (+ `home_crest`/`away_crest`), `competition` (= `competition_name`), `match_code`, `played_at` (ISO), `referees[]`, `videos_count`, `clips_count`, `added_at`, `added_by` (numer) i `added_by_name`.
- **`best` bez dubla "baza".** W `POST .../trybuna/search` gdy `best` to ten sam mecz (wspólny `target.match_id`) co wpis `baza`, wpis `baza` znika z `ranked`, a odpowiedź ma `best_in_baza: true` i `best_match_id` (inaczej `false` / null). `best` pozostaje kluczem (napisem) - flaga jest w osobnych polach, żeby nie zmieniać kształtu.

#### Poprawki z produkcji (29.10): duble, strefa czasu, karta sędziego
- **Scalanie wyników po tożsamości meczu.** `ranked` nie pokazuje już tego samego meczu kilka razy. Tożsamość = kod meczu + dzień (czas polski), a bez kodu drużyny + dzień (film z YouTube: dzień MECZU w `match_day`, nie dzień transmisji). Kaseta z nagraniem, ta sama bez nagrania ("Czeka", `bunny_item_id` null), film YouTube i wpis "baza" stają się JEDNYM wpisem: wersja główna to kaseta Bastionu Z NAGRANIEM (inaczej pierwsza wg trafności), `confidence` = maksimum, `sure` = którekolwiek ze źródeł, `target` = najlepszy z grupy (mecz pary > mecz z Trybuny > nowy). Wpis ma `sources: [{source: bastion|youtube|baza, key, confidence, sure, bunny_item_id?, game_id?, video_state?, url?, video_id?, official?, match_id?}]` (główne źródło pierwsze), `in_baza` i `baza_match_id`. `best` liczy się po scaleniu, więc `best_in_baza` / `best_match_id` zgadzają się z wpisem (jeśli mecz jest w bazie, `best_in_baza: true` i nie ma osobnego wpisu "baza"). Odpowiedź ma też `counts: {ranked, bastion, youtube, baza}` - liczba wpisów `ranked`, które mają dane źródło (spójne z listą).
- **Czas zawsze jako ISO ze strefą.** Czas Meczoteki / ZPRP bez strefy to czas POLSKI ("2026-10-18 15:00:00" = 15:00 w Warszawie), nie UTC. Wszystkie czasy w odpowiedziach Trybuny (`games[].date`, `ranked[].date`, wpisy "baza", YouTube `date`/`starts_at`/`published_at`, kalendarz) mają postać `2026-10-18T15:00:00+02:00` (przeliczone na Europe/Warsaw; naiwny czas z bazy traktowany jak UTC). Surowy napis portalu zostaje w `games[].date_local`; `time_known:false` oznacza brak godziny (00:00:00 przy `unscheduled`). Klient formatuje w Europe/Warsaw (`polishTime`), nie przez `new Date(naive)`.
- **Karta sędziego.** `zprp.matches` i `matches_count` to PRAWDZIWA liczba meczów sędziego w hurtowni (bez limitu 300; liczone osobnym zapytaniem), `zprp.season_matches` / `season_matches_count` - tylko bieżący sezon, `zprp.seasons[]` - rozbicie po sezonach. Listy "ostatnie / forma" nadal biorą 400 najnowszych wierszy. Nazwiska (`top_partner`, obsady, `referee.name`, `GET /trybuna/people`) są normalizowane do "Imię Nazwisko" ("RAWICKI Jakub" -> "Jakub Rawicki"; porównania nadal bez kolejności słów i polskich znaków). `province.name` = "śląskie" itd. `season_form[]` ma teraz `role` (referee|delegate|table), `role_label` (sędzia|delegat|stolikowy), `position` (A, B, D1, S1...), `score` ("30:28"), `home_score`, `away_score`, `competition`; uwzględnia też mecze, w których sędzia był delegatem.


#### Runda 4 (29.10, kontrakt dla web i aplikacji): pamięć sędziego, paczka push, YouTube bez kodu, brak sesji Bastionu
- **Pamięć szukania po sędzi.** `POST /pairs/{p}/trybuna/search` z `referee` (albo `q` będącym nazwiskiem znanego sędziego / delegata z indeksu ZPRP: 2+ słowa, bez cyfr i "/") oraz karta sędziego trzymają listę kaset z Meczoteki do 1 h na klucz (użytkownik + sędzia + `video` + `offset` + `date_from/date_to/time_from/time_to`; karta: użytkownik + sędzia). Wpis starszy niż 10 min jest "nieświeży": wraca od razu, a serwer odświeża go w tle (jedno odświeżanie naraz na klucz; błąd odświeżania zostawia stary wpis). Starszy niż 1 h jest wyrzucany i liczony od nowa. Pamięć jest per proces i per użytkownik (zero mieszania uprawnień); `added`, `match_id`, `ranked`, `target`, miniatury i YouTube liczone są ZA KAŻDYM razem na bieżąco. Limit 120/5 min liczy tylko prawdziwe zapytania do connectora (trafienia i odświeżenia w tle: tylko te drugie).
  - Odpowiedź search i karty ma zawsze `cache: {hit: bool, age_s: int, refreshing: bool}` (`hit:false, age_s:0` = policzone teraz; `refreshing:true` = zwrócono stare dane i trwa odświeżanie, kolejne zapytanie za kilka sekund da nowe).
- **Paczka powiadomień (zastępuje push na każde nagranie).** Pętla o 19:00 czasu polskiego (po starcie po 19:00 od razu; ślad dnia chroni przed powtórką): jeden cichy push na osobę o wszystkich nowych nagraniach jej obserwowanych (okno 3 dni, jak dotąd). Co najmniej 2 nagrania: tytuł `"3 nowe nagrania"` (`"5 nowych nagrań"`), treść = do 2 nazwisk obserwowanych + `" i inni"`; `data`: `kind=mentor_panel`, `target=trybuna`, `tag=mentor-trybuna-digest`, `count` (napis z liczbą), `bunnyItemIds` (id kaset po przecinku, np. `"101,102,103"`, najwyżej 20), `day` (RRRR-MM-DD). Dokładnie 1 nagranie: stary format pojedynczy (tytuł `Trybuna: nowe nagrania`, `tag=mentor-trybuna`, `bunnyItemId`). Ślad wysłanej paczki: wiersz `mentor_trybuna_today` z `day = "digest:RRRR-MM-DD"` (dodatkowo `mentor_trybuna_notified` na nagranie). "Mentor poleca" i "Dziś sędziuje" bez zmian.
- **YouTube bez kodu meczu w `ranked`.** Film bez kodu dołącza się do wpisu meczu (jako kolejne `sources`), gdy obie drużyny pasują (znormalizowane nazwy, kolejność obojętna, próg jak w `score_game`) i dzień (meczu) różni się o najwyżej 1, ALE tylko gdy jest dokładnie jeden taki kandydat; przy dwóch i więcej albo zerze zostaje osobnym wpisem.
- **Brak / wygasła sesja Bastionu.** Poprawka: `trybuna/preview` odpowiada wtedy `409` z `{"error": "BASTION_AUTH_REQUIRED", "code": "BASTION_AUTH_REQUIRED", "message", "connections", "can_connect_personal", "can_renew_default"}` (nigdy 401; `error` jest NAPISEM, `code` i reszta płasko). `trybuna/search` robi to samo tylko wtedy, gdy YouTube nic nie zwraca; gdy zwraca, jest 200 z wynikami YouTube i `bastion_error: "BASTION_AUTH_REQUIRED"`. `trybuna/days` i `trybuna/referees/card` zwracają 200 z danymi częściowymi (ZPRP, `followed`, statystyki), `bastion.state = "auth_required"` i `bastion_error: "BASTION_AUTH_REQUIRED"` (days nie zapisuje takiej odpowiedzi w pamięci). Limit (429), awaria (503) i odmowa (403) zostają jak dotąd (`bastion.state`). `GET /trybuna/people` i `/suggest` czytają lokalny indeks ZPRP, nie Bastion, więc tego błędu nie dają.
- **Skrypt diagnostyczny** (tylko SELECT): `python scripts/check_trybuna_jobs.py` - miniatury oczekujące / gotowe / nieudane, ostatnie błędy `/frame`, `computed_at` kanału, ostatnie wysyłki "Dziś sędziuje" i paczek.

## 9. Automat nagrań w dniu meczu (30.10.2026)
Kod: `app/mentor_auto_found.py` (pętla, trasy, szukanie), `app/mentor_auto_found_rules.py` (reguły czyste), `app/mentor_auto_found_tables.py`; testy `tests/test_mentor_auto_found.py`. Decyzje właściciela: pamięć `automat-nagran-dnia-meczu`.

### 9.1 Pętla i próby
- Pętla `run_auto_found()` startuje z `main.py` (niezależnie od `BASTION_ENABLED`: bez Bastionu szuka samego YouTube); wyłącznik `MENTOR_AUTO_FOUND=0`. Co 300 s bierze pary z włączonym panelem (`mentor_panels.enabled`, para nie zakończona) i ich mecze, których start (godzina z obsady ZPRP, `scheduled_at`) mieści się w oknie od startu do start + 2 h 25 min. Mecz bez godziny (00:00 czasu polskiego) jest pomijany - nie ma od czego liczyć prób.
- Próby: slot 0 = start, slot 1 = start + 30 min, slot 2 = start + 2 h; każda ma okno spóźnienia 15 min (restart serwera nie gubi próby, a przepadnięta zapisuje się jako `missed`). Ślad w bazie (`mentor_auto_found.attempts_json`: `[{at, slot, result}]`, wynik `added|suggested|none|missed|error`) - ta sama próba nie wykona się dwa razy, także po restarcie.
- Po pewnym trafieniu (nagranie dodane) kolejnych prób nie ma. Mecz, który ma już nagranie dodane ręcznie, jest pomijany (automat niczego nie dokłada). Po decyzji człowieka (przyjął / odrzucił / cofnął) automat już niczego nie dodaje i nie szuka (`locked`).
- Szukanie: ta sama logika co Trybuna / "Szukaj w Bastionie" - `find_for_card` + `score_game` (kod meczu, drużyny, dzień, kategoria) dla kaset, `youtube_results` + `query_score` dla filmów, scalanie `merge_ranked` (jeden wpis na mecz). Bastion: połączenie domyślne, potem własne osób z pary; brak sesji / limit / awaria = tylko YouTube i `bastion_error` w odpowiedzi.
- Limity Bastionu: mecze idą jeden po drugim (przerwa 1 s), do 30 szukań na przebieg, najwyżej 3 zapytania na mecz, wyniki w pamięci Meczoteki ~10 min (kolejne próby i inne pary z tymi samymi zapytaniami nie wychodzą do portalu), limit 120 zapytań / 5 min liczy też automat (użytkownik systemowy `0`). Przy 429 / awarii bez pewnego trafienia próba nie jest zużywana, dopóki jej okno trwa (powtórzy ją następny przebieg); w ostatnich minutach okna zapisuje się z `bastion_error`.
- Próg pewności ("dodaj sam"): wpis ma `sure` z rankingu (kaseta: kod co do litery + obie drużyny + ten sam dzień; film: kod albo obie drużyny + dzień), ALBO obie drużyny + ten sam dzień + godzina w granicach 90 min od startu - o ile kod meczu nie jest sprzeczny i kategoria nie jest inna. Dodaje się tylko, gdy po scaleniu jest DOKŁADNIE JEDEN taki mecz-kandydat (kaseta Bastionu z nagraniem przed filmem z YouTube); dwóch różnych pewnych = wszystko idzie do sugestii. Sugestie: do 5, pewność >= 45, bez odrzuconych, łączone między próbami po `key`.
- Dodanie to zwykłe `insert_link_video` (jak `POST .../videos`, `Idempotency-Key` = `auto-<sha1(mecz|key)>`), autor `added_by = "auto-found"`, nagranie dostaje `auto_added_json`. Zapis podbija `rev` panelu (scope `videos`, akcja `auto_found`), więc long-poll odświeża klientów.

### 9.2 Pola i trasy (prefiks `/mentor-panel`, autoryzacja jak mecze pary, `act_as` działa; błędy `{"error": ...}`, nigdy 401)
- **Karta meczu** (`GET /pairs/{p}/matches` i `MatchRoom.match`) ma `auto_found: null | {state: "added"|"suggested"|"searching"|"none", unseen, found_at, next_attempt_at|null}`. `null` = automat nie robił prób dla tego meczu. `unseen` jest per użytkownik (znaleziono po jego ostatnim `seen`); `next_attempt_at` tylko w `searching`. `state: "added"` zmienia się w `suggested` / `none`, gdy nagranie dodane przez automat zostało potem usunięte ręcznie.
- **`Video.auto_added`**: `{at, source: "bastion"|"youtube"} | null` (na `Video` w pokoju meczu).
- `GET /pairs/{p}/matches/{m}/auto-found` -> `{state, unseen, found_at, attempts: [{at, result}], added: {video_id, source, title, thumbnail_url} | null, candidates: Candidate[], bastion_error: string|null}`; bez prób `{state:"none", ...puste}` (200). `Candidate = {key, source, sources[], title, thumbnail_url, confidence, sure, date, code, home, away, home_crest, away_crest, url, bunny_item_id|null, video_id|null}`. `bastion_error` = kod (`BASTION_AUTH_REQUIRED`, `BASTION_RATE_LIMITED`, `BASTION_UNAVAILABLE`, `BASTION_RESOURCE_FORBIDDEN`, `BASTION_DISABLED`) z ostatniej próby.
- `POST .../auto-found/seen` -> 204 (zapis "widziałem" dla tego użytkownika; podświetlenie znika tylko jemu).
- `POST .../auto-found/accept {index}` (opcjonalny `Idempotency-Key`) -> `{video_id}`; dodaje kandydata `candidates[index]` jako zwykłe nagranie (bez pieczątki `auto_added`; jeśli ten adres leżał w koszu, wraca z kosza), `state` -> `none`, automat zablokowany. 404 `CANDIDATE_NOT_FOUND`, `AUTO_FOUND_NOT_FOUND`.
- `POST .../auto-found/dismiss {index?}` -> `{ok, state, candidates}`; bez `index` odrzuca wszystkie. Odrzuconych automat już nie proponuje.
- `POST .../auto-found/undo` -> `{ok, state: "suggested", candidates}`; nagranie dodane przez automat idzie do kosza (zwykłe usunięcie, 30 dni, przywracanie jak zawsze), a jego kandydat wraca na początek sugestii. 409 `AUTO_FOUND_NOT_ADDED`, gdy automat tu nic nie dodał (albo już cofnięto).
- Uprawnienia: `GET`/`seen` = dostęp do pary (widok), `accept`/`dismiss`/`undo` = akcja `video` (jak dodawanie nagrania). Mecz spoza pary: 404 `MATCH_NOT_FOUND`.

### 9.3 Push
Jeden na mecz, po ostatniej próbie: najwcześniej start + 2 h (nigdy w trakcie gry), także gdy pewne trafienie było wcześniej; tylko gdy coś znaleziono i człowiek jeszcze nie zdecydował. Odbiorcy: obie osoby pary i aktywni mentorzy, przełącznik `mentorPanel`. Treść: `Nagranie IMB/49 czeka` (added) / `Mamy propozycje nagrania IMB/49` (suggested); bez kodu meczu: drużyny. `data` (`push_data`): `kind=mentor_panel`, `pairId`, `matchId`, `target=match`, `tag=mentor-auto-found-<match_id>`, `autoFound=1`. Ślad `mentor_auto_found.pushed_at` zapisywany PRZED wysyłką (błąd wysyłki nie powtarza pusha).

### 9.4 Dane
`mentor_auto_found` (pair_id + match_id: `start_at`, `state`, `found_at`, `attempts_json`, `added_json`, `candidates_json`, `dismissed_json`, `bastion_error`, `locked`, `finished`, `pushed_at`), `mentor_auto_found_seen` (pair_id + match_id + judge_id: `seen_at`), kolumna `mentor_match_videos.auto_added_json` (migracja `ALTER ... IF NOT EXISTS`, dodana do `mentor_evaluation_tables.MIGRATIONS`).

### 9.5 Odstępstwa od kontraktu
- `target` pusha to `match` (kontrakt: "jak istniejące pushe otwierające mecz pary"; te używają `sheet`/`clip`/`thread` z `matchId`, osobnego celu `match` nie było). Klient bez obsługi `match` powinien otworzyć pokój meczu po `matchId`.
- Mecze bez godziny w obsadzie ZPRP nie są obsługiwane (brak punktu odniesienia dla prób).
- `accept` po `undo` przywraca TO SAMO nagranie z kosza (ten sam `video_id`), zamiast tworzyć nowe.


## 10. Pobieranie klipów (30.10.2026)
Rozwinięcie istniejącego przepływu MP4 („Ciemnia”), bez drugiego systemu. Kod: `app/mentor_clip_download.py` (trasy, plan, zamówienie, plansza), `app/mentor_clip_download_rules.py` (reguły czyste: przeliczenie czasu, wybór źródła, nazwy, limit paczki). Decyzje właściciela: pamięć `pobieranie-klipow-decyzje`.

### 10.1 Źródło i przeliczenie czasu
- Klip na własnym pliku (`kind=upload`) albo na nagraniu Bastionu: jak dotąd, bez synchronizacji.
- Klip na wideo-linku (YouTube/Vimeo): zakres przeliczamy na drugie nagranie meczu. Synchronizacja to istniejące `mentor_match_videos.sync_json` (`clean_sync`): `match_start_s` = sekunda pierwszego gwizdka, `second_half_s` = sekunda początku II połowy. Nie ma osobnej kalibracji. Obie kotwice muszą być ustawione na OBU nagraniach (źródle i docelowym).
- Przesunięcie liczone per połowa: `cel.match_start_s - zrodlo.match_start_s` do początku II połowy źródła, od niej `cel.second_half_s - zrodlo.second_half_s`. Wynik nie schodzi poniżej 0; zakres krótszy niż 0,5 s po przeliczeniu to `BAD_RANGE`.
- Kolejność źródeł: własny plik, potem Bastion (Bastion tylko przy `BASTION_ENABLED`). Pierwsze zsynchronizowane i gotowe wygrywa; gdy żadne nie jest zsynchronizowane, `missing` dotyczy tego, któremu brakuje najmniej gwizdków (remis: plik).

### 10.2 `GET /mentor-panel/clips/{clip_id}/download-plan?title_card=false`
Pola: `clip_id`, `can_download`, `source` (`file`/`bastion`/`null`), `reason` (`null`/`NEED_SYNC`/`NO_SOURCE`/`NOT_READY`/`BAD_RANGE`), `missing` (`[{video_id, label, whistle: "start"|"second_half"}]`, tylko przy `NEED_SYNC`), `hint` (zdanie po polsku), `mp4_status` (`none`/`queued`/`working`/`ready`/`failed`; z `title_card=true` dotyczy wariantu z planszą), `url` (podpisany adres pobrania albo `null`), `estimated_s` (plik 12 s, Bastion 90 s, plansza +10 s), `filename`, `folder` (`{match, category}`), `title_card_available`, `title_card`, `card_signature`, `source_range` (`{video_id, start_s, end_s}` po przeliczeniu).
- `filename`: `26m23 Kara 2 min - czerwona.mp4` (minuta meczu z protokołu `match_ms`, inaczej z synchronizacji nagrania klipu, inaczej sam czas nagrania). `folder.match`: `2026-10-10 AGH Kraków - Gwardia (LCM-32)`. `folder.category`: pierwsza kategoria klipu, inaczej `Do dyskusji` / `Istotne` / `Bez kategorii`. Wszystko oczyszczone ze znaków zakazanych (`<>:"/\|?*`), długich myślników, końcowych kropek; polskie litery zostają (nagłówek pobrania niesie też `filename*` RFC 5987).
- `reason=BAD_RANGE` (poza planem z zamówienia): zakres poza limitem Bastionu (2 do 300 s) albo poza nagraniem docelowym.

### 10.3 `POST /mentor-panel/clips/{clip_id}/mp4` (body opcjonalny `{title_card: bool}`)
Bez body działa jak dotąd (odpowiedź `{mp4_status}` bez zmian). Błędy: 409 `NEED_SYNC` (+ `missing`, na wierzchu odpowiedzi), 409 `NO_SOURCE` (zamiast dawnego `MP4_LINK_VIDEO`), 409 `MP4_NOT_READY`, 422 `CLIP_RANGE`. Plik źródłowy: kolejka ffmpeg tnie przeliczony zakres (`mentor_clips.mp4_source_json`). Bastion: zadanie z przeliczonym zakresem; zmiana synchronizacji zmienia zakres, więc rośnie `media_rev` i powstaje nowe zadanie (stary wynik nie nadpisze nowego). `GET /clips/{id}/mp4?title_card=true` oddaje wariant z planszą (409 `MP4_NOT_READY`, dopóki go nie ma); nazwa pliku jak w planie.
`GET /clips/{id}/mp4?full_name=true` (31.10.2026, dla zwykłego pobrania bez wyboru folderu: Safari, Firefox, CORS) zwraca `filename` i `Content-Disposition` (z `filename*` RFC 5987) niosące mecz i kategorię: `LCM-32 Do dyskusji 23m20 Kara 2 min - czerwona.mp4` (numer meczu, inaczej data i drużyny; oczyszczone jak w 10.2, limit 150 znaków, przy przekroczeniu skracany najpierw mecz, potem kategoria). Reguła: `full_filename` w `mentor_clip_download_rules.py`.

### 10.3a Diagnostyka i ponowienie (30.10.2026)
- `GET download-plan` dokłada (bez zmiany dotychczasowych pól; dla klipu na własnym nagraniu Bastionu i przeliczonego): `job_stage` (`queued|bastion_cutting|retrying|downloading|uploading|failed|null`), `error_code`, `error_message` (PL, z `ERROR_MESSAGES`), `attempts`. Klip `failed` ma `can_download=true`; `POST /mp4` na zadaniu `failed` wznawia je od początku (`resume_clip_media`: stan `queued`, zerowe próby, zdalne id zostaje, więc bez drugiego cięcia). Wymaga gotowego połączenia (inaczej 409 `BASTION_AUTH_REQUIRED`).
- Ślad: `_retry` i `_fail` logują `logger.warning` (id zadania, kod, status HTTP i kod connectora, host przy błędzie pobrania; nigdy adres pobrania ani sekrety). `last_error_message` niesie szczegół ostatniej przyczyny (`KOD (HTTP 500, kod X)`), a po wyczerpaniu prób `last_error_code=BASTION_RETRIES_EXHAUSTED` i `last_error_message="BASTION_RETRIES_EXHAUSTED po: KOD (szczegół)"`. Wyjątek nieobsłużony w `run_once` zapisuje typ i treść wyjątku. Tekst dla człowieka dalej z `ERROR_MESSAGES`.
- Katalog roboczy mediów: `mentor_panel_media.make_tmpdir` zakłada `MENTOR_MEDIA_TMP` (`makedirs`), a gdy się nie da, używa systemowego tempdir z ostrzeżeniem (brak katalogu `/data/mentor-tmp` wywalał `_store` aż do wyczerpania prób).
- Gdy zadanie MP4 kończy `failed`, wariant z planszą w kolejce (`card_status` `queued|working`) przechodzi na `failed` (nie wisi w nieskończoność); kolejne zamówienie z planszą kolejkuje go na nowo.
- `scripts/check_bastion_clip_jobs.py` drukuje `last_error_message` i osobną listę `retryable_failed`.

### 10.4 Plansza tytułowa
MP4 Bastionu powstaje w BACKENDZIE (connector tnie, backend pobiera, sprawdza i wgrywa do R2), więc ffmpeg na wyniku jest wykonalny (`title_card_available` = magazyn gotowy). Wariant z planszą to osobny plik `card_key` (kolumny `card_status/card_key/card_size/card_sig` w `mentor_clips`), robiony przez kolejkę mediów (`mentor_panel_media`, 1 praca naraz) PO gotowym zwykłym MP4: 2 s planszy „Pojedynek herbów” + klip w rozmiarze klipu. Zwykły plik zostaje nietknięty. `card_sig` to odcisk treści i wyglądu planszy (`CARD_LOOK_VERSION`): zmiana tytułu, kategorii, danych meczu, numeru, koloru ligi albo podbicie wersji unieważnia wariant w planie (`mp4_status` wraca do `none`, kolejne zamówienie robi nowy). Zapisów na Dysku to nie rusza.
- Kod wyglądu: `app/mentor_clip_card.py` (bez bazy i sieci). Plansza jest też miniaturą pliku, więc czyta się ją: nazwa klipu, kategoria, minuta, herby i numer; czytelna przy szerokości 200 px. Klatka 0 jest kompletna: tekst leży na tle, rusza się tylko krótki dojazd herbów (0,5 s z przesunięcia 3,5% szerokości). Ostatnie 0,25 s planszy przenika się z klipem (`xfade`). Klip startuje w 1,75 s, dźwięk jest opóźniony o tyle samo (`adelay`), pod planszą cisza.
- Numer meczu: kafelek w kolorze ligi, pisownia dokładnie z karty meczu (`W/JmK/4`), bez wielkich liter. Barwa: `match_number_color` w `mentor_clip_download_rules.py`, lustro `utils/matchCategoryColor.ts` (tablica ciemna); zmiana palety tam wymaga zmiany tutaj. Brak numeru: brak kafelka.
- Dane: minuta z `card_lines` (`26m23` -> `26:23`), połowa z `card_time_label` (bez protokołu i gwizdków napis „Czas nagrania”, nie zgadujemy), rozgrywki, data, numer, drużyny z karty meczu (mecz z Trybuny: `lookup_cards`). Bez nazwisk sędziów. `card_lines` zachowują cztery pola i znaczenie; `card_lines` i `card_details` nie wychodzą w odpowiedzi API.
- Herb: `logo_url` z karty, inaczej `crest_for` po nazwie. Pobieranie tylko z hostów z `zprp_public_clubs.logo_url`, bez przekierowań, 5 s łącznie, 1,5 MB (`crest_asset`, pamięć 48 pozycji, wynik 6 h, błąd 10 min). Herby ZPRP to JPEG 50x50 na białym tle: białe tło jest wycinane, a powiększenie ponad prawdziwe piksele ma granicę 2x (`MAX_CREST_ENLARGE`), LANCZOS. Duży herb wypełnia skrzynkę 132/720 wysokości, nazwy drużyn stoją na stałej linii. Błąd pobrania, SVG albo brak herbu: tarcza z inicjałami. Barwa tła to dominujący kolor herbu; bez niej ciemny koral Mentora.
- **Flagi reprezentacji (13.11.2026).** Kolejność znaku jak `Pebble` w aplikacji: `logo_url` z karty; bez logo (albo gdy się nie wczytało) drużyna, której nazwa to kraj, dostaje flagę (`app/team_flags.py`: te same 71 krajów i ścisłe dopasowanie co `utils/countries.ts`, „Polska U-21” tak, „Czarni Polska Cerekiew” nie; PNG z `app/flags`, flag-icons MIT); potem `crest_for` po nazwie; na końcu tarcza z inicjałami. Flaga leży na całej powierzchni znaku (`flag_tile`: kamyk okładki filmu, tarcza medalionu rozdziału, koło na planszy klipu) z połyskiem i krawędzią jak `CountryFlag`; barwa tła z flagi. Flaga wchodzi do podpisów: `details.home_flag/away_flag` w `card_sig` planszy klipu i `flags` w widoku meczu montażu (okładka, rozdziały), więc stare pliki z tarczą „P” przestają być aktualne; podpisy klubów bez zmian.

### 10.5 `POST /mentor-panel/pairs/{pair_id}/clips/download-batch` (`{clip_ids[] | match_id, title_card}`)
Do 50 klipów. Zamiast `clip_ids` można podać `match_id`: wtedy wchodzą wszystkie nieusunięte klipy meczu tej pary, wg czasu w nagraniu („Pobierz wszystkie klipy meczu”); puste wejście to 422 `NO_CLIPS`. Odpowiedź `{items: [...]}`: każdy element to plan jak w 10.2 plus `ordered` (czy zamówiono teraz). Zamawia każdy możliwy, reszta wraca z powodem (`NEED_SYNC`, `NO_SOURCE`, `NOT_READY`, `BAD_RANGE`, `NOT_FOUND`, `QUEUE_LIMIT`). Limit kolejki Bastionu: łącznie 12 aktywnych zadań na użytkownika (`BASTION_ACTIVE_CAP`); pliki, klipy gotowe i już zamówione nie liczą się do limitu. Błąd jednego klipu nie wstrzymuje paczki.

### 10.6 Odstępstwa
- Dodatkowy powód `BAD_RANGE` (poza listą z kontraktu) i `QUEUE_LIMIT` (tylko paczka).
- Wariant z planszą powstaje w kolejce mediów, która sprawdza bazę co 30 s; gdy zwykły MP4 z Bastionu skończy się później, plansza dojdzie przy najbliższym przebiegu (do ok. 30 s).
- Dla klipu na linku `media` klipu (blok Bastionu) pozostaje `null`; stan pobierania czytaj z planu.


## 11. Teczka pary - Dysk Google (30.10.2026)
Kod: `app/mentor_drive.py` (trasy, kolejka, worker), `app/mentor_drive_rules.py` (reguły czyste), `app/mentor_drive_google.py` (jedyna warstwa z prawdziwą siecią Google, podmieniana w testach przez `set_api`), `app/mentor_drive_tables.py`; testy `tests/test_mentor_drive.py`. Decyzje właściciela: pamięć `klipy-folder-i-dysk-google`, `pobieranie-klipow-decyzje`.

### 11.1 Model
- JEDNO połączenie na parę = konto Google osoby, która podłączyła (`mentor_drive_connections.owner_judge_id`). Serwer ZAWSZE działa tokenem tej osoby, więc partner nie potrzebuje zgody Google, a ograniczenie `drive.file` (aplikacja widzi tylko pliki, które sama utworzyła albo które wskazał użytkownik) nie dotyczy widoku wspólnego: widok to NASZA księga (`mentor_drive_files`), nie przeszukiwanie Dysku.
- Zakres OAuth: wyłącznie `https://www.googleapis.com/auth/drive.file`; `access_type=offline`, `prompt=consent`, `include_granted_scopes=false`. Callback sprawdza, że zakres faktycznie przyszedł (inaczej wynik `scope`, nic nie zapisujemy).
- Tokeny: AES-GCM (klucz z `MENTOR_DRIVE_TOKEN_KEY`, inaczej pochodna `SECRET_KEY`), związane z parą (AAD `mentor-drive:<pair_id>`), nigdy w odpowiedziach ani logach. Access token odświeżany leniwie.
- Partner dostaje dostęp do folderu przez `permissions.create` (rola writer, e-mail z powiadomieniem). Błąd nadania NIE blokuje: zostaje w `partner.share_status = error` + `share_error`, odpowiedź 200.
- Flaga `MENTOR_DRIVE_ENABLED` (domyślnie WYŁĄCZONA, czeka na klauzulę RODO): wszystkie trasy poza `/drive/status` oraz worker. Trasa zwraca 403 `{"error":"DRIVE_OFF","code":"DRIVE_OFF","message":...}`.
- Uprawnienia: odczyt (`GET /drive`, `/tree`) = dostęp do pary; zapis (`connect`, `save`, `folder`, `share`, `DELETE`) = akcja `video` (para, mentor, admin); `folder`/`share`/`DELETE` dodatkowo tylko właściciel połączenia albo admin (`403 DRIVE_NOT_OWNER`); `picker-token` TYLKO właściciel (token nie wychodzi do partnera). Podłączyć Dysk może każdy z pary/mentorów, ale gdy ktoś już podłączył (stan `connected`), inna osoba dostaje `409 DRIVE_ALREADY_CONNECTED` (przejęcie dopiero w stanie `needs_reconnect`; inne konto = nowy wybór folderu).

### 11.2 Trasy (prefiks `/mentor-panel`, `act_as` działa, błędy `{"error": "<KOD>", "code", "message"}`, NIGDY 401)
- `GET /drive/status` -> `{enabled, configured, reason: null|"DRIVE_OFF", message, app_id, scope}` (klient pyta o to przed rysowaniem).
- `GET /pairs/{p}/drive` -> `{enabled, configured, pair_id, state: "disconnected"|"connected"|"needs_reconnect", connected_by: {judge_id, name, is_me}|null, is_owner, can_manage, google_email, connected_at, folder: {id, name, url}|null, folder_problem: null|"FOLDER_GONE", layout, layout_options[], partner: {email, share_status: "none"|"ok"|"error"|"owner", share_error, shared_at}|null, reconnect_reason, counts: {waiting, queued, uploading, saved, failed}}`.
- `POST /pairs/{p}/drive/connect {return_url?}` -> `{url, expires_in}`; klient otwiera `url` (przeglądarka / `Linking`). `return_url` musi być z listy (`MENTOR_DRIVE_RETURN_HOSTS`, domyślnie bazapodreka.app i bazaapp.online; http tylko localhost; schemat `baza://`), inaczej `422 RETURN_URL`. Po zgodzie Google woła callback: `303` na `return_url?drive=connected|denied|scope|error&pair=<id>` (bez `return_url`: prosta strona HTML). Po powrocie klient odświeża `GET /drive`. Błędy: `503 DRIVE_NOT_CONFIGURED`, `409 DRIVE_ALREADY_CONNECTED`.
- `GET /drive/callback?code&state&error` (bez logowania, adres z konsoli Google): state podpisany HMAC, ważny 15 min; zły albo wygasły daje `400 BAD_STATE`.
- `POST /pairs/{p}/drive/picker-token` -> `{access_token, expires_in, app_id, scope}` (token właściciela do Google Pickera; `app_id` = numer projektu 1097952142834; Picker ma pokazać widok folderów i zwrócić `id` wybranego folderu). `Cache-Control: no-store`.
- `POST /pairs/{p}/drive/folder {file_id | create: true, name?, layout?}` -> stan jak `GET /drive`. `file_id` z Pickera (sprawdzamy: folder, nie kosz) albo `create` (domyślna nazwa `BAZA - Teczka pary: Imię Nazwisko i Imię Nazwisko`). Samo `layout` (`match_category` domyślny | `match` | `category` | `flat`) zmienia układ podfolderów. Błędy: `422 FILE_ID|NOT_A_FOLDER|FOLDER_TRASHED|LAYOUT|NOTHING_TO_DO`, `409 FOLDER_UNAVAILABLE` (folder niewidoczny dla BAZY: wybierz go przez Picker). Nowy folder zeruje i automatycznie ponawia nadanie dostępu znanemu partnerowi, czyści `folder_problem` i budzi kolejkę.
- `POST /pairs/{p}/drive/share {email}` -> stan (200 także gdy Google odmówi: czytaj `partner.share_status/share_error`); `422 EMAIL`, `409 NO_FOLDER`. Adres własnego konta daje `owner`.
- `DELETE /pairs/{p}/drive` -> stan `disconnected`. Token odwołany u Google, kolejka (oczekujące/trwające) anulowana; PLIKI ZOSTAJĄ na Dysku, zapisane wiersze księgi zostają w drzewie.
- `GET /pairs/{p}/drive/tree?since=` -> `{items[], cursor, full, rev, state, layout}`. `item = {id, clip_id, match_id, match, category, name, title_card, author: {judge_id, name}, thumb, web_view_link, status: "waiting"|"queued"|"uploading"|"saved"|"failed"|"cancelled", error, size, created_at, updated_at, done_at}`. Bez `since` pełna lista (bez anulowanych); z `since` (= `cursor` z poprzedniej odpowiedzi, czas ISO) tylko zmiany, razem z anulowanymi. Zły `since`: `422 BAD_SINCE`.
- `POST /pairs/{p}/drive/save {clip_ids[] | match_id, title_card}` -> `{items: [{clip_id, status: "queued"|"waiting"|"requeued"|"already_queued"|"already_saved"|"rejected", file_id?, web_view_link?, reason?, hint?}], accepted}`. Do 50 klipów (`422 TOO_MANY`, `422 NO_CLIPS`). `409 DRIVE_NOT_CONNECTED|NO_FOLDER`. Autor = kto kliknął. Gdy MP4 klipu jeszcze nie ma, serwer zamawia go tak jak `POST /clips/{id}/mp4` (stan `waiting`), a odrzucenia mają te same powody co plan pobierania (`NEED_SYNC`, `NO_SOURCE`, `BAD_RANGE`...). `already_saved` nie robi dubla; nieudany (`failed`) wraca do kolejki jako `requeued`. Zapis jest przyjmowany także w stanie `needs_reconnect` (zadania czekają).
- `POST /pairs/{p}/drive/verify {clip_ids?[], match_id?}` -> `{items: [{clip_id, status: "saved"|"gone", web_view_link}], checked, gone}`. Dla zapisów (`done`) pyta Google `files.get(id,trashed,webViewLink)` tokenem właściciela połączenia; widzą oboje z pary. Bez filtra: 50 najdawniej sprawdzanych (`verified_at`), z filtrem do 200; po 5 zapytań naraz, pliki w drodze pomijane. `gone` WYŁĄCZNIE przy 404 pliku albo `trashed=true`: wpis dostaje stan `cancelled` + `error=DRIVE_GONE` (stare buildy znają ten stan, drzewo go nie pokazuje, `counts` nie liczy, `save` zapisuje od nowa jako `requeued`). Sieć, 403, limity, 5xx = zostaje `saved`; 401/cofnięty token = `mark_needs_reconnect`, wpisy zostają. Nieaktualny link jest podmieniany. `409 DRIVE_NOT_CONNECTED|DRIVE_NEEDS_RECONNECT`. `save` przed `already_saved` sprawdza plik, jeśli nie był sprawdzany od 10 min. Tło: `run_drive_verifier` raz na dobę na parę, wyłącznik `MENTOR_DRIVE_VERIFY=0`. `ensure_path` sprawdza zapamiętane podfoldery (404/kosz = zakłada od nowa). `GET /drive` i `/tree` nie wołają Google.
- Na żywo: każda zmiana księgi podbija rewizję panelu ze scope `drive` (`GET /changes` -> `scopes` zawiera `"drive"`; `ALL_SCOPES` też), a `tree?since=` oddaje różnicę.

### 11.3 Kolejka i worker
- Kolejka trwała w `mentor_drive_files` (unikalne `pair_id + clip_id + variant`, `variant` = `plain`|`card`). Stany: `waiting_mp4` -> `queued` -> `working` -> `done` | `failed` | `cancelled`. Dzierżawa `lease_until` (10 min, odnawiana po każdej części), przejęcie zgodnym UPDATE-em jak w kolejce Bastionu; 2 pętle (`run_drive_worker`, start z `main.py`, bez flagi nic nie robią).
- Strumień z R2 (`get_object`) do Dysku przez resumable upload, części po 8 MiB, cały plik nigdy w pamięci. Podfoldery wg układu pary (domyślnie mecz > kategoria, nazwy jak w planie pobierania), find-or-create z pamięcią id w `mentor_drive_folders`. Plik dostaje `appProperties.baza_file = <id zadania>`: po restarcie, który zdarzył się po wysłaniu a przed zapisem, zadanie znajduje już istniejący plik zamiast wysyłać drugi.
- Błędy: chwilowe (sieć, 5xx, limity) to ponowienia 30 s / 2 min / 10 min / 30 min / 2 h / 6 h, po 6 próbach `failed` z kodem w `error` (`GOOGLE_<powód>`, `MP4_MISSING`, `MP4_FAILED`, `MP4_TIMEOUT` po 24 h oczekiwania); folder zniknął (404/odmowa): `folder_problem = FOLDER_GONE`, zadania czekają bez zużycia prób do wyboru nowego folderu.
- Cofnięty/wygasły token (`invalid_grant`, 401): `state = needs_reconnect`, zadania czekają bez zużycia prób, JEDEN push do właściciela połączenia (`data.target = drive`, `drive = reconnect`, `tag = mentor-drive-reconnect-<pair>`), trasy odpowiadają `409 DRIVE_NEEDS_RECONNECT`. Ponowne połączenie tym samym kontem zachowuje folder i wznawia kolejkę.

### 11.4 Zmienne środowiskowe
`MENTOR_DRIVE_ENABLED` (flaga, domyślnie wyłączona), `MENTOR_DRIVE_TOKEN_KEY` (opcjonalna, base64 32 B; bez niej pochodna `SECRET_KEY`), `MENTOR_DRIVE_REDIRECT_URI` (domyślnie `https://zprp-backend-production.up.railway.app/mentor-panel/drive/callback`), `MENTOR_DRIVE_APP_ID` (domyślnie `1097952142834`), `MENTOR_DRIVE_RETURN_HOSTS`. Klucze Google to istniejące `GOOGLE_CLIENT_ID/SECRET` (kalendarz); tokeny Dysku są osobne od tokenów kalendarza.

### 11.5 Odstępstwa i uwagi
- Dodatkowa trasa poza listą: `GET /drive/status`. Picker i `folder` są tylko dla właściciela połączenia; partner widzi stan i drzewo oraz może zapisywać klipy.
- Miniatura w drzewie to `thumbnail_url` nagrania klipu (nie `thumbnailLink` Dysku, który wymaga tokenu).
- `GET /drive/tree` nie przeszukuje Dysku: pliki wrzucone na Dysk ręcznie nie są widoczne (decyzja właściciela).

### 11.6 Dostęp do folderu, goście i dziennik (31.10.2026)
Decyzje właściciela: zapraszać można DOWOLNY adres (np. mentora); rola `reader` (domyślna) albo `writer`, zmienialna. Zapraszać, zmieniać rolę i odbierać dostęp mogą OBIE osoby z pary (serwer używa tokenu z połączenia pary), a także osoba, która podłączyła Dysk, i administrator. Pozostałe trasy bez zmian (folder, Picker, odłączenie dalej tylko właściciel połączenia). Zakres OAuth zostaje `drive.file`, żadnych nowych uprawnień Google. Dziennik obejmuje WYŁĄCZNIE działania z BAZY (nie to, co ktoś zrobił bezpośrednio na Dysku).

Trasy (prefiks `/mentor-panel/pairs/{p}/drive`, błędy w kopercie `derr`):
- `GET /access` -> `{people[], checked_at, stale, can_manage, limits: {max_guests, used}}`. Odczyt NA ŻYWO (`permissions.list`). `person = {permission_id, email, name, photo_url, role: "owner"|"writer"|"reader"|"other", kind: "owner"|"partner"|"guest"|"outside", judge_id, can_remove, can_change_role}`. `kind`: `owner` = właściciel folderu, `partner` = adres z `partner.email`, `guest` = dodany z BAZY (ostatnie zdarzenie `invited` w dzienniku), `outside` = dodany bezpośrednio na Dysku (też można usunąć). Osoby z BAZY (właściciel, partner gdy jest jedyną drugą osobą pary) mają `name`, `judge_id` i `photo_url` z danych BAZY; pozostali `displayName` (albo e-mail) i `photoLink` tylko gdy zaczyna się od `https://`. Kolejność: owner, partner, guest, outside. Przy 403/sieci/429/5xx oddaje OSTATNI zapamiętany odczyt z `stale = true` i jego `checked_at` (kolumna `access_snapshot` połączenia, czyszczona przy zmianie folderu); gdy odczytu jeszcze nie było: `502 GOOGLE_UNAVAILABLE`/`409 FOLDER_UNAVAILABLE`. 401/`invalid_grant` = `409 DRIVE_NEEDS_RECONNECT` (jak w reszcie). Bez folderu: pusta lista. `can_manage = false` (np. sam mentor z wglądem) znaczy: czyta, nie zmienia.
- `POST /access {email, role?: "reader"|"writer"}` -> jak `GET /access`. Nadaje `permissions.create`; adres, który już ma dostęp, dostaje nową rolę zamiast dubla. Błędy: `422 EMAIL|ROLE|OWNER_EMAIL` (konto właściciela folderu), `422 NOT_GOOGLE_ACCOUNT` (adres niezwiązany z kontem Google), `409 GUEST_LIMIT` (20 osób poza właścicielem i partnerem), `429 INVITE_LIMIT` (30 nowych zaproszeń na dobę na parę; liczone z dziennika w bazie, nie z pamięci procesu; zmiana roli nie liczy się), `403 DRIVE_NOT_MANAGER`, `409 DRIVE_NOT_CONNECTED|NO_FOLDER`. Google wysyła zaproszenie z konta właściciela połączenia.
- `PATCH /access/{permission_id} {role}` i `DELETE /access/{permission_id}` -> jak `GET /access`. `permission_id` walidowany (`^[A-Za-z0-9_.-]{1,120}$`, `422 PERMISSION_ID`); nieobecny na liście = `404 PERMISSION_NOT_FOUND`; właściciel folderu = `409 OWNER_PROTECTED` (nie da się go usunąć ani zmienić roli). DELETE jest idempotentny wobec 404 z Google.
- `GET /activity?limit=30&before=<kursor>` -> `{items: [{id, kind, at, actor: {judge_id, name, photo_url}|null, details}], next}`; `limit` 1-100, od najnowszych, `next` = kursor do `before` (null na końcu), zły kursor `422 BAD_CURSOR`. Czytają ci sami co `GET /drive`. `kind`: `connected`, `disconnected`, `folder_changed`, `layout_changed`, `invited`, `role_changed`, `access_removed`, `clip_saved`, `clip_gone`. `details` z białej listy kluczy: `email, role, old_role, folder_name, layout, clip_id, clip_title, match_label, file_name` (dodatkowy klucz `layout` przy `layout_changed`); nigdy tokenów ani adresów podpisanych. `actor = null` = system (np. dobowe sprawdzanie, które wykryło `clip_gone`).
- Dawne `partner.*` i `POST /share` działają jak dotąd (nadanie partnerowi też trafia do dziennika jako `invited`, rola `writer`). Spójność: zaproszenie albo zmiana roli adresu równego `partner.email` ustawia `share_status = ok`; odebranie dostępu partnerowi zeruje `partner` (`partner_email`, `share_status = none`). Nowa trasa NIE ustawia partnera sama (to robi `POST /share`).

Dziennik: tabela `mentor_drive_log` (append-only; `id`, `pair_id`, `kind`, `actor_id`, `acted_by`, `details` JSON, `created_at`; indeks `pair_id + created_at`), tworzona przez `metadata.create_all`, plus idempotentne `CREATE INDEX IF NOT EXISTS` i `ADD COLUMN IF NOT EXISTS access_snapshot` w `MIGRATIONS`. Zapis NIGDY nie blokuje akcji (`log_event` połyka błąd i tylko ostrzega). Aktor: przy `act_as` w odpowiedzi jest RZECZYWISTY aktor, czyli administrator (`acted_by`), a w tabeli zostają oba (`actor_id` = mentor, w którego oczach, `acted_by` = administrator); tak samo `_touch` zapisuje `acted_by` w `mentor_audit`. `connected` niesie `acted_by` w podpisanym `state` (pole `a`). `clip_saved` ma id deterministyczne `cs-<id wpisu księgi>-<done_at>`: przy starcie pierwszy worker (`backfill_activity`) jednorazowo i idempotentnie uzupełnia je z `mentor_drive_files` (stan `done`, aktor = autor wpisu), więc dziennik nie jest pusty po wdrożeniu, a zapis na żywo i uzupełnienie nigdy nie zdublują tego samego wpisu.

Zmiana folderu: goście NIE przechodzą automatycznie na nowy folder (mógłby zawierać cudze pliki); partner tak jak dotąd. Stary folder zachowuje swoje uprawnienia, a dziennik zapisuje `folder_changed`. Lista dostępu pokazuje zawsze bieżący folder.

Nie sprawdzono na prawdziwym Google: dokładna odpowiedź przy zaproszeniu adresu bez konta Google (kod traktuje każde 400 z `create_permission` jako `NOT_GOOGLE_ACCOUNT`), pole `photoLink` zwykle puste przy `drive.file`, a `permissions.list` dla folderu wybranego Pickerem.

## 12. Nagrania Veo (31.10.2026)

Link `https://app.veo.co/matches/<slug>/` jest pełnoprawnym nagraniem, `provider = "veo"`. Gra prosto z MP4 na `c.veocdn.com` (bez kopii u nas), na stronie i w aplikacji jak YouTube i Bastion. Veo blokuje iframe (`X-Frame-Options: DENY`). **API Veo jest nieoficjalne** (`app.veo.co/api/app/matches/<slug>/` i `.../videos/`, bez logowania), może się zmienić; warunków Veo nie sprawdzano. Kod: `app/mentor_veo_rules.py` (czyste), `app/mentor_veo.py` (sieć, baza, trasa).

### 12.1 Obiekt Video (provider `veo`)
Te same pola co reszta, plus: `play_url` (najlepszy MP4 1080p `standard`; czasowy, nie zapisuj go po stronie klienta), `playable` (bool: `veo_status == "ok"` i adres na `c.veocdn.com`), `thumbnail_url`, `duration_s`, `title`, **`veo_status`** `ok | private | gone | unavailable | processing`, **`veo_checked_at`** (ISO UTC ostatniego UDANEGO odczytu, `null` gdy jeszcze nie było) i dodatkowo `veo_message` (polski tekst do karty dla stanu innego niż `ok`, `null` przy `ok`). Dla innych providerów `veo_status`, `veo_checked_at`, `veo_message` to `null`. `url` zostaje kanonicznym adresem strony `https://app.veo.co/matches/<slug>` (do przycisku „Otwórz w Veo”). Kind nagrania: `link`.
- `private`: 401/403 albo `is_accessible=false` albo `privacy` niepubliczne bez żadnego adresu pliku. `gone`: 404/410. `processing`: Veo nie wystawiło jeszcze wariantu. `unavailable`: Veo nie odpowiada, 5xx, zły kształt odpowiedzi, plik spoza `c.veocdn.com`.
- **Błąd sieci, 5xx, 429 lub nieczytelna odpowiedź NIE zmieniają dobrego stanu** (np. `ok` nie staje się `gone`); `unavailable` dostaje tylko nagranie, które nigdy nie było czytane.

### 12.2 Rozpoznawanie i odczyt
- Slug ścisłym wzorcem `^[A-Za-z0-9][A-Za-z0-9_-]{5,119}$`, host dokładnie `app.veo.co`, ścieżka `/matches/<slug>[/]`. Dodanie linku (`POST .../matches/{m}/videos`, także `POST /mentor-evaluations/match/{m}/videos` aplikacji) sprowadza go do `https://app.veo.co/matches/<slug>` (bez zapytania i ukośnika), więc ten sam mecz nie powstaje dwa razy. Zły slug albo obca domena = zwykły link (`provider "video"`), Veo nie jest wołane.
- Stan leży w `mentor_match_videos.veo_json` (nowa kolumna). `GET .../videos` i odpowiedź dodania/PATCH używają zapisu: świeży (TTL **6 h**) nie woła Veo; przeterminowany jest zwracany od razu, a odświeżenie idzie w tłe (lista się nie blokuje); nagranie sprawdzane pierwszy raz dostaje do 4 s, potem też dokończy się w tle. Po nieudanej próbie następna nie wcześniej niż po 5 min.
- Wywołania tylko do https `app.veo.co` (przekierowania śledzone ręcznie i sprawdzane), odpowiedź JSON do 512 KB, limit 8 s. Plik tylko z https `c.veocdn.com`, także po przekierowaniach.
- **Migracja** `provider in ('video','other')` + adres `.../app.veo.co/matches/...` na `veo` jest idempotentnym `UPDATE` w `MIGRATIONS` (`app/mentor_evaluation_tables.py`, `VEO_PROVIDER_MIGRATION`); do czasu jej wykonania odczyt sam rozpoznaje stary zapis. Uwaga: dotychczasowy zwykły link ma w bazie provider `video` (nie `other`), migracja obejmuje oba.

### 12.3 `POST /mentor-panel/pairs/{pair_id}/matches/{match_id}/videos/{video_id}/veo/check`
(adres zgodny z istniejącym wzorcem tras nagrań, z `match_id`). „Sprawdź ponownie”: odświeża stan i zwraca obiekt Video jak `PATCH .../videos/{id}`. Dostęp: każdy z pary i jej mentorów (jak odczyt). Częściej niż co 10 s zwraca zapis bez wołania Veo. `422 NOT_VEO`, gdy nagranie nie jest z Veo, `404 VIDEO_NOT_FOUND` jak wszędzie.

### 12.4 Klipy MP4 z Veo
- Pełne pobieranie MP4 jak dla Bastionu: klip na nagraniu Veo albo klip z YouTube/Vimeo przeliczony z synchronizacji dwoma gwizdkami (`NEED_SYNC` jak dotąd). Plansza, wariant `title_card`, nazwy, Teczka na Dysku bez zmian. Pierwszeństwo źródła przy klipie z linku: własny plik, **Veo**, Bastion. `source` w planie: `"veo"`, `estimated_s` około 20 s (+10 z planszą).
- Wycinanie bez pobierania całego pliku: ta sama kolejka ffmpeg (jedno naraz), `-ss` PRZED `-i` z HTTP Range, opcje wejścia `-protocol_whitelist https,tls,tcp,crypto -rw_timeout -reconnect`; limit 15 min. Adres Veo odświeżamy przy zamówieniu i jeszcze raz tuż przed cięciem; łańcuch przekierowań pliku sprawdzamy sami (Range 0-0), a ffmpeg dostaje adres końcowy.
- Błędy `409` z polskim tekstem: `VEO_PRIVATE` („To nagranie w Veo jest prywatne…”), `VEO_GONE` („…zostało usunięte z Veo albo link jest nieprawidłowy”), `VEO_PROCESSING`, `VEO_UNAVAILABLE`. Te same kody są w `GET /clips/{id}/download-plan` jako `reason` (z `hint`, `can_download = false`).
- Poprawiony komunikat `NO_SOURCE` („wideo-link”): „Ten klip jest zaznaczony na wideo-linku (np. YouTube lub Vimeo), z którego nie zrobimy pliku. Dodaj do meczu nagranie z Veo lub Bastionu albo wgraj własny plik, a potem zsynchronizuj je z linkiem.”

### 12.5 Nie sprawdzono
Cięcia ffmpeg na prawdziwym pliku Veo (lokalnie brak ffmpeg z https/mov, Dockera nie uruchamiano); sprawdzono parser na prawdziwym nagraniu i `206` na Range. Czy Veo zmienia adres pliku w czasie dłuższym niż 6 h, nie wiadomo.

## 13. Zrzuty klatek (02.11.2026)

Zrzut klatki to nowy byt w meczu pary: moment nagrania (`at_s` z ułamkiem sekundy) z rysunkiem, własnym opisem, kategoriami i wątkiem. Leży wśród klipów, ale jest osobną tabelą (`mentor_shots`, `app/mentor_shot_tables.py`); może być **samodzielny** albo **przy klipie**. Decyzje właściciela: pamięć `zrzuty-klatek-decyzje`. Kod: `app/mentor_shots.py` (trasy, dołączanie, źródła obrazu), `app/mentor_shot_rules.py` (reguły czyste), `app/mentor_shot_render.py` (Pillow), Teczka w `app/mentor_drive.py`; testy `tests/test_mentor_shots.py`. Prefiks tras `/mentor-panel`, autoryzacja i `act_as` jak przy klipach, błędy `{detail: {code, message}}` po polsku (Teczka: koperta z `error`, jak reszta Teczki).

### 13.1 Obiekt `Shot`
```json
{
  "id": "9f2c...", "pair_id": "pair-1", "match_id": "m1", "video_id": "v1",
  "at_s": 110.534, "title": "Faul w ataku", "note": "Ręka na biodrze", "category_ids": ["cat1"],
  "shapes": [ {"type": "ellipse", "cx": 0.5, "cy": 0.5, "rx": 0.1, "ry": 0.15, "color": "#ff0000", "width": 0.005} ],
  "view": {"cx": 0.4, "cy": 0.45, "zoom": 2.5},
  "clip_id": "c1", "attach_mode": "auto",
  "image_status": "ready", "image_reason": null, "image_message": null, "image_source": "browser",
  "image_url": "https://...podpisany...", "thumb_url": "https://...podpisany...", "width": 1280, "height": 720,
  "author": {"judge_id": "101", "name": "Anna Nowak"}, "acted_by": null,
  "created_at": "...", "updated_at": "...", "can_edit": true,
  "threads": {"total": 1, "open": 1, "comments": 2}
}
```
- `at_s`: sekundy od początku nagrania, zaokrąglone do milisekundy, `0..czas nagrania` (bez znanej długości do 6 h). Po utworzeniu **niezmienne** (inny moment = nowy zrzut).
- `title` do 80 znaków, `note` do 1000; długich myślników serwer nie przyjmuje (zamienia na `-`). `category_ids` jak przy klipach (kategorie pary albo globalne, bez zarchiwizowanych).
- `attach_mode`: `auto` (serwer sam dobiera klip), `manual` (ktoś dołączył do klipu), `detached` (ktoś odłączył; nie wraca sam). `clip_id` null = zrzut samodzielny.
- `image_status`: `ready` (jest obraz) | `processing` (serwer wycina klatkę, klient pyta `GET /shots/{id}` co 1-2 s) | `none` (brak obrazu, patrz `image_reason`) | `failed` (próba się nie udała, `image_reason` mówi dlaczego; można ponowić). `processing` starsze niż 5 minut serwer zwraca jako `failed` z `FRAME_TIMEOUT` (przerwane restartem).
- `image_reason` (kod) i `image_message` (polski tekst do pokazania wprost): `YOUTUBE_NO_IMAGE`, `LINK_NO_IMAGE`, `BASTION_OFF`, `BASTION_NOT_CONNECTED`, `BASTION_AUTH_REQUIRED`, `BASTION_UNAVAILABLE`, `BASTION_FRAME_FAILED`, `VIDEO_NOT_READY`, `FFMPEG_MISSING`, `FRAME_FAILED`, `FRAME_TIMEOUT`, `STORAGE_OFF`, `VEO_PRIVATE`, `VEO_GONE`, `VEO_PROCESSING`, `VEO_UNAVAILABLE`.
- `image_source`: `browser` (wgrane z przeglądarki) | `server` (klatka wycięta przez serwer) | null. `image_url` i `thumb_url` to adresy PODPISANE (ważne ok. 6 h, JPEG): wolno je wyświetlać, nie zapisuj ich po stronie klienta ani w logach. Gdy `image_status != ready`, są null. `width`/`height` to wymiary obrazu w pikselach (kształty liczone względem tego kadru).
- Kosz jak przy klipach: `DELETE` ustawia `deleted_at`, wiersz zostaje, z list znika, obraz w magazynie jest kasowany, wątki zostają.

### 13.2 `shapes` (kształty, współrzędne 0..1 względem kadru)
Lista do **40** kształtów, JSON do **48 KB**. Każdy ma `type`, `color` (`#rrggbb`, domyślnie `#ffd60a`), `width` (grubość linii jako ułamek SZEROKOŚCI obrazu, `0.001..0.05`, domyślnie `0.005`; na małych obrazach serwer wymusza minimum 2 px) i opcjonalne `id` (do 40 znaków, klient może nosić własny klucz). `x`/`cx`/`rx` są względem szerokości, `y`/`cy`/`ry` względem wysokości. Współrzędne poza `0..1`, `NaN`, nieznane typy i złe kolory dają `422 SHOT_SHAPES_INVALID` z numerem zaznaczenia (`"Zaznaczenie nr 2: ..."`); nic nie jest po cichu poprawiane.

| `type` | pola | uwagi |
|---|---|---|
| `ellipse` | `cx, cy, rx, ry` | obrys (nie koło: `rx` i `ry` osobno), promienie > 0 |
| `arrow` | `x1, y1, x2, y2` | grot w punkcie `x2,y2`; zerowa długość odrzucona |
| `text` | `x, y, text, size` | `x,y` lewy górny róg; `text` do 120 znaków, jedna linia; `size` = wysokość tekstu jako ułamek WYSOKOŚCI obrazu `0.02..0.2` (domyślnie `0.05`); serwer przesuwa tekst, żeby mieścił się w kadrze |
| `free` | `points: [[x, y], ...]` | rysunek odręczny, 2 do 300 punktów |
| `spotlight` | `cx, cy, rx, ry, dim` | reflektor: wszystko poza elipsą przyciemnione, `dim 0.2..0.9` (domyślnie `0.6`); najwyżej **1** na zrzut; `color`/`width` rysują obwódkę |
| `loupe` | `cx, cy, r, zoom` | lupa w miejscu: koło o promieniu `r` (ułamek SZEROKOŚCI, `0.02..0.5`, domyślnie `0.1`) pokazuje powiększenie `zoom` (`1.5..8`, domyślnie `2.5`) okolicy `cx,cy`; najwyżej **3** na zrzut | **Lupa ze źródłem (opcjonalne `px, py`, 0..1, oba albo żadne, inaczej `422 SHOT_SHAPES_INVALID`):** `px,py` to środek koła POWIĘKSZENIA, a `cx,cy` zostaje środkiem ŹRÓDŁA; `r` to promień powiększenia (ułamek szerokości), promień źródła = `r/zoom`. Bez `px,py` lupa działa w miejscu jak dotąd.

Przykład:
```json
[
  {"type": "ellipse", "cx": 0.42, "cy": 0.55, "rx": 0.06, "ry": 0.12, "color": "#ff3b30", "width": 0.006},
  {"type": "arrow", "x1": 0.7, "y1": 0.2, "x2": 0.46, "y2": 0.45, "color": "#ffd60a"},
  {"type": "text", "x": 0.05, "y": 0.06, "text": "Kontakt w polu", "color": "#ffffff", "size": 0.06},
  {"type": "free", "points": [[0.1, 0.8], [0.15, 0.78], [0.22, 0.8]], "color": "#34c759", "width": 0.008},
  {"type": "spotlight", "cx": 0.42, "cy": 0.55, "rx": 0.15, "ry": 0.25, "dim": 0.7},
  {"type": "loupe", "cx": 0.62, "cy": 0.4, "r": 0.1, "zoom": 3}
]
```
Kolejność w PNG: reflektor, lupy, potem wszystkie linie i tekst (lupa i reflektor dostają obwódkę w kolorze kształtu). Każda linia ma ciemną obwódkę, żeby było ją widać na jasnej murawie i w ciemnej hali. Ten sam rysunek klient rysuje na żywym filmie (YouTube bez obrazu) tym samym kontraktem. Lupa z `px,py`: najpierw półprzezroczysty stożek (kolor kształtu) między małym kółkiem źródła a kołem powiększenia, potem koło powiększenia; stożek, kółko źródła i dwie styczne mają obwódkę w kolorze i grubości kształtu (styczne z ciemną obwódką jak inne linie). Treść powiększenia zawsze z oryginalnej klatki (nie z reflektora ani innych lup).

#### 13.2a Kadr zrzutu (`view`)
Pole `view` zrzutu: `{"cx": 0..1, "cy": 0..1, "zoom": 1..6}` albo `null` (cała klatka). Zrzut zrobiony w zoomie Kina zachowuje kadr; obraz w magazynie to nadal cała klatka, a kształty zostają w ułamkach CAŁEJ klatki. Okno kadru ma szerokość i wysokość `1/zoom` klatki, jest wyśrodkowane w `cx,cy` i dosunięte do krawędzi klatki (nie zmniejsza się). `zoom <= 1` serwer zapisuje jako `null`; stare zrzuty mają `null`. Przyjmowane w `POST /pairs/{id}/shots` i `PATCH /shots/{id}` (PATCH bez pola nie rusza kadru, `view: null` czyści), zwracane we WSZYSTKICH odpowiedziach zrzutu (`Shot.view`, lista, pokój meczu). Błąd walidacji: `422 SHOT_VIEW_INVALID`. Kolumna `mentor_shots.view_json` (migracja `ADD COLUMN IF NOT EXISTS`).

### 13.3 Trasy
- `GET /pairs/{pairId}/shots?match_id=&clip_id=&video_id=&category=&author=&q=&standalone=` → `{shots: Shot[], rev}` (od najnowszych, do 1000; `standalone=true` = tylko bez klipu). Dostęp: każdy z pary i mentorów oraz komisja (odczyt).
- `GET /shots/{id}` → `Shot` (tym pytamy o `processing`).
- `POST /pairs/{pairId}/shots` body `{match_id, video_id, at_s, title?, note?, category_ids?, shapes?, view?, clip_id?, attach_mode?, server_frame?}` → `Shot`. Akcja `create` (para, mentor, administrator; komisja nie). Dołączanie: bez `clip_id` i `attach_mode` = `auto` (patrz 13.4); `clip_id` = `manual` (klip musi być z tego samego meczu: `422 SHOT_CLIP_MATCH`, `404 NOT_FOUND`); `attach_mode: "detached"` = samodzielny. Inne `attach_mode` przy tworzeniu: `422 SHOT_ATTACH_MODE`. `server_frame: true` od razu zamawia obraz z serwera (13.5). Limit **300** zrzutów na mecz (`409 SHOT_LIMIT`). Błędy: `422 SHOT_AT|SHOT_AT_RANGE|SHOT_SHAPES_INVALID|SHOT_SHAPES_TOO_MANY|SHOT_SHAPES_TOO_LARGE`, `404 VIDEO_NOT_FOUND`.
- `PATCH /shots/{id}` body (wszystko opcjonalne) `{title, note, category_ids, shapes, view, clip_id, attach_mode}` → `Shot`. Tylko autor albo administrator (jak klipy: `403`). `clip_id: "<id>"` = dołącz ręcznie (`manual`), `clip_id: null` = odłącz (`detached`), `attach_mode: "auto"` = wróć do automatu (serwer wybiera od nowa). `shapes` zastępuje całą listę (`[]` czyści rysunek). `at_s` nie zmienia się.
- `DELETE /shots/{id}` → `{ok: true}`.
- `POST /shots/{id}/image` obraz z przeglądarki (np. `canvas.toBlob`): **surowe ciało** żądania, nagłówek `Content-Type: image/jpeg` albo `image/webp` (inne typy `415 SHOT_IMAGE_TYPE`; typ musi zgadzać się z magicznymi bajtami pliku). Limit **8 MB** (`413 SHOT_IMAGE_TOO_LARGE`), boki `64..4096 px` (`422 SHOT_IMAGE_SMALL|SHOT_IMAGE_DIMENSIONS`), uszkodzony plik `422 SHOT_IMAGE_CORRUPT`, pusty `422 SHOT_IMAGE_EMPTY`, brak magazynu `503 STORAGE_OFF`. Serwer dekoduje obraz, usuwa metadane, zapisuje JPEG (boki do 3840 px) i miniaturę 480 px; odpowiedź to `Shot` z `image_status: "ready"`, `image_source: "browser"`. Ponowne wgranie zastępuje obraz.
- `POST /shots/{id}/frame` obraz z serwera (13.5) → `Shot` z `processing` (albo od razu `none`/`failed` z powodem). Idempotentne, gdy zadanie trwa.
- `GET /shots/{id}/png?banner=false&shapes=true&view=true` pobranie PNG: odpowiedź to **sam plik** `image/png` z `Content-Disposition: attachment; filename="..."` (nazwa `<numer meczu> <tytuł> <mm-ss>.png`), `Cache-Control: private, no-store`. Pobierz przez `fetch` z nagłówkiem autoryzacji i zapisz jako blob (adresu podpisanego tu nie ma). `shapes=true` (domyślnie) wypala zaznaczenia (reflektor i lupa też), `shapes=false` oddaje samą klatkę; `banner=true` dokleja POD kadrem pasek (mecz z numerem, czas nagrania `mm:ss`, nazwa pierwszej kategorii), kadr zostaje nietknięty. Bez gotowego obrazu: `409 SHOT_NO_IMAGE` (z `message` z powodem, np. tekst o YouTube), `409 SHOT_IMAGE_PROCESSING`, `409 SHOT_IMAGE_FAILED`. Każdy z pary, mentorów i komisja. **`view=true` (domyślnie)**: po wypaleniu kształtów PNG jest tnięty do okna kadru zrzutu (13.2a) i skalowany LANCZOS do rozmiaru klatki; `view=false` = cała klatka; `shapes=false` też respektuje `view`; pasek (`banner`) zawsze pod kadrem, już po kadrowaniu. Zapis do Teczki (`drive/save-shots`) używa `view=true`.
- Wątek przy zrzucie: istniejące `POST /pairs/{pairId}/threads` z `target_kind: "shot"`, `target_id: <id zrzutu>` (te same pola, follow/mute, wzmianki, odpowiedzi, push). `GET .../threads?target_kind=shot&target_id=` listuje. `Thread` zrzutu ma dodatkowo `shot: {id, match_id, video_id, at_s, title, clip_id, image_status, thumb_url, deleted}`; wątek zrzutu nie ma `clip`/`anchor`. `deleted: true` po usunięciu zrzutu (wątek zostaje). `404 NOT_FOUND` dla nieistniejącego albo usuniętego zrzutu. Push ma `shotId` (obok `threadId`), link web `/mentor/{pair}/klipy?zrzut={id}&watek={threadId}`.
- Zmiany na żywo: każdy zapis podbija rewizję ze scope `shots` (jest w `ALL_SCOPES`, `GET /changes` go zwraca).

### 13.4 Dołączanie do klipów (automat)
- Nowy zrzut `auto`: dołącza się do klipu **na tym samym nagraniu** (`video_id`), w którego zakresie leży (`start_s <= at_s <= end_s`, brzegi włącznie); przy kilku wygrywa **najkrótszy** klip, przy remisie najstarszy.
- Nowy albo zmieniony (zmiana zakresu) klip zgarnia zrzuty `auto` bez klipu, które w nim leżą. Zrzut `auto` już przy tym klipie, który po zmianie zakresu wypadł z przedziału, wraca do stanu bez klipu (zostaje `auto`, więc może go zgarnąć inny klip). `manual` i `detached` zostają zawsze nietknięte (ręcznie dołączony przeżywa zmianę zakresu, odłączony ręcznie nie wraca sam).
- Usunięcie klipu zostawia zrzuty samodzielne: `auto` może od razu zostać zgarnięty przez inny klip w zakresie, `manual` staje się `detached`, `detached` bez zmian.
- Liczba zrzutów przy klipie: `Clip.shots_count` (liczba żywych zrzutów z `clip_id` tego klipu) jest w `GET /pairs/{id}/clips`, w `clips` pokoju meczu, w zestawieniach i wszędzie tam, gdzie klip idzie przez wspólny kształt; klipy-znaczniki z aplikacji (tylko do odczytu) mają `0`.
- `GET /pairs/{pairId}/matches/{matchId}` (pokój) dostaje listę `shots: Shot[]` (rosnąco po `at_s`), a każdy wątek meczu ze zrzutu ma `shot`.

### 13.5 Źródła obrazu
| źródło nagrania | `image_status` po utworzeniu | obraz z serwera (`/frame`) |
|---|---|---|
| własny plik (wgrany) | `none` | tak: ffmpeg na pliku z R2, `-ss` PRZED `-i`, jedna klatka, szerokość do 1920 px |
| Veo | `none` | tak: ffmpeg na adresie MP4 z `c.veocdn.com` (adres odświeżany i sprawdzany jak przy klipach MP4) |
| Bastion | `none` | tak, o ile `BASTION_ENABLED` i connector działa: istniejące `POST /frame` connectora z `at_s`, zakres domyślny, potem osobisty (konto użytkownika); do 80 s |
| YouTube | `none`, `YOUTUBE_NO_IMAGE` | nie: zrzut zostaje momentem z rysunkiem na żywym filmie |
| inny link (Vimeo itd.) | `none`, `LINK_NO_IMAGE` | nie |

- Obraz z serwera powstaje w tle: odpowiedź `POST` ma `processing`, gotowość klient sprawdza przez `GET /shots/{id}`. Przy porażce `failed` + `image_reason` (VEO_*, BASTION_*, `VIDEO_NOT_READY`, `FFMPEG_MISSING`, `FRAME_FAILED`, `FRAME_TIMEOUT`, `STORAGE_OFF`); `POST /frame` ponawia. Adresy źródeł (Veo, R2) nigdy nie trafiają do logów ani komunikatów.
- Zalecany przepływ klienta: na Veo i plikach i tak najpierw spróbować `canvas` w przeglądarce (`POST /image`); gdy się nie da (obca ramka, CORS), `POST /frame` albo `server_frame: true` przy tworzeniu. Dla Bastionu i YouTube przeglądarka nie odczyta obrazu z obcej ramki: Bastion ma `/frame` (dokładność zależy od connectora, patrz 13.8), YouTube nie ma obrazu wcale.

### 13.6 Teczka (Dysk Google)
`POST /pairs/{pairId}/drive/save-shots` body `{shot_ids: [..]}` (do 50) → `{items: [{shot_id, status, file_id?, web_view_link?, reason?, hint?}], accepted}`; `status`: `queued`, `requeued`, `already_queued`, `already_saved`, `rejected` (`reason`: `NOT_FOUND`, `SHOT_NO_IMAGE`, `SHOT_IMAGE_PROCESSING`, `SHOT_IMAGE_FAILED`, z polskim `hint`). Reszta jak `drive/save`: flaga `MENTOR_DRIVE_ENABLED`, akcja `video`, `409 DRIVE_NOT_CONNECTED|NO_FOLDER`, `403 DRIVE_OFF`, odmowa dla obcych i komisji.
- Zrzut idzie tą samą kolejką (`mentor_drive_files`, wariant `shot`, `clip_id` = id zrzutu) do tego samego podfolderu co klipy według układu pary (domyślnie mecz > kategoria, nazwy z planu pobierania). Plik to PNG z wypalonymi zaznaczeniami **i paskiem** (mecz, czas nagrania, kategoria), renderowany tuż przed wysyłką; nazwa jak w pobraniu. Zmiana rysunku po zapisie nie nadpisuje pliku na Dysku (żeby zapisać nową wersję, trzeba usunąć plik z Dysku; `drive/verify` oznaczy go `gone`, potem `save-shots` zapisze od nowa).
- `GET /drive/tree`: element ma `kind` (`clip` | `shot`) i `shot_id` (dla zrzutów; `clip_id` jest wtedy id zrzutu, `title_card` false).
- Dziennik (`GET /drive/activity`): nowe rodzaje `shot_saved` (przy udanym zapisie) i `shot_gone` (gdy `drive/verify` stwierdzi brak pliku), `details: {shot_id, shot_title, match_label, file_name}`.

### 13.7 Uprawnienia i prywatność
Odczyt (`GET`, PNG): każdy z pary, mentorzy, komisja, administrator; zapis (`create`): para, mentor, administrator; zmiana, usunięcie, obraz, `frame`: autor albo administrator (`403` dla pozostałych), tak jak klipy. Zrzut z cudzej pary: `403 NO_ACCESS`. Adresy podpisane (`image_url`, `thumb_url`, adresy źródeł) nie trafiają do logów ani do dziennika. Nie ma publicznego linku do zrzutu (decyzja właściciela).

### 13.8 Dane, migracja, nie sprawdzono
- Tabela `mentor_shots` powstaje z `metadata.create_all`, indeksy domyka idempotentne `MIGRATIONS` (`CREATE INDEX IF NOT EXISTS`, bezpieczne przy każdym starcie). Zmiany w istniejących tabelach: brak.
- Obrazy w R2 pod `mentor/<para>/shots/<id>-<ms>.jpg` i `-thumb.jpg`; stary obiekt kasowany po udanej wymianie i po usunięciu zrzutu.
- **Nie sprawdzono na prawdziwych źródłach**: lokalnie nie ma ffmpeg, a Docker i produkcja nie były uruchamiane. Wycinanie klatki z pliku i Veo przetestowano na atrapie `subprocess` (kontrola argumentów: `-ss` przed `-i`, `-frames:v 1`, opcje https) i na obrazach z Pillow; prawdziwego ffmpeg na prawdziwym MP4 nie uruchomiono. Klatka z Bastionu to istniejące `POST /frame` connectora (zrobione dla miniatur kaset: ffmpeg na playliście HLS, zapas to zrzut ekranu odtwarzacza w Chromium; connector zaokrągla zwracane `at_s` do 0,1 s i przycina do `długość - 1 s`), więc dokładność co do klatki NIE jest gwarantowana dla Bastionu, a z samym connectorem nie rozmawiano. Rysowanie PNG sprawdzono pikselami (kolory kształtów, przyciemnienie reflektora, powiększenie lupy, pasek) na rozmiarach 160 do 3000 px; wyglądu na prawdziwej klatce nie oceniano wzrokiem.

## 14. Kopia filmu YouTube na serwerze (02.11.2026)

Decyzje właściciela (02.11.2026): pobieranie robi **serwer** (yt-dlp), najpierw prosto, a dopiero po blokadzie YouTube przez **proxy** (`MENTOR_YT_PROXY`); kopia powstaje **na przycisk** przy filmie (nie automatycznie); jakość **do 1080p**. Zmiana 03.11.2026: gotowa kopia to **osobne nagranie** na pasku nagrań (jak wgrany plik: kosz, przywracanie, zmiana nazwy), bez przełącznika YouTube / Serwer. Kod: `app/mentor_youtube_copy.py` (trasy, worker), `app/mentor_youtube_copy_rules.py` (reguły czyste), testy `tests/test_mentor_youtube_copy.py`.

Regulamin YouTube zabrania pobierania bez zgody właściciela kanału. Kopia jest wewnętrzna (widzi ją tylko para, mentorzy, komisja i administrator, bez publicznego linku), a najbezpieczniej robić ją z transmisji kanałów, które się na to zgodziły (ZPRP, kluby).

### 14.1 Model
- Zamówienie: `mentor_match_videos.mirror_upload_id` (na filmie YouTube) -> `mentor_uploads` z `origin = 'youtube'`, `source_url` = adres filmu.
- **Gotowa kopia = osobne nagranie (03.11.2026)**: nowy wiersz `mentor_match_videos` z `kind = 'upload'`, `upload_id` = kopia, `copy_of` = id filmu YouTube, `sync_json` i długość skopiowane z filmu (ten sam film = te same sekundy), nazwa `<nazwa filmu> · kopia 1080p`. `mentor_uploads.video_id` wskazuje to nagranie. Klipy, znaczniki, wątki i zrzuty zostają przy nagraniu, na którym powstały (nic się nie przenosi).
- Kopia jest usuwalna jak link: `DELETE .../videos/{kopia}` -> kosz na 30 dni (`restorable: true`), `restore` przywraca, „Usuń na zawsze” i sprzątanie kasują pliki w R2 i odpinają kopię od filmu (można zamówić nową). Zmiana nazwy: `PATCH .../videos/{kopia} {title}`.
- Niezależność: usunięcie filmu YouTube (kosz i na zawsze) nie rusza gotowej kopii; „na zawsze” przerywa tylko kopię w toku. Usunięcie kopii nie rusza filmu.
- Bez dublowania: `POST .../copy` przy gotowej kopii zwraca film bez zmian; kopia w koszu wraca z kosza; dopiero po „Usuń na zawsze” powstaje nowa.
- Stare kopie (sprzed 03.11, gotowe bez nagrania) dostają nagranie przy odczycie listy nagrań meczu (`video_list` -> `attach_copy`) i raz przy starcie workera (`adopt_orphans`). Idempotentne (unikalny adres `upload:<id>`), nic nie jest kasowane.
- MP4 klipów i zrzuty z samego filmu YouTube dalej biorą obraz z gotowej kopii (te same sekundy), dopóki jej pliki istnieją.
- Stan w `mentor_uploads.status`: `downloading` (w kolejce albo w pracy) -> `ready` | `failed` | `removed` (usunięta ręcznie albo z nagraniem) | `expired` (retencja 12 miesięcy od meczu, jak wgrane nagrania).
- Pliki w R2: `mentor/<para>/<mecz>/<upload>/play.mp4` (H.264/AAC, `faststart`) i `poster.jpg`.

### 14.2 `Video.mirror` i `Video.can_copy`
Każde nagranie ma dwa nowe pola (dla nie-YouTube zawsze `mirror: null`, `can_copy: false`):
- `can_copy: bool` - film YouTube, wyłącznik włączony, R2 skonfigurowane, yt-dlp jest i pytający może dodawać nagrania (akcja `video`).
- `mirror: null | {id, status: "working"|"ready"|"failed"|"expired", phase: null|"queued"|"connecting"|"downloading"|"finishing"|"converting"|"uploading", progress: 0..1|null, speed_bps, eta_s, downloaded_bytes, total_bytes, via_proxy, size, height, duration_s, error, play_url, poster_url, requested_by, created_at, video_id}` (`video_id` = nagranie-kopia przy `ready`, może leżeć w koszu).
- `Video.copy_of: string | null` - nagranie jest gotową kopią filmu YouTube o tym id.
  - `progress` to jeden pasek dla całości (pobieranie 2-86%, składanie 86-90%, wysyłka do R2 90-100%). `phase: "queued"` z `progress: null` = czeka na workera (np. po restarcie serwera albo za inną kopią).
  - `play_url` / `poster_url` tylko dla `ready` (podpisane, 6 h, jak wgrane nagrania). `error` = polski komunikat dla `failed`/`expired`.

### 14.3 Trasy
- `POST /pairs/{p}/matches/{m}/videos/{v}/copy` (akcja `video`) -> `Video`. Idempotentne: trwająca albo gotowa kopia wraca bez zmian, po `failed`/`expired`/`removed` zaczyna od nowa. Odmowy: 422 `NOT_YOUTUBE`, 404 `COPY_DISABLED` (`MENTOR_YT_COPY=0`), 503 `COPY_NO_TOOL` (brak yt-dlp), 503 `STORAGE_OFF`, 404 `VIDEO_NOT_FOUND`, 403 jak przy dodawaniu nagrania.
- `GET /pairs/{p}/matches/{m}/videos/{v}/copy` (odczyt) -> `{video_id, mirror}` - lekkie odpytywanie co 2-3 s, dopóki `mirror.status == "working"`.
- `DELETE /pairs/{p}/matches/{m}/videos/{v}/copy` (akcja `video`) -> `{ok, removed, trashed, copy_video_id?, video}` - anuluje kopię w toku albo zamyka błąd (`trashed: false`); gotowa kopia idzie do kosza jak każde nagranie (`trashed: true`). Film YouTube, klipy i gotowe MP4 klipów zostają.
- `DELETE .../uploads/{id}` dla kopii odpowiada 409 `USE_COPY_ROUTE` (kopia nie jest zwykłym wgrywaniem).
- Zdarzenia `rev` (zakres `videos`): `copy_started`, `copy_ready`, `copy_failed`, `copy_removed`.

### 14.4 Worker i pobieranie
- Pętla `run_copy_worker()` (z `main.py`), **jedna kopia naraz**, osobno od kolejki ffmpeg klipów. Kolejność: najstarsze zamówienie.
- yt-dlp w wątku, format `bv*[vcodec^=avc1][height<=1080]+ba[acodec^=mp4a]` (zapas: inny kodek do 1080p, potem pojedynczy plik). H.264/AAC jest tylko przepakowany (`-c copy -movflags +faststart`, sekundy pracy); inny kodek (VP9/AV1) przechodzi przez to samo kodowanie co wgrane nagrania.
- Przed pobraniem odmowy bez ściągania gigabajtów: transmisja trwa (`LIVE`), zapowiedź (`UPCOMING`), świeży zapis jeszcze przetwarzany przez YouTube (`POST_LIVE`), ponad 5 h (`TOO_LONG`), ponad 12 GB (`TOO_BIG`). Błędy YouTube tłumaczone na polski: `PRIVATE`, `GONE`, `AGE`, `MEMBERS`, `BLOCKED`, `BLOCKED_PROXY`, `FAILED`.
- Proxy: próba prosto z serwera; gdy YouTube odpowie blokadą (bot, 429, 403, token PO) albo ogólnym błędem, druga próba przez `MENTOR_YT_PROXY`. `MENTOR_YT_PROXY_ALWAYS=1` = od razu przez proxy. Bez proxy blokada kończy się `failed` z komunikatem.
- Po restarcie kopia w toku zaczyna się od nowa (pliki robocze są tymczasowe).
- MP4 klipów: film YouTube z gotową kopią jest dla planu pobierania „własnym plikiem” (`mentor_clip_download._video_view`), więc klip z tego filmu tnie się wprost z kopii (te same sekundy, bez synchronizacji), a klipy z innych nagrań meczu mogą się na kopię przeliczać jak na wgrany plik. Zrzuty klatek (sekcja 13) z filmu z kopią biorą obraz z kopii.
- Kosz: zob. 14.1 (kopia ma własny kosz; film YouTube i kopia usuwają się niezależnie).

### 14.5 Zmienne środowiskowe (Railway)
| Zmienna | Co robi |
|---|---|
| `MENTOR_YT_COPY` | `0` wyłącza funkcję (domyślnie włączona). |
| `MENTOR_YT_PROXY` | Proxy domowe/rezydencjalne, np. `http://uzytkownik:haslo@host:port`. Używane dopiero po blokadzie. Koszt rzędu 1-3 GB na mecz 1080p. |
| `MENTOR_YT_PROXY_ALWAYS` | `1` = zawsze przez proxy (gdy prosto z Railway YouTube blokuje za każdym razem). |
| `MENTOR_YT_COOKIES` | Ciasteczka konta YouTube w formacie Netscape (wprost albo base64) - tylko dla filmów z ograniczeniem wiekowym; najlepiej osobne konto, bo YouTube może je zablokować. |
| `MENTOR_MEDIA_TMP` | Katalog roboczy (wspólny z kolejką ffmpeg). Kopia 1080p meczu zajmuje chwilowo do ~2x rozmiaru filmu (ok. 3-6 GB). |

### 14.6 Dane, migracja, nie sprawdzono
- Migracje przy starcie (idempotentne): `mentor_match_videos.mirror_upload_id`, `mentor_uploads.origin`, `mentor_uploads.source_url`.
- Zależność: `yt-dlp[default,deno]` w `requirements.txt` bez górnej granicy wersji (YouTube zmienia się co kilka tygodni; nowy build = świeże yt-dlp). `deno` (paczka PyPI) to silnik JS, którego yt-dlp potrzebuje do podpisów YouTube.
- **Nie sprawdzono na prawdziwym YouTube**: środowisko, w którym powstał kod, nie miało dostępu do YouTube. Przebieg (kolejka, proxy po blokadzie, błąd i ponowienie, usunięcie, MP4 klipu z kopii, kosz) przetestowano na atrapach yt-dlp, ffmpeg i R2. Po wdrożeniu sprawdzić jedną kopię na produkcji; jeśli kończy się `BLOCKED`, ustawić `MENTOR_YT_PROXY`.

### 14.7 Automatyczna kopia transmisji i „Odśwież kopię” (07.11.2026)

Decyzja właściciela (07.11.2026, wersja ostateczna): link do transmisji **na żywo albo zapowiedzi** dodany do meczu uzbraja automatyczną kopię na serwer. Kod: `app/mentor_live_copy.py` (uzbrajanie, przegląd co 60 s, sygnał z ProEla), `app/mentor_live_copy_rules.py` (reguły czyste), testy `tests/test_mentor_live_copy.py`. Kopię robi ten sam worker co przycisk (14.4).

**Harmonogram**
- **Koniec meczu** = pierwszy z sygnałów: YouTube mówi, że transmisja się skończyła (`actualEndTime` / strona filmu z `endTimestamp`), albo ProEl zgłasza przejście statusu meczu na `finished`/`approved`.
- Pierwsza próba **5 minut po końcu meczu**, potem w oknie **30 minut** próba co 5 minut (+5, +10, +15, +20, +25, +30). Każda udana kopia **nadpisuje** poprzednią: ten sam wiersz `mentor_uploads`, te same klucze R2 (`play.mp4`, `poster.jpg`), to samo nagranie-kopia (odświeżona długość; nazwa tylko wtedy, gdy para jej nie zmieniła). Wygrywa najnowsza wersja zapisu.
- Nieudana próba w oknie = spokojne czekanie na następną „piątkę”, nie czerwony błąd. Nieudane nadpisanie **nigdy** nie psuje dobrej kopii (gra dalej).
- Jeśli w oknie **nie udała się żadna** kopia: dokładnie **jedna próba 60 minut po końcu meczu** i koniec (`done` albo `gave_up` z polskim powodem). Jeśli choć jedna się udała: koniec po próbie z +30 min (bez próby po godzinie).
- Błąd, którego ponawianie nie naprawi (`TOO_LONG`, `TOO_BIG`, `AGE`, `MEMBERS`, `NO_TOOL`...), kończy od razu: `done` przy istniejącej kopii, inaczej `gave_up`.
- Długa próba, która skończy się po kolejnej „piątce”, przechodzi do najbliższej przyszłej (bez nadrabiania). Transmisja, która nie skończyła się przez 3 dni, kończy automat (`gave_up`).
- Uzbrojenie: `mentor_evaluations.insert_link_video` (każde dodanie linku: panel, galeria aplikacji, Trybuna, automat nagrań z sekcji 9) pyta YouTube o stan (API `videos.list`, bez klucza strona filmu) i uzbraja, gdy `live`/`upcoming`. Tylko film YouTube, przy włączonej kopii (14.5) i znanej parze panelu. Zwykły film i zakończona transmisja - jak dotąd, kopia na przycisk.
- **Godzina startu** (`sync.stream_start_ms`): link dodany przed startem transmisji dostaje ją sam, gdy YouTube poda `actualStartTime` (przegląd co minutę). Z niej aplikacja liczy synchronizację gwizdka (`kickoff_wall_ms` z ProEla minus `stream_start_ms`). Istniejącej wartości automat nie nadpisuje.
- ProEl -> nagrania: `mentor_match_videos.match_id` = `zprp_match_id` wiersza, ręczne podpięcia `mentor_proel_links.proel_key` = numer meczu (także klucze szkoleniowe z `promoted_to` na ten numer) oraz mecze wspólne `my:<id>` dla klucza `M-<tuleja>/<numer>`. Mecze Trybuny (`tr_...`) dostają koniec meczu tylko z YouTube.
- Restart serwera: harmonogram jest w bazie; przegląd dogania próbę przerwaną restartem (`_reconcile`).
- Wyłączniki: `MENTOR_YT_COPY=0` (całe kopie), `MENTOR_LIVE_COPY=0` (sam automat). W testach (`ENVIRONMENT=test`) automat jest domyślnie wyłączony.
- Ręczne działania: „Zrób kopię” między próbami („Spróbuj teraz”) liczy się jako próba automatu; anulowanie kopii (`DELETE .../copy`) albo wyrzucenie nagrania-kopii do kosza wyłącza automat (`auto_copy: null`). Film YouTube w koszu - automat milknie.

**Kontrakt API (dodatki - stare aplikacje ich nie czytają)**
- `Video.auto_copy: null | {state, next_at, attempt, until, last_try_at, reason, ended_at, live_ended_at, proel_finished_at}` - na każdym filmie YouTube (także gdy kopii jeszcze nie ma, `mirror: null`). null = film nie jest uzbrojony.
  - `state`: `waiting_end` (transmisja trwa, czekamy na koniec meczu) · `scheduled` (następna próba w oknie o `next_at`; przy gotowej kopii to nadpisanie, `reason` = czemu poprzednia nie wyszła) · `copying` (próba trwa, kopii jeszcze nie ma) · `refreshing` (nadpisywanie, dobra kopia gra) · `last_try` (w oknie nic nie wyszło: ostatnia próba o `next_at`; `next_at: null` = właśnie trwa) · `done` (koniec, kopia jest) · `gave_up` (koniec bez kopii, `reason` po polsku). Nieznany stan klient traktuje spokojnie (jak `scheduled` bez godziny).
  - `next_at` (ISO UTC) tylko dla `scheduled`/`last_try`; `until` = koniec meczu + 30 min (koniec okna); `last_try_at` = koniec meczu + 60 min; `ended_at` = koniec meczu (null przy `waiting_end`); `attempt` = liczba prób.
- `GET .../videos/{v}/copy` -> `{video_id, mirror, auto_copy}`.
- `Video.mirror` (zgodność wstecz): do pierwszej próby automatu `mirror` zostaje `null`. Kopia czekająca na następną próbę (bez dobrej wersji) ma w bazie `status = 'waiting'`, a w API **`status: "working"`, `phase: "queued"`** i nowe `waiting: true` - stare aplikacje pokazują „w kolejce” zamiast czerwonego błędu (każdy `status` inny niż working/ready traktują jak błąd). Czerwony `failed` dostaje dopiero `gave_up` (`error` = `auto_copy.reason`). Przy gotowej kopii `mirror.status` zostaje `ready` przez całe okno (nadpisania nie zmieniają kopii widzianej przez stare aplikacje).
- Nowe pola `mirror`: `waiting: bool`, `auto` (= `Video.auto_copy`), `refresh: null | {status: "working"|"failed", phase, progress, speed_bps, eta_s, error, requested_at}` - nadpisanie gotowej kopii w toku albo nieudane **ręczne** odświeżenie (dobra kopia gra dalej; nieudane nadpisanie automatu nie zostawia tu błędu).
- **„Odśwież kopię”**: `POST .../videos/{v}/copy?refresh=1` (albo body `{"refresh": true}`) na gotowej kopii pobiera film od nowa i nadpisuje kopię (ten sam wiersz, klucze R2 i nagranie-kopia). Idempotentne w trakcie (drugie wywołanie nic nie dubluje); kopia w koszu najpierw wraca z kosza; po „Usuń na zawsze” powstaje nowa kopia jak dotąd. Bez `refresh` gotowa kopia wraca bez zmian (jak dotąd).
- Zdarzenia `rev` (zakres `videos`): dodatkowo `copy_auto` (zmiana stanu automatu), `copy_refresh_started`, `copy_refreshed`, `copy_refresh_failed`.

**Wybrany moment i kopia trwającej transmisji (28.11.2026, decyzja właściciela)**
- Trwająca transmisja (i świeży zapis `post_live`) nie jest już błędem kopii: yt-dlp z `live_from_start` pobiera to, co YouTube ma od początku transmisji do teraz, i kończy na ostatnim fragmencie (`_until_head`). Kolejne próby okna nadpisują kopię dłuższą wersją. Limit 5 h liczony od startu transmisji.
- `POST /pairs/{p}/matches/{m}/videos/{v}/copy/moment` (akcja `video`), body `{at: ISO | null}` -> `Video`. Gdy ProEl nie zgłosił końca meczu, para wskazuje moment kopii; `at` w przeszłości = teraz (próba rusza od razu), `null` = wróć do czekania na koniec meczu. Wybrany moment działa jak koniec meczu + 5 min (dalej nadpisywanie co 5 min do `until`). Koniec meczu z YouTube albo ProEla wcześniejszy niż wybrany moment wygrywa, póki próba nie ruszyła. Odmowy: 409 `COPY_AUTO_OFF` (film nie jest uzbrojony), 409 `COPY_AUTO_LOCKED` (próba ruszyła albo ProEl zgłosił koniec), 422 `COPY_AUTO_TOO_FAR` (ponad 12 h naprzód), 503 `COPY_NO_TOOL`/`STORAGE_OFF`.
- `auto_copy` dostaje `picked_at` (wybrany moment albo null) i `can_pick` (wolno wybrać albo zmienić moment). Kolumna `mentor_match_videos.auto_pick_at`. Zdarzenie `rev`: `copy_moment`.
- Jednorazowo przy starcie (`catch_up_live`, do 29.11.2026 7:00): transmisje uzbrojone przed wdrożeniem, które wciąż trwają, dostają kopię od razu.

**Dane i migracje (idempotentne `ADD COLUMN IF NOT EXISTS`, sprawdzone na PostgreSQL 16)**
- `mentor_match_videos`: `auto_copy_state`, `auto_next_at`, `auto_attempts`, `auto_end_at`, `auto_reason`, `auto_armed_at`, `live_ended_at`, `proel_finished_at`.
- `mentor_uploads`: `refresh_at` (zamówione nadpisanie gotowej kopii; worker bierze wiersze `downloading` oraz `ready` z `refresh_at`). Nowy status wiersza kopii: `waiting`.
- Koszt YouTube API: przy uzbrojonych filmach jedno `videos.list` (1 jednostka na 50 filmów) co 2 minuty; bez klucza strona filmu najwyżej co 5 minut na film.
- **Nie sprawdzono na prawdziwym YouTube** (jak 14.6): przebieg sprawdzony na atrapach yt-dlp, ffmpeg, R2 i stanu transmisji.

## 15. Montaż zestawienia w jeden film (12.11.2026)

Zestawienie (całe albo wybrane N klipów w dowolnej kolejności) albo dowolne zaznaczenie klipów (Biblioteka, pokój meczu) staje się
jednym plikiem MP4. Decyzje właściciela 12.11.2026: „Rozdziały” (okładka-plakat 4 s, plansza herbów 3 s tylko przy zmianie meczu,
belka 1,5 s przed każdym klipem: minuta, etykieta, tytuł), na końcu spis klipów jak napisy końcowe; dodatki: rozdziały w pliku MP4,
wypalona ścieżka zoomu, licznik „3/12” z etykietą i notatka jako napis na klipie, płynne przenikania (zmiana meczu: miękkie
przetarcie). Limity: 60 klipów, 30 minut filmu; 1080p, gdy wszystkie pliki klipów mają ≥1080 linii, inaczej 720p; film żyje 30 dni.

### 15.1 Model
- `mentor_montages`: `id`, `pair_id`, `compilation_id` (NULL = szybki montaż), `name`, `description`, `items_json`
  (`[{clip_id, label, note}]` w kolejności filmu - migawka), `states_json` (gotowość pozycji), `skip_missing`, `status`
  (`preparing|queued|rendering|ready|failed|expired|cancelled`), `stage`, `progress`, `message`, `request_sig`, `film_key`,
  `poster_key`, `size`, `duration_s`, `width`, `height`, `chapters_json`, `rendered_json`, `estimate_s`, `attempts`, `created_by`,
  `acted_by`, znaczniki czasu, `ready_at`, `expires_at`.
- `mentor_montage_assets`: księga odcinków w R2 po odcisku treści (`sig`, `pair_id`, `kind`, `key`, `size`, `used_at`). Odcinek z tą
  samą treścią (klip, sąsiad, plansza, numer/liczba) nie renderuje się drugi raz; nieużywane od 30 dni znikają.

### 15.2 Trasy (`app/mentor_montage.py`)
- `POST /pairs/{p}/montages/preflight` `{compilation_id?, clip_ids?, name?, description?}` → `{name, description, compilation_id,
  items:[MontageItem], counts, film_s, matches, estimate_s, can_create, limits}` (bez zamawiania).
- `POST /pairs/{p}/montages` `{compilation_id?, clip_ids?, name?, description?, skip_missing}` → `Montage` (akcja `create`). Z
  zestawienia: `clip_ids` = podzbiór w kolejności filmu (klip spoza zestawienia: 422 `MONTAGE_ITEM_UNKNOWN`); bez zestawienia:
  `clip_ids` wymagane. Błędy: `MONTAGE_EMPTY`, `MONTAGE_TOO_MANY` (>60), `MONTAGE_TOO_LONG` (>30 min), `CLIP_NOT_FOUND`,
  429 `MONTAGE_BUSY` (3 filmy w drodze na parę). To samo zamówienie (klipy z treścią, kolejność, etykiety, notatki, nazwa) zwraca
  istniejący film z `reused: true`.
- `GET /pairs/{p}/montages?compilation_id=&limit=` → `{montages:[Montage bez items]}`; `GET /montages/{id}` → `Montage`
  (odpytywać co 2-3 s; odpytanie w przygotowaniu budzi przegląd).
- `PATCH /montages/{id}` `{skip_missing}` - „Pomiń brakujące” w trakcie przygotowania.
- `POST /montages/{id}/retry` - ponowienie po błędzie albo wygaśnięciu (ponawia też nieudane pliki klipów).
- `DELETE /montages/{id}` - anuluj i usuń (autor albo administrator).
- `Compilation.film` i `CompilationSummary.film` = skrót ostatniego filmu `{id, status, name, duration_s, progress, items_count,
  updated_at, ready_at, poster_url}` albo null.

`Montage = {id, pair_id, compilation_id, name, description, status, stage, progress, message, skip_missing, counts:{total, ready,
cutting, waiting, copying, blocked, failed, skipped}, items_count, duration_s, width, height, size, estimate_s, filename,
chapters:[{kind: cover|clip|end, clip_id, match_id, title, start_s, end_s, clip_start_s, chapter}], play_url, download_url,
poster_url, created_by, created_at, updated_at, ready_at, expires_at, can_delete, items:[MontageItem]}`.
`MontageItem = {clip_id, position, label, note, title, match_id, video_id, start_s, end_s, state, reason, hint, action,
copy_progress, missing}`; `state`: `ready|cutting|waiting|copying|blocked|failed|skipped`; `action`: `copy` (mecz tylko na
YouTube - `POST .../videos/{video_id}/copy`, po kopii klip odblokowuje się sam), `sync` (brak gwizdków, `missing` jak w planie
pobrania), `retry` albo null. `stage` w renderze: `prepare|zoom|cover|clips|end|join|upload`.

### 15.3 Worker
Osobna pętla (`run_montage_worker`, 1 film naraz, osobno od ffmpeg klipów): przegląd przygotowań co 8 s (zamawia zwykłe MP4 klipów
tą samą drogą co pobieranie, z limitem kolejki Bastionu), render kolejki, retencja co godzinę. Render: odcinki (okładka | klip i:
ogon klipu i-1 → plansza meczu → belka → klip | koniec), każdy z tymi samymi parametrami strumieni, sklejka `concat` bez ponownego
kodowania obrazu + rozdziały FFMETADATA. Belka ma tło z pierwszej klatki klipu (rozmyte), więc przenikanie „wyostrza” obraz.
Zoom: klatki źródła cięte z dokładnością podpiksela według `zoom_track` (ten sam model co `zoomTrack.ts`). Po restarcie render w toku
wraca do kolejki (odcinki z księgi wracają od razu). Gotowy film: push „Film gotowy” do zamawiającego (`target=montage`,
`montageId`, `compilationId`). Moduły: `mentor_montage_rules` (oś czasu, stany, rozdziały), `mentor_montage_cards` (Pillow),
`mentor_montage_render` (argumenty ffmpeg), `mentor_montage_tables`. Testy: `tests/test_mentor_montage.py` (w tym prawdziwy render).

## Poprawki pokoju meczu (08.11.2026)

- **Stan wgrywania niesie nagranie.** `GET .../uploads/{id}` i `GET .../upload-groups/{id}` mają dodatkowe pole `video: Video | null`: nagranie w przetwarzaniu (`upload_status: "processing"`) i gotowe (`ready`, z `play_url`). `null` przed złożeniem pliku, po błędzie i gdy nagranie usunięto. Klient wkłada je do pokoju sam: przedtem stan miał tylko `video_id`, a pokój stał na „Serwer przetwarza nagranie” do ręcznego odświeżenia strony.
- **Gwizdek przed początkiem nagrania.** `sync.match_start_s` i `sync.second_half_s` mogą być ujemne (najwyżej `-3 h`, `mentor_video_rules.MAX_LEAD_SECONDS`): kamera ruszyła po gwizdku, np. pierwsza klatka pokazuje 0:09 na zegarze = `match_start_s: -9`. Oś się nie zmienia (sekunda nagrania = kotwica + czas meczu). Zdarzenia sprzed startu nagrania klient przypina do jego początku jako przybliżone. Web: w Synchronizacji mała opcja „Gwizdka nie ma w nagraniu? Ustaw z zegara na ekranie”.
- **Podpowiedzi transmisji bez martwych filmów.** Przed pokazaniem `suggested_streams` (i w odpowiedziach `streams/search` / `streams/reject`) serwer pyta oEmbed YouTube (bez klucza i bez jednostek puli): 401/403/404 = film prywatny, usunięty albo bez osadzania - podpowiedź znika. Wynik pamiętany w procesie (dostępny 3 h, niedostępny 6 h); brak odpowiedzi = podpowiedź zostaje. Web: zamknięcie podpowiedzi (×) woła `POST .../streams/reject`, więc nie wraca po odświeżeniu.
- **Punkty kontrolne synchronizacji.** `sync.points: [{key, match_ms, half: 1|2, video_s}]` przy nagraniu (najwyżej 80, `video_s` z dokładnością 0,1 s, ten sam `key` = ostatni wygrywa, kolejność połowa + czas meczu; `mentor_video_rules.clean_points`). Zapis zwykłym `PATCH .../videos/{id}` z `{sync: {points: [...]}}` - lista zastępuje poprzednią, gwizdki zostają. Znaczenie: zdarzenie ProEla o kluczu `key` jest naprawdę w `video_s`. Klient (web `player/syncPoints.ts`, aplikacja `utils/syncPoints.ts`) liczy resztę zdarzeń: d = wskazane - położenie z synchronizacji, gwizdek połowy to punkt z d = 0, między punktami d płynnie (liniowo), przed pierwszym i po ostatnim - d najbliższego, każda połowa osobno. Serwer punktów nie używa przy przeliczaniu klipów między nagraniami (tam dalej oba gwizdki).


## 16. Kanały YouTube pary - „Szukaj moich meczów na kanale” (18.11.2026)

Ustawienia pary: para dodaje kanał (link `youtube.com/@kanal`, `/channel/UC...`, `/c/...` albo `@uchwyt`), serwer na żądanie
czyta jego filmy i dla każdego szuka meczu **wśród meczów pary** (`pair_match_cards`) po tytule. Kod: `app/mentor_channels.py`,
reguły `app/mentor_channel_rules.py`, tabele `app/mentor_channel_tables.py` (`mentor_channels`, `mentor_channel_videos`).

- Czytanie kanału: z `YOUTUBE_API_KEY` playlista „uploads” (do 1000 filmów, limit dobowy wspólny z transmisjami, `channels`
  + `playlistItems` + `videos` po 1 jednostce); bez klucza strona kanału (ostatnie ~30 filmów, `scan_complete=false`, gdy więcej).
- Rozbiór tytułu: data (`dd.mm.rrrr`, `dd.mm.rr`, ISO), połowa (`I/II połowa`, `1/2 poł.`), przedrostek numeru (`IMC_`),
  drużyny rozdzielone `vs`, `-`, `–`, `:` albo 3+ spacjami. Pewność: `sure` (ta sama data i obie drużyny), `likely` (data ±1
  dzień i obie drużyny / ta sama data i jedna / bez daty i obie silnie), `possible` (obie drużyny, inna data). Dwa równie
  dobre mecze = najwyżej `likely`. Powody: `data`, `data ±1 dzień`, `gospodarz`, `gość`, `numer IMC`, `drużyny odwrotnie`.
- Trasy (`/mentor-panel`): `GET /pairs/{p}/channels` -> `{channels: [ChannelShape], api: bool}`;
  `POST /pairs/{p}/channels {url}` (akcja `video`, najwyżej 5 kanałów; ten sam kanał = ponowny przegląd) i
  `POST /channels/{id}/scan` -> `ChannelPayload`; `GET /channels/{id}` -> `ChannelPayload`;
  `POST /channels/{id}/accept {video_ids, matches?: {video_id: match_id}}`; `POST /channels/{id}/dismiss {video_ids, undo?}`;
  `DELETE /channels/{id}` (nagrania już dodane do meczów zostają).
- `ChannelShape = {id, url, channel_id, handle, title, thumbnail_url, scanned_at, scan_source: api|page, scan_complete,
  scan_error, video_count, counts: {sure, likely, possible, none, added, dismissed, total}}`;
  `ChannelPayload = {channel: ChannelShape, videos: [{video_id, title, thumbnail_url, duration_s, published_at, url, parsed:
  {date, home, away, half, code}, confidence, chosen, reasons, match: SlimCard|null, alternatives: [{match_id, confidence,
  reasons, match}], state: new|added|dismissed, added_video_id, group_id, half_of, merge}]}`.
- „Dodaj”: pojedynczy film = nagranie-link meczu (`insert_link_video`, jak „Dodaj nagranie”). Obie połówki jednego meczu
  w wyborze = grupa wgrań z dwóch części (`mentor_uploads.origin = 'youtube_part'`, `status = 'downloading'`, `source_url`):
  worker `run_channel_worker` pobiera każdą część (yt-dlp jak kopia na serwer), kładzie ją pod kluczem członka grupy
  (`uploaded`), a komplet `seal_group` zamienia w JEDNO nagranie („… (obie połowy)”) sklejane w kolejce ffmpeg (sekcja 4.5).
  Postęp w `videos[].merge = {status: downloading|processing|ready|failed, done, count, video_id, error, progress}`.
  Bez magazynu R2 łączenie połówek odpowiada 503 `STORAGE_OFF`.
- Ponowny przegląd aktualizuje propozycje, ale nie cofa decyzji (dodane, odrzucone, wybór ręczny). Film już podpięty do
  meczu pary (ten sam adres YouTube) wraca jako `added`.

## 17. Sytuacje z arkuszy - poprawiony czas w nagraniu (23.11.2026)

Sytuacja z arkusza (`sheet_situations`) ma teraz stabilny `key` (`s_` + skrót źródła, czasu, kategorii i opisu; autor nie
wchodzi do klucza; dubel w meczu dostaje `-2`, `-3`). Panel wylicza z minuty meczu sekundę nagrania; para i mentorzy z prawem
`video` mogą ją poprawić RAZ dla wszystkich - początek i koniec w konkretnym nagraniu (sytuacja gra wtedy jak klip).

- `PUT /pairs/{p}/matches/{m}/situations/{key}/time` `{video_id, start_s, end_s}` - zapis/zmiana (koniec po początku, max `MAX_CLIP_S`,
  dziesiąte części sekundy). Odpowiedź: `{key, video_id, start_s, end_s, updated_by, updated_at}`.
- `DELETE /pairs/{p}/matches/{m}/situations/{key}/time?video_id=` - powrót do czasu automatycznego.
- Pokój meczu: `situation_times: [...]` (ten sam kształt). Zmiany podbijają `rev` w zakresie `videos` (odświeżenie na żywo).

## 18. Kosz pary i nieaktualny film zestawienia (25.11.2026)

**Kosz pary** (`app/mentor_trash.py`, Ustawienia → Kosz). Usunięcie klipu, zrzutu klatki, zestawienia i gotowego filmu z montażu
nie kasuje już plików: pozycja czeka 30 dni. Nagrania meczów mają dalej własny kosz (sekcja o nagraniach), ale widać je też tutaj.

- `DELETE /clips/{id}`, `DELETE /shots/{id}`, `DELETE /compilations/{id}` → `{ok, trashed: true}`: `deleted_at` + `deleted_by`, pliki
  (MP4 klipu, obraz zrzutu) zostają; publiczny link klipu/zestawienia wygasa od razu (po przywróceniu trzeba udostępnić ponownie).
- `DELETE /montages/{id}`: film gotowy, nieudany albo wygasły → kosz (`{trashed: true}`, plik zostaje); film w drodze → anulowanie
  jak dotąd (`{trashed: false}`).
- `GET /pairs/{p}/trash` → `{days: 30, items: TrashItem[]}` (najnowsze na górze). `TrashItem = {kind: clip|shot|compilation|montage|video,
  id, title, deleted_at, deleted_by: Person|null, expires_at, can_restore, can_purge, match_id, match: SlimMatch|null, thumb_url?}` oraz:
  klip `start_s, end_s, duration_s, match_ms, verdict`; zrzut `at_s`; zestawienie `items_count`; film `duration_s, status, compilation_id`;
  nagranie `provider, duration_s`. Prawo: autor albo administrator (nagranie: prawo `video`); reszta pary widzi pozycję z `can_restore: false`.
- `POST /pairs/{p}/trash/{kind}/{id}/restore` → `{ok, kind, id, match_id, compilation_id?}`; klip wraca też w zestawieniach (pozycje
  zestawień zostają), zrzuty `auto` w jego zakresie dołączają z powrotem.
- `DELETE /pairs/{p}/trash/{kind}/{id}` → `{ok}`: usunięcie na zawsze (pliki z magazynu; zestawienie z bazy). Bez cofania.
- 404 `NOT_IN_TRASH` - pozycji nie ma w koszu (przywrócona, usunięta na zawsze albo po 30 dniach). Sprzątanie dzienne (retencja
  mediów) robi po 30 dniach to samo co „Usuń na zawsze”. Pozycje usunięte przed 25.11.2026 (bez `deleted_by`) nie wracają - ich
  plików już nie ma.

**Nieaktualny film zestawienia.** `Compilation.film` (lista i szczegóły zestawienia):
- to najnowszy GOTOWY film (stary gra dalej, dopóki nowy się robi); bez gotowego - najnowszy w ogóle,
- `film.stale: bool` - zestawienie zmieniło się od zamówienia filmu: inne klipy, kolejność, etykiety, notatki albo treść klipu
  (zakres, tytuł, plik, zoom, kategorie, ocena). Odcisk `mentor_montages.content_sig` (`mentor_montage_rules.content_sig`); filmy
  sprzed odcisku porównują same pozycje. Klient pokazuje wtedy okładkę obecnego zestawienia i „Zaktualizuj film”
  (`POST /pairs/{p}/montages {compilation_id}` - całe zestawienie),
- `film.update: MontageSummary` - nowszy film w drodze albo nieudany, gdy `film` jest gotowy (postęp aktualizacji).
Gotowy nowy film zestawienia odkłada starsze gotowe/nieudane/wygasłe filmy tego zestawienia do kosza pary (z plikiem, 30 dni).

## 19. Wideoteka Bastionu (06.12.2026, za flagą `BASTION_ENABLED`)

> Szybkość (27.12.2026): pamięć odpowiedzi portalu, praca po odpowiedzi, `prefetch`, `counts` po odpowiedzi,
> `cache` i pomiar - §22.

Sekcja `video_library` portalu Handball Bastion: oficjalne wykładnie KS ZPRP; każdy klip ma quiz (zaznacz wszystkie
prawidłowe odpowiedzi, odpowiada się RAZ), po odpowiedzi wynik i wykładnia. Kod: `app/mentor_vl.py`, `app/mentor_vl_rules.py`,
tabela `mentor_vl_shares` (`app/mentor_vl_tables.py`), connector `bastion_connector/connector/video_library.py`.

- **Konto** (decyzja właściciela 05.12.2026): wyniki i lista „Do rozwiązania” są per konto Bastionu, więc zawsze konto
  PRAWDZIWEGO użytkownika (`base_actor`, `act_as` nie pożycza sesji). Każdy, także administrator, tylko
  własnym (osobistym) połączeniem - domyślne nie odpowiada w Wideotece (decyzja 06.12.2026). Brak połączenia = 409 `BASTION_AUTH_REQUIRED` z `can_connect_personal` (klient pokazuje „Połącz Bastion”).
- `GET /bastion/video-library?tab=todo|solved&season_id&q&favourite&quiz*&video_tags*&educational_level*` ->
  `{tab, counts:{todo,solved}, filters:{seasons[{id,name}], quiz, video_tags, educational_levels}, items[], connection_scope}`.
  Wiersz: `{clip_id, clip_code, favourite, game_code, date, home_team, away_team, score:"29:27"|null, nominees, video_tags,
  educational_level, exempt, result:{right,total}|null}`; w `todo` portal wysyła tylko `clip_id, clip_code, favourite`.
  Filtry Quiz (`correct|incorrect|own`), tagi i poziom działają tylko w `solved`.
- `GET /bastion/video-library/summary` -> `{counts, stats:{solved, full, partial, own, right, total, accuracy, clip_rate,
  by_tag:[{tag, solved, full}]}, connection_scope}` (skuteczność z rozwiązanych, bez filtrów).
- `GET /bastion/video-library/clips/{clip_id}` (no-store) -> `{clip_id, clip_code, favourite, solved, exempt, next_clip_id,
  question, embed_url, subanswers:[{id,text,correct?}], results:[{id,text,correct,chosen,state}], score, reveal, connection_scope}`.
  Przed odpowiedzią portal NIE wysyła klucza (`correct` tylko przy `exempt` = własny klip). `state` = `correct_chosen` 🟢👍,
  `correct_skipped` 🟡👉, `incorrect_chosen` 🔴👎, `incorrect_skipped` (bez znaku). `reveal = {game:{game_code,date,home_team,
  away_team,score,nominees}, video_tags, educational_level, description, interpretation, correct_decision, frames:[{src, ms,
  caption, width, height, outside, marks}]}`. `embed_url` = osobne nagranie klipu na `iframe.mediadelivery.net` (Player.js),
  czasowe, nigdy w bazie ani logach.
- `POST /bastion/video-library/clips/{id}/answer {selected:[id]}` - ZAPIS w Bastionie, jednorazowy; zwraca klip po odpowiedzi
  i `already_answered:false`. Gdy odpowiedziano już wcześniej (portal 409), zwraca bieżący klip z `already_answered:true`.
  422 `BAD_ANSWER` (pusto), 503 `VL_WRITES_DISABLED` (connector bez `BASTION_VL_WRITES=true`).
- `POST /bastion/video-library/clips/{id}/favourite {favourite}` -> `{ok, favourite, connection_scope}` (zapis w Bastionie).
- Klatki: `src` klatki z portalu to podpisany adres BAZY `GET /bastion/video-library/frame?p&s&j&e&sig` (HMAC tokenem connectora,
  ścieżka + konto + termin 1 h; bez nagłówka autoryzacji, bo to `<img>`); https spoza portalu zostaje bez zmian.
- Błędy: 404 `VL_NOT_FOUND` („Tego klipu nie ma w Twojej Wideotece.”), 403 `BASTION_RESOURCE_FORBIDDEN`, 429, 503 jak w §8.
- **Polecenia parze** (do 16.12.2026; teraz zgodność starszych klientów, zob. §21): `GET/POST/DELETE
  /pairs/{p}/video-library/shares` działają na dyskusjach klipów (`id` = id wątku dyskusji).

### 19a. Wideoteka 2.0 (Handball Bastion, 06.12.2026)

- **Kafle**: wiersz listy ma dodatkowo `question`, `options` (do 6 odpowiedzi do wyboru, bez klucza), `topics` (do 3 tematów
  z treści odpowiedzi, np. „Wykluczenie”, „Rzut karny” - pytanie w portalu bywa ogólne), `thumb_url` (stały podpisany adres
  `GET /bastion/video-library/thumb/{id}.jpg?s=` -> 302 na plik w magazynie), `info_pending`; w rozwiązanych `correct_decision`.
  Źródło: tabela `mentor_vl_clip_cache` (wspólna, treść portalu jest ta sama dla każdego). Pętla w tle `run_vl_cache_worker`
  pobiera pytanie (`GET /video-library/clip`) i klatkę z połowy klipu (`POST /video-library/thumb` connectora) osobistym
  połączeniem osoby, której lista pierwsza pokazała klip; jeden klip naraz, ponowienia z odstępem. Wykładnię zapisuje tylko
  odczyt po rozwiązaniu i pokazuje/przeszukuje ją tylko u osób, które klip rozwiązały.
- **Wyszukiwanie** (`q`) działa w BAZIE, nie w portalu: wszystkie słowa, bez polskich znaków, w kodach i drużynach, pytaniu
  i odpowiedziach, a w rozwiązanych także w opisie, wykładni, prawidłowej decyzji i tagach. Wiersz dostaje `match:{field, snippet}`.
- **Mapa aktywności**: `summary` zwraca `activity:{start, days:[{d,n,full}], total, active_days, streak, best_streak, last7, max,
  tracking_since}` (53 tygodnie od poniedziałku). Portal nie podaje dnia rozwiązania, więc dziennik `mentor_vl_activity` liczy
  od pierwszego odczytu: wtedy linia bazowa bez dnia, potem każdy nowy rozwiązany klip = dzień, w którym BAZA go zobaczyła
  (odpowiedź z BAZY = dziś, `source=baza`).
- **Dni „wszystko rozwiązane” (27.12.2026)**: gdy świeży odczyt portalu (lista bez filtrów, podsumowanie, odpowiedź opróżniająca
  „Do rozwiązania”, zbieracz w tle) podaje licznik `counts.todo == 0` przy `solved > 0`, BAZA zapisuje ten dzień (czas polski)
  w `mentor_vl_done_days` (osoba + dzień, idempotentnie; w trybie szybkim po odpowiedzi, `Deferred`). Brak licznika = nic.
  Taki dzień bez rozwiązania jest **zamrożony**: w `activity.days` ma `frozen: true`, nie przerywa `streak`/`best_streak`
  i ich nie wydłuża (`frozen_days` = ile takich dni na mapie). To samo w serii ekranu głównego (`GET /bastion/race/home`).
- **Wyścig w parze**: `GET /pairs/{p}/video-library/race` -> `{people:[{judge_id, name, photo_url, role, known, solved, todo, all,
  full, accuracy, progress, last7, updated_at}], me}`. Same liczby z ostatniego odczytu Wideoteki każdej osoby
  (`mentor_vl_user_stats`, zapis przy `summary`), nigdy odpowiedzi w klipach (decyzja właściciela 06.12.2026).
- **Zbieracz w tle** (26.12.2026): co 10 min serwer sam odświeża liczby i dziennik każdego żywego połączenia osobistego
  (bez zdarzeń wyścigu), a statystyki admina rozdzielają je na „przed apką” / „w apce” - `docs/wyscig-statystyki-admina.md`.

### 19b. Runda 2 (06.12.2026): para, lekcje, podglądy

- **Miniatury**: connector najpierw bierze gotowy poster odtwarzacza Bunny (`video.poster` albo `og:image`, tylko host Bunny
  z listy), a dopiero potem klatkę z playlisty (ffmpeg) albo zrzut `<video>`. Odtwarzacz otwierany z Refererem portalu
  (embed bywa zamknięty na domeny). Po wdrożeniu nieudane miniatury dostają nową serię prób; błąd trafia do logu.
- **Kafel**: `question_generic: true`, gdy pytanie to „Jaka decyzja jest prawidłowa?” - klient pokazuje wtedy odpowiedzi.
- **Porównanie w parze** (zmienia decyzję z 19a): `GET /pairs/{p}/video-library/compare` -> `{people:[{judge_id, name,
  photo_url, me, known}], items:[{clip_id, clip_code, by:{judge:{right, total, grade, chosen?}}, same}], totals, both, differ, me}`.
  Wynik z dziennika rozwiązań, odpowiedzi (`chosen`) z `mentor_vl_answers` (zapis przy odczycie rozwiązanego klipu i po
  odpowiedzi w BAZIE). Cudze `chosen` tylko przy klipach, które patrzący sam rozwiązał.
- **Lekcje** (tylko własne, `mentor_vl_lessons`): `GET /bastion/video-library/lessons`, `POST .../lessons {clips:[{clip_id,
  clip_code}], title?}` (1-30, lasso), `POST .../lessons/daily` (7 klipów „Do rozwiązania” z tematów o najniższej
  skuteczności), `POST .../lessons/{id}/finish`, `DELETE .../lessons/{id}`. Postęp (`done`, `next_clip_id`) z dziennika.
- **Połączenie pary**: `GET /pairs/{p}/bastion/connections` -> `{service, people:[{judge_id, name, photo_url, role, me, status,
  last_validated_at}]}`. Sam stan, bez nazwy konta i kodów błędów (decyzja właściciela 06.12.2026).

## 20. Klipoteka Bastionu (06.12.2026, za flagą `BASTION_ENABLED`)

Sekcja `clip_library` portalu: klipy z meczów zgłoszone do oceny (ARKUSZ2028 delegata albo klub). Sędziowie z obsady
i delegat oceniają klip wstępnie (EWALUACJA), sędziowie w parze uzgadniają jedną ocenę. Kod: `app/mentor_klip.py`,
`app/mentor_klip_rules.py`, tabela `mentor_klip_status`, connector `bastion_connector/connector/clip_library.py`.
Zawsze OSOBISTE konto prawdziwego użytkownika (także admin); connector odmawia zapisu innym kontem (`CL_PERSONAL_ONLY`).

- `GET /bastion/clips?section=&season_id&q&offset&limit&my_task*&done_state*&situation_type*&video_tags*` ->
  `{sections:[{key,label,count}], seasons, season_id, items[], paging, connection_scope}`. Sekcje portalu: `my_action`
  (Moja kolej), `nominee` (Oceny wstępne), `editorial`, `awaiting_expert`, `in_progress`, `done`. Wiersz: `clip_id, clip_code,
  game_code, date, home_team, away_team, score, review_state, my_task (write|agree), awaiting_role, done_state, flow,
  situation_type, video_tags, requested_by, version_count, new, unread, text, comment, my_status, state_label`.
  `my_status`: `todo` (moja kolej), `with_pair` (wysłana do uzgodnienia w parze), `sent` (czeka na drugą stronę), `done`.
  Runda 3 (06.12.2026): wiersz ma też `home_crest`/`away_crest` (herby po nazwie drużyny), `preview` (`{sheet, verdict_text,
  requester, reviews:[{role, name, decision, text}], has_video}` albo null - skrót kontekstu z ostatniego odczytu tej osoby,
  tabela `mentor_klip_preview`, odświeżany w tle co 6 h) i `thumb_url` (kadr klipu, `mentor_klip_thumbs`, podpisany
  `GET /bastion/clip-thumb/{id}.jpg?s=`; connector `POST /clip-library/thumb`). Kolejka w tle: skróty Klipoteki, potem
  pytania i kadry Wideoteki, potem kadry Klipoteki (jedna klatka naraz).
- `GET /bastion/clips/{id}` (no-store) -> `{clip_id, clip_code, embed_url, match, sheet:{description, game_sec, clock,
  evaluation_status, requester_name}, review_form ('nominee' = mój formularz), review_stage, outward_state, review_path,
  slot_taken_by, situation_type, video_tags, version_count, range_asked, existing_review:{status DRAFT|FINAL, kind,
  evaluability, description, decisionEvaluation, criteriaMet, comment, reclip}, other_reviews[], agree_target_user_id,
  pair:{partner_name, can_propose, pen me|partner, proposal:{seq, by, by_user_id, verdict}}, pair_round, can_edit}`.
- `POST /bastion/clips/{id}/review {mode: draft|submit|propose, evaluability, description, decisionEvaluation GOOD|BAD|AMB,
  criteriaMet, comment, reclip "NO", situationType, inReplyToSeq?, basedOnUserId?}` - ZAPIS. Walidacja jak strona portalu:
  TAK wymaga opisu, oceny decyzji i kryteriów, a wysłanie (nie szkic) na klipie niewyciętym ponownie także potwierdzenia
  „klip NIE wymaga ponownego cięcia”; „Niemożliwe - dlaczego?” wymaga komentarza. Odpowiedź `{result:{status, updated,
  reclip_pending}, clip}` (klip odczytany po zapisie).
- `POST /bastion/clips/{id}/agree {concurs_with_user_id, seq?, comment?, situationType?}` (zgoda z oceną z pary),
  `POST /bastion/clips/{id}/push` (moja propozycja dalej bez uzgodnienia) - ZAPISY, ta sama odpowiedź.
- **Ponowne cięcie** (07.12.2026, jak `/game?bunny_item_id=…&at=…&supersedes=…` portalu). Kontekst ma `can_reclip`,
  `range:{start_s, end_s}` (zakres klipu w pełnym meczu) i `superseded_by:{clip_id, clip_code}|null`; film źródłowy
  (`source_bunny_item_id`) zna tylko serwer. `GET /bastion/clips/{id}/source?pair_id=` (no-store) -> `{embed_url (pełny
  mecz, czasowy), duration_s, range, clip_code, proel}`; `proel` to lekka podpowiedź albo null: zdarzenia ProEla meczu
  pary o tym samym numerze i dacie w oknie ±240 s od `sheet.game_sec` (`{events, half_minutes, break_minutes, clock,
  game_sec, sync}`; `sync` = synchronizacja nagrania tego filmu Bastionu z pokoju meczu, wtedy wszystkie zdarzenia).
  `POST /bastion/clips/{id}/reclip {start_s, end_s, draft?: ciało oceny}` - ZAPIS: najpierw szkic oceny (gdy formularz
  otwarty), potem connector `POST /clip-library/reclip` -> portal `POST /api/game-submit {bunny_item_id,
  supersedes_clip_id, clips:[{clipNumber:1, startTime, endTime}]}` (sam zakres; reszta z poprzedniej wersji). Zakres:
  pełne sekundy, 2-300 s. Odpowiedź `{clip_id, clip_code, replaces, start_s, end_s}` nowej wersji. Bez pozwolenia
  409 `CL_NO_RECLIP`.
- Odmowy portalu: 409 `CL_CONFLICT` / 422 `CL_INVALID` / 410 `CL_GONE` z `portal_error` (np. `partner_proposed`,
  `with_partner`, `reclip_unconfirmed`) i `stale` (klient odświeża klip); komunikaty po polsku jak w portalu.
- **Para**: `GET /pairs/{p}/bastion/clips-status` -> `{people:[{judge_id, name, photo_url, seen_at}], items:[{clip_id,
  clip_code, game_code, date, home_team, away_team, by:{judge_id:{my_status, my_task, review_state}}}]}` - stan z ostatniego
  odczytu Klipoteki każdego sędziego pary (zapis przy liście i po każdej ocenie), nigdy treść ocen.

  `todo` = dokladnie sekcja "Moja kolej" portalu: pelna lista tej sekcji (albo licznik 0) zdejmuje `todo` z klipow,
  ktorych tam juz nie ma (07.12.2026).

### Szturchnij partnera (07.12.2026)

- `GET /pairs/{p}/nudge?area=vl|klip&seed=` -> `{area, targets:[{judge_id, name, photo_url, cooldown_s, suggestions:[{id,
  emoji, text}]}], emojis, text_max, sent_today, day_max, can_send, recent}`. Podpowiedzi ze stanu wyscigu Wideoteki albo
  tablicy Klipoteki pary (`app/mentor_nudge_rules.py`), `seed` = "Losuj".
- `POST /pairs/{p}/nudge` `{to, area, text, key}` -> `{nudge, created, recent}`. Uprawnienie `create`, adresat = sedzia
  pary, 160 znakow, raz na 10 min tej osobie w dziale, 12 na dobe; ten sam `key` = to samo szturchniecie bez pusha.
  Push `target=video_library`, `dzial=wideoteka|klipoteka`, `nudge=1`. Tabela `mentor_nudges`.


## 21. Dyskusje Wideoteki i „Do weryfikacji” (16.12.2026)

Zastępują „Poleć klip parze”. Kod: `app/mentor_vl_discuss.py` (+ `_rules.py`), tabele `mentor_vl_pair_clips`,
`mentor_vl_flags` (`app/mentor_vl_tables.py`). Trasy pod `/mentor-panel/bastion/video-library/*` z prawdziwym
użytkownikiem (`bastion_actor`): panel (web, aplikacja), ogólny ekran Handball Bastion i sesja komputera.

- **Dyskusja** = jeden wątek pary na klip: `mentor_threads.target_kind = "vl"`, `target_id` = id klipu, tytuł
  `Wideoteka · KOD`, kod w `event_json.clip_code`. Liczy się do nieprzeczytanych pary i widać ją w `GET /pairs/{p}/threads`
  (klient otwiera ją w Wideotece). Pisać mogą sędziowie pary i aktywni mentorzy (`create`), czytać - każdy z dostępem do
  panelu pary. Zwykły sędzia bez pary nie ma przestrzeni.
- `GET .../marks?pair_id=` -> `{me, spaces:[{pair_id, label, role, can_discuss, people:[{judge_id, name, role}],
  categories}], clips:[{clip_id, clip_code, discussions:[{pair_id, thread_id, count, unread, last_at, status, started_by}],
  categories:[{pair_id, category_ids}], flags:[{judge_id, name, mine, note, pair_ids, created_at}], solved_by_me,
  flagged_by_me}]}`. Bez `pair_id` - wszystkie moje pary (ogólny ekran); z `pair_id` - ta para (panel). Kafle i filtry
  „Z dyskusją” / „Do weryfikacji”.
- `GET .../discussions/{pair}/{clip}?mark_read=true` -> `{pair_id, clip_id, clip_code, question, thread|null (kształt
  wątku pary z comments), category_ids, flags, solved_by_me, can_discuss, refs:[{code, clip_id, question}]}`.
  `refs` = odwołania `#KOD` z treści, rozwiązane przez pamięć podręczną Wideoteki.
- `POST .../discussions/{pair}/{clip}/comments {clip_code, body, mentions}` -> jak GET + `created`. Pierwsza wiadomość
  zakłada dyskusję. Push do pary i mentorów (bez wyciszonych) BEZ treści (może zdradzić rozwiązanie):
  `target=video_library`, `vlClipId`, `vlDiscussion=1`, `thread_id`; link web `/mentor/{p}/wideoteka?klip={id}&dyskusja=1`.
  Odpowiedź z ogólnej trasy `/threads/{id}/comments` daje ten sam link i treść bez wiadomości.
- `PUT .../discussions/{pair}/{clip}/categories {clip_code, category_ids}` -> `{category_ids}`: tematy klipu z kategorii
  pary (bez archiwalnych i dawnych ocen), najwyżej 8.
- `PUT .../clips/{clip}/flag {flagged, clip_code, note?}` -> `{clip_id, flagged, note}`: osobisty znacznik „Do
  weryfikacji” (każdy sędzia); para i mentorzy widzą, kto oznaczył (i `note` = dlaczego).
- `PATCH/DELETE .../comments/{id}` - edycja i usunięcie własnej wiadomości (mentor z prawem edycji też usuwa); usunięcie
  ostatniej kasuje dyskusję (`thread_removed`).
- **Zakrycie do rozwiązania** robi klient: treść dyskusji rozmyta, dopóki `solved_by_me` = false (dziennik rozwiązań albo
  zapisane odpowiedzi), z przyciskami „Rozwiąż klip” i „Pokaż mimo to”.
- **Przeniesienie poleceń**: przy pierwszym odczycie pary każde `mentor_vl_shares` staje się dyskusją (notatka albo
  „Klip #KOD do wspólnego omówienia.” = pierwsza wiadomość autora z datą polecenia), wiersz polecenia znika.

## 22. Szybkość Wideoteki i Klipoteki (27.12.2026, `app/bastion_speed.py`)

Cel: wejście w Wideotekę/Klipotekę, otwarcie klipu i „Sprawdź” bez zbędnego czekania. Kształty odpowiedzi z §19-20 bez
zmian; doszły tylko pola i parametry opcjonalne (niżej). Wyłącznik awaryjny: `BASTION_FAST=0` (zmienna Railway, bez
wdrożenia) = wszystko jak przed 27.12.2026 (bez pamięci odpowiedzi, zapisy przed odpowiedzią).

**Co było wolne (kod przed zmianą).** Każde żądanie = auth (2 zapytania) + connector (nowy kontekst Playwright i nowe
połączenie TLS do portalu przy KAŻDYM wywołaniu) + seria zapisów w bazie PRZED odpowiedzią: `apply_verdict` (2-3 zapytania
przy każdym udanym odczycie), zdarzenie wyścigu, `_sync_counts` (2), na liście do 60 pojedynczych INSERT-ów kolejki kafli;
przy klipie `_store_clip` (2-3), `_record_answers` (2), `on_clip` (1-4); po odpowiedzi to samo + `_log_answer` (2-3), czyli
~10-14 zapytań po potwierdzeniu portalu. Klipoteka: zapis oceny = 3 wywołania portalu po kolei (kontekst, zapis, kontekst),
lista = do 4 zapisów stanu pary przed odpowiedzią. Nic nie było pamiętane: powrót do listy, druga zakładka, Lekcja dnia
i ponowne otwarcie klipu zawsze pytały portal.

**Pamięć odpowiedzi portalu** (w procesie, klucz zawsze z `judge_id` osoby; nigdy w bazie ani w logach, bo zawiera
czasowy `embed_url`):
- Listy (`GET /bastion/video-library`, `/summary`, Lekcja dnia, `GET /bastion/clips`, pierwsza strona `/clips/match`),
  klucz = osoba + konta + zapytanie portalu (fraza `q` Wideoteki szuka w BAZIE, więc nie jest częścią klucza).
  Do `BASTION_LIST_FRESH_S` (20 s) z pamięci; do `BASTION_LIST_STALE_S` (90 s, maks. 120) z pamięci i odświeżenie w tle
  (`cache.state = "stale"`); starsze = portal. Równoległe identyczne żądania = jedno wywołanie portalu.
  Dodatki kafli (pytanie, miniatura, tematy, podglądy, herby) zawsze liczone świeżo z bazy.
- Klip Wideoteki (`GET .../clips/{id}`): surowa odpowiedź portalu tej osoby, `BASTION_VL_CLIP_TTL_S` (600 s, maks. 1800),
  nigdy dłużej niż `expires` z adresu filmu minus 5 min. Przed odpowiedzią to klip BEZ klucza (portal go nie wysyła),
  po odpowiedzi - wynik i wykładnia TEJ osoby; innej osobie nigdy (osobny klucz, osobne wywołanie jej kontem). Podpisy
  klatek liczone przy każdej odpowiedzi od nowa.
- Kontekst Klipoteki (`GET /bastion/clips/{id}`): `BASTION_KLIP_CTX_TTL_S` (60 s, maks. 300) - zmienia go także para.
- Nigdy z pamięci: odpowiedź na quiz, gwiazdka, zapisy Klipoteki, kontekst czytany PO zapisie, „już odpowiedziano”.

**Unieważnianie.** Odpowiedź / gwiazdka w Wideotece: wszystkie listy osoby i ten klip osoby wypadają (także pobrania, które
właśnie lecą - pokolenia w `TTLCache`). Znana lista „Do rozwiązania” zostaje poprawiona (bez klipu, `todo-1`,
`solved+1`, ten sam wiek), więc powrót do listy jest natychmiastowy i zgodny; „Rozwiązane”/podsumowanie idą do portalu.
Zapis Klipoteki (ocena, zgoda, bez uzgodnienia, cięcie): listy osoby i kontekst klipu u WSZYSTKICH osób (partner z pary).
Utrata sesji, rozłączenie albo nowa sesja Bastionu (`_set_connection`): cała pamięć osoby znika.
`fresh=true` na listach/podsumowaniu omija pamięć (pociągnij, by odświeżyć).

**Kilka instancji (Railway).** Pamięć jest w procesie: zapis czyści instancję, która go obsłużyła. Inna instancja może
oddać listę sprzed zapisu najdłużej przez okno nieświeżości (90 s; i tak odświeża ją w tle) albo klip przed odpowiedzią
do 10 min - wtedy ponowna odpowiedź dostaje z portalu 409 i trasa zwraca świeży klip z `already_answered: true`.
Wykładnia nie może trafić do innej osoby na żadnej instancji (klucz z osobą).

**Praca po odpowiedzi.** Zapisy, których odpowiedź nie potrzebuje, idą do osobnego zadania (`Deferred`): werdykt „sesja
żyje” (najwyżej co 30 s na połączenie), zdarzenia wyścigu (`vl_open`, `summary_open`, `clip_open`, `clip_answer`),
liczby i dziennik osoby, pamięć kafli, odpowiedzi osoby, wpis dziennika po odpowiedzi, kolejka kafli (jednym INSERT-em),
stan Klipoteki dla pary, podglądy. Po kolei w obrębie osoby (kolejność zgłoszeń), błąd zawsze w logu
(`bastion-szybkosc: praca po odpowiedzi <nazwa> nieudana`), przerwanie też (`... przerwana - nie zapisano`); przy
zamknięciu procesu `DEFER.drain(5 s)`. Reguły zapisów bez zmian. Różnice: każde świeże pobranie pełnej listy
„Rozwiązane” (także z `vl_list?tab=solved`) zapisuje dziennik i liczby jak podsumowanie (`_sync_activity`); odczyt z
pamięci niczego nie zapisuje (zapisano przy pobraniu), zdarzenie wejścia w wyścigu zapisuje się zawsze. Podsumowanie
liczy mapę aktywności w pamięci (wpisy z bazy + ten sam `activity_plan`), więc nie czeka na zapis dziennika.

**Wczytywanie z wyprzedzeniem (klienci: 2 następne klipy).**
- `GET /bastion/video-library/clips/{id}?prefetch=1` - odpowiedź identyczna, ale BEZ zdarzenia `clip_open` w wyścigu
  (wybór i trafność rozwiązanego klipu zapisują się jak przy odczycie, kafel też). Prawdziwe otwarcie = ta sama trasa bez
  `prefetch` (z pamięci, natychmiast) - dopiero ono zapisuje `clip_open`.
- `GET /bastion/clips/{id}?prefetch=1` (Klipoteka) - to samo; Klipoteka nie ma zdarzeń otwarcia w BAZIE. Jeśli portal sam
  oznacza klip jako przeczytany przy `clip-context` (znaczniki `new`/`unread` listy), tego nie da się ominąć: zrobi to
  już wczytanie z wyprzedzeniem (otwarcie w ciągu 60 s idzie z pamięci, bez drugiego wywołania).
- `GET /bastion/video-library/clips?ids=1691,1692` (do 3) -> `{clips:[{clip_id, ok:true, clip:<jak GET klipu>} |
  {clip_id, ok:false, status, code}]}`, semantyka `prefetch`. Po 409/429/503 pozostałe dostają ten sam błąd bez portalu.
  Złe `ids` = 422 `BAD_QUERY`.
- Limity na osobę (wspólne dla Wideoteki i Klipoteki): najwyżej `BASTION_JUDGE_CALLS` (4) równoległe wywołania portalu,
  z tego najwyżej 1 wczytanie z wyprzedzeniem. Po 429 portalu tej osoby wczytywanie z wyprzedzeniem przez
  `BASTION_PREFETCH_COOLDOWN_S` (30 s) dostaje od razu 429 `BASTION_RATE_LIMITED` bez wołania portalu; działania osoby
  idą normalnie.

**Nowe pola (opcjonalne).**
- `cache: {state: "off"|"miss"|"hit"|"stale", age_s}` w liście Wideoteki, podsumowaniu i liście Klipoteki. `stale` =
  dane do 90 s, serwer już odświeża; klient, który chce najświeższych, może po ~2 s zapytać ponownie (trafi w odświeżone).
- `counts: {todo, solved} | null` w `POST .../clips/{id}/answer` (także przy `already_answered`): liczniki zakładek po
  odpowiedzi z poprawionej listy „Do rozwiązania” w pamięci serwera; null, gdy serwer jej nie zna (klient odświeża sam).

**Pomiar.** Każda trasa Wideoteki/Klipoteki loguje jedną linię
`bastion-czas route=vl_list judge=101 total_ms=812 db_ms=15 portal_ms=790 cache=miss items=120 tab=todo`
(etapy: `portal` = connector z czekaniem na limit osoby, `db` = odczyty potrzebne do odpowiedzi; `status=` przy błędzie).
Zbiorczo: `GET /admin/loop-lag` -> `routes.top_by_total` ma wiersze `[bastion] <trasa>` i `[bastion] <trasa>.<etap>`.
Praca po odpowiedzi dłuższa niż 1 s: `bastion-szybkosc: praca po odpowiedzi <nazwa> trwala N ms`.

**Connector (bez zmian, wdraża się osobno).** Każde wywołanie Wideoteki/Klipoteki otwiera nowy
`APIRequestContext` Playwright z zapisanego stanu (odszyfrowanie pliku) i nowe połączenie TLS do portalu, a potem czyta
`storage_state()` do porównania - ok. 100 ms narzutu na wywołanie. Następny krok: kontekst na połączenie trzymany ~60 s
(zamykany przy odnowie, imporcie i rozłączeniu, zapis rotacji ciasteczek pod lockiem) - wymaga ostrożnego wdrożenia.

Testy: `tests/test_bastion_speed.py` (reguły), `tests/test_bastion_speed_routes.py` (trasy w trybie szybkim); pozostałe
testy tras działają z `BASTION_FAST=0` (`tests/mentor_panel_support.py`).
