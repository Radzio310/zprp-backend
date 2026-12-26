# Statystyki wyścigu (admin) i zbieracz liczb Wideoteki (26.12.2026)

Ekran administratora „Statystyki wyścigu” (Handball Bastion). Kod: `app/mentor_race.py` (trasy),
`app/mentor_vl_collect.py` (zbieracz w tle), `app/mentor_vl_collect_rules.py` (czyste reguły, testy
`tests/test_mentor_vl_collect_rules.py`), `app/mentor_vl.py` (`store_summary` - wspólny rdzeń podsumowania).

## Po co

Decyzja właściciela 26.12.2026: administrator widzi liczby Wideoteki **każdego** sędziego z połączonym kontem Bastionu,
także tych, którzy nie biorą udziału w wyścigu i nie otwierają Wideoteki w BAZIE, oraz rozdziela je na „przed apką”
i „w apce”. Udział w wyścigu, rankingi, trasa i blok `start` działają bez zmian - nowe pola są wyłącznie do statystyk.

Wcześniej liczby (`mentor_vl_user_stats`) zapisywał tylko odczyt Wideoteki przez samą osobę, więc część wierszy
pokazywała „0 z 0” mimo dzisiejszej aktywności (np. samo otwarcie ekranu głównego zapisuje zdarzenie wyścigu, a liczb
nie). Teraz brakujące liczby zbiera serwer.

## Zbieracz w tle (`run_vl_collector`, start w `main.py` za `BASTION_ENABLED`)

- **Kogo**: osoby z połączeniem osobistym w stanie `ready`, `checking` albo `unavailable` (bez względu na zgodę na wyścig).
  `reauth_required` pomija - cichą odnowę robi podtrzymanie sesji co 3 h (`app/mentor_bastion_watch.py`), po odnowie
  osoba wraca do kolejki. `revoked`/`unconfigured` = brak sesji.
- **Kiedy**: pierwszy przebieg 5 min po starcie, potem co 10 min (`BASTION_VL_COLLECT_SECONDS`, `0` wyłącza, minimum 60 s).
  W przebiegu najwyżej 12 osób (`BASTION_VL_COLLECT_BATCH`, 1-50), 4 s odstępu między osobami. Osoba jest do odczytu, gdy
  nie ma jej liczb albo jej ostatni PEŁNY odczyt (`mentor_vl_user_stats.activity_synced_at`) ma ponad 6 h
  (`BASTION_VL_COLLECT_STALE_SECONDS`, minimum 1800). Kolejność: nigdy nieczytani, potem znani tylko z listy Wideoteki
  (bez pełnego odczytu, w tym wszystkie wiersze sprzed wdrożenia), potem najstarszy odczyt.
- **Co robi**: `GET /video-library?tab=solved` connectora sesją tej osoby (`personal`) i to samo, co podsumowanie Wideoteki
  (`mentor_vl.store_summary`): dziennik `mentor_vl_activity` i liczby `mentor_vl_user_stats` (+ `activity_synced_at`).
  **Nie** zapisuje zdarzeń wyścigu (`mentor_race_events`) - odczyt w tle nie jest aktywnością osoby, nie zmienia serii,
  „ostatniej aktywności” ani przypomnień. Podsumowanie otwarte przez samą osobę też ustawia `activity_synced_at`, więc
  zbieracz nie pyta portalu drugi raz.
- **Odpowiedzi connectora** (`CR.classify`):
  - `ok` - zapis jak wyżej + werdykt `ok` połączenia (jak `mentor_vl._call`);
  - `BASTION_AUTH_REQUIRED` - werdykt `auth_required` (stan `reauth_required`, przy przejściu z `ready` jeden push
    „Bastion się rozłączył” - ten sam, który wysyła każdy inny odczyt), osoba wypada z kolejki do odnowy sesji;
  - `BASTION_RATE_LIMITED`/429 - przebieg przerwany, następny za 30 min (60, 120... do 4 h przy kolejnych limitach);
  - `BASTION_UNAVAILABLE`/5xx z kodem - przebieg przerwany (portal ma kłopot), następny normalnie;
  - `ConnectorUnavailable` (sieć, bezpiecznik) - przebieg przerwany bez zmian stanu;
  - `BASTION_NOT_CONNECTED`, inne błędy - osoba dostaje przerwę 30 min (podwajaną do 24 h), `BASTION_RESOURCE_FORBIDDEN` - 24 h;
    3 błędy z rzędu w jednym przebiegu przerywają go. Przerwy osób żyją w pamięci instancji (restart je zeruje).
- **Kilka instancji**: przebieg pod `pg_try_advisory_lock(7419101)` (jak `app/zprp_comment_resync.py`); gdy inna
  instancja trzyma lock, ta pomija przebieg. Poza Postgresem (testy) bez locka.
- **Obciążenie**: po wdrożeniu wszyscy połączeni są do odczytu (brak `activity_synced_at`), więc pierwsze nadrabianie to
  ~72 osoby na godzinę; potem każda osoba najwyżej raz na ~6 h (jedno żądanie portalu na odczyt).

## „Przed apką” i „w apce” (dziennik `mentor_vl_activity`)

- `before_app` = licznik „Rozwiązane” (`solved`) minus `in_app`, nie mniej niż 0 (27.12.2026), więc przed + w apce = razem.
  Wcześniej liczony z wierszy `source=baseline`, ale dziennik zna tylko klipy z wynikiem, a licznik portalu także rozwiązane
  bez wyniku - wychodziło np. „przed 4, razem 10, w apce 0”. Bez znanych liczb (`known=false`) zostaje liczba z dziennika.
- `in_app` = wszystkie późniejsze wiersze: `sync` (zauważone przy kolejnym odczycie - także rozwiązane w portalu) i `baza`
  (odpowiedź złożona w BAZIE). `in_app_baza` = sama część `baza`. `answers_app` (odpowiedzi z `mentor_race_answers`) zostaje
  bez zmian.
- `data_since` = pierwszy wpis dziennika osoby (od kiedy liczymy). Nie myl z `first_seen_at` - to nadal „pierwszy ruch”
  w wyścigu (pierwsze zdarzenie, `null` po dołączeniu).
- **Linia bazowa ze zbieracza**: osoba, która nigdy nie otworzyła Wideoteki w BAZIE, dostaje linię bazową z pierwszego
  odczytu w tle. To też jest „przed apką” - stan w chwili, gdy pierwszy raz zobaczyliśmy jej liczby (`data_since`).
  Jej późniejsze rozwiązania w portalu wejdą do `in_app` jako `sync`; to, ile z tego zrobiła w samej BAZIE, mówi `in_app_baza`.
- Granice: `in_app` liczy z dziennika tylko klipy z wynikiem (licznik zakładki
  „Rozwiązane” liczy też własne klipy bez quizu). Odpowiedź w BAZIE złożona, zanim powstała linia bazowa osoby, trafia do
  linii bazowej (zbieracz zakłada ją w ciągu ~10 min od połączenia konta, więc to dotyczy głównie danych sprzed wdrożenia).

## Trasy

### `GET /mentor-panel/bastion/race/admin/stats`

Parametry: `q`, `sort`, `offset`, `limit` (1-200), `province` (jak dotąd) oraz:

- `data` = `all` (domyślnie, zgodność ze starszymi klientami) | `with_data` (znane liczby, także ostatnie sprzed wygaśnięcia
  sesji) | `no_data` (reszta). Inna wartość: 422 `BAD_DATA_FILTER`. Nowe ekrany domyślnie biorą `with_data`, a resztę
  pokazują w osobnej, zwiniętej grupie (`no_data`).
- `sort` dodatkowo `in_app` (przyrost w apce malejąco, przy remisie nazwisko). Przy KAŻDYM sorcie osoby z
  `data_status = not_connected` idą na koniec (pozostała kolejność bez zmian).

Wiersz `items[]` dostaje (obok dotychczasowych pól):

| pole | znaczenie |
| --- | --- |
| `data_status` | `ok` - liczby znane; `pending` - połączone, jeszcze nie odczytane (zbieracz zrobi to w najbliższych przebiegach); `auth_required` - sesja wygasła, `solved`/`accuracy` to ostatnie znane liczby; `not_connected` - bez połączenia osobistego (albo odłączone bez żadnych liczb), danych nie da się zebrać |
| `before_app` | rozwiązane przed apką (liczba) |
| `in_app` | rozwiązane w apce, czyli od `data_since` (liczba) |
| `in_app_baza` | z tego odpowiedzi złożone w BAZIE |
| `data_since` | ISO, pierwszy wpis dziennika albo `null` |
| `synced_at` | ISO, ostatni zapis liczb osoby (`mentor_vl_user_stats.updated_at`) albo `null` |

`summary` (cała populacja - niezależna od `q`, `province`, `data`, sortu i strony) dostaje: `before_app_sum`, `in_app_sum`,
`with_data`, `pending`, `auth_required`, `not_connected`.

### `GET /mentor-panel/bastion/race/admin/stats/{judge_id}`

Dodatkowo `connection` (stan połączenia osobistego albo `null`) i te same pola danych: `data_status`, `before_app`,
`in_app`, `in_app_baza`, `data_since`, `synced_at`.

## Dane i migracja

`mentor_vl_user_stats.activity_synced_at TIMESTAMPTZ NULL` - `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` z `MIGRATIONS`
w `app/mentor_vl_tables.py` (pętla w `app/db.py`). Wiersze sprzed wdrożenia mają `NULL`, więc zbieracz odświeży je
w pierwszych godzinach.
