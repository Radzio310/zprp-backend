# Giełda meczów - historia: dziennik, cykl życia oferty, stan na chwilę X

Wszystkie trasy: prefiks `/match-market`, wyłącznie administrator aplikacji
(`may_manage_config`), `{province}` dowolną pisownią (`slaskie`, `Śląskie`).

Logika faz mieszka w liściu `app/match_market_timeline.py` (testy:
`tests/test_match_market_timeline.py`); trasy w `app/match_market.py`.

## Termin zgłoszeń = godzina meczu (od 16.12.2026)

Oferta przyjmuje zgłoszenia i wisi na giełdzie do pierwszego gwizdka
(`deadline_at = match_at`). Próg okręgu `offer_deadline_hours` decyduje już tylko,
do kiedy mecz wystawia się zwyczajnie, a od kiedy potrzebna jest zgoda obsadowego
(pilne wystawienie). Migracja startowa przesunęła termin żywych ofert na godzinę
meczu - oferty, które zniknęły wcześniej, wróciły na giełdę.

## Najważniejsze rozróżnienie

Oferta ZNIKA z listy giełdy po `deadline_at`, choć w bazie zostaje `open` - czeka
na decyzję obsadowego albo wycofanie. Stąd faza `overdue` („Po terminie zgłoszeń -
czeka na decyzję"): nie jest stanem w bazie, tylko `open` po terminie. „Na giełdzie"
(`onMarket`) = wyłącznie faza `open`.

Od 16.12.2026 upływ terminu zostawia wpis `offer_expired` (przy pierwszym odczycie
giełdy po terminie, okno 72 h wstecz), a ciche domknięcie pilnej prośby po
gwizdku - wpis `late_offer_expired`.

## Fazy

| faza | podpis |
|---|---|
| `approval_pending` | Czeka na zgodę na pilne wystawienie |
| `open` | Na giełdzie |
| `overdue` | Zamknięta dla zgłoszeń - czeka na decyzję |
| `applying` | Zatwierdzona - zapis w ZPRP |
| `done` | Przekazana - zapisana w ZPRP |
| `rejected` | Wymiana odrzucona |
| `approval_rejected` | Pilne wystawienie odrzucone |
| `cancelled` | Wycofana przez oddającego |
| `removed` | Zdjęta przez administratora |
| `expired` | Wygasła |

Zamknięte: `done rejected approval_rejected cancelled removed expired`.

## Osoba (`Person`)

`{ judgeId, fullName, photoUrl }` - wizytówka z listy okręgu; gdy jej brak,
nazwisko zapisane we wpisie. Może być `null`.

## Wpis dziennika (`JournalEvent`) - wspólny kształt

`GET /admin/provinces/{p}/journal` (bez zmian w parametrach) oraz `history`/`next`
w stanie na chwilę X zwracają wpisy w kształcie:

```
{ id, kind, offerId, matchId, matchCode, match, slot, slotLabel,
  actorId, actorName, subjectId, subjectName,
  actor: Person|null, subject: Person|null,          // NOWE
  ok, message, payload, at,
  label, group, icon, tone, sentence, backfilled }   // NOWE - opis z serwera
```

- `actorName` jest teraz uzupełniane z listy okręgu, gdy wpis go nie ma (wpisy
  odtworzone wstecz miały sam numer - „5493 wystawił mecz").
- `label/group/icon/tone/sentence` - opis z serwera; aplikacja powinna go
  używać, a własny katalog traktować jako zapas dla starszego serwera.
  `tone`: `ok | bad | warn | plain`.
- `backfilled: true` - wpis odtworzony ze stempli oferty (sprzed dziennika);
  `sentence` nie zawiera już notki „Wpis odtworzony…".

## Cykl życia oferty

`GET /admin/provinces/{p}/offers/{offer_id}/lifecycle`

```
{
  province,
  offer: { id, matchId, matchCode, match, slot, slotLabel, status, reason, error,
           createdAt, deadlineAt, matchAt, decidedAt, appliedAt },
  giver: Person, decidedBy: Person|null,
  outcome: { phase, label, at, closed },          // gdzie stoi / jak się skończyło
  onMarketNow: bool,
  phases: [{ phase, label, from, to|null, derived }],
  steps: [{ eventId|null, kind, at, actor, subject, actorName, subjectName,
            message, ok, payload, minor, derived,
            label, group, icon, tone, sentence, backfilled }],
  claims: [{ judge: Person, status, note, createdAt,
             intervals: [{ state: pending|chosen, from, to|null,
                           end: withdrawn|declined|accepted|dropped|null, derived }] }]
}
```

- `steps` po kolei od najstarszego. `minor: true` = wysyłka powiadomienia
  (`notification_dispatch`) - drobny krok, do zwinięcia.
- `derived: true` = krok wywiedziony z pól oferty, nie zapis dziennika (upływ
  terminu, stan sprzed dziennika). Kind może być wtedy `status_<faza>`.
- `offer_expired` stoi na osi w chwili terminu (`payload.deadlineAt`), nie odczytu.

## Stan giełdy na chwilę X

`GET /admin/provinces/{p}/market-at?at=<ISO>` (pusto = teraz; przyszłość = teraz;
pamiętaj o `encodeURIComponent` - „+" strefy)

```
{
  province, at, isNow,
  counts: { open, approval_pending, overdue, applying, claims },
  phaseLabels: { open: "...", approval_pending: "...", overdue: "...", applying: "..." },
  offers: [{ ...offer (jak w cyklu życia),
             giver: Person, phase, phaseLabel, onMarket,
             claims: [{ judge: Person, state, since }],   // zgłoszeni W TEJ CHWILI
             claimsEver,                                  // ilu kiedykolwiek
             lastStep: { id, kind, label, sentence, tone, at }|null,  // ostatni wpis przed X
             later: { phase, label, at, closed } }],      // co z ofertą dziś
  history: [JournalEvent],   // do 30 wpisów przed X, od najnowszego
  next: [JournalEvent]       // do 10 wpisów po X, od najstarszego
}
```

Oferty posortowane: na giełdzie → czekające na zgodę → po terminie → w zapisie,
w grupie po terminie meczu.

## Migracja startowa (`app/db.py`)

Do 16.12.2026 odtwarzanie wpisów biegło przy każdym starcie dla wszystkich ofert:
pilne prośby dostawały fałszywe „Wystawił mecz", a oferty odrzucone / wycofane /
wygasłe - fałszywe „Zatwierdził wymianę". Teraz migracja usuwa takie wpisy i
odtwarza wyłącznie to, co było przed pierwszym prawdziwym wpisem dziennika.
