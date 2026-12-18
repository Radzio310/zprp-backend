# Mentor: reakcje, „kto odczytał”, zbiorcze powiadomienia, przestrzeń powiadomień (18.12.2026)

Wszystko jest dodatkiem: stare klienty działają bez zmian, nowe pola są opcjonalne. Błędy: `{"detail":{"code","message"}}`.
Osoba w odpowiedziach: `{judge_id, name, photo}`.

## 1. Reakcje na wiadomości
Klucze (dokładnie 7, w tej kolejności palety): `like, ok, dislike, haha, heart, clap, fire`.
Jedna reakcja jednej osoby na wiadomość: inna niż dotąd podmienia, ta sama ponownie zdejmuje.

| Trasa | Uwagi |
|---|---|
| `PUT /mentor-panel/comments/{comment_id}/reaction` `{"key":"fire"}` | wątki panelu (mecz, klip, zrzut, zdarzenie); `?act_as=` działa |
| `DELETE /mentor-panel/comments/{comment_id}/reaction` | zdejmuje moją (bez błędu, gdy jej nie ma) |
| `PUT\|DELETE /mentor-panel/bastion/video-library/comments/{comment_id}/reaction` | to samo dla Dyskusji klipu Wideoteki (też sesja komputera) |

Uprawnienie jak do pisania w wątku (panel: `create` w parze; Wideoteka: para, jej mentorzy, admin). Odpowiedź:
```json
{"comment_id":"c1","thread_id":"t1","my_reaction":"fire",
 "reactions":[{"key":"like","count":1,"mine":false,"people":[{"judge_id":"101","name":"Anna Nowak","photo":null}]},
              {"key":"fire","count":1,"mine":true,"people":[{"judge_id":"102","name":"Piotr Lis","photo":null}]}]}
```
Błędy: 422 `REACTION_INVALID` (zły klucz), 404 `NOT_FOUND`, 409 `COMMENT_DELETED` (usunięta wiadomość), 403 (brak dostępu).
Każda wiadomość w `thread.comments[]` (wątki pary, Dyskusja vl) ma teraz `reactions` (ta sama postać; pusta lista = brak;
usunięta wiadomość zawsze `[]`), posortowane wg palety, osoby wg czasu reakcji. Reakcja woła `touch` pary (strumień zmian).

## 2. Kto odczytał
Każdy wątek z `comments` (`GET /pairs/{p}/threads`, odpowiedzi zapisu, Dyskusja vl w `thread`) ma:
- `reads: [{judge_id,name,photo,last_read_id}]` - osoby pary i mentorzy z miejscem odczytu, bez wołającego;
- `unread_by: [{judge_id,name,photo}]` - ci, którzy nie doczytali najnowszej (żywej) wiadomości, bez wołającego
  (autor najnowszej wiadomości liczy się jako czytający).
Dyskusja vl ma te same `reads` i `unread_by` także na górze odpowiedzi (`GET/POST .../discussions/{pair}/{clip}`, `/read` zwraca `reads`).
Stare odczyty bez `last_read_id` są przeliczane z `seen_at` (ostatnia wiadomość do chwili odczytu).
`POST /mentor-panel/threads/{id}/seen` ustawia teraz też `last_read_id` na najnowszą wiadomość; odpowiedź `{ok, recorded}`.
Tryb „okiem mentora” (`act_as`): `recorded:false`, odczyt NIE jest zapisywany. Pisanie wiadomości też oznacza ją jako przeczytaną przez autora.

## 3. Powiadomienia zbiorcze
Jedno push na źródło i parę dla odbiorcy; kolejne zastępują poprzednie (stały tag).
| Źródło `inbox` | Co | Tag |
|---|---|---|
| `wideoteka` | dyskusje vl, szturchnięcia Wideoteki | `mentor-inbox-wideoteka-<pair>` |
| `klipoteka` | szturchnięcia Klipoteki; nowe klipy do oceny (bez pary) | `mentor-inbox-klipoteka-<pair>` / `-all` |
| `panel` | wątki pokoju meczu, klipów, zrzutów, zdarzeń | `mentor-inbox-panel-<pair>` |

Treść (wątki): tytuł = „Panel mentora” / „Wideoteka” (przy wzmiance „X wspomina o Tobie”), body =
`3 nieprzeczytane wiadomości w 2 rozmowach. Jan: ostatnia linijka` (polska odmiana: 1 wiadomość/2-4 wiadomości/5 wiadomości,
w rozmowie/rozmowach). Wideoteka bez treści: `Jan pisze o klipie R3E7M.` Liczone od odczytu odbiorcy, bez wyciszonych wątków.
Dane push (same napisy): dotychczasowe (`kind=mentor_panel`, `pairId`, `threadId`, `messageId`, `matchId`, `clipId`, `target`,
`clipS`/`videoS`, `vlClipId`, `vlDiscussion`, `tag`, `notificationTag`) plus `inbox` (`wideoteka|klipoteka|panel`),
`unreadMessages`, `unreadThreads`. Szturchnięcia: `inbox` + `nudgeId`; klipoteka (nowe klipy): `type=handball_bastion`, `inbox=klipoteka`.
Wyciszenia wątków i przełącznik `mentorPanel` działają jak dotąd (szturchnięcia i klipy: `handballBastion` bez zmian).
Uwaga: dawne tagi `mentor-thread-<id>`, `mentor-vl-thread-<id>`, `mentor-nudge-...`, `handball-bastion-klip` zniknęły.

## 4. Przestrzeń powiadomień
`GET /mentor-panel/inbox?pair_id=&source=` (JWT albo sesja web/komputera; `pair_id` puste = wszystkie moje pary,
`source` puste = wszystkie; zły `source`: 422 `INBOX_SOURCE`). Od najnowszej, do 300 pozycji:
```json
{"me":"101","counts":{"panel":{"items":1,"messages":2},"wideoteka":{"items":0,"messages":0},"klipoteka":{"items":2,"messages":2}},
 "items":[{"source":"panel","kind":"thread","pair_id":"p1","thread_id":"t1","target_kind":"match","target_id":"m1","title":"Akcja",
  "match":{"match_id":"m1","code":"ISM/1","scheduled_at":"...","competition_name":"I liga",
           "home":{"name":"SPR Gliwice","logo_url":"https://..."},"away":{"name":"KS Opole","logo_url":null}},
  "clip":null,"vl":null,"authors":[{"judge_id":"102","name":"Piotr Lis","photo":null}],
  "last":{"author":{...},"snippet":"Ciąg dalszy","at":"..."},"unread_count":2,"last_at":"...",
  "link":"https://www.bazapodreka.app/mentor/p1/mecz/m1","app":{"pairId":"p1","threadId":"t1","target":"thread","matchId":"m1"},
  "can_mark_seen":true}]}
```
- `kind=thread` (źródła `panel`, `wideoteka`): `clip` (`clip_id,title,match_id,start_s,end_s,video_id`) dla wątku klipu, `vl`
  (`clip_id,clip_code`) dla dyskusji; `last.snippet` dla Wideoteki zawsze `""`; `match` gdy znany (herby z hurtowni, bywa `null`).
- `kind=nudge` (`wideoteka|klipoteka`): `nudge_id`, autor, `snippet` (Wideoteka `""`).
- `kind=klip_todo` (`klipoteka`, `pair_id:null`): klip czekający na moją ocenę (`clip_id`, `title`=kod, `match.code/date/home/away`,
  `app` = `type=handball_bastion,target=klip,gameCode,clipId`); znika po ocenie, `can_mark_seen:false`.
Oznaczanie jako przeczytane istniejącymi trasami: wątek `POST /mentor-panel/threads/{thread_id}/seen` albo (vl)
`POST .../video-library/discussions/{pair}/{clip}/read` / otwarcie dyskusji; szturchnięcie `POST /mentor-panel/nudges/{id}/seen`
(`{ok,nudge_id}`, cudze 404). 
**Miniatura i flagi (18.12.2026, addytywnie).** Każda pozycja ma `thumb_url` (string albo `null`): wątek klipu = okładka nagrania klipu
(plakat/miniatura jak w pokoju meczu), wątek zdarzenia = okładka pierwszego nagrania meczu, dyskusja Wideoteki = okładka kafla
(`/mentor-panel/bastion/video-library/thumb/{id}.jpg?s=...`, gdy gotowa), klip do oceny = kadr Klipoteki
(`/mentor-panel/bastion/clip-thumb/{id}.jpg?s=...`, gdy gotowy). Adresy względne są podpisane i działają bez nagłówka autoryzacji.
`null` = klient pokazuje herby/flagi meczu. `match` ma dodatkowo `match_kind` (zapisany rodzaj meczu karty): z `code` i nazwami
drużyn pozwala klientowi rozpoznać mecz międzypaństwowy i pokazać flagi (jak karta meczu), a dla pozostałych `logo_url` herbów.
Przy `kind=klip_todo` brak `match_kind`, a flagi klient wnioskuje z nazw i `code`.

## Migracja (dodatkowa, idempotentna)
Nowa tabela `mentor_comment_reactions(comment_id, judge_id, emoji, acted_by, created_at; PK comment_id+judge_id)` i kolumna
`mentor_nudges.seen_at` - w `MIGRATIONS` w `app/mentor_panel_tables.py` (CREATE/ADD COLUMN IF NOT EXISTS) przy starcie.
