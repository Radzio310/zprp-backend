# Mój przebieg - API (23.12.2026)

`GET /mentor-panel/bastion/race/journey` (ta sama autoryzacja co `/bastion/race/me`; bez zgody na wyścig,
tylko własne dane). Liczą się odpowiedzi złożone w BAZIE (aplikacja i panel), jak w rekordach wyścigu.

```jsonc
{
  "answered": 89,               // wszystkie odpowiedzi
  "flawless_total": 76,         // bez błędu (całość trafiona)
  "error_total": 13,            // z błędem (choć jedna pomyłka)
  "accuracy": 0.8539,           // ułamek 0..1 (bez błędu / wszystkie), null gdy 0 odpowiedzi
  "flawless": {                 // seria odpowiedzi bez błędu; numery = pole `n` w `answers` (od 1)
    "current": 4, "current_from": 86,        // null, gdy bieżąca = 0
    "best": 9, "best_from": 31, "best_to": 39 // przy remisie najświeższa
  },
  "day_streak": { "current": 2, "best": 3, "freeze_available": true }, // ta sama reguła co w wyścigu
  "best_day": { "d": "2026-12-12", "value": 14 },
  "today": 3,
  "first_day": "2026-12-08", "last_day": "2026-12-23",
  "answers": [                  // po kolei (najstarsza pierwsza), do 5000 ostatnich
    { "n": 1, "clip_id": 3538, "clip_code": "E3538_5a", "at": "2026-12-08T18:02:11+00:00",
      "day": "2026-12-08", "full": true, "hits": 2, "marks": 2,
      "question": "Jaka decyzja?",                       // null, gdy pytanie jeszcze nie pobrane
      "options": [ { "id": 11, "text": "Rzut wolny dla CZARNYCH.", "correct": true, "chosen": true } ], // z chwili odpowiedzi
      "thumb": "/mentor-panel/bastion/video-library/thumb/3538.jpg?s=…", // względny (jak kafle Wideoteki) albo null
      "game": { "home": "KIE", "away": "KWI", "date": "2026-10-12" },     // albo null
      "duration_s": 14.2,
      "discussion": { "count": 3, "unread": true, "pair_id": "…", "last_at": "…" }, // dyskusja pary przy klipie albo null
      "flagged": false }                                 // mój znacznik „Do weryfikacji”
  ],
  "answers_clipped": false,
  "trend_window": 10,
  "trend": [ { "n": 1, "pct": 100.0 } ],   // trafność krocząca w PROCENTACH z ostatnich 10 odpowiedzi
  "days": [ { "d": "2026-11-24", "flawless": 0, "error": 0 } ],   // 30 dni do dziś, od najstarszego
  "calendar": [ { "d": "2026-09-07", "n": 0, "state": "empty" } ] // 16 tygodni ISO, pn->nd; state: active|frozen|empty|future
}
```

Błędy jak w reszcie wyścigu (`_need_enabled`: 403/404, gdy Handball Bastion wyłączony).

## Na tle innych (`compare`)

```jsonc
"compare": {
  "all": {                         // cała Polska: uczestnicy wyścigu + ja
    "field_size": 18, "min_field": 3, "min_rate_answers": 5,
    "accuracy":       { "of": 18, "avg": 71.2, "median": 74.0, "top": 96.0, "min": 0, "max": 100,
                        "buckets": [0,0,0,1,2,3,5,4,2,1], "values": [41.0, 55.5, …, 92.0], "mine": 85.0, "place": 3, "better_than_pct": 83, "bucket": 8 },
    "flawless_rate":  { ... },     // % odpowiedzi bez błędu w BAZIE (od 5 odpowiedzi), null gdy < 3 osób z wynikiem
    "flawless_total": { ... },     // klipy bez błędu (liczba; przedziały 0..top)
    "flawless_best":  { ... },     // najdłuższa seria bez błędu
    "answered":       { ... }      // odpowiedzi w BAZIE
  },
  "province": { ... } | null,      // mój okręg (to samo), null bez okręgu
  "province_name": "ŚLĄSKIE",
  "opted_in": true                 // czy jestem w wyścigu (bez zgody i tak widzę zestawienie zbiorcze)
}
```
Procenty 0..100. `accuracy` = trafność z Bastionu (trafione oznaczenia, jak „Trafność 85%” na karcie wyniku).
`median` i `avg` liczone BEZ zer (osoby z wynikiem 0 nie zaniżają pola; same zera → 0). `place`, `better_than_pct`, `of` biorą całe pole.
`values` = wszystkie wyniki pola rosnąco (anonimowo, bez nazwisk i id) pod wykres „kropka = osoba”.
Każda miara może być `null` (za mało osób z wynikiem). Bez nazwisk; całe `compare` może być `null` przy błędzie.
