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
      "day": "2026-12-08", "full": true, "hits": 2, "marks": 2 }
  ],
  "answers_clipped": false,
  "trend_window": 10,
  "trend": [ { "n": 1, "pct": 100.0 } ],   // trafność krocząca w PROCENTACH z ostatnich 10 odpowiedzi
  "days": [ { "d": "2026-11-24", "flawless": 0, "error": 0 } ],   // 30 dni do dziś, od najstarszego
  "calendar": [ { "d": "2026-09-07", "n": 0, "state": "empty" } ] // 16 tygodni ISO, pn->nd; state: active|frozen|empty|future
}
```

Błędy jak w reszcie wyścigu (`_need_enabled`: 403/404, gdy Handball Bastion wyłączony).
