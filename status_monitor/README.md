# BAZA status monitor

Cloudflare Worker + baza D1. Co minutę sprawdza serwery i strony, prowadzi incydenty, alarmuje na Discordzie
i wystawia `GET /status.json` dla strony `bazapodreka.app/status`. Nic tu nie jest jeszcze wdrożone.

## Co sprawdza

| id | adres | grupa |
|---|---|---|
| `api` | `https://api.bazapodreka.app/health` | api (krytyczny) |
| `api_legacy` | `https://zprp-backend-production.up.railway.app/health` | api |
| `web` | `https://www.bazapodreka.app` | web (krytyczny) |
| `site` | `https://bazaapp.online` | web |
| `connector` | `BASTION_CONNECTOR_URL` + `/health` (pomijany, gdy zmienna pusta) | connector |

Sprawdzenie jest udane przy kodzie 2xx w 10 s. Odpowiedź wolniejsza niż 2,5 s daje stan `degraded`.
Incydent otwiera się po 3 kolejnych błędach, zamyka po 2 sukcesach (Discord dostaje wiadomość przy otwarciu i zamknięciu).
`overall` to `down`, gdy krytyczny cel ma otwarty incydent, `degraded`, gdy jakikolwiek cel nie jest `up`, inaczej `ok`.
Surowe sprawdzenia żyją 7 dni, agregaty dzienne 400 dni (sprzątanie raz na godzinę).

## Wdrożenie (robisz sam, jednorazowo)

```bash
cd zprp-backend/status_monitor
npm install
npx wrangler login                       # otwiera przeglądarkę, logowanie do Cloudflare
npx wrangler d1 create baza-status       # wypisze database_id
```

1. Wklej `database_id` do `wrangler.toml` (sekcja `[[d1_databases]]`).
2. Wpisz adres bastion-connectora w `BASTION_CONNECTOR_URL` w `wrangler.toml` (bez `/health`).
3. Załóż tabele i wdróż:

```bash
npx wrangler d1 execute baza-status --remote --file=schema.sql
npx wrangler secret put DISCORD_WEBHOOK_URL   # wklej adres webhooka z Discorda
npx wrangler deploy
```

Discord: Ustawienia kanału, Integracje, Webhooki, Nowy webhook, Kopiuj adres.
Po wdrożeniu `https://baza-status-monitor.<twoje-konto>.workers.dev/status.json` zwraca dane. Własny adres
(np. `status-api.bazapodreka.app`) dodasz w panelu Cloudflare: Workers, baza-status-monitor, Settings, Domains & Routes.

Test lokalny: `npx wrangler dev --test-scheduled`, potem `curl "http://localhost:8787/__scheduled"` uruchamia jedno sprawdzenie.
Testy logiki: `npm test`. Typy: `npm run typecheck`.

## Kontrakt `/status.json`

```
{generated_at, overall: "ok"|"degraded"|"down",
 targets: [{id, name, group: "api"|"web"|"connector", state: "up"|"down"|"degraded", latency_ms,
            uptime: {h24, d30, d90},                    // procenty, null gdy brak danych
            days: [{date, uptime, down_minutes, incidents}]}],   // dokładnie 90 dni, dzień bez danych: uptime null
 incidents: [{id, target_id, started_at, ended_at|null, duration_s, cause}],   // ostatnie 50
 backup: <odpowiedź GET /public/ops/backup-status albo null>}
```

CORS: `bazapodreka.app`, `www.bazapodreka.app` i `localhost`/`127.0.0.1` na dowolnym porcie. Cache 30 s (nagłówek i cache krawędzi).
Adres backupu: zmienna `BACKUP_STATUS_URL` (domyślnie `https://api.bazapodreka.app/public/ops/backup-status`).
`down_minutes` to liczba nieudanych sprawdzeń danego dnia (jedno na minutę).

## Better Stack jako drugi alarm (darmowy plan)

Ten monitor stoi na Cloudflare, więc nie zauważy awarii samego Cloudflare. Drugi, niezależny alarm:

1. Konto na betterstack.com, produkt Uptime, plan Free (10 monitorów, sprawdzanie co 3 min, powiadomienia e-mail i push).
2. Dodaj monitory (typ "HTTP status"):
   - `https://api.bazapodreka.app/health` (oczekiwany kod 200), to najważniejszy
   - `https://zprp-backend-production.up.railway.app/health`
   - `https://www.bazapodreka.app`
   - `https://bazaapp.online`
   - adres bastion-connectora + `/health`
   - `https://<adres workera>/status.json` ze słowem kluczowym `"overall":"ok"`: gdy Worker padnie, Better Stack to zauważy
3. Alarm po 2 nieudanych sprawdzeniach, powiadomienie na e-mail i w aplikacji Better Stack (ustaw ją na telefonie).
4. Opcjonalnie: Better Stack, Integrations, Discord, ten sam kanał co webhook.
