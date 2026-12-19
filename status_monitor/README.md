# BAZA status monitor

Cloudflare Worker + baza D1. Co minutę sprawdza serwery i strony, prowadzi incydenty, alarmuje na Discordzie
i wystawia `GET /status.json` dla strony `bazapodreka.app/status`. Nic tu nie jest jeszcze wdrożone.

## Co sprawdza

| id | adres | grupa |
|---|---|---|
| `api` | `https://api.bazapodreka.app/health` | api (krytyczny) |
| `api_legacy` | `https://zprp-backend-production.up.railway.app/health` | api |
| `web` | `https://www.bazapodreka.app` | web (krytyczny) |
| `site` | `https://www.bazapodreka.app/baza` | web |
| `connector` | `BASTION_CONNECTOR_URL` + `/health` (pomijany, gdy zmienna pusta) | connector |

Sprawdzenie jest udane przy kodzie 2xx w 10 s. Odpowiedź wolniejsza niż 2,5 s daje stan `degraded`.
Incydent otwiera się po 3 kolejnych błędach, zamyka po 2 sukcesach (Discord dostaje wiadomość przy otwarciu i zamknięciu).
`overall` to `down`, gdy krytyczny cel ma otwarty incydent, `degraded`, gdy jakikolwiek cel nie jest `up`, inaczej `ok`.
Surowe sprawdzenia żyją 7 dni, agregaty dzienne 400 dni (sprzątanie raz na godzinę).

## Wdrożenie przez GitHub Actions (bez wranglera na komputerze)

Worker wdraża się sam po każdym pushu na `master` ze zmianą w `status_monitor/**` (plik `.github/workflows/status-monitor.yml`),
albo ręcznie: GitHub, zakładka Actions, `status-monitor`, Run workflow. Kroki: `npm ci`, typecheck, testy vitest,
migracja D1 (`schema.sql` ma tylko `CREATE ... IF NOT EXISTS`, więc można ją puszczać wielokrotnie), wdrożenie.

Jednorazowa konfiguracja:

1. **Token Cloudflare.** dash.cloudflare.com, ikona profilu, My Profile, API Tokens, Create Token, Create Custom Token.
   Uprawnienia (wszystkie z poziomu Account): `Workers Scripts: Edit`, `D1: Edit`, `Account Settings: Read`.
   Account Resources: Include, twoje konto. Create Token i skopiuj wartość (pokaże się raz).
2. **Account ID.** Panel Cloudflare, Workers & Pages, po prawej "Account ID" (to samo w adresie panelu po `dash.cloudflare.com/`).
3. **Sekrety w GitHubie.** Repo zprp-backend, Settings, Secrets and variables, Actions, New repository secret:
   `CLOUDFLARE_API_TOKEN` (token z kroku 1) i `CLOUDFLARE_ACCOUNT_ID` (z kroku 2).
4. **Baza D1 z przeglądarki.** Panel Cloudflare, Storage & Databases, D1 SQL Database, Create database, nazwa dokładnie `baza-status`.
   Na stronie bazy skopiuj "Database ID".
5. **database_id.** Wklej go do `status_monitor/wrangler.toml` w miejsce `WKLEJ_TUTAJ_ID_Z_WRANGLER_D1_CREATE`, commit i push na master
   (to uruchomi pierwsze wdrożenie, które samo założy tabele).
6. **Zmienne i sekret w panelu Cloudflare.** Workers & Pages, `baza-status-monitor` (pojawi się po pierwszym wdrożeniu), Settings, Variables and Secrets:
   - `DISCORD_WEBHOOK_URL`, typ Secret: adres webhooka (Discord: ustawienia kanału, Integracje, Webhooki, Nowy webhook, Kopiuj adres),
   - `BASTION_CONNECTOR_URL`, typ Text: adres bastion-connectora bez `/health`.
   Dzięki `keep_vars = true` w `wrangler.toml` kolejne wdrożenia ich nie kasują. Jeśli dodasz je przed pierwszym wdrożeniem, panel i tak ich nie zachowa
   bez istniejącego Workera, więc zrób to po kroku 5.
7. **Adres Workera.** Settings, Domains & Routes: workers.dev albo własna domena (np. `status-api.bazapodreka.app`). Sprawdź `https://<adres>/status.json`.
8. **Strona /status.** W Vercel, projekt BAZA_web, Settings, Environment Variables: `EXPO_PUBLIC_STATUS_API_URL` = `https://<adres>/status.json`
   (Production i Preview), potem Redeploy.

Test lokalny (wymaga wranglera, którego nie da się zainstalować na Windows ARM): `npx wrangler dev --test-scheduled`.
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
   - `https://www.bazapodreka.app/baza`
   - adres bastion-connectora + `/health`
   - `https://<adres workera>/status.json` ze słowem kluczowym `"overall":"ok"`: gdy Worker padnie, Better Stack to zauważy
3. Alarm po 2 nieudanych sprawdzeniach, powiadomienie na e-mail i w aplikacji Better Stack (ustaw ją na telefonie).
4. Opcjonalnie: Better Stack, Integrations, Discord, ten sam kanał co webhook.
