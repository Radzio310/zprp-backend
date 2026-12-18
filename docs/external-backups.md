# Zewnętrzne backupy — zprp-backend → Cloudflare R2

Automatyczne codzienne backupy bazy PostgreSQL i katalogu uploadów do Cloudflare R2 (S3-compatible), niezależne od Railway.

---

## Co jest backupowane

| Zasób | Format | Ścieżka w R2 |
|---|---|---|
| PostgreSQL (pg_dump) | `.dump.gz` (custom format + gzip) | `backups/postgres/{daily,weekly,monthly}/postgres_YYYY-MM-DD_HH-mm-ss.dump.gz` |
| Pliki: CAŁY volume (`static/`, `private/` z załącznikami formularzy okręgu, ...) | `.tar.gz`, wewnątrz katalog `volume/` | `backups/uploads/{daily,weekly,monthly}/uploads_YYYY-MM-DD_HH-mm-ss.tar.gz` |

Archiwum bierze `$BACKUP_FILES_DIR`, a gdy jej brak, `$RAILWAY_VOLUME_MOUNT_PATH`. Pomijane są katalogi
`tmp`, `temp`, `cache`, `.cache`, `__pycache__`, `lost+found`. Stara zmienna `BACKUP_UPLOADS_DIR` nadal działa:
katalog leżący w volume (np. `/data/static`) jest już objęty, a katalog poza volume (albo gdy volume nie ma)
trafia do archiwum jako `uploads/`. Starsze archiwa mają wewnątrz tylko `uploads/` (sam `static`).

### Retencja GFS
- 14 kopii dziennych (`daily/`, `BACKUP_RETENTION_DAYS`),
- 8 tygodniowych (`weekly/`, kopia niedzielna, `BACKUP_RETENTION_WEEKS`),
- 12 miesięcznych (`monthly/`, kopia z 1. dnia miesiąca, `BACKUP_RETENTION_MONTHS`).

Kopie tygodniowe i miesięczne to kopia serwerowa (copy) obiektu z `daily/`, bez drugiego dumpa.
Kod usuwa obiekt dopiero po wieku: daily 14 dni, weekly 61 dni, monthly 373 dni (tuż po końcu blokad poniżej).

### Weryfikacja każdej kopii (przed wysyłką)
1. `pg_restore --list` na dumpie, wymagane > 0 wpisów `TABLE DATA`,
2. test integralności `tar.gz` (czytany cały strumień i każdy plik),
3. `sha256` w metadanych obiektu R2 (plus `pg_dump_version`, `server_version`, `table_data`/`files`).
Kopia, która nie przejdzie weryfikacji, NIE jest wysyłana (błąd, status `ok=false`).
W logu: wersja `pg_dump` i `SHOW server_version`; przy innej wersji głównej ostrzeżenie (również w webhooku).

### Status ostatniej kopii
Tabela `backup_status` (jeden wiersz) i publiczny `GET /public/ops/backup-status` (bez klucza, bez sekretów):
`{last_ok_at, last_attempt_at, ok, verified, db_bytes, files_bytes, error}`. `error` jest skrócony do 200 znaków,
bez adresów i haseł. Strona statusu na własnej domenie czyta ten adres z przeglądarki (jej domena musi być w CORS w `main.py`).

---

## Krok 1 — Utwórz bucket w Cloudflare R2

1. Wejdź na [dash.cloudflare.com](https://dash.cloudflare.com) → **R2 Object Storage**
2. Kliknij **Create bucket** → nazwa np. `zprp-backups` → region: `Automatic`
3. Po utworzeniu: upewnij się że **Public Access jest wyłączony** (domyślnie OFF — zostaw tak)

---

## Krok 2 — Utwórz API Token R2

1. W Cloudflare Dashboard → **R2 Object Storage** → **Manage R2 API Tokens**
2. Kliknij **Create API Token**
3. Uprawnienia:
   - **Object Read & Write** tylko dla bucketu `zprp-backups` (nie Admin)
   - **Osobny token tylko dla kopii**: nie używaj go w mediach Mentora ani nigdzie indziej
     (aplikacja ma oddzielne `MENTOR_S3_*`), żeby wyciek innego klucza nie dał dostępu do kopii
   - Nie dawaj uprawnień do innych bucketów
4. Skopiuj: **Access Key ID** i **Secret Access Key** (Secret widoczny tylko raz!)
5. Skopiuj też **Endpoint URL** z ekranu bucketu: `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`

---

## Krok 3 — Dodaj env vars w Railway

Wejdź w Railway → Twój serwis → **Settings → Variables** i dodaj:

```
BACKUP_S3_ENDPOINT       = https://<ACCOUNT_ID>.r2.cloudflarestorage.com
BACKUP_S3_REGION         = auto
BACKUP_S3_BUCKET         = zprp-backups
BACKUP_S3_ACCESS_KEY_ID  = <access key z R2>
BACKUP_S3_SECRET_ACCESS_KEY = <secret key z R2>
BACKUP_S3_PREFIX         = backups
BACKUP_UPLOADS_DIR       = /data/static    ← stara zmienna, może zostać; archiwum i tak obejmuje cały volume
BACKUP_RETENTION_DAYS    = 14
BACKUP_RETENTION_WEEKS   = 8
BACKUP_RETENTION_MONTHS  = 12
BACKUP_NOTIFY_WEBHOOK_URL = https://discord.com/api/webhooks/...   ← opcjonalne
BEACH_DAILY_ACCOUNT_REPORT_WEBHOOK_URL = https://discord.com/api/webhooks/...   ← opcjonalne, gdy inny kanał niż backup
```

Po zapisaniu Railway automatycznie zrestartuje serwis.

---

## Harmonogram automatyczny

Backup uruchamiany jest **raz dziennie** wewnątrz pętli `_cleanup_loop()` w `main.py`.  
Pierwsze uruchomienie nastąpi po starcie serwisu (przy każdym restarcie jeśli w danym dniu jeszcze nie był).

Backup jest **pominięty** gdy zmienna `BACKUP_S3_BUCKET` nie jest ustawiona — bezpieczne dla środowisk dev.

Dzienny raport kont BAZA Beach jest wysyłany raz dziennie na `BEACH_DAILY_ACCOUNT_REPORT_WEBHOOK_URL`,
a jeśli ta zmienna nie jest ustawiona — na `BACKUP_NOTIFY_WEBHOOK_URL`. Raport zawiera te same 4 kategorie
z zakładki **Użytkownicy** w panelu admina oraz liczbę weryfikacji wykonanych w ostatnich 24h.

---

## Ręczne uruchomienie

### Lokalnie (wymaga `.env` z backup env vars):
```bash
cd zprp-backend
python scripts/backup_external.py
```

### Na Railway przez CLI:
```bash
railway run python scripts/backup_external.py
```

---

## Weryfikacja — sprawdź czy backup się zapisał

### R2 Dashboard:
1. Cloudflare Dashboard → R2 → `zprp-backups` → Browse
2. Folder `backups/postgres/daily/` — powinien być plik z dzisiejszą datą

### Railway logi:
Szukaj w logach serwisu:
```
🗄️ External backup: starting...
pg_dump → /tmp/backups/postgres_2026-05-26_02-00-00.dump
Compressing dump → /tmp/backups/postgres_2026-05-26_02-00-00.dump.gz
DB backup ready: ... (12.3 MB)
Uploading postgres_... → s3://zprp-backups/backups/postgres/daily/...
Upload OK: backups/postgres/daily/postgres_2026-05-26_02-00-00.dump.gz
🗄️ External backup: completed
```

---

## Restore bazy PostgreSQL

### Pobierz plik z R2:
Możesz pobrać przez R2 dashboard (Actions → Download) lub przez awscli/rclone z credentials.

### Odtworzenie do istniejącej bazy:
```bash
# 1. Rozpakuj dump
gunzip -c postgres_2026-05-26_02-00-00.dump.gz > restored.dump

# 2. Wgraj do bazy (nadpisze istniejące dane!)
pg_restore \
  --clean \
  --if-exists \
  --no-owner \
  --no-acl \
  --dbname "$DATABASE_URL" \
  restored.dump

# 3. Posprzątaj
rm restored.dump
```

### Test restore do osobnej testowej bazy:
```bash
# Utwórz testową bazę
createdb test_restore_db

# Restore do testowej bazy
gunzip -c postgres_2026-05-26.dump.gz > restored.dump
pg_restore --clean --if-exists --no-owner --no-acl \
  --dbname "postgresql://user:pass@localhost/test_restore_db" \
  restored.dump

# Sprawdź dane
psql "postgresql://user:pass@localhost/test_restore_db" -c "\dt"

# Usuń testową bazę po weryfikacji
dropdb test_restore_db
rm restored.dump
```

---

## Restore plików

```bash
# Nowe archiwa: katalog volume/ zawiera static/ i private/
mkdir -p /data && tar -xzf uploads_2026-12-18_02-00-00.tar.gz --strip-components=1 -C /data
# Starsze archiwa (tylko static): tar -xzf uploads_*.tar.gz --strip-components=1 -C /data/static
```
Strukturę sprawdź przez `tar -tzf plik.tar.gz | head -20`.

---

## Bucket Lock (ustawiasz w panelu R2, nie w kodzie)

R2 → bucket → **Settings → Object lock / Bucket Lock rules**. Reguły po prefiksie, tryb: blokada na czas
(nie da się usunąć ani nadpisać przed upływem), nawet kluczem z kopii:

| Prefiks | Blokada |
|---|---|
| `backups/postgres/daily/` i `backups/uploads/daily/` | 15 dni |
| `backups/postgres/weekly/` i `backups/uploads/weekly/` | 60 dni |
| `backups/postgres/monthly/` i `backups/uploads/monthly/` | 370 dni |

Kod radzi sobie z odmową usunięcia zablokowanego obiektu (AccessDenied): zostawia go i ponawia następnej doby,
kopia nie kończy się błędem. Przy zablokowanych obiektach webhook dopisuje informację.

---

## Próbne odtworzenie (`tools/restore_drill/`)

1. Na produkcji (tylko odczyt): `railway ssh "python tools/restore_drill/prod_counts.py" > prod_counts.json`
   (liczy wiersze każdej tabeli `public` oraz pliki i bajty katalogów volume).
2. Na Windowsie (potrzebny Docker Desktop; `psql` niepotrzebny), z kluczami R2 w zmiennych `BACKUP_S3_*`:
   `.\tools\restore_drill\restore_drill.ps1 -CountsJson .\prod_counts.json`
   Skrypt pobiera najnowszy dump i archiwum z R2, sprawdza sha256, stawia `postgres:<wersja z dumpa>`,
   robi `pg_restore` i porównuje liczby. Kopia jest z nocy, więc mniejsze liczby w tabelach pisanych na bieżąco
   są dopuszczalne; brak tabeli albo 0 wierszy przy niepustej produkcji to BŁĄD. Kończy raportem po polsku
   i kodem wyjścia 1 przy błędzie. Opcje: `-Keep` (zostaw kontener), `-LocalDump`/`-LocalTar` (pliki lokalne zamiast R2).

---

## Szyfrowanie archiwów (opcjonalne)

Bucket jest prywatny i R2 szyfruje dane at-rest — szyfrowanie client-side zazwyczaj nie jest potrzebne.  
Jeśli chcesz je dodać, zmodyfikuj `scripts/backup_external.py` dodając po każdym archiwum:

```python
# Szyfrowanie przez openssl (przed uploadem)
import subprocess, os
enc_path = gz_path + ".enc"
subprocess.run(
    ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000",
     "-in", gz_path, "-out", enc_path,
     "-pass", f"pass:{os.environ['BACKUP_ENCRYPTION_PASSWORD']}"],
    check=True,
)
os.remove(gz_path)
gz_path = enc_path  # upload enc_path zamiast gz_path
```

Restore po szyfrowaniu:
```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 \
  -in postgres_...dump.gz.enc -out postgres_...dump.gz \
  -pass pass:"$BACKUP_ENCRYPTION_PASSWORD"
```

---

## Troubleshooting

| Problem | Rozwiązanie |
|---|---|
| `pg_dump: command not found` | Brakuje `postgresql-client` w Dockerfile — sprawdź czy jest w apt-get install |
| `Missing required env vars` | Dodaj brakujące zmienne w Railway → Variables |
| `Upload FAILED: InvalidAccessKeyId` | Sprawdź czy `BACKUP_S3_ACCESS_KEY_ID` i `BACKUP_S3_SECRET_ACCESS_KEY` są poprawne |
| `NoSuchBucket` | Sprawdź `BACKUP_S3_BUCKET` i `BACKUP_S3_ENDPOINT` (Account ID musi być właściwy) |
| Brak pliku uploads | `BACKUP_UPLOADS_DIR` nie istnieje — sprawdź czy volume jest zamontowany i ścieżka prawidłowa |
| Backup nie uruchamia się automatycznie | Sprawdź czy `BACKUP_S3_BUCKET` jest ustawiony w Railway env |
