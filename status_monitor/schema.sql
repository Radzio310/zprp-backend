-- Surowe sprawdzenia (trzymane 7 dni).
CREATE TABLE IF NOT EXISTS checks (
  ts INTEGER NOT NULL,          -- unix, sekundy
  target TEXT NOT NULL,
  ok INTEGER NOT NULL,          -- 1 / 0
  ms INTEGER,                   -- czas odpowiedzi
  http_status INTEGER           -- 0 = brak odpowiedzi (timeout, DNS)
);
CREATE INDEX IF NOT EXISTS idx_checks_target_ts ON checks (target, ts);
CREATE INDEX IF NOT EXISTS idx_checks_ts ON checks (ts);

-- Agregaty dzienne (trzymane 400 dni). Dzień UTC, YYYY-MM-DD.
CREATE TABLE IF NOT EXISTS daily (
  date TEXT NOT NULL,
  target TEXT NOT NULL,
  checks INTEGER NOT NULL DEFAULT 0,
  ok_checks INTEGER NOT NULL DEFAULT 0,
  ms_sum INTEGER NOT NULL DEFAULT 0,
  incidents INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (date, target)
);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  cause TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_started ON incidents (started_at);

-- Bieżący stan liczników na cel.
CREATE TABLE IF NOT EXISTS target_state (
  target TEXT PRIMARY KEY,
  consec_fail INTEGER NOT NULL DEFAULT 0,
  consec_ok INTEGER NOT NULL DEFAULT 0,
  open_incident_id INTEGER,
  last_error TEXT,
  last_ms INTEGER,
  last_ts INTEGER
);

-- Agregaty godzinowe (h = ts / 3600), trzymane 48 h: uptime z 24 h bez skanowania surowych sprawdzeń.
CREATE TABLE IF NOT EXISTS hourly (
  h INTEGER NOT NULL,
  target TEXT NOT NULL,
  checks INTEGER NOT NULL DEFAULT 0,
  ok_checks INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (h, target)
);
-- Gotowa odpowiedź /status.json, układana przez cron raz na minutę (odczyt strony = 1 wiersz).
CREATE TABLE IF NOT EXISTS snapshot (
  id INTEGER PRIMARY KEY,
  body TEXT NOT NULL,
  built_at INTEGER NOT NULL
);
